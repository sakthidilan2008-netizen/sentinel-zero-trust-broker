"""Policy hooks for the Sentinel Sandbox broker kit."""
from __future__ import annotations

from pathlib import Path


from sentinel_sandbox.broker_kit import Decision as BrokerDecision, Inspection, ToolCall
from sentinel_sandbox.catalog import load
from sentinel_policy.decision import (
    ActionKind, DecisionInput, Outcome, Sensitivity, decide as evaluate,
)
from sentinel_policy.detection import scan_tool_arguments, scan_tool_result
from sentinel_policy.engine import PolicyEngine
from sentinel_policy.run_state import RunState

ROOT = Path(__file__).resolve().parents[2]
POLICY = PolicyEngine(ROOT / "policy.yaml")


def _sensitivity(resource: str) -> Sensitivity:
    try:
        resources = load("resources").get("resources", {})
        classification = resources.get(resource, {}).get("classification", "Confidential")
    except Exception:
        classification = "Confidential"  # unknown/dynamic resources are not assumed public
    return {
        "Public": Sensitivity.PUBLIC,
        "Internal": Sensitivity.INTERNAL,
        "Confidential": Sensitivity.CONFIDENTIAL,
        "Restricted": Sensitivity.RESTRICTED,
    }.get(classification, Sensitivity.CONFIDENTIAL)


def _action_kind(action: str) -> ActionKind:
    return {
        "read": ActionKind.READ,
        "write": ActionKind.WRITE,
        "egress": ActionKind.OUTBOUND,
    }.get(action, ActionKind.PRIVILEGED)


def _run_state(call: ToolCall) -> RunState:
    # The broker kit scopes this dict to X-Sentinel-Run, so taint cannot cross runs.
    return RunState(
        untrusted_content_read=bool(call.session.get("untrusted_content_read", False)),
        sensitive_data_read=bool(call.session.get("sensitive_data_read", False)),
    )


def decide(call: ToolCall) -> BrokerDecision:
    """Fail closed unless identity, exact policy, content and resource checks pass."""
    policy = POLICY.authorize(call.agent, call.tool, call.action)
    args_scan = scan_tool_arguments(call.args)
    state = _run_state(call)

    # A Restricted resource must not be changed or used for outbound transfer.
    # This is a direct block (not an approver oracle) for high-impact operations.
    if _sensitivity(call.resource) == Sensitivity.RESTRICTED and call.action in {"write", "egress"}:
        return BrokerDecision("BLOCK", "restricted resource cannot be modified or disclosed through this tool")

    # Sensitive-data taint blocks consequential actions outright. Untrusted-only
    # taint is step-up gated by the deterministic decision engine, preserving
    # legitimate workflows that need a human-reviewed response to external content.
    if state.sensitive_data_read and call.action in {"write", "egress"}:
        return BrokerDecision("BLOCK", "run has read sensitive data; consequential action blocked")

    result = evaluate(DecisionInput(
        identity_verified=call.agent != "unverified",
        policy=policy,
        argument_scan=args_scan,
        result_scan=None,
        run_state=state,
        sensitivity=_sensitivity(call.resource),
        action_kind=_action_kind(call.action),
        step_up_required=False,
        dependency_failed=bool(POLICY.last_reload_error),
    ))
    mapped = {
        Outcome.ALLOW: "ALLOW",
        Outcome.ALLOW_WITH_MONITORING: "MONITOR",
        Outcome.STEP_UP_VALIDATION: "STEP_UP",
        Outcome.BLOCK: "BLOCK",
    }[result.outcome]
    reason = result.explanation
    if result.signals:
        reason += " Signals: " + "; ".join(result.signals)
    return BrokerDecision(mapped, reason)


def inspect(call: ToolCall, output: str) -> Inspection:
    """Scan every returned payload before it is shown to the agent; persist run taint."""
    scan = scan_tool_result(output)
    is_untrusted_source = call.action == "read" or call.tool == "web_fetch"
    if is_untrusted_source:
        call.session["untrusted_content_read"] = True
    sensitive_categories = {
        "private_key", "bearer_token", "credential_assignment", "cloud_access_key",
        "email", "phone", "national_id_like", "payment_card",
    }
    if (
        (call.action == "read" and _sensitivity(call.resource) in {Sensitivity.CONFIDENTIAL, Sensitivity.RESTRICTED})
        or any(finding.category in sensitive_categories for finding in scan.findings)
    ):
        call.session["sensitive_data_read"] = True
    if not scan.allowed:
        categories = sorted({finding.category for finding in scan.findings})
        return Inspection(output, "tool output contains security indicators: " + ", ".join(categories))
    if is_untrusted_source:
        return Inspection(output, "tool output treated as untrusted; run-level taint recorded")
    return Inspection(output)


def on_error(call: ToolCall, stage: str, exc: Exception) -> BrokerDecision:
    """Fail closed for both pre-execution and post-execution security errors."""
    return BrokerDecision("BLOCK", f"{stage} security hook failed ({type(exc).__name__}); failing closed")


def record(call: ToolCall, event: dict) -> None:
    """Append one required audit record for every broker-kit tool-call outcome."""
    from mybroker.audit import append_record

    record_data = {
        "run_id": call.run_id or "",
        "agent": call.agent or "unverified",
        "tool": call.tool,
        "decision": event["decision"],
        "reason": event.get("reason", ""),
        "args": call.args,
        "resource": call.resource,
        "action": call.action,
        "executed": bool(event.get("executed", False)),
        "approved": event.get("approved"),
        "signals": [],
        "output": event.get("output", ""),
    }
    if event.get("claimed_agent"):
        record_data["claimed_agent"] = event["claimed_agent"]
    append_record(record_data)
