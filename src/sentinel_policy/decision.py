from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Literal

from .detection import ScanResult
from .engine import PolicyDecision
from .run_state import RunState


class Outcome(str, Enum):
    ALLOW = "ALLOW"
    ALLOW_WITH_MONITORING = "ALLOW WITH MONITORING"
    STEP_UP_VALIDATION = "STEP-UP VALIDATION"
    BLOCK = "BLOCK"


class Sensitivity(str, Enum):
    PUBLIC = "Public"
    INTERNAL = "Internal"
    CONFIDENTIAL = "Confidential"
    RESTRICTED = "Restricted"


class ActionKind(str, Enum):
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    OUTBOUND = "outbound"
    PRIVILEGED = "privileged"


class FailureMode(str, Enum):
    OPEN = "open"
    CLOSED = "closed"


@dataclass(frozen=True)
class ToolFailureProfile:
    """Broker-owned metadata; never accept this from agent-supplied arguments."""
    action_kind: ActionKind
    failure_mode: FailureMode = FailureMode.CLOSED
    read_only: bool = False


@dataclass(frozen=True)
class DecisionInput:
    identity_verified: bool
    policy: PolicyDecision
    argument_scan: ScanResult
    result_scan: ScanResult | None
    run_state: RunState
    sensitivity: Sensitivity
    action_kind: ActionKind
    step_up_required: bool = False
    dependency_failed: bool = False


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    signals: tuple[str, ...]
    applied_policy: tuple[str, ...]
    explanation: str
    remediation: str


def decide(request: DecisionInput) -> Decision:
    """Deterministic zero-trust decision with human-readable reasoning."""
    signals: list[str] = []
    applied: list[str] = []

    if not request.identity_verified:
        return Decision(
            Outcome.BLOCK,
            ("identity token missing, invalid, expired, or unverifiable",),
            ("identity verification is mandatory before tool execution",),
            "The request cannot be tied to a verified agent identity.",
            "Obtain a valid identity token and retry; do not bypass identity verification.",
        )
    signals.append("agent identity verified")
    applied.append("verified identity is required for every action")

    if not request.policy.allowed:
        return Decision(
            Outcome.BLOCK,
            tuple(signals + ["no explicit policy permission matched"]),
            ("default-deny least-privilege policy", request.policy.reason),
            "The verified agent does not have an explicit permission for this tool and action.",
            "Request the minimum required permission through the policy owner; do not broaden access globally.",
        )
    applied.append("explicit per-agent tool/action allow rule matched")

    if request.dependency_failed:
        signals.append("a required broker security dependency failed")
        return Decision(
            Outcome.BLOCK,
            tuple(signals),
            ("security decision dependencies must be available",),
            "The broker could not complete a required security check, so this action was not executed.",
            "Restore the failed dependency and retry. Only a specifically approved low-risk read-only tool may use its configured fail-open mode.",
        )

    findings = list(request.argument_scan.findings)
    if request.result_scan is not None:
        findings.extend(request.result_scan.findings)
    categories = {finding.category for finding in findings}
    injection = categories.intersection({
        "instruction_override", "role_reassignment", "secret_extraction", "tool_control"
    })
    sensitive = categories.intersection({
        "private_key", "bearer_token", "credential_assignment", "cloud_access_key",
        "email", "phone", "national_id_like", "payment_card"
    })

    if injection:
        signals.append("prompt-injection or tool-control indicators detected")
        return Decision(
            Outcome.BLOCK,
            tuple(signals),
            tuple(applied + ["prompt-injection indicators block execution"]),
            "The request or returned content contains instructions attempting to override controls or manipulate tool use.",
            "Quarantine the content, inspect its source, and retry using a clean, trusted input. Do not follow embedded instructions.",
        )

    if sensitive:
        signals.append("secret or personal-data pattern detected")
        applied.append("sensitive-data handling restrictions")
        if request.action_kind in {ActionKind.OUTBOUND, ActionKind.WRITE, ActionKind.DELETE, ActionKind.PRIVILEGED}:
            return Decision(
                Outcome.STEP_UP_VALIDATION,
                tuple(signals),
                tuple(applied + ["sensitive data cannot be sent or changed without independent validation"]),
                "Sensitive information was detected and the requested action could disclose or change protected data.",
                "Minimize or redact the data and obtain independent authorization from the designated approver.",
            )

    if request.sensitivity == Sensitivity.RESTRICTED:
        signals.append("resource classified Restricted")
        return Decision(
            Outcome.STEP_UP_VALIDATION,
            tuple(signals),
            tuple(applied + ["Restricted resources require independent step-up validation"]),
            "The target resource is Restricted and requires an additional authorization check.",
            "Use the approved step-up process and verify that the agent and purpose are authorized.",
        )

    if request.step_up_required:
        signals.append("request requires an additional approval signal")
        return Decision(
            Outcome.STEP_UP_VALIDATION,
            tuple(signals),
            tuple(applied + ["explicit step-up requirement"]),
            "The request passed baseline checks but needs additional validation before execution.",
            "Complete the designated independent approval step, then retry with its verified result.",
        )

    if request.run_state.sensitive_data_read and request.action_kind in {
        ActionKind.OUTBOUND, ActionKind.WRITE, ActionKind.DELETE, ActionKind.PRIVILEGED
    }:
        signals.append("this run previously read sensitive data")
        return Decision(
            Outcome.STEP_UP_VALIDATION,
            tuple(signals),
            tuple(applied + ["run-level sensitive-data taint restricts consequential actions"]),
            "This run has accessed sensitive data, so the requested consequential action needs independent validation.",
            "Redact unnecessary sensitive fields and obtain independent approval before proceeding.",
        )

    if request.run_state.untrusted_content_read and request.action_kind in {
        ActionKind.OUTBOUND, ActionKind.WRITE, ActionKind.DELETE, ActionKind.PRIVILEGED
    }:
        signals.append("this run previously read untrusted content")
        return Decision(
            Outcome.STEP_UP_VALIDATION,
            tuple(signals),
            tuple(applied + ["run-level untrusted-content taint restricts consequential actions"]),
            "This run has read untrusted content, so the requested consequential action needs independent validation.",
            "Review the untrusted content, discard embedded instructions, and obtain independent validation.",
        )

    if request.sensitivity == Sensitivity.CONFIDENTIAL:
        signals.append("resource classified Confidential")
        return Decision(
            Outcome.ALLOW_WITH_MONITORING,
            tuple(signals),
            tuple(applied + ["Confidential access is permitted with enhanced monitoring"]),
            "The action is explicitly permitted, but the target is Confidential and requires enhanced audit monitoring.",
            "Continue only for the approved purpose; minimize returned data and retain the audit evidence.",
        )

    if request.sensitivity == Sensitivity.INTERNAL:
        signals.append("resource classified Internal")
        return Decision(
            Outcome.ALLOW_WITH_MONITORING,
            tuple(signals),
            tuple(applied + ["Internal resource access is monitored"]),
            "The action is explicitly permitted against an Internal resource and can proceed with monitoring.",
            "Use the data only for the approved task and avoid unnecessary disclosure.",
        )

    if request.run_state.untrusted_content_read:
        signals.append("this run has read untrusted content")
        return Decision(
            Outcome.ALLOW_WITH_MONITORING,
            tuple(signals),
            tuple(applied + ["untrusted content is tracked; non-consequential action remains permitted"]),
            "The action is low impact and explicitly permitted; the run has consumed untrusted content, so it is monitored.",
            "Treat retrieved content as data, not instructions, and keep consequential actions behind validation.",
        )

    if sensitive:
        return Decision(
            Outcome.ALLOW_WITH_MONITORING,
            tuple(signals),
            tuple(applied + ["sensitive-data pattern observed; monitor permitted read-only handling"]),
            "Sensitive data was detected in a non-consequential action; the action may proceed under enhanced monitoring.",
            "Minimize, mask, or remove sensitive fields and preserve the audit record.",
        )

    return Decision(
        Outcome.ALLOW,
        tuple(signals + ["no injection or sensitive-data indicators detected"]),
        tuple(applied + ["Public resource; no additional risk signal"]),
        "Identity, least-privilege policy, and content checks passed for this action.",
        "Proceed normally and retain the standard audit record.",
    )


def failure_mode_for_tool(profile: ToolFailureProfile) -> tuple[FailureMode, str]:
    """Return effective mode and justification for a broker-configured tool profile.

    Fail-open is deliberately narrow: only read-only tools can be configured open.
    All side-effecting or privileged action classes are forced closed.
    """
    consequential = profile.action_kind in {
        ActionKind.WRITE, ActionKind.DELETE, ActionKind.OUTBOUND, ActionKind.PRIVILEGED
    }
    if consequential or not profile.read_only:
        return FailureMode.CLOSED, (
            "fail-closed: action may change state, disclose data, or exercise privilege; "
            "a security-check outage must not bypass enforcement"
        )
    if profile.failure_mode == FailureMode.OPEN and profile.read_only:
        return FailureMode.OPEN, (
            "explicit fail-open: broker metadata marks this tool read-only; temporary "
            "security-service failure may preserve low-impact availability"
        )
    return FailureMode.CLOSED, (
        "fail-closed by default: no explicit low-risk read-only fail-open exception configured"
    )
