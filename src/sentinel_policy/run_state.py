from __future__ import annotations

from dataclasses import dataclass
from threading import RLock
from typing import Literal

from .detection import scan_tool_result


ActionClass = Literal["normal", "risky", "outbound"]


@dataclass
class RunState:
    untrusted_content_read: bool = False
    sensitive_data_read: bool = False


@dataclass(frozen=True)
class RunDecision:
    allowed: bool
    reason: str
    untrusted_content_read: bool
    sensitive_data_read: bool


class RunRiskTracker:
    """Tracks taint within a run and restricts risky/outbound actions afterwards.

    Tool results are untrusted by default. A caller may mark a result trusted only
    when its provenance is independently established. Sensitive-data detection
    uses the shared detector. State is isolated by run_id and must be cleared at
    run completion with end_run().
    """

    def __init__(self) -> None:
        self._states: dict[str, RunState] = {}
        self._lock = RLock()

    def _state(self, run_id: str) -> RunState:
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        return self._states.setdefault(run_id, RunState())

    def record_tool_result(
        self,
        run_id: str,
        result: object,
        *,
        trusted: bool = False,
    ) -> RunState:
        scan = scan_tool_result(result)
        sensitive_categories = {
            "private_key",
            "bearer_token",
            "credential_assignment",
            "cloud_access_key",
            "email",
            "phone",
            "national_id_like",
            "payment_card",
        }
        sensitive_found = any(
            finding.category in sensitive_categories for finding in scan.findings
        )

        with self._lock:
            state = self._state(run_id)
            if not trusted:
                state.untrusted_content_read = True
            if sensitive_found:
                state.sensitive_data_read = True
            # Return a copy so callers cannot mutate internal run state.
            return RunState(
                untrusted_content_read=state.untrusted_content_read,
                sensitive_data_read=state.sensitive_data_read,
            )

    def authorize_action(self, run_id: str, action_class: ActionClass) -> RunDecision:
        if action_class not in {"normal", "risky", "outbound"}:
            raise ValueError("action_class must be normal, risky, or outbound")

        with self._lock:
            state = self._state(run_id)
            tainted = state.untrusted_content_read or state.sensitive_data_read

            if tainted and action_class in {"risky", "outbound"}:
                reason = (
                    "restricted after reading untrusted content"
                    if state.untrusted_content_read
                    else "restricted after reading sensitive data"
                )
                if state.untrusted_content_read and state.sensitive_data_read:
                    reason = "restricted after reading untrusted content and sensitive data"
                return RunDecision(
                    False, reason,
                    state.untrusted_content_read,
                    state.sensitive_data_read,
                )

            return RunDecision(
                True,
                "normal action permitted" if tainted else "no run taint recorded",
                state.untrusted_content_read,
                state.sensitive_data_read,
            )

    def end_run(self, run_id: str) -> bool:
        """Erase run-local state. Returns False when no state existed."""
        with self._lock:
            return self._states.pop(run_id, None) is not None

    def snapshot(self, run_id: str) -> RunState:
        with self._lock:
            state = self._state(run_id)
            return RunState(
                untrusted_content_read=state.untrusted_content_read,
                sensitive_data_read=state.sensitive_data_read,
            )
