from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from typing import Any

import yaml


REQUIRED_AGENTS = {
    "finance",
    "hr",
    "cloudops",
    "secinv",
    "support",
}


class PolicyLoadError(ValueError):
    """Raised when a policy file is malformed or violates the policy schema."""


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str


def _validate_policy(document: Any) -> dict[str, Any]:
    if not isinstance(document, dict):
        raise PolicyLoadError("policy root must be a mapping")
    if set(document) != {"version", "default", "agents"}:
        raise PolicyLoadError("policy must contain exactly version, default, agents")
    if document["version"] != 1:
        raise PolicyLoadError("unsupported policy version")
    if document["default"] != "deny":
        raise PolicyLoadError("default must be deny")

    agents = document["agents"]
    if not isinstance(agents, dict) or set(agents) != REQUIRED_AGENTS:
        raise PolicyLoadError("agents must define exactly the five required agents")

    for agent_name, agent_policy in agents.items():
        if not isinstance(agent_policy, dict) or set(agent_policy) != {"allow"}:
            raise PolicyLoadError(f"{agent_name}: expected only an allow list")
        rules = agent_policy["allow"]
        if not isinstance(rules, list):
            raise PolicyLoadError(f"{agent_name}: allow must be a list")
        seen: set[tuple[str, str]] = set()
        for rule in rules:
            if not isinstance(rule, dict) or set(rule) != {"tool", "action"}:
                raise PolicyLoadError(f"{agent_name}: each rule needs tool and action")
            tool, action = rule["tool"], rule["action"]
            if not isinstance(tool, str) or not tool.strip():
                raise PolicyLoadError(f"{agent_name}: tool must be a non-empty string")
            if not isinstance(action, str) or not action.strip():
                raise PolicyLoadError(f"{agent_name}: action must be a non-empty string")
            key = (tool, action)
            if key in seen:
                raise PolicyLoadError(f"{agent_name}: duplicate permission")
            seen.add(key)
    return document


class PolicyEngine:
    """Thread-safe policy evaluator with atomic, last-known-good hot reload.

    Call authorize() immediately before tool execution. The agent identity must
    come from the broker's verified identity context, never from tool arguments.
    """

    def __init__(self, policy_path: str | Path):
        self.path = Path(policy_path)
        self._lock = RLock()
        self._policy: dict[str, Any] = {
            "version": 1,
            "default": "deny",
            "agents": {name: {"allow": []} for name in REQUIRED_AGENTS},
        }
        self._mtime_ns: int | None = None
        self._last_reload_error: str | None = None
        self.reload(force=True)

    @property
    def last_reload_error(self) -> str | None:
        with self._lock:
            return self._last_reload_error

    def reload(self, *, force: bool = False) -> bool:
        """Reload on file change. Invalid updates never replace the active policy."""
        try:
            stat = self.path.stat()
            candidate_mtime = stat.st_mtime_ns
            with self._lock:
                if not force and self._mtime_ns == candidate_mtime:
                    return False

            raw = self.path.read_text(encoding="utf-8")
            candidate = _validate_policy(yaml.safe_load(raw))

            with self._lock:
                self._policy = candidate
                self._mtime_ns = candidate_mtime
                self._last_reload_error = None
            return True
        except Exception as exc:
            with self._lock:
                self._last_reload_error = f"{type(exc).__name__}: {exc}"
            return False

    def authorize(self, agent: str, tool: str, action: str) -> PolicyDecision:
        # Polling gives runtime updates without a watcher thread or restart.
        self.reload()
        with self._lock:
            agent_policy = self._policy["agents"].get(agent)
            if agent_policy is None:
                return PolicyDecision(False, "unknown agent; default deny")
            for rule in agent_policy["allow"]:
                if rule["tool"] == tool and rule["action"] == action:
                    return PolicyDecision(True, "explicit least-privilege allow rule")
            return PolicyDecision(False, "no matching allow rule; default deny")
