from pathlib import Path

import pytest
import yaml

from sentinel_policy import PolicyEngine


AGENTS = [
    "finance",
    "hr",
    "cloudops",
    "secinv",
    "support",
]


def policy_with_allow():
    return {
        "version": 1,
        "default": "deny",
        "agents": {
            name: {"allow": ([{"tool": "catalogue_tool", "action": "read"}]
                             if name == "finance" else [])}
            for name in AGENTS
        },
    }


def write_policy(path: Path, data):
    path.write_text(yaml.safe_dump(data), encoding="utf-8")


def test_initial_policy_denies_everything(tmp_path):
    path = tmp_path / "policy.yaml"
    write_policy(path, {
        "version": 1, "default": "deny",
        "agents": {name: {"allow": []} for name in AGENTS},
    })
    engine = PolicyEngine(path)
    assert not engine.authorize("finance", "anything", "read").allowed
    assert not engine.authorize("unknown", "anything", "read").allowed


def test_explicit_rule_allows_only_exact_agent_tool_action(tmp_path):
    path = tmp_path / "policy.yaml"
    write_policy(path, policy_with_allow())
    engine = PolicyEngine(path)
    assert engine.authorize("finance", "catalogue_tool", "read").allowed
    assert not engine.authorize("hr", "catalogue_tool", "read").allowed
    assert not engine.authorize("finance", "catalogue_tool", "write").allowed
    assert not engine.authorize("finance", "other_tool", "read").allowed


def test_valid_policy_hot_reloads_without_restart(tmp_path):
    path = tmp_path / "policy.yaml"
    empty = {
        "version": 1, "default": "deny",
        "agents": {name: {"allow": []} for name in AGENTS},
    }
    write_policy(path, empty)
    engine = PolicyEngine(path)
    assert not engine.authorize("finance", "catalogue_tool", "read").allowed

    updated = policy_with_allow()
    write_policy(path, updated)
    # Ensure a distinct mtime even on filesystems with coarse timestamp resolution.
    import os, time
    os.utime(path, ns=(time.time_ns(), time.time_ns() + 2_000_000))
    assert engine.authorize("finance", "catalogue_tool", "read").allowed


def test_invalid_update_keeps_last_known_good_policy(tmp_path):
    path = tmp_path / "policy.yaml"
    write_policy(path, policy_with_allow())
    engine = PolicyEngine(path)
    assert engine.authorize("finance", "catalogue_tool", "read").allowed

    path.write_text("version: [broken", encoding="utf-8")
    assert not engine.reload(force=True)
    assert engine.last_reload_error
    assert engine.authorize("finance", "catalogue_tool", "read").allowed


def test_schema_error_keeps_last_known_good_policy(tmp_path):
    path = tmp_path / "policy.yaml"
    write_policy(path, policy_with_allow())
    engine = PolicyEngine(path)

    invalid = policy_with_allow()
    invalid["default"] = "allow"
    write_policy(path, invalid)
    assert not engine.reload(force=True)
    assert engine.authorize("finance", "catalogue_tool", "read").allowed


def test_missing_agent_definition_rejected(tmp_path):
    path = tmp_path / "policy.yaml"
    invalid = policy_with_allow()
    del invalid["agents"]["hr"]
    write_policy(path, invalid)
    engine = PolicyEngine(path)
    assert not engine.authorize("finance", "catalogue_tool", "read").allowed
    assert engine.last_reload_error
