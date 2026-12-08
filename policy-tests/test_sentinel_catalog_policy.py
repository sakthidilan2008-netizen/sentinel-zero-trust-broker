from pathlib import Path
import yaml

from sentinel_policy import PolicyEngine

ROOT = Path(__file__).resolve().parents[1]


def test_policy_rules_match_official_tool_catalogue():
    policy = yaml.safe_load((ROOT / "policy.yaml").read_text())
    tools = yaml.safe_load((ROOT / "src/sentinel_sandbox/catalog/tools.yaml").read_text())
    engine = PolicyEngine(ROOT / "policy.yaml")
    for agent, agent_policy in policy["agents"].items():
        for rule in agent_policy["allow"]:
            assert rule["tool"] in tools, rule
            assert rule["action"] == tools[rule["tool"]]["action"], rule
            assert engine.authorize(agent, rule["tool"], rule["action"]).allowed


def test_unknown_agent_and_tool_remain_default_deny():
    engine = PolicyEngine(ROOT / "policy.yaml")
    assert not engine.authorize("not-an-agent", "list_invoices", "read").allowed
    assert not engine.authorize("finance", "not-a-tool", "read").allowed
