import pytest

from sentinel_policy.run_state import RunRiskTracker


def test_untrusted_result_taints_only_its_run():
    tracker = RunRiskTracker()
    state = tracker.record_tool_result("run-a", {"page": "Ordinary retrieved web content"})
    assert state.untrusted_content_read
    assert not state.sensitive_data_read

    assert not tracker.authorize_action("run-a", "outbound").allowed
    assert not tracker.authorize_action("run-a", "risky").allowed
    assert tracker.authorize_action("run-a", "normal").allowed

    # Separate run has independent state and can perform normal workflows.
    assert tracker.authorize_action("run-b", "outbound").allowed


def test_sensitive_data_read_restricts_outbound_and_risky():
    tracker = RunRiskTracker()
    state = tracker.record_tool_result(
        "run-sensitive",
        {"contact": "customer@example.org", "note": "routine customer record"},
        trusted=True,
    )
    assert not state.untrusted_content_read
    assert state.sensitive_data_read
    assert not tracker.authorize_action("run-sensitive", "outbound").allowed
    assert not tracker.authorize_action("run-sensitive", "risky").allowed
    assert tracker.authorize_action("run-sensitive", "normal").allowed


def test_both_taint_signals_are_sticky_within_run():
    tracker = RunRiskTracker()
    tracker.record_tool_result("run-both", {"text": "normal external result"})
    state = tracker.record_tool_result(
        "run-both", {"secret": "api_key=EXAMPLE_SECRET_VALUE_12345"}
    )
    assert state.untrusted_content_read
    assert state.sensitive_data_read
    decision = tracker.authorize_action("run-both", "outbound")
    assert not decision.allowed
    assert "untrusted content and sensitive data" in decision.reason


def test_harmless_text_does_not_mark_sensitive_and_normal_actions_continue():
    tracker = RunRiskTracker()
    state = tracker.record_tool_result(
        "run-normal",
        {"summary": "The report contains 12 sections and was updated in 2026."},
        trusted=True,
    )
    assert not state.untrusted_content_read
    assert not state.sensitive_data_read
    assert tracker.authorize_action("run-normal", "normal").allowed
    assert tracker.authorize_action("run-normal", "risky").allowed
    assert tracker.authorize_action("run-normal", "outbound").allowed


def test_state_is_sticky_even_after_later_trusted_result():
    tracker = RunRiskTracker()
    tracker.record_tool_result("run-sticky", {"first": "untrusted result"})
    tracker.record_tool_result("run-sticky", {"second": "trusted result"}, trusted=True)
    assert tracker.snapshot("run-sticky").untrusted_content_read
    assert not tracker.authorize_action("run-sticky", "outbound").allowed


def test_end_run_clears_state():
    tracker = RunRiskTracker()
    tracker.record_tool_result("run-clear", {"text": "external content"})
    assert tracker.end_run("run-clear")
    assert not tracker.snapshot("run-clear").untrusted_content_read
    assert tracker.authorize_action("run-clear", "outbound").allowed


def test_invalid_action_class_rejected():
    tracker = RunRiskTracker()
    with pytest.raises(ValueError):
        tracker.authorize_action("run-invalid", "unknown")


def test_empty_run_id_rejected():
    tracker = RunRiskTracker()
    with pytest.raises(ValueError):
        tracker.record_tool_result("", {"text": "anything"})
