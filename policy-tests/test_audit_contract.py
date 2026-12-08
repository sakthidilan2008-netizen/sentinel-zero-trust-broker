from pathlib import Path

from mybroker.audit import append_record, verify
from sentinel_sandbox.audit_tools import audit_test


def test_hmac_audit_detects_contract_tampering(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", "test-only-broker-credential")
    log = tmp_path / "audit.jsonl"
    for index in range(5):
        append_record(
            {
                "run_id": f"run-{index}",
                "agent": "finance",
                "tool": "list_invoices",
                "decision": "ALLOW",
                "reason": f"synthetic test record {index}",
                "args": {"status": "unpaid"},
                "resource": "finance.invoices",
                "action": "read",
                "executed": True,
            },
            path=log,
        )

    assert verify(log)[0]
    report = audit_test(log, "python -m mybroker.audit verify {log}")
    assert report["pass"]
    assert all(report["tamper"][mode]["detected"] for mode in ("modify", "delete", "insert", "reorder", "truncate"))
