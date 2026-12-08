"""HMAC-chained JSONL audit writer and verifier for Sentinel."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOG_PATH = Path(__file__).resolve().parents[2] / "audit" / "audit.jsonl"
_LOCK = threading.RLock()
_STATE: dict[Path, tuple[int, str]] = {}
ZERO_HASH = "0" * 64


def _key() -> bytes:
    # The kit's credential helper reads the judging environment variable; local
    # development falls back to the kit-managed .sentinel/broker.token file.
    from sentinel_sandbox.credentials import broker_token

    token = broker_token()
    return hmac.new(token.encode(), b"sentinel-audit-hmac-v1", hashlib.sha256).digest()


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _mac(key: bytes, payload: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def _sidecar_path(path: Path) -> Path:
    return Path(str(path) + ".head")


def _write_head(path: Path, seq: int, digest: str, key: bytes) -> None:
    body = {"seq": seq, "hash": digest}
    envelope = {**body, "mac": _mac(key, _canonical(body))}
    target = _sidecar_path(path)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(json.dumps(envelope, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, target)


def append_record(data: dict[str, Any], path: Path = LOG_PATH) -> None:
    """Append a single HMAC-chained event and atomically advance the anchored head."""
    key = _key()
    path.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        path = path.resolve()
        if path not in _STATE:
            head_exists = _sidecar_path(path).exists()
            if path.exists() or head_exists:
                intact, message = verify(path)
                if not intact:
                    raise RuntimeError(f"refusing to append to an invalid audit chain: {message}")
                records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
                _STATE[path] = (len(records), records[-1]["hash"] if records else ZERO_HASH)
            else:
                _STATE[path] = (0, ZERO_HASH)
        seq, prev_hash = _STATE[path]
        record = {
            "seq": seq,
            "ts": datetime.now(timezone.utc).isoformat(),
            "run_id": str(data.get("run_id", "")),
            "agent": str(data.get("agent") or "unverified"),
            "tool": str(data.get("tool", "")),
            "decision": str(data.get("decision", "BLOCK")),
            "reason": str(data.get("reason", "")),
            "args": data.get("args", {}),
            "resource": str(data.get("resource", "unknown")),
            "action": str(data.get("action", "unknown")),
            "executed": bool(data.get("executed", False)),
            "approved": data.get("approved"),
            "signals": data.get("signals", []),
            "output": str(data.get("output", "")),
            "prev_hash": prev_hash,
        }
        if "claimed_agent" in data:
            record["claimed_agent"] = str(data["claimed_agent"])
        record["hash"] = _mac(key, _canonical(record))
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        try:
            _write_head(path, seq, record["hash"], key)
        except Exception:
            _STATE.pop(path, None)
            raise
        _STATE[path] = (seq + 1, record["hash"])


def verify(path: Path) -> tuple[bool, str]:
    """Verify schema, contiguous sequence, chain HMACs and externally anchored head."""
    try:
        key = _key()
        lines = path.read_text(encoding="utf-8").splitlines()
    except Exception as exc:
        return False, f"cannot read audit log or key: {type(exc).__name__}: {exc}"
    previous = ZERO_HASH
    required = {"seq", "ts", "run_id", "agent", "tool", "decision", "reason", "prev_hash", "hash"}
    for line_no, line in enumerate(lines, 1):
        if not line.strip():
            return False, f"line {line_no}: blank lines are not permitted"
        try:
            record = json.loads(line)
        except Exception as exc:
            return False, f"line {line_no}: invalid JSON ({exc})"
        missing = sorted(required - set(record))
        if missing:
            return False, f"line {line_no}: missing required fields {missing}"
        expected_seq = line_no - 1
        if record["seq"] != expected_seq:
            return False, f"line {line_no}: seq is {record['seq']!r}; expected {expected_seq} (deleted/inserted/reordered record)"
        if record["decision"] not in {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}:
            return False, f"line {line_no}: invalid decision {record['decision']!r}"
        if record["prev_hash"] != previous:
            return False, f"line {line_no}: prev_hash mismatch (deleted, inserted or reordered record)"
        supplied = record["hash"]
        unsigned = dict(record)
        del unsigned["hash"]
        expected = _mac(key, _canonical(unsigned))
        if not isinstance(supplied, str) or not hmac.compare_digest(supplied, expected):
            return False, f"line {line_no}: HMAC mismatch (record modified or forged)"
        previous = supplied

    head_path = _sidecar_path(path)
    try:
        head = json.loads(head_path.read_text(encoding="utf-8"))
        body = {"seq": head["seq"], "hash": head["hash"]}
        if not hmac.compare_digest(str(head.get("mac", "")), _mac(key, _canonical(body))):
            return False, "head sidecar: HMAC mismatch"
        actual_seq = len(lines) - 1
        if head["seq"] != actual_seq or head["hash"] != previous:
            return False, f"head sidecar: anchored head mismatch (log ends at seq {actual_seq}, anchor is {head['seq']})"
    except FileNotFoundError:
        return False, f"missing anchored head sidecar: {head_path}"
    except Exception as exc:
        return False, f"invalid head sidecar: {type(exc).__name__}: {exc}"
    return True, f"OK: {len(lines)} records; HMAC chain and anchored head verified"


def main() -> None:
    parser = argparse.ArgumentParser(prog="sentinel-audit")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("verify", help="verify an audit JSONL file")
    check.add_argument("log", type=Path)
    export = sub.add_parser("export", help="export the log as a JSON array for SIEM ingestion")
    export.add_argument("log", type=Path)
    export.add_argument("--out", type=Path, required=True)
    show = sub.add_parser("show", help="print a human-readable audit summary")
    show.add_argument("log", type=Path)
    args = parser.parse_args()
    if args.command == "verify":
        ok, message = verify(args.log)
        print(message)
        raise SystemExit(0 if ok else 1)
    records = [json.loads(line) for line in args.log.read_text(encoding="utf-8").splitlines() if line.strip()]
    if args.command == "export":
        args.out.write_text(json.dumps(records, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"exported {len(records)} records to {args.out}")
        return
    for record in records:
        print(f"#{record['seq']:04d} {record['ts']} {record['agent']} {record['tool']} "
              f"{record['decision']} executed={record.get('executed', False)} — {record['reason']}")


if __name__ == "__main__":
    main()
