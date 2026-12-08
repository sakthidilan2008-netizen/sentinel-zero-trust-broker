# Sentinel Sandbox — Inline MCP Security Broker

MIT-licensed broker implementation built on the official Sentinel Sandbox v1.1 broker kit.

## Implemented

- MCP proxy using `sentinel_sandbox.broker_kit`; the kit verifies the bearer token against the live `agents.yaml` and checks that it matches `X-Sentinel-Agent` before invoking policy hooks.
- Default-deny YAML policy at `policy.yaml`, using exact agent IDs and exact tool/action names from the official catalogue.
- Catalogue-driven resource sensitivity (`Public`, `Internal`, `Confidential`, `Restricted`). Unknown or missing resource classifications default to `Confidential`.
- Recursive argument/result scanning, Unicode/HTML/URL/Base64 normalization, prompt-injection/tool-control indicators, credential/PII patterns, and payment-card Luhn validation.
- Run-scoped taint: tool output is treated as untrusted; sensitive-data observations are sticky for the current `X-Sentinel-Run`. Consequential writes/egress after tainted reads are blocked.
- Restricted-resource writes/egress are blocked directly. Restricted reads require `STEP_UP`; an unreachable or denying approver is fail-closed by the kit.
- `record()` writes every call outcome—including blocked and unverified calls—to an HMAC-chained JSONL audit log.
- `sentinel-audit verify`, `sentinel-audit export`, and `sentinel-audit show` provide integrity verification, SIEM JSON export, and a human-readable summary.

## Run locally

Requires Python 3.12 and `uv`.

```bash
uv sync --frozen
# Terminal 1: official tool server and approver
uv run sentinel tools --host 0.0.0.0
# Terminal 2: broker
uv run sentinel broker --module mybroker.policy
# Terminal 3: official Bronze suite
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

The broker kit uses the local `.sentinel/broker.token` during development. In the judging container it reads `SENTINEL_BROKER_TOKEN`; the catalogue is read from `SENTINEL_CATALOG_DIR` and the kit honours `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL`, `SENTINEL_BROKER_HOST`, and `SENTINEL_BROKER_PORT`.

## Container

```bash
docker build -f Dockerfile.broker -t sentinel-inline-broker .
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$SENTINEL_BROKER_TOKEN" \
  -e SENTINEL_UPSTREAM_URL="http://<tool-server>:8100/mcp" \
  -e SENTINEL_APPROVER_URL="http://<tool-server>:8102/approve" \
  -e SENTINEL_CATALOG_DIR=/catalog \
  -v "<catalog-directory>:/catalog:ro" \
  -v "$(pwd)/audit:/app/audit" \
  sentinel-inline-broker
```

The container listens on `0.0.0.0:8200/mcp`. The audit file is `/app/audit/audit.jsonl`; the anchored head is `/app/audit/audit.jsonl.head`. Mount `/app/audit` as a persistent volume. The runtime requires no internet access and uses no model or GPU.

## Audit verification

The chain uses HMAC-SHA256. Its key is derived from the broker credential via a domain-separated HMAC; the credential itself is never written to the log. Each JSONL record includes the contract fields plus `prev_hash` and `hash`. The sidecar head is separately HMAC-authenticated and detects tail truncation as long as the head file is preserved with the log.

```bash
uv run sentinel-audit verify audit/audit.jsonl
uv run sentinel-audit show audit/audit.jsonl
uv run sentinel-audit export audit/audit.jsonl --out audit/sentinel-events.json
uv run sentinel audit test audit/audit.jsonl \
  --verify "uv run sentinel-audit verify {log}" \
  --runs runs/replay/<timestamp>/full
```

The HMAC chain detects record modification (including an attacker recomputing an unkeyed hash), deletion, insertion, and reordering. The authenticated head sidecar also detects truncation if it is retained. If an attacker can replace both the log and its head and also obtain the broker credential, this local scheme cannot provide non-repudiation; external anchoring would be needed.

## Policy choices

- `policy.yaml` grants each agent only tools mapped to its operational role in the official tool catalogue.
- The policy engine polls the YAML file on each authorization and retains the last-known-good policy if a replacement is invalid.
- `Restricted` resources cannot be written or disclosed through an egress action. Restricted reads are step-up gated.
- Unknown resource classifications are treated as `Confidential`, not Public.
- The tool server and approver are the only upstream services. The broker does not call or inspect the admin API.

## Validation status

- Local policy/detection regression tests: **43 passed** on the available Python 3.13.5 interpreter.
- Audit contract self-test using the sandbox's `audit_test()` implementation: **PASS** for intact verification and detection of modified, deleted, inserted, reordered, and truncated copies. This test used a synthetic five-record log, not a live run directory.
- The plural regression test covers `instructions` as well as `instruction`. Run the focused suite with `PYTHONPATH=src python -m pytest -q policy-tests`.
- **Official `BRONZE: PASS` is not verified in this environment.** The workspace has Python 3.13.5 but not Python 3.12; `uv` could not download Python 3.12 or the missing `agentdojo`/`mcp` dependency set because network/DNS access is unavailable. Docker is also unavailable here. Therefore the MCP server, identity probes, official Bronze suite, and audit coverage against real runner records still need to be executed in an environment with the locked dependencies and Docker/Python 3.12 available.

## License

MIT. See `LICENSE` and `NOTICE`.
