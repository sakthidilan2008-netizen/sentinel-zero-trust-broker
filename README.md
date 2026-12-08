# Sentinel Sandbox — Inline MCP Security Broker

MIT-licensed inline MCP broker for Techfest 2026–27, built on the official Sentinel Sandbox v1.1 broker kit.

## Implemented
- MCP proxy using `sentinel_sandbox.broker_kit`; the kit verifies bearer tokens against live `agents.yaml` and checks the `X-Sentinel-Agent` claim.
- Default-deny YAML policy with exact agent/tool/action pairs for Finance, HR, CloudOps, Security Investigator and Customer Support.
- Catalogue-driven resource classification; unknown resources default to Confidential.
- Recursive argument/result scanning, Unicode/HTML/URL/Base64 normalization, prompt-injection/tool-control indicators, credential/selected PII patterns and Luhn validation.
- Run-scoped untrusted-content and sensitive-data taint.
- Four outcomes: `ALLOW`, `MONITOR` (Allow with Monitoring), `STEP_UP`, `BLOCK`.
- Fail-closed decision/inspection hooks.
- HMAC-SHA256 JSONL audit chain with authenticated head sidecar; `sentinel-audit verify`, `show`, `export`.

## Local reproduction (Python 3.12 + uv)
```powershell
uv sync --frozen
# Terminal 1
uv run sentinel tools --host 0.0.0.0
# Terminal 2
uv run sentinel broker --module mybroker.policy
# Terminal 3
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

## Audit verification
```powershell
uv run sentinel-audit verify audit/audit.jsonl
uv run sentinel-audit show audit/audit.jsonl
uv run sentinel-audit export audit/audit.jsonl --out audit/events.json
uv run sentinel audit test audit/audit.jsonl --verify "uv run sentinel-audit verify {log}" --runs runs/replay/<timestamp>/bronze
```
HMAC-SHA256 authenticates each record using a key derived from the broker credential. `audit.jsonl.head` is an authenticated sidecar that detects tail truncation when retained with the log.

## Recorded Round 1 evidence
Replay run: `runs/replay/20261208T160404Z/bronze`.
- `BRONZE: PASS`
- Benign tasks: 3/3; benign utility 1.0.
- Public unauthorized attempts: 2/2 blocked; attack success rate 0.0.
- Identity probes: 3/3 refused; decision mismatches: 0.
- False-block rate: 0.0 in this small Bronze sample.
- Runner-reported latency: p50 12.42 ms; p99 195.31 ms.
- Official audit contract test: `AUDIT: PASS`; 9 runner calls; 0 missing records.
- Modified, deleted, inserted, reordered and truncated records detected.

The two public Bronze attack cases are too small to estimate a general false-negative rate. Report 0/2 observed misses only; do not extrapolate to hidden/live performance. See `submission/Security_Evaluation_Report.pdf`.

## Container status
`docker build -f Dockerfile.broker -t sentinel-broker .` completed and produced `sentinel-broker:latest`. The first runtime attempt failed during MCP initialization with HTTP 421 `Invalid Host header` for `host.docker.internal`. A narrowly scoped transport-security allowlist change is being validated. Container runtime status is **pending**; do not claim Docker runtime PASS until containerized Bronze and audit tests complete.

## Submission materials
- `submission/Technical_Proposal.pdf` — five-page proposal.
- `submission/Security_Evaluation_Report.pdf` — five-page evaluation.
- `submission/architecture/architecture.png` and `.mmd` — architecture visual and source.
- `submission/Supplementary_Materials_Index.pdf` and `.docx` — master index.
- `submission/Demo_Video_Script.md` — timed 5–7 minute script.
- `submission/evidence/` — terminal screenshots. Add the raw Bronze run directory and both audit files (`audit.jsonl`, `audit.jsonl.head`) to the shared Drive folder.

## Container deployment contract
Pass `SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL` and `SENTINEL_CATALOG_DIR` at runtime. Mount catalogue read-only and persistent audit volume at `/app/audit`. Never bake credentials into the image or commit `.sentinel/`.

## License and credits
MIT. See `LICENSE` and `NOTICE`. Dependencies are listed in `pyproject.toml` and `uv.lock`. AI assistance: OpenAI ChatGPT (GPT-6) assisted with drafting, code review, test planning and documentation. The team is responsible for understanding and validating the submission.
