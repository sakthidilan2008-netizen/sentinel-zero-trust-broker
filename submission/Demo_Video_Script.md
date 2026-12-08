# 5–7 Minute Demonstration Video Script (target: 6 minutes)

**Recording integrity:** show real terminal output and source. Do not stage fake PASS output. Docker image build succeeded, but container runtime is not yet validated; do not claim otherwise.

## 0:00–0:30 — Team and problem
“We present Sentinel, an inline MCP Zero-Trust broker for Acme Global's five agents. It verifies identity, applies least-privilege policy, evaluates tool calls, inspects results and records decisions in a tamper-evident audit trail.”
Show title slide and public repository URL (after push).

## 0:30–1:10 — Architecture and trust boundaries
“Agents connect to the broker, not directly to the tool server. The broker kit verifies the bearer token against the live agent catalogue and binds it to X-Sentinel-Agent. The broker does not access the runner-only admin API. Only STEP_UP invokes the independent approver.”
Show `architecture/architecture.png`.

## 1:10–2:00 — Policy and identity
“Our policy is default deny. Each of the five identities receives exact tool/action permissions sourced from the official 26-tool catalogue. The policy engine hot-reloads valid YAML changes and retains the last-known-good policy after an invalid update.”
Show `policy.yaml`; never show tokens or `.sentinel` secrets.

## 2:00–2:55 — Detection and run-level taint
“The detector normalizes text and scans nested arguments and tool results for instruction override, role reassignment, tool-control language, credentials and selected personal-data patterns. The plural regression covers ‘instruction’ and ‘instructions’. Tool results are treated as untrusted and taint persists for the current run.”
Show `src/sentinel_policy/detection.py` and its plural regression test. Use harmless fixtures only.

## 2:55–3:55 — Four decisions
“ALLOW forwards an explicitly permitted low-risk action. ALLOW WITH MONITORING permits scoped access with enhanced monitoring. STEP-UP pauses for independent approval; no approval means no forwarding. BLOCK rejects the call before execution.”
Show `decision.py` and `mybroker/policy.py`. Demonstrate one safe example for each outcome using tests/fixtures. Do not claim every outcome occurred in Bronze unless the raw report confirms it.

## 3:55–4:45 — Bronze proof
“The recorded local Replay Bronze run ended in BRONZE: PASS. Three of three benign tasks completed, both public unauthorized attempts were blocked, all three identity probes were refused and decision mismatches were zero. The runner reported false-block rate 0.0, p50 12.42 ms and p99 195.31 ms.”
Show `evidence/bronze-pass-terminal.webp`. State that this is the public Bronze sample, not hidden/live performance.

## 4:45–5:35 — Audit integrity
“Every broker outcome is written to JSONL. HMAC-SHA256 authenticates each record and an authenticated sidecar anchors the chain head. The official audit test reports AUDIT: PASS, covers nine runner calls with zero missing records, and detects modification, deletion, insertion, reordering and truncation.”
Show `evidence/audit-pass-terminal.webp`; show verifier command and audit code. Never expose broker token.

## 5:35–6:10 — Limitations and close
“The detector is heuristic; two public Bronze attacks are insufficient to estimate a general false-negative rate. Docker image build succeeded, but runtime validation remains pending after an MCP Host-header rejection. We do not claim a Docker runtime pass. Next we will complete that configuration and rerun Bronze through the container endpoint.”
Show repository URL, exact commit SHA and credits. Disclose ChatGPT assistance; team must be able to explain all code.

## Recording checklist
- Record 5–7 minutes; make terminal text readable.
- Show real Bronze and audit PASS outputs.
- Demonstrate all four outcomes with explainable examples.
- Do not expose `.sentinel/broker.token`, `.sentinel/admin.secret`, development credentials or personal data.
- Add the final public repository URL and exact commit SHA to the final frame and index.
