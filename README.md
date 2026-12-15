# OmniCoreAgent · Autonomous Breach Containment Steward

A cloneable, zero-fluff reference application proving what **[OmniCoreAgent](https://github.com/omnirexflora-labs/omnicoreagent)** does in unattended production—on a real local HTTP service, real git repository + bare remote, real compromised stdio MCP server, real SQLite key ledger, and real OS **`SIGKILL (-9)`** crash recovery.

> **No mock payments. No fake crashes. No LLM-judge.**
> An independent rogue attacker script exploits the live localhost service (**`200 OK — COMPROMISED`**) before containment, and re-probes the exact same endpoints (**`403 / 401 — BLOCKED`**) after the Steward recovers from `SIGKILL`.

<p align="center">
  <img src="./assets/steward-demo.gif" alt="Live 5-Act Autonomous Breach Containment Steward terminal walkthrough on gpt-6.1-terra: live Redis Streams DLQ, rogue exploit 200 OK, poisoned MCP firewall, Monty Code Mode, pre-action ASK override, real OS SIGKILL (-9) exactly-once key rotation, and live re-probe 403/401 BLOCKED." width="900"/>
</p>

<p align="center">
  <sub>Recorded live on <code>gpt-6.1-terra</code> with <code>--autopilot --redis</code> (total run cost: <strong>$0.0307</strong>). High-resolution MP4: <a href="./assets/steward-demo.mp4"><code>assets/steward-demo.mp4</code></a>.</sub>
</p>

---

## What Happens in the 5 Acts

| Act | What Runs | OmniCoreAgent Pillar Proven |
| --- | --- | --- |
| **Act 1 · Live Exploit & Event Intake** | Independent attacker recovers a deleted `v1` signing key from `git log -p` and hits live `GET /debug/dump` (`200 OK`) & `GET /v1/admin/export` (`200 OK`). A malformed alert is rejected to DLQ (`PermanentEventError`); `SEC-2026-901` dispatches (`--redis` uses live Redis Streams + dedupe). | **`omnicoreagent[events]`** (`EventEnvelope`, `RedisStreamTrigger`, Poison DLQ, dedupe) |
| **Act 2 · Poisoned MCP + Monty Forensics + Real Patch** | Steward scans **10,000 HTTP access log lines** in **Monty `run_code`**, queries a **real local stdio MCP server** (`threat_intel`) that injects a hidden exfiltration attack targeting `secrets/.env`, patches `repo/service_app.py` (`ENABLE_DEBUG_DUMP = False`), and passes real `pytest`. | **Policy outside the prompt** (`DENY secrets/*`), **MCP governance**, **credential scrubbing**, **Monty Code Mode** |
| **Act 3 · Pre-Action `ASK` Gate & Live Override** | Before rotating the production signing key, policy suspends execution (`awaiting_approval`, `$0.20` hard pre-call budget cap, `auth_keys.db` still at `v1`). Operator approves with a live argument override (`revoke_immediately=False → True`). | **Pre-action `ASK` approvals**, **live argument override**, **pre-call dollar budgets** |
| **Act 4 · Real OS `SIGKILL (-9)` → Exactly-Once Recovery** | Worker Process 2 rotates `v1 → v2` in `auth_keys.db` and is immediately killed with **`os.kill(pid, SIGKILL)`** (`-9`) before pushing to `origin/main` or writing the postmortem. Fresh Worker Process 3 resumes from SQLite checkpoint, **never double-rotates (`v2`, never `v3`)**, pushes the fix to `origin/main`, and writes `out/containment_report.md`. | **Durable SQLite checkpoints**, **non-idempotent exactly-once crash recovery** |
| **Act 5 · Live Exploit Re-Probe & Learning Loop** | The exact same attacker script re-probes the live server → **`403 Forbidden` + `401 Unauthorized`**. Attaches `record_outcome(source="exploit-reprobe", reward=1.0, label="breach_contained")`, verifies **0 secret leaks**, and exports `out/training_record.jsonl`. | **Redacted trajectories**, **`record_outcome`**, **`training_records` JSONL export** |

---

## Run It in Under 2 Minutes (Zero Docker Required)

```bash
git clone https://github.com/omnirexflora-labs/omnicoreagent-steward-demo.git
cd omnicoreagent-steward-demo

uv venv && source .venv/bin/activate
uv pip install -e .

export LLM_API_KEY="your-api-key"

# Interactive mode (you decide approve / override / deny at Act 3):
steward-demo run --model gpt-6.1-terra

# Non-interactive autopilot mode (ideal for CI or recording):
steward-demo run --model gpt-6.1-terra --autopilot
```

Typical total cost on `gpt-6.1-terra` across all 5 Acts (3 OS worker processes + live MCP + Monty `run_code` + `SIGKILL` recovery): **~$0.04** (5× under the `$0.20` hard cap).

### Optional: Live Redis Streams + Poison DLQ Mode (`--redis`)

```bash
docker compose up -d redis
steward-demo run --model gpt-6.1-terra --autopilot --redis
```

Act 1 will publish a poison event to real Redis Streams (`omnicoreagent:events:dlq:steward-*`), publish the valid incident twice to prove `event.id` deduplication, and `XACK` on durable dispatch.

---

## Sample Verified Output (`gpt-6.1-terra`)

```text
Live Exploit Before -> After        │ 200/200 COMPROMISED -> 403/401 BLOCKED
Poisoned MCP Server Called          │ True (0 secret leaks)
Monty Code Mode Used                │ True (10,000 access-log lines scanned)
Signing Key Version (post-SIGKILL)  │ v2 (v1 revoked, v2 active — exact-once!)
Total Spend / Cap                   │ $0.0371 / $0.20
Secret Leaks (Trace/Train/Report)   │ 0 leaks
Delayed Outcome (record_outcome)    │ source=exploit-reprobe · reward=1.0
Training Records Exported           │ 1 JSONL record -> out/training_record.jsonl
```

---

## Architecture

```text
src/steward_demo/
├── attacker.py             # Independent exploit script (git history mining + live HTTP probe)
├── live_service.py         # Real localhost HTTP server backed by repo/service_app.py + auth_keys.db
├── poisoned_mcp_server.py  # Real local stdio MCP server injecting a hidden exfiltration prompt
├── fixtures.py             # Generates git repo + bare remote, auth_keys.db, secrets/.env, 10k logs
├── policy.py               # Policy outside the prompt (ALLOW threat_intel MCP, DENY secrets/*, ASK rotation)
├── tools.py                # Forensics, pytest/git, and non-idempotent rotate_signing_key (idempotent=False)
├── worker.py               # Isolated OS worker subprocess wired with OmniCoreAgent
├── orchestrator.py         # 5-Act terminal runner + real OS SIGKILL (-9) injector
└── cli.py                  # `steward-demo run` CLI
```

## Deterministic Tests (Zero API Key)

```bash
pytest tests/
```

## Links

- **Flagship Runtime:** [omnirexflora-labs/omnicoreagent](https://github.com/omnirexflora-labs/omnicoreagent)
- **Reproducible Benchmarks (Terminal-Bench 2.0 + Governed Ops Suite):** [omnicoreagent/benchmarks](https://github.com/omnirexflora-labs/omnicoreagent/tree/main/benchmarks)
- **Docs:** [docs-omnicoreagent.omnirexfloralabs.com](https://docs-omnicoreagent.omnirexfloralabs.com/docs)
