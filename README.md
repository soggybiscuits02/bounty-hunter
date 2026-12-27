# AI Bounty Hunter

Autonomous penetration testing agent for local lab targets (OWASP Juice Shop,
DVWA). Phase 1 hardened stack: deterministic PolicyGateway scope enforcement,
SafeToolRunner moat, non-linear state machine, LoopGuard dedup, EvidenceStore
dual-graph ledger, JsonlTracer instrumentation, Strix integration, oracle
qualification, positive controls, and B0–B4 ablation runner.

**Authorized targets only.** Local lab containers (Juice Shop `:3000`, DVWA
`:8081`) behind `127.0.0.1`. Never run against out-of-scope hosts.

---

## Architecture

```
planner → intent → worker (SafeToolRunner → PolicyGateway → target)
                                              ↳ evidence → ledger + tracer
                                              ↳ state machine (6-state loop)
                                              ↳ LoopGuard dedup
```

**Single enforcement path:** `PolicyGateway` is the sole scope enforcer.
Every tool call is gated before execution — allowlist of exact `host:port`
pairs, private/metadata IP block, SSRF/redirect re-validation, prompt-injection
stripping on all target-sourced content. No parallel execution path bypasses it.

**State machine** (`agent/state_machine.py`): INIT → RECON_MAP → HYPOTHESIZE
→ TEST_VALIDATE → REFLECT_CRITIC → COMPLETE/ABORT. Non-linear, with
reflect-to-hypothesize pivot and budget/dead-end abort.

**Moat capabilities** (`agent/tools/runner.py`): real `http_request`,
`session_manage` (multi-account cookies/JWT/CSRF/TOTP), `artifact_search`
(client-side JS greybox extraction), `hypothesis_ledger`, `browser_action`
(Playwright isolated contexts), `external_tool` (nuclei/nmap/httpx/sqlmap
gated by PolicyGateway), `oast_canary`.

**Instrumentation contract** (`agent/telemetry/tracer.py`): JSONL episode
traces — `llm_call`, `tool_call`, `policy_block`, `critic_alert`,
`hypothesis_added`, `episode_end`. `tool_call` spans record `result_status`,
`result_artifact`, `result_error`; `episode_end` records `solved`,
`steps_taken`, `cost_usd`, `policy_blocks`, `failure_reason`, `trace_path`.

---

## Quick start

```bash
cd C:/Users/ez/bounty-hunter

python -m venv .venv
source .venv/Scripts/activate        # Git Bash / MSYS
# .venv\Scripts\activate.bat         # cmd
# .venv\Scripts\Activate.ps1         # PowerShell

pip install -e .

# Start local labs (Docker)
docker compose -f labs/docker-compose.yml up -d

# Run dry-run ablation (MockLLM, $0 cost)
python eval/run_ablation.py --config B0 --mock --limit 3

# Run full integration tests
python -m pytest tests/ -q
```

---

## Core modules

| Module | Purpose |
|---|---|
| `agent/policy/gateway.py` | PolicyGateway — fail-closed scope, IP/SSRF/prompt-injection guards |
| `agent/tools/runner.py` | SafeToolRunner — moat tool dispatch, session jars, browser pool |
| `agent/state_machine.py` | AgentStateMachine — 6-state non-linear loop |
| `agent/critic/loop_guard.py` | LoopGuard + HypothesisCritic dedup/overclaim rejection |
| `agent/storage/ledger.py` | EvidenceStore — SQLite dual-graph ledger + artifact store |
| `agent/telemetry/tracer.py` | JsonlTracer — instrumentation contract spans |
| `agent/hermes_runner.py` | Episode runner, DeepSeek adapter, B0–B4 tool schemas |
| `agent/mdpsec_integration/playbook_extractor.py` | mdpsec phases → typed hypotheses → Strix skills |
| `agent/positive_controls.py` | Oracle qualification (known solutions, no LLM/API key) |
| `eval/run_ablation.py` | B0–B4 ablation runner with lab reset between seeds |
| `agent/strix_integration.py` | Strix (Caido proxy) execution wrapper |

---

## Configs (B0–B4 ablation)

| Config | Tools | Critic | Playbooks | Browser |
|---|---|---|---|---|
| B0 | http_request, session_manage, artifact_search, hypothesis_ledger | off | off | off |
| B1 | + crawl_extract, fuzz_endpoints | off | off | off |
| B2 | B1 + ledger | off | off | off |
| B3 | B2 + browser_action | on | on | off |
| B4 | B3 + python_sandbox, external_tool | on | on | on |

Run: `python eval/run_ablation.py --config all --mock --seeds 3`

---

## Legal

Authorized local lab targets only. No automated submission or payout. Human
gate required before scope approval, exploit validation, and report review.

## License

[MIT License](LICENSE)
