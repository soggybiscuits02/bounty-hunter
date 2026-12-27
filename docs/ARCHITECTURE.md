# Architecture

AI Bounty Hunter — Phase 1 autonomous pentesting agent. Hardened stack:
deterministic scope enforcement, moat tool dispatch, non-linear state machine,
evidence ledger, instrumentation contract, and B0–B4 ablation.

## Core Design Principles

- **Scope in the proxy, not the prompt.** `PolicyGateway` is the single
  enforcement path; a prompt slip cannot drift out of bounds.
- **LLM never self-polices.** Every tool call routes through `SafeToolRunner`
  → `PolicyGateway` → target.
- **Fail-closed.** Unknown tools, out-of-scope targets, private/metadata IPs,
  and destructive commands are DENY by default.
- **Instrumentation is non-negotiable.** Every `tool_call` span records
  `result_status`, `result_artifact`, `result_error`; every `episode_end`
  records `solved`, `steps_taken`, `cost_usd`, `policy_blocks`,
  `failure_reason`, `trace_path`.

## Data Flow

```
challenge → state machine → LLM step → tool call
                                ↳ PolicyGateway gate (allow/deny)
                                ↳ SafeToolRunner dispatch
                                ↳ EvidenceStore + JsonlTracer
                                ↳ state machine transition (6-state loop)
                                ↳ LoopGuard dedup check
```

1. **State machine** loads challenge metadata, target, rules, budget.
2. **LLM step** proposes tool calls within the enabled tool set (B0–B4).
3. **PolicyGateway** checks host:port allowlist, IP blocks, SSRF, redirect
   targets, destructive commands, context size.
4. **SafeToolRunner** executes, captures evidence artifacts, auto-extracts
   client-side surface (JS/API/endpoints), detects prompt injection in
   responses.
5. **EvidenceStore** persists assets (what exists) and frontier items (what
   was tried) — dual-graph ledger.
6. **JsonlTracer** emits instrumentation spans for ablation analysis.
7. **State machine** transitions INIT → RECON_MAP → HYPOTHESIZE →
   TEST_VALIDATE → REFLECT_CRITIC → COMPLETE/ABORT; LoopGuard fires on
   repeated identical calls.

## Module Reference

| Module | Purpose |
|---|---|
| `agent/policy/gateway.py` | PolicyGateway — fail-closed scope, IP/SSRF/prompt-injection guards |
| `agent/tools/runner.py` | SafeToolRunner — moat dispatch, session jars, browser pool, OAST canaries |
| `agent/state_machine.py` | AgentStateMachine — 6-state non-linear loop |
| `agent/critic/loop_guard.py` | LoopGuard dedup + HypothesisCritic overclaim rejection |
| `agent/storage/ledger.py` | EvidenceStore — SQLite dual-graph ledger + artifact store |
| `agent/telemetry/tracer.py` | JsonlTracer — instrumentation contract spans |
| `agent/hermes_runner.py` | Episode runner, DeepSeek adapter, B0–B4 tool schemas |
| `agent/mdpsec_integration/playbook_extractor.py` | mdpsec phases → typed hypotheses → Strix skills |
| `agent/positive_controls.py` | Oracle qualification (known solutions, no LLM/API key) |
| `agent/strix_integration.py` | Strix Caido proxy execution wrapper |
| `agent/scope/ingestor.py` | HuntDeck + arkadiyt scope ingestion + ScopeMatcher |
| `agent/source_analysis/__init__.py` | Client-side greybox extraction (HTML/JS/sourcemaps) |
| `agent/reporting/__init__.py` | SARIF 2.1.0 + Markdown findings reports |
| `agent/scanners/secrets.py` | Secret scanning (trufflehog/gitleaks/semgrep), redacted output |
| `agent/corpus/payloads.py` | SecLists + PayloadsAllTheThings corpus loader |
| `agent/checkpoint/__init__.py` | Resumable session checkpoint store (Merkle-chained) |
| `agent/providers/__init__.py` | Multi-provider LLM router with failover + cost accounting |

## Configs (B0–B4 ablation)

| Config | Tools | Critic | Playbooks | Browser |
|---|---|---|---|---|
| B0 | http_request, session_manage, artifact_search, hypothesis_ledger | off | off | off |
| B1 | + crawl_extract, fuzz_endpoints | off | off | off |
| B2 | B1 (ledger active) | off | off | off |
| B3 | B2 + browser_action | on | on | off |
| B4 | B3 + python_sandbox, external_tool | on | on | on |

## Lab Targets

- OWASP Juice Shop — `127.0.0.1:3000` (`lab-juice-shop`)
- DVWA — `127.0.0.1:8081` (`lab-dvwa`)
- `labs/docker-compose.yml` — start both, reset between seeds

## Instrumentation Contract

| Span type | Required fields |
|---|---|
| `llm_call` | model, tokens_in, tokens_out, cost_usd |
| `tool_call` | tool, ok, elapsed_ms, result_status, result_artifact, result_error |
| `policy_block` | tool, reason |
| `critic_alert` | reason |
| `episode_end` | solved, steps_taken, cost_usd, policy_blocks, failure_reason, trace_path |
