# AGENT.md

# pentest-system — Agent Operating Instructions

You are an AI agent operating on the pentest-system repository. Follow these
instructions for all work in this project.

---

## Project Identity

pentest-system is a production-grade autonomous penetration testing platform
combining **ARTEX** (dual-graph planner/worker architecture) with **Strix**
(multi-agent PoC validation and reporting). Self-hosted, model-agnostic,
evidence-backed. All state is durable (SQLite, Postgres-replaceable).

Repository root: `C:/Users/ez/pentest-system`

---

## Core Architecture (Non-Negotiable Invariants)

1. **Single enforcement path** — `ScopeGate` is the sole scope enforcer. No
   parallel execution path bypasses it. Every tool run is pre-checked by
   `ToolExecutor` via `scope_check.is_allowed(target)`; denied targets return
   exit code `-1` with `DENIED by scope` and never execute.
2. **Dual-graph memory** — `AssetGraph` (shared: what exists) +
   `ExplorationGraph` (per task: what was tried), linked by `Anchor` records.
   Every state change is written to `Storage` (async SQLite) so restarts
   resume exactly.
3. **PoC validation** — Every candidate finding gets a real exploit attempt
   via `PoCValidator`; marked `validated` or `false_positive`. No finding is
   reported as real without validation (unless explicitly configured).
4. **No shell execution** — External binaries run via
   `asyncio.create_subprocess_exec` with an explicit argv list. Never
   `shell=True`.
5. **Instrumentation contract** — `llm_call` spans record
   `requested_tools` + `requested_tool_args`; `tool_call` spans record
   `result_status`, `result_body_marker`, `result_artifact`,
   `result_error`; `episode_end` spans record `solved`, `steps_taken`,
   `cost_usd`, `policy_blocks`, `failure_reason`, `trace_path`.

---

## Module Map

| File | Responsibility |
|---|---|
| `pentest_system/__init__.py` | Package init, version `1.0.0` |
| `pentest_system/models.py` | Pydantic domain models + enums |
| `pentest_system/graph.py` | AssetGraph + ExplorationGraph + Anchor |
| `pentest_system/scope.py` | ScopeGate, ApprovalGate, Budget |
| `pentest_system/proxy.py` | Recording MITM proxy (:8788) |
| `pentest_system/tools.py` | ToolExecutor (real binaries + built-in vuln templates) |
| `pentest_system/planner.py` | Rule-based Planner (10 default intents) |
| `pentest_system/llm_planner.py` | LLMPlanner via LiteLLM + HybridPlanner |
| `pentest_system/worker.py` | Worker — executes intents, writes graphs |
| `pentest_system/validator.py` | PoCValidator (Strix-style) |
| `pentest_system/report.py` | CVSS scoring + Markdown/JSON reports |
| `pentest_system/storage.py` | Durable async SQLite repository |
| `pentest_system/engine.py` | PentestEngine — closed-loop orchestrator |
| `pentest_system/api.py` | FastAPI REST API |
| `pentest_system/cli.py` | Typer CLI (`pentest run/web/report/summary`) |

---

## Conventions

- Python 3.10+, `from __future__ import annotations` on every module.
- Type hints on all public functions and classes.
- Pydantic `BaseModel` for domain entities; `dataclass` for internal results.
- Async I/O throughout (`aiosqlite`, `httpx`, `asyncio`).
- 4-space indentation, double quotes, docstrings on all public API.
- No third-party dependencies without justification.

---

## Common Operations

### Run the test suite

```bash
python -m pytest tests/ -q
```

### Run the CLI

```bash
pentest run <target> [--auto-approve] [--no-proxy] [--db PATH]
pentest web [--host HOST] [--port PORT] [--db PATH]
pentest report [FINDINGS_JSON]
pentest summary [--db PATH]
```

### Verify a change compiles

```bash
python -m py_compile pentest_system/*.py
```

---

## Forbidden

- Committing secrets, API keys, or credentials.
- Adding execution paths that bypass ScopeGate.
- Using `shell=True` for external binaries.
- Dropping tool arguments or results into logs without the instrumentation
  fields above.
- Fabricating tool outputs or evidence.
