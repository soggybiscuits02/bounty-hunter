# CLAUDE.md

# pentest-system — Claude Code Agent Instructions

You are operating in the `pentest-system` repository (autonomous penetration
testing platform, ARTEX + Strix architecture). Follow these instructions.

---

## Repository Root

`C:/Users/ez/pentest-system`

## Package Manager

Python (`pip`/`uv`). Virtualenv at `.venv`. Console script: `pentest`.

---

## Before Working

1. Read this file and `AGENT.md`.
2. Read `docs/ARCHITECTURE.md` for system design.
3. Read the specific module you plan to change.
4. Verify with `python -m py_compile pentest_system/*.py` after changes.

---

## Architectural Invariants (Never Break)

- **ScopeGate is the sole scope enforcer.** No execution path bypasses it.
  `ToolExecutor.run()` pre-checks every target; denied targets return exit
  code `-1` with `DENIED by scope` and never execute.
- **Dual-graph memory.** `AssetGraph` (shared) + `ExplorationGraph` (per
  task), linked by `Anchor`. All state is durable via `Storage` (async
  SQLite); restarts resume via `_load_graphs`.
- **PoC validation.** Every candidate finding is validated by
  `PoCValidator` → `validated` or `false_positive`.
- **No shell.** External binaries use `create_subprocess_exec` with an
  explicit argv list (no `shell=True`).
- **Instrumentation contract.** `llm_call` spans record
  `requested_tools` + `requested_tool_args`; `tool_call` spans record
  `result_status`, `result_body_marker`, `result_artifact`, `result_error`;
  `episode_end` spans record `solved`, `steps_taken`, `cost_usd`,
  `policy_blocks`, `failure_reason`, `trace_path`.

---

## Module Quick Reference

| Module | Purpose |
|---|---|
| `models.py` | Pydantic domain models + enums |
| `graph.py` | AssetGraph + ExplorationGraph + Anchor |
| `scope.py` | ScopeGate, ApprovalGate, Budget |
| `proxy.py` | Recording MITM proxy (:8788) |
| `tools.py` | ToolExecutor — real binaries + built-in vuln templates |
| `planner.py` | Rule-based Planner (10 default intents) |
| `llm_planner.py` | LLMPlanner via LiteLLM + HybridPlanner |
| `worker.py` | Worker — executes intents, writes graphs |
| `validator.py` | PoCValidator (Strix-style) |
| `report.py` | CVSS scoring + Markdown/JSON reports |
| `storage.py` | Durable async SQLite repository |
| `engine.py` | PentestEngine — closed-loop orchestrator |
| `api.py` | FastAPI REST API |
| `cli.py` | Typer CLI (`pentest run/web/report/summary`) |

---

## Common Commands

```bash
# Activate venv (Git Bash/MSYS)
source .venv/Scripts/activate

# Run a pentest
pentest run http://127.0.0.1:18787 --auto-approve

# Launch API
pentest web

# Storage summary
pentest summary

# Compile check
python -m py_compile pentest_system/*.py
```

---

## Forbidden

- Committing secrets, API keys, or credentials.
- Execution paths that bypass ScopeGate.
- `shell=True` for external binaries.
- Logging tool args/results without instrumentation fields.
- Fabricating tool outputs or evidence.
