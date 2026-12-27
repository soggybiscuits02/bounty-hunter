# Architecture

pentest-system is a production-grade autonomous penetration testing platform.
It combines **ARTEX** — a dual-graph planner/worker architecture — with
**Strix** — multi-agent proof-of-concept validation and compliance-ready
reporting. The system is self-hosted, model-agnostic, and evidence-backed.

---

## High-Level Design

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Pentest Engine                              │
│  planner → intent → worker (real tools) → proxy evidence → finding  │
│                                                      ↳ validator    │
│                                                      ↳ report       │
│                                              ↳ durable storage      │
└─────────────────────────────────────────────────────────────────────┘
```

The closed loop runs until no uncovered directions remain:

1. **Planner** — decomposes the goal into intents (rule-based and/or LLM).
2. **Worker** — claims an intent, executes it through the tool executor,
   writes facts/assets/findings into both graphs.
3. **Tool Executor** — runs real external binaries (nuclei, nmap, httpx,
   sqlmap) plus built-in nuclei-style templates; scope-checked before every
   run.
4. **Recording Proxy** — MITM proxy on :8788 captures HTTP(S)
   request/response evidence bound to findings.
5. **Validator** — PoC validation (Strix-style): every candidate finding gets
   a real exploit attempt; marked `validated` or `false_positive`.
6. **Storage** — async SQLite (Postgres-replaceable) persists the full
   dual-graph audit trail for resume-on-restart.
7. **Report** — CVSS-scored, OWASP-categorized Markdown/JSON compliance
   reports.

---

## ARTEX Dual-Graph Architecture

### Asset Graph (shared, source of truth — what exists)

```
root_domain → subdomain → IP → service → endpoint
```

- Globally shared across tasks, deduplicated by value.
- Nodes: `Asset` (root_domain, subdomain, ip, port, service, endpoint, url).
- Indexed by target, type, and value for O(1) lookup.
- Persisted to `assets` + `asset_edges` tables.

### Exploration Graph (per task — what was tried)

```
goal → intent → fact → finding
```

- Per-task lineage via edges (spawns / yields / proves).
- Nodes: `Intent`, `Fact`, `Finding`.
- Anchors link exploration nodes to concrete assets (coverage tracking).
- Persisted to `task_intents`, `task_facts`, `task_findings`,
  `exploration_anchors`, `graph_edges`.

### Anchors

An `Anchor` links an exploration node to an asset with a relation:
`derived_from`, `anchors_to`, `proves`, `targets`. Anchors enable coverage
analysis: which assets have been exercised, which remain unprobed.

---

## Autonomy with Brakes

Three independent enforcement layers; **no execution path bypasses any of
them**.

| Layer | Class | Responsibility |
|---|---|---|
| ScopeGate | `scope.py` | Allowlist/denylist on target values (fnmatch + substring). Deny-wins. |
| ToolExecutor | `tools.py` | Pre-execution scope check; denied targets return exit code -1. |
| ApprovalGate | `scope.py` | Human-in-the-loop for sensitive tools (`shell`, `exploit`, `injection`, `brute_force`, `fuzz`). |

Additionally:
- **Budget** — token and turn caps per task; loop halts when exhausted.
- **LoopGuard** — dedup prevents repeated identical intents.
- **No shell** — external binaries run via `create_subprocess_exec` with an
  explicit argv list (no `shell=True`), preventing shell injection.

---

## Module Reference

| Module | Purpose |
|---|---|
| `pentest_system/models.py` | Pydantic domain models: Target, Asset, Finding, Intent, Task, Evidence; enums (Severity, AssetType, IntentStatus, TaskStatus, FindingStatus, ApprovalDecision). |
| `pentest_system/graph.py` | AssetGraph + ExplorationGraph (dual graph + anchors). |
| `pentest_system/scope.py` | ScopeGate, ApprovalGate, Budget (autonomy with brakes). |
| `pentest_system/proxy.py` | Recording MITM proxy (:8788) capturing request/response evidence. |
| `pentest_system/tools.py` | ToolExecutor — real tool binaries + built-in vuln templates; tool chaining. |
| `pentest_system/planner.py` | Rule-based Planner — intent dispatch, uncovered-direction logic. |
| `pentest_system/llm_planner.py` | LLMPlanner via LiteLLM + HybridPlanner (LLM first, rule fallback). |
| `pentest_system/worker.py` | Worker — executes intents, writes assets/facts/findings, evaluates findings. |
| `pentest_system/validator.py` | PoCValidator — Strix-style PoC validation. |
| `pentest_system/report.py` | CVSS scoring + Markdown/JSON compliance reports. |
| `pentest_system/storage.py` | Durable async SQLite repository for the full dual-graph audit trail. |
| `pentest_system/engine.py` | PentestEngine — closed-loop orchestrator with resume-on-restart. |
| `pentest_system/api.py` | FastAPI REST API. |
| `pentest_system/cli.py` | Typer CLI: `pentest run`, `pentest web`, `pentest report`, `pentest summary`. |

---

## Data Flow

```
1. User creates a task (target + scope + goal)  ──►  Storage (tasks)
2. Planner dispatches an intent                 ──►  ExplorationGraph (intents)
3. Worker executes intent via ToolExecutor      ──►  ToolResult + proxy events
4. Worker writes facts + assets + findings      ──►  both graphs + Storage
5. Validator runs PoC on each finding           ──►  validated / false_positive
6. ReportGenerator renders Markdown + JSON      ──►  compliance report
```

Every step flushes to durable Storage, so a restart resumes exactly where it
left off (in-memory graphs are repopulated from Storage via `_load_graphs`).

---

## Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3.10+ |
| Web framework | FastAPI |
| ASGI server | uvicorn |
| HTTP client | httpx |
| Data validation | Pydantic v2 |
| CLI | Typer + Rich |
| Async SQLite | aiosqlite |
| LLM routing | LiteLLM |
| Console output | Rich |
| Database | SQLite (default), Postgres-replaceable |

---

## Extensibility

- **New tools:** Add the tool name to `ToolExecutor.BUILTIN_TOOLS` for
  built-ins, or call an external binary via `_run_external` (no shell).
- **New planners:** Implement a class with `dispatch()` returning `Intent
  | None`; plug into `HybridPlanner`.
- **New validators:** Substitute a different `PoCValidator` implementation
  in `PentestEngine`.
- **New storage backends:** Implement the `Storage` interface; PostgreSQL is
  a drop-in target (same schema).
- **LLM providers:** Any LiteLLM-compatible endpoint via env vars.
