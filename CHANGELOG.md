# Changelog

All notable changes to pentest-system are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] — 2026-12-27

### Added

- **ARTEX dual-graph architecture** — `AssetGraph` (shared source of truth:
  root_domain → subdomain → IP → service → endpoint) and `ExplorationGraph`
  (per-task: goal → intent → fact → finding), linked by `Anchor` records.
- **Closed-loop engine** — `PentestEngine` orchestrates planner → worker →
  validator → report, with durable SQLite storage and resume-on-restart.
- **Rule-based planner** — `Planner` with 10 default intents (recon port
  scan, DNS resolve, HTTP baseline, header check, directory listing, XSS
  reflected, CSRF check, SSL cert, vulnerability scan).
- **LLM-driven planner** — `LLMPlanner` via LiteLLM with automatic fallback
  to the rule-based planner; `HybridPlanner` combines both.
- **Worker** — executes intents, writes assets/facts/findings, evaluates
  candidate findings, attaches proxy evidence.
- **PoC validator** — `PoCValidator` (Strix-style) attempts a real proof of
  concept for every candidate finding; marks `validated` or `false_positive`.
- **Recording MITM proxy** — `RecordingProxy` on :8788 captures HTTP(S)
  request/response evidence bound to findings.
- **Tool executor** — `ToolExecutor` runs real external binaries (nuclei,
  nmap, httpx, sqlmap) with structured output parsing, plus built-in
  nuclei-style vulnerability templates when binaries are absent.
- **Scope/deny/approval/budget gates** — `ScopeGate`, `ApprovalGate`,
  `Budget` — autonomy with brakes; deny-wins, human-in-the-loop, token and
  turn limits.
- **Durable storage** — `Storage` (aiosqlite, Postgres-replaceable) with full
  schema: tasks, assets, asset_edges, task_intents, task_facts, task_findings,
  findings_evidence, traffic_events, approvals, exploration_anchors,
  graph_edges.
- **FastAPI web API** — `/tasks`, `/tasks/{id}/run`, `/assets`, `/findings`,
  `/tasks/{id}/report`, `/approvals/{id}/decide`, `/proxy/events`,
  `/tasks/{id}/intents|facts|anchors`, `/summary`.
- **CLI (Typer + Rich)** — `pentest run`, `pentest web`, `pentest report`,
  `pentest summary`.
- **Reporting** — `ReportGenerator` with Markdown and JSON compliance-ready
  reports, CVSS scoring, OWASP categorization, evidence IDs.
- **Data models** — `Target`, `Asset`, `Finding`, `Intent`, `Task`, `Evidence`
  plus enums for Severity, AssetType, IntentStatus, TaskStatus,
  FindingStatus, ApprovalDecision.

### Changed

- N/A (initial release)

### Deprecated

- N/A

### Removed

- N/A

### Fixed

- N/A

### Security

- Single enforcement path: ScopeGate is the sole scope enforcer; no parallel
  execution paths bypass it.
- External binaries executed without a shell (no `shell=True`).
