# Pentest System

Production-grade autonomous penetration testing platform combining:

* **ARTEX** — dual-graph architecture (asset graph + exploration graph),
  planner/worker closed loop, recording MITM proxy, scope/approval/budget
  gates, evidence-backed findings.
* **Strix** — multi-agent PoC validation, CVSS scoring, compliance-ready
  reporting, auto-remediation hints.

Self-hosted, model-agnostic, single Python process with an embedded FastAPI
dashboard. **All state is durable** (SQLite, Postgres-replaceable) so tasks,
assets, findings, and proxy traffic survive restarts.

**Authorized use only.** Test only systems you own or have explicit written
permission to assess.

---

## Quick start

```bash
cd C:/Users/ez/pentest-system

python -m venv .venv
source .venv/Scripts/activate        # Git Bash / MSYS
# .venv\Scripts\activate.bat         # cmd
# .venv\Scripts\Activate.ps1         # PowerShell

pip install -e .

# Run an autonomous pentest against a target
# (durable SQLite at ~/.pentest-system/pentest.db)
pentest run http://127.0.0.1:18787 --auto-approve

# Launch the web dashboard
pentest web                          # → http://127.0.0.1:8787

# Inspect storage counts
pentest summary

# Render a report from a findings JSON file
pentest report findings.json
```

---

## Architecture

```text
planner → intent → worker (real tools) → proxy evidence → finding
                                               ↳ validator (PoC) → validated finding → report
                                                ↳ durable storage (SQLite/Postgres)
```

Dual graph (ARTEX):
* **Asset graph** (shared, source of truth): root_domain → subdomain → IP →
  service → endpoint, deduplicated by value.
* **Exploration graph** (per task): goal → intent → fact → finding, lineage
  via spawns/yields/proves edges, anchored to concrete assets.
* **Anchors** link exploration nodes to assets (coverage tracking).

Autonomy with brakes (scope/deny gates, human-in-the-loop approvals, token
& turn budgets). Single enforcement path: ScopeGate is the sole scope
enforcer; no parallel execution path bypasses it.

Strix-style validation: every candidate finding gets a real PoC attempt;
findings are marked `validated` or `false_positive` with CVSS scoring and
OWASP categorization. Reports are generated in Markdown and JSON.

---

## Modules

* `pentest_system/models.py` — Target, Asset, Finding, Intent, Task, Evidence, enums
* `pentest_system/graph.py` — AssetGraph + ExplorationGraph (dual graph + anchors)
* `pentest_system/scope.py` — ScopeGate, ApprovalGate, Budget (autonomy with brakes)
* `pentest_system/proxy.py` — Recording MITM proxy (:8788) capturing request/response evidence
* `pentest_system/tools.py` — real tool executor (nuclei/nmap + built-in HTTP checks)
* `pentest_system/planner.py` — intent dispatch, uncovered-direction logic
* `pentest_system/llm_planner.py` — LLM-driven planner via LiteLLM + rule-based fallback
* `pentest_system/worker.py` — executes intents, writes assets/facts/findings
* `pentest_system/validator.py` — PoC validation (Strix-style)
* `pentest_system/report.py` — CVSS scoring + Markdown/JSON compliance reports
* `pentest_system/storage.py` — durable SQLite repository for the full dual-graph audit trail
* `pentest_system/engine.py` — closed-loop orchestrator with resume support
* `pentest_system/api.py` — FastAPI REST API
* `pentest_system/cli.py` — `pentest run` / `pentest web` / `pentest report` / `pentest summary`

---

## Documentation

| Document | Location |
|---|---|
| Architecture | `docs/ARCHITECTURE.md` |
| API reference | `docs/API.md` |
| CLI reference | `docs/CLI.md` |
| Benchmarks (B0–B4 ablation) | `docs/BENCHMARKS.md` |
| Setup | `docs/SETUP.md` |
| Runbook (operations) | `docs/RUNBOOK.md` |
| Mathematics (CVSS, cost, coverage) | `docs/MATH.md` |
| Contributing | `CONTRIBUTING.md` |
| Code of Conduct | `CODE_OF_CONDUCT.md` |
| Security policy | `SECURITY.md` |
| Changelog | `CHANGELOG.md` |
| License | `LICENSE` |
| Agent instructions | `AGENT.md` |
| Research paper | `paper/main.tex` |

---

## CLI

```
pentest run <target> [--auto-approve] [--no-proxy] [--db PATH]
pentest web [--host HOST] [--port PORT] [--db PATH]
pentest report [FINDINGS_JSON]
pentest summary [--db PATH]
```

---

## API

* `GET /` — status
* `POST /tasks` — create a pentest task
* `POST /tasks/{id}/run` — execute the closed loop
* `GET /tasks` — list tasks
* `GET /tasks/{id}` — get a task
* `GET /assets` — list assets (optionally `?target_id=`)
* `GET /findings` — list findings (optionally `?task_id=`)
* `GET /tasks/{id}/report?format=md\|json` — compliance report
* `POST /approvals/{id}/decide` — approve/deny a pending intent
* `GET /proxy/events` — captured MITM traffic evidence
* `GET /tasks/{id}/intents` / `/facts` / `/anchors` — exploration graph details
* `GET /summary` — storage counts

---

## Legal

Use only against systems you own or are explicitly authorized to test.

## License

[MIT License](LICENSE)
