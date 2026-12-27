# Runbook

Operational runbook for pentest-system. Covers daily operation, common
failure modes, and incident response.

---

## Daily Operations

### Start the API dashboard

```bash
pentest web --host 127.0.0.1 --port 8787
# → http://127.0.0.1:8787
```

### Run a pentest against a target

```bash
pentest run http://127.0.0.1:18787 --auto-approve
```

Use `--auto-approve` only in isolated lab environments. In production,
leave it off so sensitive intents (`shell`, `exploit`, `injection`,
`brute_force`, `fuzz`) require human approval via
`POST /approvals/{id}/decide`.

### View storage summary

```bash
pentest summary
```

### Render a report from saved findings

```bash
pentest report findings.json
```

---

## Common Tasks

### Change the database path

```bash
pentest run <target> --db /path/to/custom.db
pentest web --db /path/to/custom.db
pentest summary --db /path/to/custom.db
```

Or set `PENTEST_DB_PATH` in `.env`.

### Disable the recording proxy

```bash
pentest run <target> --no-proxy
```

Evidence capture is disabled; findings still validate but have no proxy
evidence IDs.

### Resume an interrupted task

Storage is durable; tasks persist in SQLite. Re-run `pentest run` against
the same target and the engine reloads in-memory graphs from Storage and
continues where it left off (`_load_graphs`).

### Enable the LLM planner

Add an API key to `.env`:

```
OPENAI_API_KEY=sk-...
```

or `ANTHROPIC_API_KEY` / `LITELLM_API_KEY`. The system falls back to the
rule-based planner automatically when no key is present.

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `pentest: command not found` | Package not installed or venv not active | `pip install -e .` and activate venv |
| `Storage not connected` | `connect()` not called | Engine calls it automatically in `run()` and API lifespan |
| No findings produced | Target unreachable or out of scope | Verify target is up and in `scope`; check ScopeGate deny-list |
| All findings are false positives | PoC validator couldn't confirm | Check target responds; validator does a real `http_get` |
| LLM planner silent / fallback | No API key or unreachable endpoint | Add `OPENAI_API_KEY` etc. to `.env`; check connectivity |
| `DENIED by scope` | Target not in scope or on deny list | Update task scope/deny_list; deny-wins |
| Proxy port already in use | Another process on :8788 | Change `PENTEST_PROXY_PORT` or stop the conflicting process |

---

## Incident Response

### Unauthorized target detected

1. ScopeGate denies any target not in the task's scope (deny-wins).
2. ToolExecutor returns exit code `-1` with `DENIED by scope` before
   executing.
3. Review `POST /approvals/{id}/decide` history and `task_intents` for
   blocked intents.
4. Audit `traffic_events` — no traffic should have been sent to a denied
   target.

### Database corruption / loss

1. Stop the API / engine.
2. Restore `~/.pentest-system/pentest.db` from backup.
3. Restart; the engine repopulates in-memory graphs from Storage on next
   run.

### Sensitive data in proxy evidence

Proxy traffic captures full HTTP request/response bodies, which may include
credentials or PII.

1. Restrict filesystem permissions on `~/.pentest-system/pentest.db`
   (e.g. `chmod 600`).
2. Redact before attaching any report to external systems.
3. Rotate any credentials that may have traversed the proxy.

---

## Maintenance

- Back up `~/.pentest-system/pentest.db` regularly (it contains the full
  audit trail).
- Rotate LLM API keys per your provider's policy.
- Review `traffic_events` and `approvals` periodically for scope drift.
- Keep dependencies updated: `pip list --outdated` and `pip install -U -e .`.
