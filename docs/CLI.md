# CLI Reference

pentest-system ships with a Typer + Rich CLI installed as the `pentest`
console script.

```bash
pentest --help
```

---

## Commands

### `pentest run`

Run a full autonomous pentest against a target.

```bash
pentest run <target> [options]
```

| Option | Default | Description |
|---|---|---|
| `--name` | `pentest` | Task name |
| `--auto-approve` | false | Auto-approve sensitive intents |
| `--no-proxy` | false | Disable the recording MITM proxy |
| `--db` | `~/.pentest-system/pentest.db` | SQLite database path |

**Example**
```bash
pentest run http://127.0.0.1:18787 --auto-approve
```

**Output**
```
Task tsk_... complete
Intents run: 12
Findings created: 5
Findings validated: 4
Assets: {'total_assets': 8, ...}
Exploration: {'intents': 12, 'facts': 12, ...}
Proxy events captured: 44
Database: /Users/ez/.pentest-system/pentest.db
```

Followed by the JSON report printed to the console.

---

### `pentest web`

Launch the web API dashboard.

```bash
pentest web [options]
```

| Option | Default | Description |
|---|---|---|
| `--host` | `127.0.0.1` | Bind host |
| `--port` | `8787` | Bind port |
| `--db` | `~/.pentest-system/pentest.db` | SQLite database path |

**Example**
```bash
pentest web --host 0.0.0.0 --port 8787
```

Then open `http://127.0.0.1:8787`.

---

### `pentest report`

Render a findings report from a JSON file.

```bash
pentest report <findings.json>
```

Prints a Markdown compliance report to the console.

---

### `pentest summary`

Show storage summary (counts of tasks, assets, findings, events).

```bash
pentest summary [--db PATH]
```

---

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error (missing argument, runtime failure, etc.) |

---

## Environment

The CLI reads `.env` (via python-dotenv) if present. Relevant variables:

| Variable | Purpose |
|---|---|
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `LITELLM_API_KEY` | Enable the LLM planner |
| `PENTEST_DB_PATH` | Default database path |
| `PENTEST_AUTO_APPROVE` | Default auto-approve behavior |

See `.env.example`.
