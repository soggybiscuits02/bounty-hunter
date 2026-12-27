# API Reference

pentest-system exposes a FastAPI REST API (default `http://127.0.0.1:8787`).
All state is durable (SQLite); the API is stateless against Storage.

Start the API:

```bash
pentest web          # → http://127.0.0.1:8787
pentest web --host 0.0.0.0 --port 8787
```

---

## Endpoints

### `GET /`

Service status.

**Response**
```json
{ "name": "Pentest System", "version": "1.0.0", "status": "running" }
```

---

### `POST /tasks`

Create a pentest task.

**Request body**
| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | yes | Task name |
| `goal` | string | yes | Engagement objective |
| `scope` | string[] | yes | In-scope target values |
| `deny_list` | string[] | no | Denied target patterns |
| `auto_approve` | bool | no | Auto-approve sensitive intents |
| `budget_tokens` | int | no | Token budget (0 = unlimited) |
| `budget_turns` | int | no | Turn budget (0 = unlimited) |

**Response**
```json
{ "task_id": "tsk_...", "task": { ... } }
```

---

### `POST /tasks/{task_id}/run`

Execute the closed-loop pentest against a task. Runs planner → worker →
validator until no uncovered directions remain or budget is exhausted.

**Response**
```json
{
  "task_id": "tsk_...",
  "status": "done",
  "intents_run": 12,
  "findings_created": 5,
  "findings_validated": 4,
  "exploration": { "intents": 12, "facts": 12, "findings": 5, "anchors": 5, "edges": 0 },
  "assets": { "total_assets": 8, "by_type": { ... }, "targets": { ... } }
}
```

---

### `GET /tasks`

List all tasks.

**Response**
```json
[
  { "id": "tsk_...", "name": "...", "status": "done", "scope": [...], "findings": [...] }
]
```

---

### `GET /tasks/{task_id}`

Get a single task (full model dump).

---

### `GET /assets`

List assets. Optional query `?target_id=<task_id>` filters by task.

**Response**
```json
[
  { "id": "ast_...", "target_id": "tsk_...", "type": "ip", "value": "127.0.0.1", ... }
]
```

---

### `GET /findings`

List findings. Optional query `?task_id=<task_id>` filters by task.

**Response**
```json
[
  { "id": "fnd_...", "task_id": "tsk_...", "title": "Missing Security Headers", "severity": "low", ... }
]
```

---

### `GET /tasks/{task_id}/report`

Generate a compliance report for a task.

**Query**
| Field | Type | Required | Description |
|---|---|---|---|
| `format` | string | no | `md` (default) or `json` |

**Response** — Markdown (`text/markdown`) or JSON.

---

### `POST /approvals/{approval_id}/decide`

Approve or deny a pending intent (human-in-the-loop).

**Request body**
| Field | Type | Required | Description |
|---|---|---|---|
| `decision` | string | yes | `approved` or `denied` |
| `decided_by` | string | no | Operator name (default `operator`) |
| `reason` | string | no | Reason for the decision |

**Response**
```json
{ "status": "approved", "approval_id": "apv_..." }
```

---

### `GET /proxy/events`

List captured MITM proxy traffic events (evidence).

**Query**
| Field | Type | Required | Description |
|---|---|---|---|
| `limit` | int | no | Max events (default 200) |

**Response**
```json
{ "events": [ { "id": "...", "method": "GET", "url": "...", ... } ], "count": 12 }
```

---

### `GET /tasks/{task_id}/intents`

List exploration intents for a task.

---

### `GET /tasks/{task_id}/facts`

List exploration facts for a task.

---

### `GET /tasks/{task_id}/anchors`

List exploration anchors (exploration node → asset links) for a task.

---

### `GET /summary`

Storage counts across all tables.

**Response**
```json
{
  "tasks": 3,
  "assets": 12,
  "task_findings": 5,
  "task_intents": 18,
  "traffic_events": 44,
  "approvals": 2
}
```

---

## Error Handling

| Status | Meaning |
|---|---|
| 404 | Task or resource not found |
| 422 | Validation error (malformed request body) |
| 500 | Internal server error |

All errors return a JSON body with a `detail` field.

---

## Authentication

The API ships with no built-in authentication. Deploy behind a reverse
proxy (nginx, Cloudflare Tunnel, etc.) or an auth middleware in production.
The default bind address is `127.0.0.1` (localhost only).
