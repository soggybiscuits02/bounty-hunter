"""Phase 1 Storage — SQLite dual-graph ledger + artifact store.

Implements the ARTEX/Cairn dual-graph commitment:
- assets table = "what exists" (asset graph: host/method/path/params/auth context)
- frontier table = "what was tried" (exploration graph: intent -> status -> evidence)
- artifacts table = recorded live traffic (traffic anchors bound findings to proof)
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Optional


SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS episodes (
    episode_id TEXT PRIMARY KEY,
    benchmark TEXT NOT NULL,
    challenge_id TEXT NOT NULL,
    config_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    started_at REAL NOT NULL,
    ended_at REAL,
    solved INTEGER DEFAULT 0,
    failure_reason TEXT,
    total_tokens_in INTEGER DEFAULT 0,
    total_tokens_out INTEGER DEFAULT 0,
    total_cost_usd REAL DEFAULT 0.0
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    episode_id TEXT NOT NULL,
    step_id INTEGER NOT NULL,
    kind TEXT NOT NULL,            -- http_exchange | dom | script | note
    sha256 TEXT NOT NULL,
    file_path TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    episode_id TEXT NOT NULL,
    host TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    params_json TEXT NOT NULL,
    auth_context TEXT DEFAULT 'anon',
    status_code INTEGER,
    anchor_artifact_id TEXT NOT NULL,
    UNIQUE(episode_id, host, method, path, auth_context)
);

CREATE TABLE IF NOT EXISTS frontier (
    item_id TEXT PRIMARY KEY,
    episode_id TEXT NOT NULL,
    asset_id TEXT,
    intent TEXT NOT NULL,          -- one-sentence BBHunt intent
    vuln_class TEXT NOT NULL,
    priority REAL NOT NULL,
    status TEXT NOT NULL,          -- queued | active | confirmed | refuted | parked
    stop_condition TEXT NOT NULL,
    evidence_artifact_id TEXT,
    updated_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_assets_episode ON assets(episode_id);
CREATE INDEX IF NOT EXISTS idx_frontier_episode ON frontier(episode_id);
CREATE INDEX IF NOT EXISTS idx_artifacts_episode ON artifacts(episode_id);
"""


class EvidenceStore:
    def __init__(self, db_path: Path, artifacts_dir: Path) -> None:
        self.db_path = db_path
        self.artifacts_dir = artifacts_dir
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def save_artifact(self, episode_id: str, step_id: int, kind: str, content: bytes) -> str:
        artifact_id = f"art_{uuid.uuid4().hex[:12]}"
        digest = hashlib.sha256(content).hexdigest()
        ep_dir = self.artifacts_dir / episode_id
        ep_dir.mkdir(parents=True, exist_ok=True)
        path = ep_dir / f"{step_id:04d}_{artifact_id}.bin"
        path.write_bytes(content)

        self.conn.execute(
            "INSERT INTO artifacts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (artifact_id, episode_id, step_id, kind, digest, str(path), len(content), time.time()),
        )
        self.conn.commit()
        return artifact_id

    def read_artifact(self, artifact_id: str) -> Optional[bytes]:
        row = self.conn.execute("SELECT file_path FROM artifacts WHERE artifact_id=?", (artifact_id,)).fetchone()
        if not row:
            return None
        return Path(row["file_path"]).read_bytes()

    def upsert_asset(
        self,
        episode_id: str,
        host: str,
        method: str,
        path: str,
        params: list[str],
        auth_context: str,
        status_code: int,
        anchor_artifact_id: str,
    ) -> str:
        asset_id = f"ast_{hashlib.sha1(f'{episode_id}:{host}:{method}:{path}:{auth_context}'.encode()).hexdigest()[:12]}"
        self.conn.execute(
            """
            INSERT INTO assets (asset_id, episode_id, host, method, path, params_json, auth_context, status_code, anchor_artifact_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(episode_id, host, method, path, auth_context) DO UPDATE SET
                params_json=excluded.params_json,
                status_code=excluded.status_code,
                anchor_artifact_id=excluded.anchor_artifact_id
            """,
            (asset_id, episode_id, host, method, path, json.dumps(sorted(set(params))), auth_context, status_code, anchor_artifact_id),
        )
        self.conn.commit()
        return asset_id

    def add_frontier_item(
        self,
        episode_id: str,
        intent: str,
        vuln_class: str,
        priority: float,
        stop_condition: str,
        asset_id: Optional[str] = None,
    ) -> str:
        item_id = f"hyp_{uuid.uuid4().hex[:10]}"
        self.conn.execute(
            "INSERT INTO frontier VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, NULL, ?)",
            (item_id, episode_id, asset_id, intent, vuln_class, priority, stop_condition, time.time()),
        )
        self.conn.commit()
        return item_id

    def update_frontier(
        self,
        item_id: str,
        status: str,
        evidence_artifact_id: Optional[str] = None,
    ) -> None:
        self.conn.execute(
            "UPDATE frontier SET status=?, evidence_artifact_id=COALESCE(?, evidence_artifact_id), updated_at=? WHERE item_id=?",
            (status, evidence_artifact_id, time.time(), item_id),
        )
        self.conn.commit()

    def list_frontier(self, episode_id: str) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT item_id, intent, vuln_class, priority, status, stop_condition FROM frontier WHERE episode_id=? ORDER BY priority DESC",
            (episode_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def close(self) -> None:
        self.conn.close()
