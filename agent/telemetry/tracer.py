"""Phase 1 Telemetry — JSONL episode trace logger (OpenTelemetry-style).

Every span emitted is append-only: state_transition | llm_call | tool_call |
policy_block | critic_alert | hypothesis_added | hypothesis_resolved.
Used for B0-B4 ablation comparison and failure-taxonomy analysis.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any


class JsonlTracer:
    def __init__(self, trace_path: Path) -> None:
        trace_path.parent.mkdir(parents=True, exist_ok=True)
        self.trace_path = trace_path

    def emit(
        self,
        episode_id: str,
        span_type: str,
        step: int,
        payload: dict[str, Any],
    ) -> None:
        record = {
            "ts": time.time(),
            "episode_id": episode_id,
            "step": step,
            "span_type": span_type,
            **payload,
        }
        with self.trace_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def read_episodes(self, episode_id: str) -> list[dict[str, Any]]:
        if not self.trace_path.exists():
            return []
        records = []
        with self.trace_path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                if rec.get("episode_id") == episode_id:
                    records.append(rec)
        return records
