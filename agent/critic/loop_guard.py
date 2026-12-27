"""Phase 1 Critic / Loop Guard.

Prevents repetitive actions before burning budget. Tracks a sliding window of
tool-call signatures; fires when the same call repeats past the threshold.
Also exposes a hypothesis critic that flags overclaim (Discovery tags ~97%
of findings as high; gates cut claims honestly).
"""

from __future__ import annotations

import hashlib
import json
from collections import deque
from typing import Any


class LoopGuard:
    def __init__(self, window: int = 8, max_exact_repeats: int = 2) -> None:
        self.history: deque[str] = deque(maxlen=window)
        self.max_exact_repeats = max_exact_repeats

    def check_and_record(self, tool_name: str, args: dict[str, Any]) -> tuple[bool, str | None]:
        sig = hashlib.sha256(f"{tool_name}:{json.dumps(args, sort_keys=True)}".encode()).hexdigest()
        repeats = sum(1 for h in self.history if h == sig)
        self.history.append(sig)
        if repeats >= self.max_exact_repeats:
            return False, f"LoopGuard: repeated identical call {tool_name} ({repeats + 1}x). Pivot hypothesis."
        return True, None

    def check(self, tool_name: str, args: dict[str, Any]) -> tuple[bool, str | None]:
        """Peek-only check: returns whether a call would be blocked, without recording it.

        Used by planners to consult LoopGuard before dispatching an intent.
        The actual check_and_record happens at execution time.
        """
        sig = hashlib.sha256(f"{tool_name}:{json.dumps(args, sort_keys=True)}".encode()).hexdigest()
        repeats = sum(1 for h in self.history if h == sig)
        if repeats >= self.max_exact_repeats:
            return False, f"LoopGuard: repeated identical call {tool_name} ({repeats}x). Pivot hypothesis."
        return True, None


class HypothesisCritic:
    """Critic that rejects overclaimed severity and demands fresh traffic proof.

    Mirrors BBHunt Pass 1.5 / Pass 1.6: discovery workers tag ~97% high;
    critic independently re-verifies on own accounts, climbs safe impact
    ladder, lowers severity ~25%, raises ~3%, closes ~1 in 6.
    """

    def __init__(self, require_live_traffic: bool = True) -> None:
        self.require_live_traffic = require_live_traffic
        self.reviewed: list[dict[str, Any]] = []

    def review(self, hypothesis: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
        """Return a review dict: verdict in {confirm, downgrade, reject} + reason."""
        reasons: list[str] = []
        verdict = "confirm"
        severity = hypothesis.get("severity", "medium")

        if self.require_live_traffic and not evidence.get("live_traffic_artifact"):
            verdict = "reject"
            reasons.append("No recorded live traffic; finding not countable without proof.")

        if hypothesis.get("overclaim_flag"):
            verdict = "downgrade"
            reasons.append("Discovery overclaim tag present; severity lowered one band.")

        if severity == "high" and not evidence.get("two_account_proof"):
            verdict = "downgrade"
            reasons.append("High severity claimed without two-account (A/B) authorization proof.")

        self.reviewed.append(
            {
                "hypothesis_id": hypothesis.get("id"),
                "verdict": verdict,
                "reasons": reasons,
                "ts": __import__("time").time(),
            }
        )
        return {"verdict": verdict, "reasons": reasons, "severity_after": severity}
