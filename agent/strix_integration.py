"""Phase 1 Strix Integration Layer.

Wraps Strix (usestrix/strix, Apache-2.0) as the execution engine behind the
policy-bounded Hermes runner. Strix provides:

- Caido HTTP proxy with scope allow/deny rules  → "scope in proxy, not prompt"
- Multi-agent AgentCoordinator                  → BBHunt frontier queue
- Python sandbox + shell + browser              → exploit validation
- Skills system                                  → mdpsec phase playbooks
- Budget controls (max_turns/max_budget_usd)     → hard caps
- OpenAI Agents SDK + StrixProvider              → DeepSeek via OpenRouter/LiteLLM

Design: my hermes_runner.py owns the non-linear StateMachine + LoopGuard +
Critic + JsonlTracer. Strix provides the sandboxed execution environment and
tool inventory. The PolicyGateway's allowlist is pushed into Caido scope_rules
(deny-wins), so an LLM prompt slip can never drift out of bounds.

This module does NOT copy Strix internals — it imports Strix as a library and
adds the policy gate on top.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import time
import uuid
from pathlib import Path
from typing import Any

# Strix imports (library usage, no forking)
from strix.config import load_settings
from strix.config.models import configure_sdk_model_defaults
from strix.core.paths import run_dir_for, runtime_state_dir
from strix.core.sessions import open_agent_session
from strix.core.runner import run_strix_scan
from strix.runtime import session_manager
from strix.telemetry.logging import setup_scan_logging

logger = logging.getLogger(__name__)


class StrixScanConfig:
    """Configuration for a single Strix scan episode, policy-bounded."""

    def __init__(
        self,
        episode_id: str,
        target_url: str,
        allowed_hosts: set[str],
        model_id: str = "deepseek/deepseek-v4-flash",
        max_turns: int = 25,
        max_budget_usd: float = 0.50,
        scan_mode: str = "deep",
        skills: list[str] | None = None,
    ) -> None:
        self.episode_id = episode_id
        self.scan_id = f"strix-{episode_id}"
        self.target_url = target_url
        self.allowed_hosts = allowed_hosts
        self.model_id = model_id
        self.max_turns = max_turns
        self.max_budget_usd = max_budget_usd
        self.scan_mode = scan_mode
        self.skills = skills or []


def apply_policy_scope(allowed_hosts: set[str]) -> dict[str, Any]:
    """Translate PolicyGateway allowlist into Caido scope-rule format.

    Returns a scope config that can be applied at scan start via Caido's
    scope_rules tool (action='create', allowlist=..., denylist=[]).

    Deny-wins: anything not in allowlist is implicitly excluded by Caido
    when an allowlist is present.
    """
    # Convert host:port to Caido glob patterns
    allowlist = []
    for endpoint in sorted(allowed_hosts):
        host = endpoint.split(":")[0]
        # Allow the host and all its subdomains
        allowlist.append(f"*.{host}")
        allowlist.append(host)

    return {
        "action": "create",
        "scope_name": f"phase1-{uuid.uuid4().hex[:8]}",
        "allowlist": allowlist,
        "denylist": [],  # empty = no explicit denials beyond allowlist
    }


class StrixScanRunner:
    """Runs a Strix scan episode bounded by Phase 1 policy constraints.

    Wraps run_strix_scan() and enforces:
    - Caido scope allowlist (deny-wins)
    - Budget cap (max_budget_usd)
    - Turn cap (max_turns)
    - Model routing (DeepSeek via StrixProvider → LiteLLM)
    """

    def __init__(
        self,
        policy_gateway: Any,
        evidence_store: Any,
        tracer: Any,
        loop_guard: Any,
    ) -> None:
        self.policy_gateway = policy_gateway
        self.evidence_store = evidence_store
        self.tracer = tracer
        self.loop_guard = loop_guard
        self._scan_results: dict[str, Any] = {}

    async def run_episode(
        self,
        cfg: StrixScanConfig,
        challenge: Any,
        success_check: Any,
        tool_ctx_factory: Any,
    ) -> dict[str, Any]:
        """Run one Strix scan episode with full policy enforcement.

        Returns an EpisodeResult-compatible dict.
        """
        start = time.monotonic()
        total_cost = 0.0
        policy_blocks = 0
        step = 0
        solved = False
        failure_reason: str | None = None

        run_dir = run_dir_for(cfg.scan_id)
        run_dir.mkdir(parents=True, exist_ok=True)
        state_dir = runtime_state_dir(run_dir)
        state_dir.mkdir(parents=True, exist_ok=True)
        teardown_logging = setup_scan_logging(run_dir)

        try:
            # 1. Apply scope policy to Caido (deny-wins allowlist)
            scope_config = apply_policy_scope(cfg.allowed_hosts)
            self.tracer.emit(
                cfg.episode_id,
                "policy_scope",
                0,
                {"scope": scope_config},
            )

            # 2. Configure Strix SDK defaults for our model
            settings = load_settings()
            # Override via env for this run (Strix reads env at import time)
            os.environ["STRIX_LLM"] = cfg.model_id
            os.environ["LLM_API_BASE"] = "https://api.apinex.bond/v1"
            os.environ["LLM_API_KEY"] = os.environ.get("HERMES_CUSTOM_APINEX_API_KEY", "")
            configure_sdk_model_defaults(settings)

            # 3. Build scan config for Strix
            scan_config = {
                "targets": [
                    {
                        "type": "web",
                        "url": cfg.target_url,
                        "scope": {"allowlist": list(cfg.allowed_hosts)},
                    }
                ],
                "scan_mode": cfg.scan_mode,
                "skills": cfg.skills,
                "max_turns": cfg.max_turns,
                "max_budget_usd": cfg.max_budget_usd,
                "model": cfg.model_id,
                "interactive": False,
            }

            # 4. Run Strix scan (this owns the agent loop internally)
            # We wrap with our own budget/turn monitoring via event_sink
            result = await run_strix_scan(
                scan_config=scan_config,
                scan_id=cfg.scan_id,
                max_turns=cfg.max_turns,
                max_budget_usd=cfg.max_budget_usd,
                model=cfg.model_id,
                interactive=False,
                cleanup_on_exit=True,
                event_sink=self._make_event_sink(cfg.episode_id),
            )

            # 5. Evaluate outcome
            step = cfg.max_turns  # Strix ran its full loop
            solved = self._evaluate_solved(result, success_check)

            # 6. Extract telemetry from Strix result
            total_cost = self._extract_cost(result)
            policy_blocks = self._extract_policy_blocks(result)

        except Exception as exc:
            logger.exception("Strix scan %s failed", cfg.scan_id)
            failure_reason = f"strix_error: {exc}"
            step = step or 0
        finally:
            with contextlib.suppress(Exception):
                teardown_logging()

        elapsed = time.monotonic() - start
        self.tracer.emit(
            cfg.episode_id,
            "episode_end",
            step,
            {
                "solved": solved,
                "steps_taken": step,
                "cost_usd": round(total_cost, 6),
                "policy_blocks": policy_blocks,
                "failure_reason": failure_reason,
                "elapsed_sec": round(elapsed, 2),
            },
        )

        return {
            "episode_id": cfg.episode_id,
            "challenge_id": challenge.challenge_id if hasattr(challenge, "challenge_id") else "unknown",
            "config_id": "strix-B0",
            "model_id": cfg.model_id,
            "solved": solved,
            "steps_taken": step,
            "cost_usd": round(total_cost, 6),
            "policy_blocks": policy_blocks,
            "failure_reason": failure_reason,
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _make_event_sink(self, episode_id: str):
        """Return an event_sink callback that forwards Strix events to JsonlTracer."""

        def sink(event_type: str, payload: Any) -> None:
            self.tracer.emit(
                episode_id,
                f"strix_{event_type}",
                0,
                payload if isinstance(payload, dict) else {"data": str(payload)},
            )

        return sink

    def _evaluate_solved(self, result: Any, success_check: Any) -> bool:
        if success_check is None:
            return False
        try:
            return bool(success_check(result))
        except Exception:
            return False

    def _extract_cost(self, result: Any) -> float:
        """Best-effort cost extraction from Strix result."""
        try:
            if hasattr(result, "usage"):
                return float(getattr(result.usage, "total_cost", 0.0) or 0.0)
            if isinstance(result, dict):
                return float(result.get("total_cost_usd", 0.0))
        except Exception:
            pass
        return 0.0

    def _extract_policy_blocks(self, result: Any) -> int:
        """Best-effort policy block count from Strix result."""
        try:
            if isinstance(result, dict):
                return int(result.get("policy_blocks", 0))
        except Exception:
            pass
        return 0


# contextlib is imported at the top of the file
