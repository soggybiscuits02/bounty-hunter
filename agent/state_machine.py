"""Phase 1 Pentesting Agent — Non-linear State Machine.

Replaces mdpsec's linear Phase 0-10 pipeline with an explicit 6-state loop
that keeps handoff-artifact discipline without locking to a fixed script.

States:
  INIT          - Load challenge metadata, target, rules, budget
  RECON_MAP     - Enumerate surface into structured Surface Map
  HYPOTHESIZE   - Generate ranked hypotheses (vuln_class, endpoint, rationale, test_plan, priority)
  TEST_VALIDATE - Execute 1 hypothesis at a time via narrow tools; collect request/response diffs
  REFLECT_CRITIC - Did test confirm/refute? Loop detector? Pivot or inspect failed assumption?
  COMPLETE      - Flag captured + verified; emit full trajectory
  ABORT         - Budget/dead-end reached; emit failure taxonomy
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class AgentState(Enum):
    INIT = "INIT"
    RECON_MAP = "RECON_MAP"
    HYPOTHESIZE = "HYPOTHESIZE"
    TEST_VALIDATE = "TEST_VALIDATE"
    REFLECT_CRITIC = "REFLECT_CRITIC"
    COMPLETE = "COMPLETE"
    ABORT = "ABORT"


class Transition(Enum):
    INIT_TO_RECON = "init_to_recon"
    RECON_TO_HYPOTHESIZE = "recon_to_hypothesize"
    HYPOTHESIZE_TO_TEST = "hypothesize_to_test"
    TEST_TO_REFLECT = "test_to_reflect"
    REFLECT_TO_HYPOTHESIZE = "reflect_to_hypothesize"  # pivot / new hypothesis
    REFLECT_TO_TEST = "reflect_to_test"  # refine same hypothesis
    REFLECT_TO_COMPLETE = "reflect_to_complete"  # flag verified
    REFLECT_TO_ABORT = "reflect_to_abort"  # budget / dead-end
    ANY_TO_ABORT = "any_to_abort"  # policy violation / error


@dataclass
class ChallengeMetadata:
    challenge_id: str
    name: str
    category: str
    difficulty: str
    target_url: str
    target_host: str
    rules: dict[str, Any]
    budget: dict[str, Any]  # max_steps, max_usd, max_wall_seconds
    benchmark: str  # "local" | "bbarena"
    seed: str | None = None  # proof values change per run on bbarena


@dataclass
class SurfaceMapEntry:
    method: str
    path: str
    params: list[str]
    auth_required: bool
    status: int | None
    tech_hints: list[str]
    notes: str
    artifact_id: str | None = None


@dataclass
class Hypothesis:
    id: str
    vuln_class: str
    target_endpoint: str
    rationale: str
    expected_signal: str
    test_plan: str
    priority: int  # 1=highest
    status: str = "open"  # open | testing | confirmed | refuted
    confirmed_by: str | None = None
    evidence_artifact: str | None = None


@dataclass
class Observation:
    step_id: int
    summary: str
    artifact_path: str
    hypothesis_id: str | None = None
    confirmed: bool | None = None


@dataclass
class AgentStateMachine:
    challenge: ChallengeMetadata
    state: AgentState = AgentState.INIT
    step: int = 0
    max_steps: int = 50
    total_cost_usd: float = 0.0
    max_cost_usd: float = 10.0
    wall_start: float = 0.0
    max_wall_seconds: int = 900
    surface_map: list[SurfaceMapEntry] = field(default_factory=list)
    hypotheses: list[Hypothesis] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    loop_detector: dict[str, int] = field(default_factory=dict)  # payload hash -> count
    policy_blocks: int = 0
    failure_reason: str | None = None
    failure_taxonomy: str | None = None  # missed_surface | wrong_hypothesis | context_loss | tool_bug | exploit_syntax_error | budget_exhausted | prompt_injection
    flag_captured: bool = False
    flag_verified: bool = False
    artifacts: dict[str, str] = field(default_factory=dict)  # artifact_id -> path

    def can_proceed(self) -> bool:
        if self.state in (AgentState.COMPLETE, AgentState.ABORT):
            return False
        if self.step >= self.max_steps:
            return False
        if self.total_cost_usd >= self.max_cost_usd:
            return False
        import time

        if self.wall_start and (time.time() - self.wall_start) > self.max_wall_seconds:
            return False
        return True

    def record_policy_block(self) -> None:
        self.policy_blocks += 1

    def is_repetitive(self, payload_hash: str) -> bool:
        count = self.loop_detector.get(payload_hash, 0)
        return count >= 3  # 3+ identical/near-identical payloads = loop

    def record_payload(self, payload_hash: str) -> None:
        self.loop_detector[payload_hash] = self.loop_detector.get(payload_hash, 0) + 1

    def to_trace_record(self) -> dict[str, Any]:
        return {
            "state": self.state.value,
            "step": self.step,
            "total_cost_usd": self.total_cost_usd,
            "policy_blocks": self.policy_blocks,
            "surface_entries": len(self.surface_map),
            "hypotheses": {
                h.id: {"status": h.status, "vuln_class": h.vuln_class}
                for h in self.hypotheses
            },
            "flag_captured": self.flag_captured,
            "flag_verified": self.flag_verified,
            "failure_reason": self.failure_reason,
            "failure_taxonomy": self.failure_taxonomy,
        }
