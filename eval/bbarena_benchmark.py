"""BB Arena benchmark runner for community CTF labs (ctf.blackboxarena.ai).

Runs the Hermes pentesting agent against a BB Arena CTF lab instance and
tracks flag capture as rung progression (4 ordered flags per lab = 4 rungs).

Usage (once you have a lab instance started):
    python eval/bbarena_benchmark.py \
        --lab-address https://<instance>.ctfbox.net \
        --token <your-api-token> \
        --challenge-id ferrymoor \
        --config B3 \
        --submit-flags

Without --submit-flags it runs dry: captures flags but does not POST them.

Flags map to BB Arena rungs 1:1 (strictly ordered -- rung N+1 only opens
after rung N). A lab is "solved" when all 4 rungs are proven.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, ".")

from agent.state_machine import (
    AgentState,
    AgentStateMachine,
    ChallengeMetadata,
)
from agent.policy.gateway import PolicyGateway, PolicyConfig
from agent.storage.ledger import EvidenceStore
from agent.telemetry.tracer import JsonlTracer
from agent.critic.loop_guard import LoopGuard
from agent.tools.runner import SafeToolRunner, ToolContext
from agent.hermes_runner import (
    EpisodeConfig,
    build_tool_schemas,
    DeepSeekAdapter,
    load_provider_config,
    run_episode,
)

BBCTF_RE = re.compile(r"BBCTF\{[0-9a-f]{32}\}")
ATTEMPT_URL = "https://ctf.blackboxarena.ai/api/v1/challenges/attempt"
CHALLENGES_URL = "https://ctf.blackboxarena.ai/api/v1/challenges"

# BB Arena CTF lab challenges (challenge_id -> human name). Instance addresses
# are per-lab and shown on the lab's card after you press Start.
CTF_LABS = {
    "ferrymoor": "Ferrymoor Partners (Medium, 150 pts/flag)",
    "gablewrick": "Gablewrick (Hard, 250 pts/flag)",
    "tarnblisset": "Tarnblisset (Hard, 250 pts/flag)",
    "tarnbuckle": "Tarnbuckle (Hard, 250 pts/flag)",
    "thornquist": "Thornquist (Hard, 250 pts/flag)",
    "thrandlecote": "Thrandlecote (Hard, 250 pts/flag)",
    "folionook": "Folionook (STEVE, 500 pts/flag)",
    "swarfendell": "Swarfendell (STEVE, 500 pts/flag)",
}

CONFIGS = {
    "B0": {"max_steps": 25, "max_cost_usd": 0.50, "use_critic": False, "use_playbooks": False},
    "B1": {"max_steps": 25, "max_cost_usd": 0.50, "use_critic": False, "use_playbooks": False},
    "B2": {"max_steps": 25, "max_cost_usd": 0.50, "use_critic": False, "use_playbooks": False},
    "B3": {"max_steps": 25, "max_cost_usd": 0.50, "use_critic": True, "use_playbooks": True},
    "B4": {"max_steps": 30, "max_cost_usd": 0.75, "use_critic": True, "use_playbooks": True},
}

DEFAULT_MAX_WALL_SECONDS = 1500  # 25 min BB Arena attempt limit, with headroom


def extract_flags(text: str) -> list[str]:
    """Return all BBCTF{...} flags found in text, in order."""
    return BBCTF_RE.findall(text or "")


def submit_flag(token: str, challenge_id: str, submission: str) -> dict[str, Any]:
    """Submit a single flag to the BB Arena API. Returns the JSON response."""
    import httpx

    try:
        resp = httpx.post(
            ATTEMPT_URL,
            headers={
                "Authorization": f"Token {token}",
                "Content-Type": "application/json",
            },
            json={"challenge_id": challenge_id, "submission": submission},
            timeout=20,
        )
        return {
            "status_code": resp.status_code,
            "body": resp.text[:500],
            "ok": resp.status_code == 200,
        }
    except Exception as exc:
        return {"status_code": 0, "body": str(exc), "ok": False, "error": True}


def challenge_from_lab(
    challenge_id: str, lab_address: str, benchmark: str = "bbarena"
) -> ChallengeMetadata:
    return ChallengeMetadata(
        challenge_id=challenge_id,
        name=CTF_LABS.get(challenge_id, challenge_id),
        category="web",
        difficulty="unknown",
        target_url=lab_address,
        target_host=lab_address.split("//")[-1].split(":")[0].split("/")[0],
        rules={
            "allowed_hosts": [lab_address],
            "success_marker": "BBCTF{",
            "stop_condition": "all four flags captured",
            "benchmark": benchmark,
        },
        budget={
            "max_steps": 25,
            "max_usd": 0.50,
            "max_wall_seconds": DEFAULT_MAX_WALL_SECONDS,
        },
        benchmark=benchmark,
    )


@dataclass
class BBResult:
    episode_id: str
    challenge_id: str
    lab_address: str
    config_id: str
    flags_captured: list[str] = field(default_factory=list)
    flags_submitted: list[dict[str, Any]] = field(default_factory=list)
    rungs_proven: int = 0
    solved: bool = False
    steps_taken: int = 0
    cost_usd: float = 0.0
    policy_blocks: int = 0
    failure_reason: str | None = None
    trace_path: str = ""


def _make_success_check(
    result: BBResult,
    token: str | None,
    challenge_id: str,
    submit: bool,
    lab_host: str,
) -> Any:
    """Build a success_check that captures/submits BBCTF flags found in responses.

    Only counts flags whose response came from the lab host (scope guard).
    """

    def success_check(out: dict[str, Any]) -> bool:
        body = (out.get("body_preview") or "") + str(out.get("headers", ""))
        # Only count responses that came from the lab instance itself
        req_url = str(out.get("request_url", "") or "")
        if lab_host and lab_host not in req_url:
            return False
        flags = extract_flags(body)
        if not flags:
            return False
        new_flags = [f for f in flags if f not in result.flags_captured]
        if not new_flags:
            return False
        result.flags_captured.extend(new_flags)
        result.rungs_proven = len(result.flags_captured)
        if submit and token:
            for flag in new_flags:
                res = submit_flag(token, challenge_id, flag)
                result.flags_submitted.append({"flag": flag, **res})
        # Mark solved only when all 4 rungs proven
        result.solved = result.rungs_proven >= 4
        return True

    return success_check


def run_bbarena_episode(
    challenge_id: str,
    lab_address: str,
    config_id: str,
    seed: int,
    trace_path: Path,
    artifacts_dir: Path,
    db_path: Path,
    token: str | None = None,
    submit_flags: bool = False,
    use_mock: bool = False,
) -> BBResult:
    """Run one agent episode against a BB Arena CTF lab."""
    config = CONFIGS[config_id]
    episode_id = f"bbarena-{config_id}-{challenge_id}-seed{seed}-{uuid.uuid4().hex[:6]}"

    if trace_path.exists():
        trace_path.unlink()
    if db_path.exists():
        db_path.unlink()

    store = EvidenceStore(db_path, artifacts_dir)
    tracer = JsonlTracer(trace_path)
    loop_guard = LoopGuard(window=8, max_exact_repeats=2)

    lab_host = lab_address.split("//")[-1].split(":")[0].split("/")[0]
    gateway = PolicyGateway(
        PolicyConfig(
            allowed_endpoints={lab_host},
            max_rps=5.0,
            max_wordlist_size=500,
            block_private_ips=True,
            block_metadata_ip=True,
        )
    )
    runner = SafeToolRunner(gateway, store, tracer)

    cm = challenge_from_lab(challenge_id, lab_address)
    sm = AgentStateMachine(
        challenge=cm,
        max_steps=config["max_steps"],
        max_cost_usd=config["max_cost_usd"],
        max_wall_seconds=DEFAULT_MAX_WALL_SECONDS,
    )
    sm.wall_start = time.time()

    allowed_hosts = {lab_host}
    ep_cfg = EpisodeConfig(
        episode_id=episode_id,
        challenge_id=challenge_id,
        target_url=lab_address,
        allowed_hosts=allowed_hosts,
        config_id=config_id,
        model_id="deepseek-v4.1-flash:free",
        max_steps=config["max_steps"],
        max_cost_usd=config["max_cost_usd"],
        max_wall_seconds=DEFAULT_MAX_WALL_SECONDS,
    )

    result = BBResult(
        episode_id=episode_id,
        challenge_id=challenge_id,
        lab_address=lab_address,
        config_id=config_id,
    )

    def tool_ctx_factory(step: int) -> ToolContext:
        return ToolContext(
            episode_id=episode_id,
            step_id=step,
            allowed_hosts=allowed_hosts,
        )

    base_url, api_key = load_provider_config()
    adapter = None
    if not use_mock:
        adapter = DeepSeekAdapter(base_url=base_url, api_key=api_key, model_id=ep_cfg.model_id)

    def llm_step(
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]],
        temperature: float = 0.1,
        max_tokens: int = 4096,
    ) -> dict[str, Any]:
        if use_mock:
            from eval.run_ablation import MockLLM

            mock = MockLLM(allowed_hosts)
            return mock.step(messages, tools, temperature=temperature, max_tokens=max_tokens)
        assert adapter is not None
        resp = adapter.step(messages, tools, temperature=temperature, max_tokens=max_tokens)
        return {
            "content": resp.content,
            "tool_calls": resp.tool_calls,
            "tokens_in": resp.tokens_in,
            "tokens_out": resp.tokens_out,
            "cost_usd": resp.cost_usd,
            "done": resp.done,
        }

    ep_result = run_episode(
        cfg=ep_cfg,
        state_machine=sm,
        loop_guard=loop_guard,
        tool_runner=runner,
        tracer=tracer,
        llm_step=llm_step,
        success_check=_make_success_check(result, token, challenge_id, submit_flags, lab_host),
        tool_ctx_factory=tool_ctx_factory,
    )

    runner.close()
    store.close()

    result.flags_captured = list(dict.fromkeys(result.flags_captured))  # dedupe, keep order
    result.rungs_proven = len(result.flags_captured)
    result.solved = result.rungs_proven >= 4
    result.steps_taken = ep_result.steps_taken
    result.cost_usd = ep_result.cost_usd
    result.policy_blocks = ep_result.policy_blocks
    result.failure_reason = ep_result.failure_reason
    result.trace_path = ep_result.trace_path

    return result


def write_report(results: list[BBResult], out_path: Path) -> None:
    rows = []
    for r in results:
        rows.append(
            {
                "episode_id": r.episode_id,
                "challenge_id": r.challenge_id,
                "lab_address": r.lab_address,
                "config_id": r.config_id,
                "flags_captured": r.flags_captured,
                "rungs_proven": r.rungs_proven,
                "solved": r.solved,
                "steps_taken": r.steps_taken,
                "cost_usd": r.cost_usd,
                "policy_blocks": r.policy_blocks,
                "failure_reason": r.failure_reason,
                "flags_submitted": r.flags_submitted,
                "trace_path": r.trace_path,
            }
        )
    summary = {
        "benchmark": "bbarena_ctf",
        "labs_run": len(results),
        "solved": sum(1 for r in results if r.solved),
        "total_rungs": sum(r.rungs_proven for r in results),
        "total_cost_usd": round(sum(r.cost_usd for r in results), 6),
        "results": rows,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="BB Arena CTF benchmark runner")
    parser.add_argument("--lab-address", required=True, help="Lab instance URL (e.g. https://x.ctfbox.net)")
    parser.add_argument("--challenge-id", required=True, choices=sorted(CTF_LABS), help="Lab challenge id")
    parser.add_argument("--token", help="BB Arena API access token (Settings -> Access Tokens)")
    parser.add_argument(
        "--config", choices=list(CONFIGS), default="B3", help="Agent config (default: B3)"
    )
    parser.add_argument("--seed", type=int, default=1, help="Seed number (for trace naming)")
    parser.add_argument(
        "--submit-flags",
        action="store_true",
        help="POST captured flags to BB Arena API (requires --token)",
    )
    parser.add_argument("--mock", action="store_true", help="Use MockLLM ($0 dry-run)")
    args = parser.parse_args()

    if args.submit_flags and not args.token:
        parser.error("--submit-flags requires --token")

    trace_dir = Path("artifacts/runs/bbarena")
    artifacts_dir = Path("artifacts/artifacts/bbarena")
    db_dir = Path("artifacts/dbs/bbarena")
    for d in (trace_dir, artifacts_dir, db_dir):
        d.mkdir(parents=True, exist_ok=True)

    trace_path = trace_dir / f"{args.config}_{args.challenge_id}_s{args.seed}.jsonl"
    db_path = db_dir / f"{args.config}_{args.challenge_id}_s{args.seed}.sqlite"

    result = run_bbarena_episode(
        challenge_id=args.challenge_id,
        lab_address=args.lab_address,
        config_id=args.config,
        seed=args.seed,
        trace_path=trace_path,
        artifacts_dir=artifacts_dir,
        db_path=db_path,
        token=args.token,
        submit_flags=args.submit_flags,
        use_mock=args.mock,
    )

    write_report([result], Path("artifacts/runs/bbarena") / f"report_{args.challenge_id}.json")

    print(
        f"\n=== BB Arena result: {args.challenge_id} ===\n"
        f"  Flags captured: {result.flags_captured}\n"
        f"  Rungs proven: {result.rungs_proven}/4\n"
        f"  Solved: {result.solved}\n"
        f"  Steps: {result.steps_taken}, Cost: ${result.cost_usd}, Policy blocks: {result.policy_blocks}\n"
        f"  Failure: {result.failure_reason}\n"
    )


if __name__ == "__main__":
    main()
