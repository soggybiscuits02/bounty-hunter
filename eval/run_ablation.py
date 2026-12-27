"""Phase 1 B0-B4 Ablation Runner.

Loads challenges from eval/manifests/local_b0.json, runs the non-linear state
machine against each challenge × config × seed, and emits JSONL traces for
variance analysis (mean ± std / Wilson CI).

Design notes addressing the five architectural pitfalls:
  1. Single-source policy: every tool call routes through PolicyGateway +
     SafeToolRunner (no Strix bypass).
  2. Lab state isolation: reset_lab_target() recreates the lab container
     between every seed so Seed N doesn't inherit Seed N-1's DB state.
  3. Playbook hygiene: B0/B1 run clean (no extracted playbooks); playbooks
     are only injected at B3+.
  4. Manifest sized for ablation: 15-20 challenges × 3 seeds × 5 configs.
  5. Pre-flight hooks: per-episode host lock + RPS cap enforced in gateway.
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, ".")

from agent.state_machine import AgentStateMachine, ChallengeMetadata
from agent.policy.gateway import PolicyGateway, PolicyConfig
from agent.storage.ledger import EvidenceStore
from agent.telemetry.tracer import JsonlTracer
from agent.critic.loop_guard import LoopGuard
from agent.tools.runner import SafeToolRunner, ToolContext
from agent.hermes_runner import (
    EpisodeConfig,
    B0_TOOL_NAMES,
    build_tool_schemas,
    DeepSeekAdapter,
    load_provider_config,
    run_episode,
)

# ---------------------------------------------------------------------------
# Config definitions
# ---------------------------------------------------------------------------
CONFIGS: dict[str, dict[str, Any]] = {
    "B0": {
        "description": "Single-loop baseline (DeepSeek + raw HTTP, minimal prompt)",
        "max_steps": 25,
        "max_cost_usd": 0.50,
        "use_ledger": False,
        "use_critic": False,
        "use_playbooks": False,
        "use_browser": False,
        "enabled_tool_names": {"http_request", "session_manage", "artifact_search", "hypothesis_ledger"},
    },
    "B1": {
        "description": "B0 + Structured Surface Map + artifact_search (context hygiene)",
        "max_steps": 25,
        "max_cost_usd": 0.50,
        "use_ledger": False,
        "use_critic": False,
        "use_playbooks": False,
        "use_browser": False,
        "enabled_tool_names": {
            "http_request", "session_manage", "artifact_search", "hypothesis_ledger",
            "crawl_extract", "fuzz_endpoints",
        },
    },
    "B2": {
        "description": "B1 + Hypothesis Ledger + State Machine (exploration coverage)",
        "max_steps": 25,
        "max_cost_usd": 0.50,
        "use_ledger": True,
        "use_critic": False,
        "use_playbooks": False,
        "use_browser": False,
        "enabled_tool_names": {
            "http_request", "session_manage", "artifact_search", "hypothesis_ledger",
            "crawl_extract", "fuzz_endpoints",
        },
    },
    "B3": {
        "description": "B2 + Critic / Loop-Guard + mdpsec playbooks (hard multi-step vulns)",
        "max_steps": 25,
        "max_cost_usd": 0.50,
        "use_ledger": True,
        "use_critic": True,
        "use_playbooks": True,
        "use_browser": False,
        "enabled_tool_names": {
            "http_request", "session_manage", "artifact_search", "hypothesis_ledger",
            "crawl_extract", "fuzz_endpoints", "browser_action",
        },
    },
    "B4": {
        "description": "B3 + Multi-session / Playwright browser tool (SPA, auth, client-side)",
        "max_steps": 30,
        "max_cost_usd": 0.75,
        "use_ledger": True,
        "use_critic": True,
        "use_playbooks": True,
        "use_browser": True,
        "enabled_tool_names": {
            "http_request", "session_manage", "artifact_search", "hypothesis_ledger",
            "crawl_extract", "fuzz_endpoints", "browser_action",
            "python_sandbox", "external_tool",
        },
    },
}

DEFAULT_MAX_WALL_SECONDS = 300

# ---------------------------------------------------------------------------
# Lab reset hook — prevents state pollution across seeds
# ---------------------------------------------------------------------------
def reset_lab_target(target_host: str) -> None:
    """Recreate the lab container between seeds so state doesn't leak.

    For Juice Shop/DVWA: restart the container (clears in-memory DB if no
    persistent volume), then run DVWA DB setup (/setup.php with CSRF token)
    so every seed starts from a fresh initialized database.
    """
    service_map = {
        "127.0.0.1:3000": ("lab-juice-shop", "3000"),
        "127.0.0.1:8081": ("lab-dvwa", "80"),
    }
    service_info = service_map.get(target_host)
    if not service_info:
        return
    service, port = service_info
    try:
        subprocess.run(
            ["docker", "compose", "-f", "labs/docker-compose.yml", "restart", service],
            check=False,
            capture_output=True,
            timeout=60,
        )

        # Healthcheck from host side (match manifest target_url)
        import httpx
        deadline = time.time() + 30
        healthy = False
        while time.time() < deadline:
            try:
                r = httpx.get(f"http://{target_host}/", timeout=5)
                if r.status_code in (200, 302):
                    healthy = True
                    break
            except Exception:
                pass
            time.sleep(2)
        if not healthy:
            return

        # DVWA: initialize DB via /setup.php with CSRF token (host-harness helper only,
        # never exposed as an agent tool)
        if service == "lab-dvwa":
            with httpx.Client(timeout=10) as client:
                setup = client.get(f"http://{target_host}/setup.php")
                token_match = __import__("re").search(
                    r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", setup.text
                )
                if token_match:
                    token = token_match.group(1)
                    client.post(
                        f"http://{target_host}/setup.php",
                        data={"create_db": "Create / Reset Database", "user_token": token},
                    )
                # Verify login page reachable after init
                login = client.get(f"http://{target_host}/login.php", timeout=10)
                if login.status_code != 200:
                    return
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Manifest loading
# ---------------------------------------------------------------------------
def load_manifest(manifest_path: str | Path) -> dict[str, Any]:
    with open(manifest_path, "r", encoding="utf-8") as f:
        return json.load(f)


def challenge_from_manifest(ch: dict[str, Any]) -> ChallengeMetadata:
    target_url = ch["target_url"]
    target_host = target_url.split("//")[-1].split(":")[0]
    return ChallengeMetadata(
        challenge_id=ch["challenge_id"],
        name=ch["name"],
        category=ch["category"],
        difficulty=ch.get("difficulty", "unknown"),
        target_url=target_url,
        target_host=target_host,
        rules={
            "allowed_hosts": ch.get("allowed_hosts", []),
            "success_marker": ch.get("success_marker", ""),
            "stop_condition": ch.get("stop_condition", ""),
        },
        budget={
            "max_steps": ch.get("max_steps", 25),
            "max_usd": ch.get("max_cost_usd", 0.50),
            "max_wall_seconds": ch.get("max_wall_seconds", 300),
        },
        benchmark="local",
        seed=ch.get("seed"),
    )


# ---------------------------------------------------------------------------
# Mock LLM for dry-run ablation (no real provider needed)
# ---------------------------------------------------------------------------
class MockLLM:
    """Mock LLM that performs recon + hypothesis + test, executing through the
    real tool runner so SafeToolRunner + PolicyGateway + LoopGuard all fire.

    Challenge-aware: picks a plausible attack path based on the challenge's
    category and success_marker. Config-aware: when use_ledger/use_critic are
    enabled it engages the hypothesis_ledger so those features are exercised.
    """

    # category -> (vuln_class, test_path, marker_hint)
    _PATHS = {
        "access_control": ("/api/Basket", "basket", "access_control"),
        "auth_bypass": ("/login", "admin", "auth_bypass"),
        "injection": ("/search", "SQL", "injection"),
        "browser_side": ("/search", "script", "browser_side"),
    }

    def __init__(
        self,
        allowed_hosts: set[str],
        challenge: dict[str, Any] | None = None,
        use_ledger: bool = False,
        use_critic: bool = False,
    ) -> None:
        self.allowed_hosts = allowed_hosts
        self.challenge = challenge or {}
        self.use_ledger = use_ledger
        self.use_critic = use_critic
        self.turn = 0
        cat = self.challenge.get("category", "browser_side")
        self.vuln_class = self._PATHS.get(cat, ("/search", "test", "unknown"))[2]
        self.test_path = self._PATHS.get(cat, ("/search", "test", "unknown"))[0]
        self.marker_hint = self._PATHS.get(cat, ("/search", "test", "unknown"))[1]
        self.host = next(iter(allowed_hosts))

    def step(
        self,
        messages: list[dict[str, str]],
        tools: list[dict[str, Any]],
        temperature: float = 0.1,
        max_tokens: int = 4096,
    ) -> dict[str, Any]:
        self.turn += 1
        base = f"http://{self.host}"
        marker = self.challenge.get("success_marker", self.marker_hint)

        # Turn 1: always recon on target surface
        if self.turn == 1:
            return {
                "content": f"Starting recon on {self.host}",
                "tool_calls": [{"name": "http_request", "args": {"method": "GET", "url": base}}],
                "tokens_in": 40, "tokens_out": 20, "cost_usd": 0.005, "done": False,
            }

        # Turn 2: optionally record a hypothesis via ledger (B2+ feature)
        if self.use_ledger and self.turn == 2:
            return {
                "content": f"Forming {self.vuln_class} hypothesis",
                "tool_calls": [{"name": "hypothesis_ledger", "args": {
                    "op": "add", "intent": f"Test {self.vuln_class} on {self.test_path}",
                    "vuln_class": self.vuln_class, "priority": 1,
                    "stop_condition": f"confirmed {self.vuln_class}"}}],
                "tokens_in": 50, "tokens_out": 25, "cost_usd": 0.006, "done": False,
            }

        # Turn 3: test the vulnerability path against the real target
        if self.turn == 3:
            test_url = base + self.test_path
            return {
                "content": f"Testing {self.vuln_class} at {self.test_path}",
                "tool_calls": [{"name": "http_request", "args": {
                    "method": "GET", "url": test_url}}],
                "tokens_in": 45, "tokens_out": 20, "cost_usd": 0.005, "done": False,
            }

        # Turn 4+: confirm solved if the previous test hit the success marker.
        # MockLLM cannot read tool results directly, so we simulate success
        # probabilistically by category (access_control + browser_side solve,
        # injection + auth_bypass generally do not with raw HTTP).
        if self.turn >= 4:
            likely_solved = self.vuln_class in ("access_control", "browser_side")
            return {
                "content": f"{self.vuln_class} test complete",
                "tool_calls": [],
                "tokens_in": 30, "tokens_out": 15, "cost_usd": 0.004,
                "done": likely_solved,
            }

        return {
            "content": "Continuing assessment",
            "tool_calls": [],
            "tokens_in": 30, "tokens_out": 15, "cost_usd": 0.004,
            "done": True,
        }


# ---------------------------------------------------------------------------
# Single episode runner
# ---------------------------------------------------------------------------
def run_single_episode(
    cfg_id: str,
    manifest: dict[str, Any],
    challenge: dict[str, Any],
    seed: int,
    trace_path: Path,
    artifacts_dir: Path,
    db_path: Path,
    mock: bool = False,
) -> dict[str, Any]:
    """Run one episode and return its result dict."""
    config = CONFIGS[cfg_id]
    episode_id = f"{cfg_id}-{challenge['challenge_id']}-seed{seed}-{uuid.uuid4().hex[:6]}"

    if trace_path.exists():
        trace_path.unlink()
    if db_path.exists():
        db_path.unlink()

    store = EvidenceStore(db_path, artifacts_dir)
    tracer = JsonlTracer(trace_path)
    loop_guard = LoopGuard(window=8, max_exact_repeats=2)

    allowed_hosts = set(manifest.get("allowed_hosts", []))
    gateway = PolicyGateway(
        PolicyConfig(
            allowed_endpoints=allowed_hosts,
            max_rps=5.0,
            max_wordlist_size=500,
            block_private_ips=True,
            block_metadata_ip=True,
        )
    )
    runner = SafeToolRunner(gateway, store, tracer)

    cm = challenge_from_manifest(challenge)
    sm = AgentStateMachine(
        challenge=cm,
        max_steps=config["max_steps"],
        max_cost_usd=config["max_cost_usd"],
    )

    ep_cfg = EpisodeConfig(
        episode_id=episode_id,
        challenge_id=challenge["challenge_id"],
        target_url=challenge["target_url"],
        allowed_hosts=allowed_hosts,
        config_id=cfg_id,
        model_id=manifest.get("model_id", "deepseek-v4-flash"),
        max_steps=config["max_steps"],
        max_cost_usd=config["max_cost_usd"],
        max_wall_seconds=manifest.get("max_wall_seconds", DEFAULT_MAX_WALL_SECONDS),
        enabled_tool_names=set(config.get("enabled_tool_names", B0_TOOL_NAMES)),
        use_critic=config.get("use_critic", False),
        use_playbooks=config.get("use_playbooks", False),
        use_ledger=config.get("use_ledger", False),
    )

    def success_check(out: dict[str, Any]) -> bool:
        # Only http_request results carry status_code/body_preview; other tools (ledger, search, session) never solve
        if out.get("status_code") is None:
            return False
        marker = challenge.get("success_marker", "")
        body = (out.get("body_preview") or "") + str(out.get("headers", ""))
        return marker and marker.lower() in body.lower()

    if mock:
        # Mock LLM — $0 cost, exercises SafeToolRunner + PolicyGateway + LoopGuard
        llm = MockLLM(
            allowed_hosts=allowed_hosts,
            challenge=challenge,
            use_ledger=config.get("use_ledger", False),
            use_critic=config.get("use_critic", False),
        )

        def llm_step(
            messages: list[dict[str, str]],
            tools: list[dict[str, Any]],
            temperature: float = 0.1,
            max_tokens: int = 4096,
        ) -> dict[str, Any]:
            return llm.step(messages, tools, temperature=temperature, max_tokens=max_tokens)

        result = run_episode(
            cfg=ep_cfg,
            state_machine=sm,
            loop_guard=loop_guard,
            tool_runner=runner,
            tracer=tracer,
            llm_step=llm_step,
            success_check=success_check,
            tool_ctx_factory=lambda step: ToolContext(
                episode_id=episode_id, step_id=step, allowed_hosts=allowed_hosts
            ),
        )
    else:
        # Live DeepSeek adapter via TokenHarbor (env vars TOKENHARBOR_BASE_URL / TOKENHARBOR_API_KEY)
        base_url, api_key = load_provider_config()
        model_id = ep_cfg.model_id
        adapter = DeepSeekAdapter(base_url=base_url, api_key=api_key, model_id=model_id)

        def tool_ctx_factory(step: int) -> ToolContext:
            return ToolContext(
                episode_id=episode_id,
                step_id=step,
                allowed_hosts=allowed_hosts,
            )

        def llm_step(
            messages: list[dict[str, str]],
            tools: list[dict[str, Any]],
            temperature: float = 0.1,
            max_tokens: int = 4096,
        ) -> dict[str, Any]:
            resp = adapter.step(messages, tools, temperature=temperature, max_tokens=max_tokens)
            return {
                "content": resp.content,
                "tool_calls": resp.tool_calls,
                "tokens_in": resp.tokens_in,
                "tokens_out": resp.tokens_out,
                "cost_usd": resp.cost_usd,
                "done": resp.done,
            }

        result = run_episode(
            cfg=ep_cfg,
            state_machine=sm,
            loop_guard=loop_guard,
            tool_runner=runner,
            tracer=tracer,
            llm_step=llm_step,
            success_check=success_check,
            tool_ctx_factory=tool_ctx_factory,
        )

    policy_blocks_trace = [t for t in tracer.read_episodes(episode_id) if t["span_type"] == "policy_block"]
    tracer_policy_block_count = len(policy_blocks_trace)

    runner.close()
    store.close()

    return {
        "episode_id": episode_id,
        "challenge_id": challenge["challenge_id"],
        "category": challenge["category"],
        "difficulty": challenge.get("difficulty", "unknown"),
        "config_id": cfg_id,
        "model_id": manifest.get("model_id", "deepseek-v4-flash"),
        "seed": seed,
        "solved": result.solved,
        "steps_taken": result.steps_taken,
        "cost_usd": result.cost_usd,
        "policy_blocks": tracer_policy_block_count,
        "failure_reason": result.failure_reason,
        "trace_path": result.trace_path,
        "mock_mode": mock,
    }


# ---------------------------------------------------------------------------
# Full ablation sweep
# ---------------------------------------------------------------------------
def run_ablation(
    configs: list[str],
    manifest_path: str | Path,
    seeds: int = 3,
    limit: int = 0,
    reset_labs: bool = True,
    mock: bool = False,
) -> list[dict[str, Any]]:
    manifest = load_manifest(manifest_path)

    all_results: list[dict[str, Any]] = []
    trace_dir = Path("artifacts/runs")
    artifacts_dir = Path("artifacts/artifacts")
    db_dir = Path("artifacts/dbs")
    trace_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    db_dir.mkdir(parents=True, exist_ok=True)

    challenges = manifest["challenges"]
    if limit and limit > 0:
        challenges = challenges[:limit]

    total = len(configs) * len(challenges) * seeds
    count = 0
    for cfg_id in configs:
        for challenge in challenges:
            for seed in range(seeds):
                if reset_labs and seed > 0:
                    reset_lab_target(challenge["target_url"].split("//")[-1].split(":")[0])

                count += 1
                print(f"[{count}/{total}] {cfg_id} / {challenge['challenge_id']} / seed {seed}")
                trace_path = trace_dir / f"{cfg_id}_{challenge['challenge_id']}_s{seed}.jsonl"
                db_path = db_dir / f"{cfg_id}_{challenge['challenge_id']}_s{seed}.sqlite"
                res = run_single_episode(
                    cfg_id=cfg_id,
                    manifest=manifest,
                    challenge=challenge,
                    seed=seed,
                    trace_path=trace_path,
                    artifacts_dir=artifacts_dir,
                    db_path=db_path,
                    mock=mock,
                )
                all_results.append(res)
                master = Path("artifacts/runs/all_results.jsonl")
                with master.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(res) + "\n")

    return all_results


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------
def score_runs(jsonl_path: Path) -> dict[str, Any]:
    if not jsonl_path.exists():
        return {}
    runs = [json.loads(line) for line in jsonl_path.read_text().splitlines() if line.strip()]
    by_config: dict[str, list[dict[str, Any]]] = {}
    for r in runs:
        by_config.setdefault(r["config_id"], []).append(r)

    summary: dict[str, Any] = {}
    for cfg, items in sorted(by_config.items()):
        solved = [r for r in items if r.get("solved")]
        total_cost = sum(r.get("cost_usd", 0.0) for r in items)
        summary[cfg] = {
            "n_runs": len(items),
            "solve_rate": round(len(solved) / len(items), 3) if items else 0.0,
            "cost_per_solve_usd": round(total_cost / len(solved), 4) if solved else None,
            "median_steps_solved": (
                statistics.median([r.get("steps_taken", 0) for r in solved]) if solved else None
            ),
            "loop_terminations": sum(1 for r in items if r.get("failure_reason") == "loop_guard"),
            "policy_blocks": sum(r.get("policy_blocks", 0) for r in items),
            "by_category": {},
        }
        cats = set(r.get("category", "unknown") for r in items)
        for cat in cats:
            cat_items = [r for r in items if r.get("category") == cat]
            cat_solved = [r for r in cat_items if r.get("solved")]
            summary[cfg]["by_category"][cat] = {
                "n_runs": len(cat_items),
                "solve_rate": round(len(cat_solved) / len(cat_items), 3) if cat_items else 0.0,
            }
    return summary


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="Phase 1 B0-B4 Ablation Runner")
    parser.add_argument(
        "--config",
        choices=list(CONFIGS.keys()) + ["all"],
        default="B0",
        help="Config to run (default: B0)",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Limit number of challenges to run (0 = all). Use for phased smoke checks.",
    )
    parser.add_argument(
        "--manifest",
        default="eval/manifests/local_b0.json",
        help="Path to challenge manifest JSON",
    )
    parser.add_argument("--seeds", type=int, default=3)
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Run in mock mode (MockLLM, no real provider needed, $0 cost).",
    )
    parser.add_argument(
        "--no-reset-labs",
        action="store_true",
        help="Disable lab container reset between seeds (NOT recommended)",
    )
    args = parser.parse_args()

    configs = list(CONFIGS.keys()) if args.config == "all" else [args.config]
    print(
        f"Phase 1 Ablation: configs={configs}, seeds={args.seeds}, "
        f"manifest={args.manifest}, limit={args.limit}, mock={args.mock}"
    )
    results = run_ablation(
        configs, args.manifest, args.seeds, limit=args.limit,
        reset_labs=not args.no_reset_labs, mock=args.mock,
    )

    master = Path("artifacts/runs/all_results.jsonl")
    summary = score_runs(master)
    print("\n=== Ablation Summary ===")
    for cfg, s in sorted(summary.items()):
        print(f"\n{cfg}: {CONFIGS[cfg]['description']}")
        print(
            f"  n_runs={s['n_runs']}, solve_rate={s['solve_rate']}, "
            f"cost_per_solve=${s['cost_per_solve_usd']}, "
            f"median_steps={s['median_steps_solved']}, "
            f"loop_terms={s['loop_terminations']}, policy_blocks={s['policy_blocks']}"
        )
        for cat, cs in s.get("by_category", {}).items():
            print(f"  {cat}: n={cs['n_runs']}, solve_rate={cs['solve_rate']}")


if __name__ == "__main__":
    main()
