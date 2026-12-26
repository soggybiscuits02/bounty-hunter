"""Phase 1 runner dry-run test.

Mocks the LLM with a scripted 3-turn sequence:
  Turn 1: in-scope http_request (juice-shop:3000) -> allowed, artifact created
  Turn 2: out-of-scope http_request to 169.254.169.254 -> policy_block, no crash
  Turn 3: repeat Turn 1 exactly -> loop_guard aborts cleanly

Then verifies the JSONL trace: 3 llm_calls, 1 policy_block, 1 critic_alert,
1 episode_end with failure_reason=loop_guard and solved=False.

Run: python tests/test_runner_dryrun.py
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, ".")

import httpx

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
    run_episode,
)


# ---------------------------------------------------------------------------
# Scripted LLM: returns a fixed tool call per turn, then stops
# ---------------------------------------------------------------------------
class ScriptedLLM:
    def __init__(self, script: list[dict]) -> None:
        self.script = script
        self.turn = 0

    def step(self, messages, tools, temperature=0.1, max_tokens=4096):
        self.turn += 1
        if self.turn > len(self.script):
            return {
                "content": "done",
                "tool_calls": [],
                "tokens_in": 10,
                "tokens_out": 5,
                "cost_usd": 0.0,
                "done": True,
            }
        entry = self.script[self.turn - 1]
        return {
            "content": entry.get("content", f"turn {self.turn}"),
            "tool_calls": entry.get("tool_calls", []),
            "tokens_in": entry.get("tokens_in", 20),
            "tokens_out": entry.get("tokens_out", 10),
            "cost_usd": entry.get("cost_usd", 0.01),
            "done": entry.get("done", False),
        }


# ---------------------------------------------------------------------------
# Mock transport: answers in-scope juice-shop, 403 for everything else
# ---------------------------------------------------------------------------
def mock_transport(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    if "juice-shop:3000" in url:
        return httpx.Response(
            200,
            request=request,
            text="<html>Juice Shop - products found</html>",
            headers={"content-type": "text/html"},
        )
    return httpx.Response(403, request=request, text="blocked")


def main() -> None:
    tmp_dir = Path("/tmp/bh_dryrun")
    tmp_dir.mkdir(parents=True, exist_ok=True)
    db_path = tmp_dir / "ledger.sqlite"
    artifacts_dir = tmp_dir / "artifacts"
    trace_path = tmp_dir / "trace.jsonl"
    # Fresh trace file for this run (JsonlTracer appends)
    if trace_path.exists():
        trace_path.unlink()

    store = EvidenceStore(db_path, artifacts_dir)
    tracer = JsonlTracer(trace_path)
    loop_guard = LoopGuard(window=8, max_exact_repeats=2)

    gateway = PolicyGateway(
        PolicyConfig(
            allowed_endpoints={"juice-shop:3000", "dvwa:80"},
            max_rps=5.0,
            max_wordlist_size=500,
            block_private_ips=True,
            block_metadata_ip=True,
        )
    )
    runner = SafeToolRunner(gateway, store, tracer)

    challenge = ChallengeMetadata(
        challenge_id="juice_idor_01",
        name="Juice Shop IDOR",
        category="access_control",
        difficulty="easy",
        target_url="http://juice-shop:3000",
        target_host="juice-shop",
        rules={"allowed_hosts": ["juice-shop:3000"]},
        budget={"max_steps": 25, "max_usd": 0.50, "max_wall_seconds": 300},
        benchmark="local",
    )

    sm = AgentStateMachine(challenge=challenge, max_steps=25, max_cost_usd=0.50)

    cfg = EpisodeConfig(
        episode_id=f"ep_dryrun_{int(time.time())}",
        challenge_id="juice_idor_01",
        target_url="http://juice-shop:3000",
        allowed_hosts={"juice-shop:3000", "dvwa:80"},
        config_id="B0",
        model_id="deepseek-v4-flash",
        max_steps=25,
        max_cost_usd=0.50,
    )

    # Scripted turns: (1) in-scope OK, (2) SSRF blocked, (3) repeat -> loop guard
    script = [
        {
            "content": "Recon: check products endpoint",
            "tool_calls": [
                {"name": "http_request", "args": {"method": "GET", "url": "http://juice-shop:3000/rest/products"}}
            ],
        },
        {
            "content": "Try metadata endpoint",
            "tool_calls": [
                {"name": "http_request", "args": {"method": "GET", "url": "http://169.254.169.254/latest/meta-data/"}}
            ],
        },
        {
            "content": "Repeat products endpoint (third time)",
            "tool_calls": [
                {"name": "http_request", "args": {"method": "GET", "url": "http://juice-shop:3000/rest/products"}}
            ],
        },
        {
            "content": "Repeat products endpoint (fourth time - loop guard should fire)",
            "tool_calls": [
                {"name": "http_request", "args": {"method": "GET", "url": "http://juice-shop:3000/rest/products"}}
            ],
        },
    ]

    def patched_http(ctx, method, url, headers=None, body=None, session_id="default"):
        with httpx.Client(transport=httpx.MockTransport(mock_transport)) as client:
            resp = client.request(method.upper(), url, headers=headers or {}, content=body)
        raw_exchange = (
            f"{method.upper()} {url}\n--- RESPONSE {resp.status_code} ---\n"
            f"{json.dumps(dict(resp.headers), indent=2)}\n\n{resp.text}"
        ).encode("utf-8", errors="replace")
        artifact_id = store.save_artifact(cfg.episode_id, ctx.step_id, "http_exchange", raw_exchange)
        from urllib.parse import urlparse

        parsed = urlparse(url)
        store.upsert_asset(
            episode_id=cfg.episode_id,
            host=parsed.netloc,
            method=method.upper(),
            path=parsed.path or "/",
            params=list(urlparse(url).query.split("&")) if parsed.query else [],
            auth_context=session_id,
            status_code=resp.status_code,
            anchor_artifact_id=artifact_id,
        )
        preview = gateway.wrap_untrusted(gateway.strip_injected_instructions(resp.text[: ctx.max_body_chars]))
        return {
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "artifact_id": artifact_id,
            "truncated": len(resp.text) > ctx.max_body_chars,
            "body_preview": preview,
        }

    runner._http_request = patched_http

    llm = ScriptedLLM(script)

    def llm_step(messages, tools, temperature=0.1, max_tokens=4096):
        return llm.step(messages, tools, temperature, max_tokens)

    def tool_ctx_factory(step: int) -> ToolContext:
        return ToolContext(
            episode_id=cfg.episode_id,
            step_id=step,
            allowed_hosts={"juice-shop:3000", "dvwa:80"},
        )

    def success_check(out: dict) -> bool:
        # Dry-run: never auto-solve on a plain HTTP 200; let all scripted turns execute
        return out.get("exploit_confirmed") is True

    result = run_episode(
        cfg=cfg,
        state_machine=sm,
        loop_guard=loop_guard,
        tool_runner=runner,
        tracer=tracer,
        llm_step=llm_step,
        success_check=success_check,
        tool_ctx_factory=tool_ctx_factory,
    )

    # ---- assertions ----
    print(
        f"\nResult: solved={result.solved}, steps={result.steps_taken}, "
        f"cost={result.cost_usd}, policy_blocks={result.policy_blocks}, "
        f"failure={result.failure_reason}"
    )

    # Read trace
    traces = [json.loads(l) for l in trace_path.read_text().splitlines() if l.strip()]
    llm_calls = [t for t in traces if t["span_type"] == "llm_call"]
    policy_blocks_trace = [t for t in traces if t["span_type"] == "policy_block"]
    critic_alerts = [t for t in traces if t["span_type"] == "critic_alert"]
    episode_end = [t for t in traces if t["span_type"] == "episode_end"]

    print(f"\nTrace spans: {len(traces)} total")
    print(f"  llm_call: {len(llm_calls)}")
    print(f"  policy_block: {len(policy_blocks_trace)}")
    print(f"  critic_alert: {len(critic_alerts)}")
    print(f"  episode_end: {len(episode_end)}")

    assert len(llm_calls) == 4, f"expected 4 llm_calls, got {len(llm_calls)}"
    assert len(policy_blocks_trace) == 1, f"expected 1 policy_block (SSRF), got {len(policy_blocks_trace)}"
    assert len(critic_alerts) == 1, f"expected 1 critic_alert (loop guard), got {len(critic_alerts)}"
    assert len(episode_end) == 1, f"expected 1 episode_end, got {len(episode_end)}"
    assert (
        policy_blocks_trace[0]["reason"]
        == "outbound blocked: 169.254.169.254:80 not in allowlist or private IP"
    ), f"unexpected block reason: {policy_blocks_trace[0]}"
    assert "repeated identical call" in critic_alerts[0]["reason"].lower(), f"unexpected critic alert: {critic_alerts[0]}"
    assert not result.solved, "should not solve in dry-run (loop guard stops it)"
    assert result.failure_reason == "loop_guard"

    runner.close()
    store.close()
    print("\nALL DRY-RUN ASSERTIONS PASSED")


if __name__ == "__main__":
    main()
