"""Phase 1 Tool Dispatcher — policy-enforced narrow tool execution.

Wraps agent/policy/gateway.py (PolicyGateway) as hard middleware around every
tool execution. The LLM never self-polices: the gateway decides allow/deny.
Minimal B0 set: http_request, session_manage, artifact_search, hypothesis_ledger.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from agent.policy.gateway import PolicyGateway, GatewayVerdict
from agent.storage.ledger import EvidenceStore
from agent.telemetry.tracer import JsonlTracer


@dataclass
class ToolContext:
    episode_id: str
    step_id: int
    allowed_hosts: set[str]
    max_body_chars: int = 4000
    policy_blocks: int = 0


class PolicyBlockedError(Exception):
    pass


class _Decision:
    __slots__ = ("allowed", "reason")

    def __init__(self, allowed: bool, reason: str) -> None:
        self.allowed = allowed
        self.reason = reason


class SafeToolRunner:
    def __init__(self, gateway: PolicyGateway, store: EvidenceStore, tracer: JsonlTracer) -> None:
        self.gateway = gateway
        self.store = store
        self.tracer = tracer
        self.sessions: dict[str, httpx.Client] = {}
        self.rps_tracker: list[float] = []  # last-request timestamps for rate check

    def _get_client(self, session_id: str) -> httpx.Client:
        if session_id not in self.sessions:
            self.sessions[session_id] = httpx.Client(timeout=15.0, follow_redirects=False)
        return self.sessions[session_id]

    def _rate_ok(self) -> bool:
        now = time.time()
        self.rps_tracker = [t for t in self.rps_tracker if now - t < 1.0]
        if len(self.rps_tracker) >= self.gateway.config.max_rps:
            return False
        self.rps_tracker.append(now)
        return True

    def _host_port_of(self, url: str) -> tuple[str, int]:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return host, port

    def dispatch(self, ctx: ToolContext, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        # 1. Pre-execution deterministic gate
        decision = self._gate_tool_call(tool_name, args, ctx.allowed_hosts)
        if not decision.allowed:
            self.tracer.emit(ctx.episode_id, "policy_block", ctx.step_id, {"tool": tool_name, "reason": decision.reason})
            ctx.policy_blocks += 1
            raise PolicyBlockedError(decision.reason)

        # 2. Rate check
        if not self._rate_ok():
            self.tracer.emit(ctx.episode_id, "policy_block", ctx.step_id, {"tool": tool_name, "reason": "rate_limit_exceeded"})
            raise PolicyBlockedError("rate_limit_exceeded")

        # 3. Execute
        start = time.time()
        try:
            if tool_name == "http_request":
                result = self._http_request(ctx, **args)
            elif tool_name == "artifact_search":
                result = self._artifact_search(**args)
            elif tool_name == "hypothesis_ledger":
                result = self._hypothesis_ledger(ctx, **args)
            elif tool_name == "session_manage":
                result = self._session_manage(**args)
            else:
                raise ValueError(f"Unsupported tool in B0: {tool_name}")
        finally:
            elapsed_ms = (time.time() - start) * 1000

        self.tracer.emit(
            ctx.episode_id,
            "tool_call",
            ctx.step_id,
            {"tool": tool_name, "ok": True, "elapsed_ms": round(elapsed_ms, 1)},
        )
        return result

    # -- gate ------------------------------------------------------------
    def _gate_tool_call(self, tool_name: str, args: dict[str, Any], allowed_hosts: set[str]) -> _Decision:
        # Build a transient gateway config scoped to this call's host
        host = args.get("url", "")
        port = 443
        try:
            parsed = urlparse(host)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except Exception:
            pass

        from agent.policy.gateway import PolicyConfig

        cfg = PolicyConfig(
            allowed_endpoints=set(allowed_hosts),
            max_rps=self.gateway.config.max_rps,
            max_wordlist_size=self.gateway.config.max_wordlist_size,
            block_private_ips=self.gateway.config.block_private_ips,
            block_metadata_ip=self.gateway.config.block_metadata_ip,
        )
        gw = PolicyGateway(cfg)

        if tool_name == "http_request":
            verdict = gw.check_outbound(host, port)
            if not verdict.allowed:
                return _Decision(False, f"outbound blocked: {host}:{port} not in allowlist or private IP")
            cmd = f"{args.get('method','GET')} {host}"
            verdict = gw.check_command(cmd)
            if not verdict.allowed:
                return _Decision(False, f"destructive command blocked: {cmd}")
            body = args.get("body") or ""
            verdict, _ = gw.check_context_size(body)
            if not verdict.allowed:
                return _Decision(False, "request body exceeds context limit")
        elif tool_name == "fuzz_endpoints":
            size = int(args.get("max_requests", 0))
            verdict = gw.check_wordlist_size(size)
            if verdict != GatewayVerdict.ALLOW:
                return _Decision(False, f"wordlist size {size} exceeds cap {self.gateway.config.max_wordlist_size}")
        return _Decision(True, "allowed")

    # -- tools -----------------------------------------------------------
    def _http_request(
        self,
        ctx: ToolContext,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: str | None = None,
        session_id: str = "default",
    ) -> dict[str, Any]:
        client = self._get_client(session_id)
        resp = client.request(method.upper(), url, headers=headers or {}, content=body)

        raw_exchange = (
            f"{method.upper()} {url}\n"
            f"--- RESPONSE {resp.status_code} ---\n"
            f"{json.dumps(dict(resp.headers), indent=2)}\n\n"
            f"{resp.text}"
        ).encode("utf-8", errors="replace")

        artifact_id = self.store.save_artifact(ctx.episode_id, ctx.step_id, "http_exchange", raw_exchange)
        parsed = urlparse(url)
        self.store.upsert_asset(
            episode_id=ctx.episode_id,
            host=parsed.netloc,
            method=method.upper(),
            path=parsed.path or "/",
            params=list(urlparse(url).query.split("&")) if parsed.query else [],
            auth_context=session_id,
            status_code=resp.status_code,
            anchor_artifact_id=artifact_id,
        )

        preview = self.gateway.wrap_untrusted(self.gateway.strip_injected_instructions(resp.text[: ctx.max_body_chars]))
        return {
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "artifact_id": artifact_id,
            "truncated": len(resp.text) > ctx.max_body_chars,
            "body_preview": preview,
        }

    def _artifact_search(self, artifact_id: str, pattern: str, max_matches: int = 20) -> dict[str, Any]:
        row = self.store.conn.execute("SELECT file_path FROM artifacts WHERE artifact_id=?", (artifact_id,)).fetchone()
        if not row:
            return {"error": f"Unknown artifact_id: {artifact_id}"}
        lines = open(row["file_path"], "r", encoding="utf-8", errors="replace").read().splitlines()
        regex = re.compile(pattern, re.IGNORECASE)
        matches = [{"line": idx + 1, "text": line[:300]} for idx, line in enumerate(lines) if regex.search(line)]
        return {"artifact_id": artifact_id, "matches": matches[:max_matches], "total_matches": len(matches)}

    def _hypothesis_ledger(self, ctx: ToolContext, op: str, **kwargs: Any) -> dict[str, Any]:
        if op == "add":
            item_id = self.store.add_frontier_item(
                episode_id=ctx.episode_id,
                intent=kwargs["intent"],
                vuln_class=kwargs["vuln_class"],
                priority=float(kwargs.get("priority", 0.5)),
                stop_condition=kwargs["stop_condition"],
                asset_id=kwargs.get("asset_id"),
            )
            return {"item_id": item_id}
        if op == "update":
            self.store.update_frontier(kwargs["item_id"], kwargs["status"], kwargs.get("evidence_artifact_id"))
            return {"updated": kwargs["item_id"]}
        if op == "list":
            rows = self.store.list_frontier(ctx.episode_id)
            return {"items": rows}
        raise ValueError(f"Unknown ledger op: {op}")

    def _session_manage(self, op: str, session_id: str) -> dict[str, Any]:
        if op == "reset" and session_id in self.sessions:
            self.sessions.pop(session_id).close()
        elif op == "create":
            self._get_client(session_id)
        return {"active_sessions": sorted(self.sessions.keys())}

    def close(self) -> None:
        for c in self.sessions.values():
            c.close()
        self.sessions.clear()
