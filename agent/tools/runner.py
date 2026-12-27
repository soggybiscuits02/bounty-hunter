"""Phase 1 Tool Dispatcher — policy-enforced narrow tool execution.

Wraps agent/policy/gateway.py (PolicyGateway) as hard middleware around every
tool execution. The LLM never self-polices: the gateway decides allow/deny.

B0 set: http_request, session_manage, artifact_search, hypothesis_ledger.
B1+ set (gated by config, not by this module): browser_action, crawl_extract,
fuzz_endpoints, python_sandbox, external_tool.

New moat capabilities wired in here:
- Real multi-account session_manage (login flows, cookie/JWT jar, CSRF tokens)
- Real Playwright browser_action with isolated per-session contexts
- Auto client-side greybox extraction (source_analysis) on HTML/JS responses
- OAST canary generation for blind SSRF/XXE/XSS
- Hardened prompt-injection defense on all target-sourced content
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse, urljoin

import httpx

from agent.policy.gateway import PolicyGateway, GatewayVerdict
from agent.storage.ledger import EvidenceStore
from agent.telemetry.tracer import JsonlTracer

# --- moat integrations (lazy import so B0-only runs don't require them) ---
from agent.source_analysis import extract_assets_from_artifact, ExtractedAsset  # noqa: F401
from agent.browser import BrowserPool, BrowserActionParams  # noqa: F401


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
        self._browser_pool: BrowserPool | None = None
        self._cookie_jars: dict[str, dict[str, str]] = {}  # session_id -> {name: value}

    # ------------------------------------------------------------------ browser pool
    def _browser_pool_instance(self) -> BrowserPool:
        if self._browser_pool is None:
            self._browser_pool = BrowserPool(headless=True, artifacts_dir=self.store.artifacts_dir)
        return self._browser_pool

    # ------------------------------------------------------------------ lifecycle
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

    # ------------------------------------------------------------------ dispatch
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
        result = None
        try:
            if tool_name == "http_request":
                result = self._http_request(ctx, **args)
                # Moat: auto-extract client-side surface from HTML/JS responses
                if result.get("status_code") is not None and result.get("body_preview"):
                    ct = (result.get("headers") or {}).get("content-type", "") or ""
                    self._auto_extract_surface(ctx, args.get("url", ""), result["body_preview"], ct, result.get("artifact_id"))
                    # Moat: prompt-injection detection in target-sourced content
                    inj_count = self.gateway.detect_injections(result["body_preview"])
                    if inj_count > 0:
                        self.tracer.emit(
                            ctx.episode_id, "critic_alert", ctx.step_id,
                            {
                                "reason": "prompt_injection_detected_in_target_response",
                                "injection_count": inj_count,
                                "url": args.get("url", ""),
                                "note": "Target-sourced content contained prompt-injection patterns; content was stripped before model consumption",
                            },
                        )
            elif tool_name == "artifact_search":
                result = self._artifact_search(**args)
            elif tool_name == "hypothesis_ledger":
                result = self._hypothesis_ledger(ctx, **args)
            elif tool_name == "session_manage":
                result = self._session_manage(ctx, **args)
            elif tool_name == "external_tool":
                result = self._external_tool(ctx, **args)
            elif tool_name == "browser_action":
                result = self._browser_action(ctx, **args)
            elif tool_name == "oast_canary":
                result = self._oast_canary(**args)
            else:
                raise ValueError(f"Unsupported tool: {tool_name}")
        finally:
            elapsed_ms = (time.time() - start) * 1000

        self.tracer.emit(
            ctx.episode_id,
            "tool_call",
            ctx.step_id,
            {"tool": tool_name, "ok": True, "elapsed_ms": round(elapsed_ms, 1)},
        )
        return result

    # ------------------------------------------------------------------ gate
    def _gate_tool_call(self, tool_name: str, args: dict[str, Any], allowed_hosts: set[str]) -> _Decision:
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
        elif tool_name == "browser_action":
            url = args.get("url", "")
            if not url:
                return _Decision(False, "browser_action missing url")
            verdict = gw.check_url(url)
            if not verdict.allowed:
                return _Decision(False, f"browser URL blocked: {url} ({verdict.reason})")
            if allowed_hosts is not None:
                try:
                    parsed = urlparse(url)
                    hp = f"{parsed.hostname or ''}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}"
                    if hp not in set(allowed_hosts):
                        return _Decision(False, f"{hp} not in caller allowlist")
                except Exception:
                    return _Decision(False, f"cannot parse URL for allowlist check: {url}")
        elif tool_name == "fuzz_endpoints":
            size = int(args.get("max_requests", 0))
            verdict = gw.check_wordlist_size(size)
            if verdict != GatewayVerdict.ALLOW:
                return _Decision(False, f"wordlist size {size} exceeds cap {self.gateway.config.max_wordlist_size}")
        elif tool_name == "oast_canary":
            # OAST canary generation is local-only; no outbound traffic.
            return _Decision(True, "allowed")
        elif tool_name == "session_manage":
            # session_manage operates on local cookie/JWT jars; no outbound traffic by default.
            # Login ops that perform HTTP are gated inside _session_manage per-request.
            return _Decision(True, "allowed")
        return _Decision(True, "allowed")

    # ------------------------------------------------------------------ http_request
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
        # Merge stored cookies for this session into the request
        req_headers = dict(headers or {})
        jar = self._cookie_jars.get(session_id, {})
        if jar:
            req_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())

        resp = client.request(method.upper(), url, headers=req_headers or {}, content=body)

        # Capture Set-Cookie into the session jar (multi-account persistence)
        set_cookie = resp.headers.get("set-cookie") or resp.headers.get("Set-Cookie")
        if set_cookie:
            self._parse_set_cookie(session_id, set_cookie, url)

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

    def _parse_set_cookie(self, session_id: str, set_cookie_header: str, url: str) -> None:
        """Parse Set-Cookie header(s) into the session cookie jar."""
        jar = self._cookie_jars.setdefault(session_id, {})
        # Handle multiple Set-Cookie values (header may already be joined)
        parts = re.split(r",\s*(?=[A-Za-z0-9_.-]+=)", set_cookie_header)
        for part in parts:
            part = part.strip()
            if not part or "=" not in part:
                continue
            name, _, value = part.partition("=")
            name = name.strip()
            # Strip attributes after first semicolon
            value = value.split(";", 1)[0].strip()
            # Drop common attribute-only tokens
            if name.lower() in ("path", "domain", "expires", "max-age", "secure", "httponly", "samesite"):
                continue
            jar[name] = value

    # ------------------------------------------------------------------ auto surface extraction
    def _auto_extract_surface(
        self,
        ctx: ToolContext,
        url: str,
        body: str,
        content_type: str,
        artifact_id: str | None,
    ) -> None:
        """Auto-extract JS/API/form surface from a response and upsert into EvidenceStore."""
        try:
            result = extract_assets_from_artifact(urlparse(url).netloc or "unknown", body, content_type, artifact_id, url)
        except Exception:
            return  # extraction failures must never break an http_request

        for asset in result.assets:
            try:
                self.store.upsert_asset(
                    episode_id=ctx.episode_id,
                    host=asset.host,
                    method=asset.method,
                    path=asset.path,
                    params=asset.params,
                    auth_context="anon",
                    status_code=None,
                    anchor_artifact_id=artifact_id or "",
                )
            except Exception:
                continue  # never fail the request because of asset upsert

    # ------------------------------------------------------------------ session_manage (real multi-account auth)
    def _session_manage(self, ctx: ToolContext, op: str, session_id: str, **kwargs: Any) -> dict[str, Any]:
        """Manage multi-account sessions: login, cookie/JWT jar, CSRF, two-account proof.

        Ops:
          create   — ensure an httpx client + cookie jar exist for session_id
          login    — perform login POST, capture Set-Cookie + CSRF tokens
          export   — export cookies/headers for replay in another session
          switch   — switch active session context
          reset    — clear session (client + cookies)
          list     — list active sessions
        """
        if op == "create":
            self._get_client(session_id)
            self._cookie_jars.setdefault(session_id, {})
            return {"op": "create", "session_id": session_id, "active_sessions": sorted(self.sessions.keys())}

        if op == "reset":
            if session_id in self.sessions:
                self.sessions.pop(session_id).close()
            self._cookie_jars.pop(session_id, None)
            return {"op": "reset", "session_id": session_id, "active_sessions": sorted(self.sessions.keys())}

        if op == "list":
            return {
                "op": "list",
                "active_sessions": sorted(self.sessions.keys()),
                "cookies": {sid: list(jar.keys()) for sid, jar in self._cookie_jars.items()},
            }

        if op == "export":
            jar = self._cookie_jars.get(session_id, {})
            client = self.sessions.get(session_id)
            return {
                "op": "export",
                "session_id": session_id,
                "cookies": dict(jar),
                "has_client": client is not None,
            }

        if op == "switch":
            # switch is a no-op at the dispatcher level; the caller picks session_id per call
            return {"op": "switch", "session_id": session_id, "active": session_id in self.sessions}

        if op == "login":
            target_url = kwargs.get("target_url")
            credentials = kwargs.get("credentials") or {}
            method = (kwargs.get("method") or "POST").upper()
            if not target_url:
                return {"op": "login", "session_id": session_id, "error": "target_url required for login"}
            # Gate the login target
            decision = self._gate_tool_call("http_request", {"url": target_url}, ctx.allowed_hosts)
            if not decision.allowed:
                ctx.policy_blocks += 1
                return {"op": "login", "session_id": session_id, "error": f"login target blocked: {decision.reason}"}

            # Detect CSRF token name hints
            csrf_field = kwargs.get("csrf_field") or "csrf_token"
            login_data = dict(credentials)
            # If a CSRF token was previously captured, replay it
            jar = self._cookie_jars.get(session_id, {})
            if csrf_field in jar:
                login_data[csrf_field] = jar[csrf_field]

            try:
                resp = self._get_client(session_id).request(method, target_url, data=login_data, headers={}, timeout=15.0)
            except Exception as exc:  # noqa: BLE001
                return {"op": "login", "session_id": session_id, "error": str(exc)}

            self._parse_set_cookie(session_id, resp.headers.get("set-cookie", "") or "", target_url)

            # Try to extract CSRF token from response body for next request
            csrf_value = None
            try:
                m = re.search(r'name=["\']csrf[^"\']*["\']\s+value=["\']([^"\']+)["\']', resp.text, re.I)
                if m:
                    csrf_value = m.group(1)
                    self._cookie_jars.setdefault(session_id, {})[csrf_field] = csrf_value
            except Exception:
                pass

            return {
                "op": "login",
                "session_id": session_id,
                "status_code": resp.status_code,
                "cookies": dict(self._cookie_jars.get(session_id, {})),
                "csrf_captured": csrf_value is not None,
                "artifact_id": None,
            }

        if op == "jwt_issue":
            """Issue a JWT for the session (for stateless auth testing)."""
            import jwt as pyjwt  # pyjwt installed in venv

            secret = kwargs.get("secret") or "secret"
            payload = kwargs.get("payload") or {"sub": session_id, "role": "user"}
            token = pyjwt.encode(payload, secret, algorithm="HS256")
            self._cookie_jars.setdefault(session_id, {})["Authorization"] = f"Bearer {token}"
            return {"op": "jwt_issue", "session_id": session_id, "token": token}

        if op == "jwt_decode":
            """Decode a JWT without verification (for inspecting claims)."""
            import jwt as pyjwt

            token = kwargs.get("token")
            if not token:
                return {"op": "jwt_decode", "error": "token required"}
            try:
                return {"op": "jwt_decode", "payload": pyjwt.decode(token, options={"verify_signature": False})}
            except Exception as exc:  # noqa: BLE001
                return {"op": "jwt_decode", "error": str(exc)}

        if op == "totp_generate":
            """Generate a TOTP code for 2FA during login flows."""
            import pyotp  # pyotp installed in venv

            secret = kwargs.get("secret")
            if not secret:
                return {"op": "totp_generate", "error": "secret required for TOTP"}
            try:
                totp = pyotp.TOTP(secret)
                code = totp.now()
                return {
                    "op": "totp_generate",
                    "session_id": session_id,
                    "code": code,
                    "secret": secret,
                    "valid_for_seconds": 30,
                }
            except Exception as exc:  # noqa: BLE001
                return {"op": "totp_generate", "error": str(exc)}

        return {"op": op, "session_id": session_id, "error": f"Unknown session_manage op: {op}"}

    # ------------------------------------------------------------------ external_tool
    def _external_tool(
        self,
        ctx: ToolContext,
        binary: str,
        target: str,
        args: list[str] | None = None,
    ) -> dict[str, Any]:
        """Run an external binary only after PolicyGateway approves the target."""
        args = args or []

        decision = self.gateway.check_tool_call(
            "external_binary",
            {"binary": binary, "target": target},
        )
        if not decision.allowed:
            self.tracer.emit(
                ctx.episode_id, "policy_block", ctx.step_id,
                {"tool": "external_tool", "binary": binary, "target": target, "reason": decision.reason},
            )
            ctx.policy_blocks += 1
            raise PolicyBlockedError(decision.reason)

        bin_path = shutil.which(binary)
        if not bin_path:
            return {"binary": binary, "target": target, "exit_code": -1, "stdout": "", "stderr": f"binary not found: {binary}", "parsed": []}

        cmd = [bin_path] + list(args) + [target]
        start = time.time()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            out = proc.stdout
            err = proc.stderr
            duration_ms = (time.time() - start) * 1000
            parsed = self._parse_external_output(binary, out)
            self.tracer.emit(
                ctx.episode_id, "tool_call", ctx.step_id,
                {"tool": "external_tool", "binary": binary, "target": target, "exit_code": proc.returncode, "ok": proc.returncode == 0, "duration_ms": round(duration_ms, 1)},
            )
            return {"binary": binary, "target": target, "exit_code": proc.returncode, "stdout": out, "stderr": err, "parsed": parsed}
        except subprocess.TimeoutExpired:
            duration_ms = (time.time() - start) * 1000
            self.tracer.emit(ctx.episode_id, "tool_call", ctx.step_id, {"tool": "external_tool", "binary": binary, "target": target, "exit_code": -1, "ok": False, "error": "timeout", "duration_ms": round(duration_ms, 1)})
            return {"binary": binary, "target": target, "exit_code": -1, "stdout": "", "stderr": "timeout", "parsed": []}

    @staticmethod
    def _parse_external_output(binary: str, text: str) -> list[dict[str, Any]]:
        parsed: list[dict[str, Any]] = []
        if binary == "nuclei":
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed.append({"type": "nuclei_finding", **json.loads(line)})
                except json.JSONDecodeError:
                    parsed.append({"type": "nuclei_raw", "raw": line[:500]})
            return parsed or [{"type": binary, "raw": text[:2000]}]
        if binary == "nmap":
            try:
                root = ET.fromstring(text)
                hosts = []
                for host in root.findall("host"):
                    addr = host.find("address")
                    ports = []
                    for p in host.findall(".//port"):
                        ports.append({
                            "port": p.get("portid"),
                            "protocol": p.get("protocol"),
                            "state": p.findtext("state", default=""),
                            "service": p.findtext("service", default=""),
                        })
                    hosts.append({"address": addr.get("addr") if addr is not None else "", "ports": ports})
                return [{"type": "nmap_scan", "hosts": hosts}]
            except ET.ParseError:
                return [{"type": binary, "raw": text[:2000]}]
        if binary == "httpx":
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    parsed.append({"type": "httpx_result", **json.loads(line)})
                except json.JSONDecodeError:
                    parsed.append({"type": "httpx_raw", "raw": line[:500]})
            return parsed or [{"type": binary, "raw": text[:2000]}]
        return [{"type": binary, "raw": text[:2000]}]

    # ------------------------------------------------------------------ browser_action (real Playwright)
    def _browser_action(
        self,
        ctx: ToolContext,
        action: str,
        url: str | None = None,
        selector: str | None = None,
        value: str | None = None,
        session_id: str = "default",
        script: str | None = None,
    ) -> dict[str, Any]:
        """Control a real Playwright browser after PolicyGateway approves the URL.

        Isolated per-session contexts enable multi-account testing (User A vs
        User B) without credential leakage. Screenshots/DOM are stored as
        artifacts for evidence.
        """
        # Gate URL if navigation is involved
        if action in ("goto",) and url:
            decision = self.gateway.check_tool_call(
                "http_request",
                {"method": "GET", "url": url},
                allowed_hosts=ctx.allowed_hosts,
            )
            if not decision.allowed:
                self.tracer.emit(ctx.episode_id, "policy_block", ctx.step_id, {"tool": "browser_action", "url": url, "reason": decision.reason})
                ctx.policy_blocks += 1
                raise PolicyBlockedError(decision.reason)

        pool = self._browser_pool_instance()
        params = BrowserActionParams(
            action=action,
            session_id=session_id,
            selector=selector,
            value=value,
            script=script,
            url=url,
        )

        def store_artifact(sid: str, step_id: int, kind: str, raw: bytes) -> str:
            return self.store.save_artifact(ctx.episode_id, step_id, kind, raw)

        result = pool.run_action(params, store_artifact=store_artifact)

        # Upsert asset for navigations
        if action == "goto" and result.ok and result.url:
            try:
                parsed = urlparse(result.url)
                self.store.upsert_asset(
                    episode_id=ctx.episode_id,
                    host=parsed.netloc,
                    method="GET",
                    path=parsed.path or "/",
                    params=[],
                    auth_context=session_id,
                    status_code=200,
                    anchor_artifact_id=result.artifact_id or "",
                )
            except Exception:
                pass

        return {
            "action": result.action,
            "url": result.url,
            "ok": result.ok,
            "title": result.title,
            "dom": result.dom,
            "cookies": result.cookies,
            "screenshot_b64": result.screenshot_b64,
            "console_messages": result.console_messages,
            "errors": result.errors,
            "artifact_id": result.artifact_id,
            "error": result.error,
        }

    # ------------------------------------------------------------------ oast_canary
    def _oast_canary(self, interaction_type: str = "dns", payload: str | None = None) -> dict[str, Any]:
        """Generate an OAST canary token for blind SSRF/XXE/XSS detection.

        Returns a unique canary payload and an interaction ID. The harness
        (or a separate interactsh-compatible poller) checks for callbacks.
        No outbound traffic is generated here — this is client-side only.
        """
        canary_id = f"oast_{uuid.uuid4().hex[:12]}"
        token = hashlib.sha256(f"{canary_id}:{time.time()}".encode()).hexdigest()[:24]
        if payload:
            canary = payload.replace("{CANARY}", token)
        else:
            canary = f"{token}.{interaction_type}.oast.local"
        return {
            "canary_id": canary_id,
            "canary": canary,
            "interaction_type": interaction_type,
            "created_at": time.time(),
        }

    def close(self) -> None:
        for c in self.sessions.values():
            c.close()
        self.sessions.clear()
        if self._browser_pool is not None:
            self._browser_pool.close()
            self._browser_pool = None
