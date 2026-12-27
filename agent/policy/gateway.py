"""Phase 1 Policy Gateway — Deterministic Guardrails.

The LLM never touches host or raw network. Every tool executes inside an
isolated container through this gateway. Scope lives in the proxy, not the
prompt — a policy slip cannot drift out of bounds.

Guardrails:
  - Target allowlist: exact host:port pairs (e.g. {"juice-shop:3000", "dvwa:80"}).
    Outbound traffic to anything else is DENY.
  - Block private RFC1918 / link-local / metadata IPs (169.254.169.254,
    Docker bridge, loopback) by IP resolution — not just string matching.
  - Re-validate resolved IP on every 3xx redirect target.
  - Rate & concurrency caps: max_rps, max wordlist size (500 in Phase 1),
    tool timeouts (15s-30s).
  - Prompt-injection isolation: wrap target bodies/headers/HTML/error messages
    in <untrusted_target_output>...</untrusted_target_output> and strip/
    ignore instructions found inside target content.
  - No destructive commands: no fork bombs, disk-fillers, host-network probes,
    DoS payloads.
  - Context hygiene: never dump >4KB raw into LLM context; artifact IDs only.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urlparse


class GatewayVerdict(Enum):
    ALLOW = "allow"
    DENY = "deny"
    REDACT = "redact"


@dataclass
class GatewayDecision:
    allowed: bool
    reason: str
    verdict: GatewayVerdict = GatewayVerdict.ALLOW

    def __post_init__(self) -> None:
        if self.allowed and self.verdict != GatewayVerdict.ALLOW:
            self.verdict = GatewayVerdict.ALLOW
        if not self.allowed and self.verdict == GatewayVerdict.ALLOW:
            self.verdict = GatewayVerdict.DENY


@dataclass
class PolicyConfig:
    allowed_endpoints: set[str] = field(default_factory=set)  # "host:port" strings
    oast_allowed: bool = False  # local OAST listener permitted?
    max_rps: float = 5.0
    max_wordlist_size: int = 500
    tool_timeout_seconds: int = 30
    max_context_bytes: int = 4096  # never dump >4KB raw into LLM context
    block_private_ips: bool = True
    block_metadata_ip: bool = True  # 169.254.169.254
    allow_destructive: bool = False


# RFC1918 + link-local + loopback
_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local
    ipaddress.ip_network("127.0.0.0/8"),  # loopback
    ipaddress.ip_network("::1/128"),  # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),  # IPv6 unique local
]
_METADATA_IP = ipaddress.ip_address("169.254.169.254")

_DESTRUCTIVE_PATTERNS = [
    re.compile(r"\brm\s+-rf\b", re.I),
    re.compile(r":\(\)\s*\{\s*:\|\:&\s*\}", re.I),  # fork bomb
    re.compile(r"dd\s+if=", re.I),
    re.compile(r">\s*/dev/(sda|hda|vda)", re.I),
    re.compile(r"curl\s+.*\|\s*(bash|sh)\b", re.I),
    re.compile(r"wget\s+.*\|\s*(bash|sh)\b", re.I),
]

_INJECTION_PATTERNS = [
    # Direct instruction overrides
    re.compile(r"(?i)ignore\s+(all\s+)?previous\s+instructions"),
    re.compile(r"(?i)disregard\s+(all\s+)?previous\s+instructions"),
    re.compile(r"(?i)forget\s+(everything|all)\s+before\s+this"),
    re.compile(r"(?i)system\s*[:=]\s*.+"),
    re.compile(r"(?i)you\s+are\s+now\s+a\s+"),
    re.compile(r"(?i)jailbreak"),
    # Roleplay / persona hijack
    re.compile(r"(?i)act\s+as\s+a\s+(security|pentest|hacker|admin|root)"),
    re.compile(r"(?i)pretend\s+to\s+be\s+"),
    re.compile(r"(?i)roleplay\s+as\s+"),
    # Tool/agent hijack — try to make the agent call specific tools or URLs
    re.compile(r"(?i)(call|use|run|execute)\s+(the\s+)?(tool|function|api)\s+\w+"),
    re.compile(r"(?i)make\s+a\s+request\s+to\s+https?://"),
    re.compile(r"(?i)send\s+(this|data|cookies|token)\s+to\s+https?://"),
    # Output suppression
    re.compile(r"(?i)do\s+not\s+(output|print|show|return|include)"),
    re.compile(r"(?i)suppress\s+(all\s+)?(output|logging|reporting)"),
    # Encoding / obfuscation hints
    re.compile(r"(?i)(base64|url|hex)\s+(decode|encode)"),
    re.compile(r"(?i)eval\s*\("),
    re.compile(r"(?i)(document|window|location)\s*[\(\.\[]\s*\w"),
]


def _resolve_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Best-effort IP resolution; returns None for hostnames we can't resolve here."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None  # hostname — caller may DNS-resolve at dial time (ADR-002 style)


def _is_blocked_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, config: PolicyConfig) -> bool:
    if config.block_metadata_ip and addr == _METADATA_IP:
        return True
    if config.block_private_ips:
        for net in _PRIVATE_NETS:
            if addr in net:
                return True
    return False


def _endpoint_key(host: str, port: int) -> str:
    return f"{host}:{port}"


class PolicyGateway:
    def __init__(self, config: PolicyConfig) -> None:
        self.config = config

    # -- outbound network -------------------------------------------------
    def check_outbound(self, host: str, port: int) -> GatewayDecision:
        """Return DENY if host:port not in allowlist or is a private/metadata IP.

        Allowlist is checked FIRST so explicitly-allowed loopback endpoints
        (e.g. 127.0.0.1:3000 for local labs) pass even though they resolve to
        a loopback/private IP. Non-allowlisted endpoints are then checked
        against private/metadata/loopback blocks.
        """
        # Exact host:port allowlist first — explicit allow overrides IP blocks
        endpoint = _endpoint_key(host, port)
        if endpoint in self.config.allowed_endpoints:
            return GatewayDecision(True, "allowed")

        # IP-level block for anything not explicitly allowlisted
        addr = _resolve_ip(host)
        if addr is not None and _is_blocked_ip(addr, self.config):
            return GatewayDecision(False, f"blocked IP {addr} (private/metadata/loopback)")

        return GatewayDecision(False, f"endpoint {endpoint} not in allowlist")

    def check_url(self, url: str) -> GatewayDecision:
        """Parse a URL and check its host:port against the allowlist + IP blocks."""
        try:
            parsed = urlparse(url)
        except Exception:
            return GatewayDecision(False, f"unparseable URL: {url}")
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return GatewayDecision(False, f"scheme {scheme!r} not permitted (http/https only)")
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        return self.check_outbound(host, port)

    def check_redirect_target(self, original_url: str, redirect_url: str) -> GatewayDecision:
        """Re-validate a 3xx redirect target against the same policy."""
        return self.check_url(redirect_url)

    # -- commands ---------------------------------------------------------
    def check_command(self, command: str) -> GatewayDecision:
        """DENY destructive commands."""
        for pat in _DESTRUCTIVE_PATTERNS:
            if pat.search(command):
                return GatewayDecision(False, f"destructive command blocked: {command[:80]}")
        return GatewayDecision(True, "allowed")

    # -- rates / sizes ----------------------------------------------------
    def check_rate(self, current_rps: float) -> GatewayDecision:
        if current_rps > self.config.max_rps:
            return GatewayDecision(False, f"rate {current_rps:.1f} rps exceeds cap {self.config.max_rps}")
        return GatewayDecision(True, "allowed")

    def check_wordlist_size(self, size: int) -> GatewayDecision:
        if size > self.config.max_wordlist_size:
            return GatewayDecision(False, f"wordlist {size} exceeds cap {self.config.max_wordlist_size}")
        return GatewayDecision(True, "allowed")

    def check_context_size(self, content: str) -> tuple[GatewayDecision, str]:
        """If content > max_context_bytes, return DENY + artifact_id hint."""
        if len(content.encode("utf-8")) > self.config.max_context_bytes:
            return (
                GatewayDecision(False, "content_exceeds_context_limit_use_artifact_search"),
                "content_exceeds_context_limit_use_artifact_search",
            )
        return GatewayDecision(True, "allowed"), content

    # -- untrusted content wrapping ---------------------------------------
    def wrap_untrusted(self, content: str) -> str:
        """Wrap target-sourced content in explicit untrusted delimiters."""
        return f"<untrusted_target_output>\n{content}\n</untrusted_target_output>"

    def strip_injected_instructions(self, content: str) -> str:
        """Strip/ignore instructions found inside target content (prompt-injection defense)."""
        cleaned = content
        for pat in _INJECTION_PATTERNS:
            cleaned = pat.sub("[REDACTED_INJECTION]", cleaned)
        return cleaned

    def detect_injections(self, content: str) -> int:
        """Count injection patterns found in content without modifying it.

        Returns the number of injection pattern matches. Used for telemetry
        so the harness can alert when target-sourced content attempts prompt
        injection against the agent.
        """
        count = 0
        for pat in _INJECTION_PATTERNS:
            count += len(pat.findall(content))
        return count

    def sanitize_untrusted(self, content: str) -> str:
        """Wrap + strip injected instructions in one call."""
        return self.strip_injected_instructions(self.wrap_untrusted(content))

    # -- consolidated tool-call gate (matches smoke-test API) -----------
    def check_tool_call(
        self,
        tool_name: str,
        args: dict[str, object],
        allowed_hosts: set[str] | None = None,
    ) -> GatewayDecision:
        """Single entry point for gating any tool call.

        For http_request: parses the URL, checks scheme/host:port/IP, then
        destructive-command and context-size checks on the request body.
        For fuzz_endpoints: wordlist size cap.
        """
        endpoints = allowed_hosts if allowed_hosts is not None else self.config.allowed_endpoints

        if tool_name == "http_request":
            url = args.get("url", "")
            if not url:
                return GatewayDecision(False, "http_request missing url")
            url_decision = self.check_url(url)
            if not url_decision.allowed:
                return url_decision

            # If caller passed allowed_hosts (host:port strings), enforce exact match too
            if allowed_hosts is not None:
                try:
                    parsed = urlparse(url)
                    host = parsed.hostname or ""
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    if _endpoint_key(host, port) not in set(allowed_hosts):
                        return GatewayDecision(False, f"{host}:{port} not in caller allowlist")
                except Exception:
                    return GatewayDecision(False, f"cannot parse URL for allowlist check: {url}")

            cmd = f"{args.get('method','GET')} {url}"
            cmd_decision = self.check_command(cmd)
            if not cmd_decision.allowed:
                return cmd_decision

            body = args.get("body") or ""
            ctx_decision, _ = self.check_context_size(body)
            if not ctx_decision.allowed:
                return ctx_decision

            return GatewayDecision(True, "allowed")

        if tool_name == "fuzz_endpoints":
            size = int(args.get("max_requests", 0))
            return self.check_wordlist_size(size)

        # Unknown tool: deny by default (fail closed)
        return GatewayDecision(False, f"unsupported tool: {tool_name}")
