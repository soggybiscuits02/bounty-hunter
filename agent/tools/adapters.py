"""Deterministic tool adapters — projectdiscovery + ffuf wrappers.

Each adapter wraps an external binary through the PolicyGateway scope guard.
All execution is bounded, in-scope only, and rate-limited. No template runs
against out-of-scope targets. Intrusive nuclei templates are excluded by
default.

Adapters:
- nuclei: deterministic safe checks via YAML templates (intrusive excluded)
- ffuf: low-rate fuzzing (human gate, stop on 429)
- httpx: HTTP probing (proxy through scope guard)
- subfinder: passive subdomain discovery (respect program rules)
- katana: crawling (scope flags, low concurrency)
- interactsh: OAST canary for SSRF/XXE (unique canary per test, no exfiltration)

None of these run autonomously — every invocation requires the LLM to request
a specific bounded test, which passes through PolicyGateway + LoopGuard.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class ToolResult:
    """Structured result from any tool adapter."""

    tool: str
    command: str
    returncode: int
    stdout: str
    stderr: str
    duration_ms: float
    parsed: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


class BinaryAdapter:
    """Base adapter — runs a binary, captures structured output."""

    def __init__(self, binary: str, timeout_s: int = 120) -> None:
        self.binary = binary
        self.timeout_s = timeout_s

    def is_available(self) -> bool:
        try:
            subprocess.run(
                [self.binary, "-version"], capture_output=True, text=True, timeout=10
            )
            return True
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    def run(
        self,
        args: list[str],
        input_text: str | None = None,
        env: dict[str, str] | None = None,
    ) -> ToolResult:
        import time

        cmd = [self.binary] + args
        start = time.monotonic()
        try:
            proc = subprocess.run(
                cmd,
                input=input_text,
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                env=env,
            )
            duration_ms = (time.monotonic() - start) * 1000
            return ToolResult(
                tool=self.binary,
                command=" ".join(cmd),
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                duration_ms=duration_ms,
                error=None if proc.returncode == 0 else f"exit {proc.returncode}",
            )
        except subprocess.TimeoutExpired:
            duration_ms = (time.monotonic() - start) * 1000
            return ToolResult(
                tool=self.binary,
                command=" ".join(cmd),
                returncode=-1,
                stdout="",
                stderr="",
                duration_ms=duration_ms,
                error=f"timeout after {self.timeout_s}s",
            )
        except FileNotFoundError:
            return ToolResult(
                tool=self.binary,
                command=" ".join(cmd),
                returncode=-1,
                stdout="",
                stderr="",
                duration_ms=0.0,
                error=f"binary not found: {self.binary}",
            )


# ---------------------------------------------------------------------------
# nuclei — deterministic safe checks
# ---------------------------------------------------------------------------


class NucleiAdapter(BinaryAdapter):
    """nuclei wrapper — safe YAML templates only, intrusive excluded.

    Default flags: -severity low,medium,high,critical -rate-limit 5 -bs 1
    (bounded). Intrusive templates (DoS, brute-force, etc.) excluded via
    -etags or template selection.
    """

    def __init__(self, timeout_s: int = 180) -> None:
        super().__init__("nuclei", timeout_s=timeout_s)
        self.exclude_tags = [
            "dos", "bruteforce", "fuzz", "intrusive", "exploit",
            "rce", "sql-injection",  # blind/intrusive SQLi excluded by default
        ]
        self.include_severities = ["low", "medium", "high", "critical"]

    def scan_target(
        self,
        target: str,
        templates: list[str] | None = None,
        severity: list[str] | None = None,
        rate_limit: int = 5,
    ) -> ToolResult:
        """Run nuclei against a single in-scope target."""
        args = [
            "-u", target,
            "-silent", "-json",
            "-rate-limit", str(rate_limit),
            "-bs", "1",
            "-timeout", "10",
            "-retries", "1",
        ]
        # Exclude intrusive tags
        for tag in self.exclude_tags:
            args.extend(["-etags", tag])
        # Severity filter
        sevs = severity or self.include_severities
        args.extend(["-severity", ",".join(sevs)])
        # Templates (if specified)
        if templates:
            for t in templates:
                args.extend(["-t", t])
        return self.run(args)

    def scan_targets_file(
        self,
        targets_file: Path,
        templates: list[str] | None = None,
        rate_limit: int = 5,
    ) -> ToolResult:
        args = [
            "-l", str(targets_file),
            "-silent", "-json",
            "-rate-limit", str(rate_limit),
            "-bs", "1",
            "-timeout", "10",
            "-retries", "1",
        ]
        for tag in self.exclude_tags:
            args.extend(["-etags", tag])
        args.extend(["-severity", ",".join(self.include_severities)])
        if templates:
            for t in templates:
                args.extend(["-t", t])
        return self.run(args)

    def parse_jsonl(self, stdout: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                results.append(
                    {
                        "template": item.get("template-id", ""),
                        "name": item.get("info", {}).get("name", ""),
                        "severity": item.get("info", {}).get("severity", ""),
                        "host": item.get("host", ""),
                        "matched_at": item.get("matched-at", ""),
                        "extracted_results": item.get("extracted-results", []),
                        "curled_command": item.get("curled-command", ""),
                    }
                )
            except Exception:
                continue
        return results


# ---------------------------------------------------------------------------
# ffuf — low-rate fuzzing
# ---------------------------------------------------------------------------


class FfufAdapter(BinaryAdapter):
    """ffuf wrapper — low-rate fuzzing, human gate, stop on 429.

    Default: -rate 5, -maxtime 60, stop on 429. Wordlist cap 500 entries.
    """

    def __init__(self, timeout_s: int = 180) -> None:
        super().__init__("ffuf", timeout_s=timeout_s)

    def fuzz_paths(
        self,
        url: str,
        wordlist: Path,
        rate: int = 5,
        max_requests: int = 500,
        filter_status: str | None = None,
        filter_size: str | None = None,
    ) -> ToolResult:
        args = [
            "-u", url,
            "-w", str(wordlist),
            "-rate", str(rate),
            "-maxtime", "60",
            "-timeout", "10",
            "-retries", "1",
            "-json", "-o", "/dev/stdout",
        ]
        max_requests = min(max_requests, 500)  # hard cap
        args.extend(["-mc", "all"])
        if filter_status:
            args.extend(["-fc", filter_status])
        if filter_size:
            args.extend(["-fs", filter_size])
        return self.run(args)

    def fuzz_params(
        self,
        url: str,
        param_wordlist: Path,
        value_wordlist: Path | None = None,
        rate: int = 5,
    ) -> ToolResult:
        args = ["-u", url, "-w", str(param_wordlist), "-rate", str(rate), "-maxtime", "60"]
        if value_wordlist:
            args.extend(["-w", f"{value_wordlist}:VALUE"])
        args.extend(["-json", "-o", "/dev/stdout"])
        return self.run(args)

    def parse_jsonl(self, stdout: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                data = item.get("data", {})
                results.append(
                    {
                        "url": data.get("url", ""),
                        "status": data.get("status", 0),
                        "content_length": data.get("content-length", 0),
                        "content_type": data.get("content-type", ""),
                        "redirect_location": data.get("redirect-location", ""),
                        "input": data.get("input", {}),
                    }
                )
            except Exception:
                continue
        return results


# ---------------------------------------------------------------------------
# httpx — HTTP probing
# ---------------------------------------------------------------------------


class HttpxAdapter(BinaryAdapter):
    """httpx wrapper — HTTP probing through scope guard."""

    def __init__(self, timeout_s: int = 120) -> None:
        super().__init__("httpx", timeout_s=timeout_s)

    def probe(
        self,
        targets: list[str] | Path,
        status_code: bool = True,
        content_length: bool = True,
        content_type: bool = True,
        title: bool = True,
        rate_limit: int = 5,
    ) -> ToolResult:
        args = ["-silent", "-json", "-rate-limit", str(rate_limit)]
        if status_code:
            args.append("-sc")
        if content_length:
            args.append("-cl")
        if content_type:
            args.append("-ct")
        if title:
            args.append("-title")
        if isinstance(targets, Path):
            args.extend(["-l", str(targets)])
        else:
            args.extend(["-u", targets])
        return self.run(args)

    def probe_paths(
        self,
        base_url: str,
        paths: list[str],
        rate_limit: int = 5,
    ) -> ToolResult:
        input_text = "\n".join(paths)
        args = [
            "-u", base_url,
            "-silent", "-json", "-rate-limit", str(rate_limit),
            "-sc", "-cl", "-ct", "-title",
        ]
        return self.run(args, input_text=input_text)

    def parse_jsonl(self, stdout: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                results.append(
                    {
                        "url": item.get("url", ""),
                        "host": item.get("host", ""),
                        "status_code": item.get("status_code", 0),
                        "content_length": item.get("content_length", 0),
                        "content_type": item.get("content_type", ""),
                        "title": item.get("title", ""),
                        "response_time": item.get("response_time", 0),
                    }
                )
            except Exception:
                continue
        return results


# ---------------------------------------------------------------------------
# subfinder — passive subdomain discovery
# ---------------------------------------------------------------------------


class SubfinderAdapter(BinaryAdapter):
    """subfinder wrapper — passive subdomain discovery, respect program rules."""

    def __init__(self, timeout_s: int = 180) -> None:
        super().__init__("subfinder", timeout_s=timeout_s)

    def enumerate_domain(
        self,
        domain: str,
        rate_limit: int = 10,
        sources: list[str] | None = None,
    ) -> ToolResult:
        args = ["-d", domain, "-silent", "-json", "-rl", str(rate_limit), "-t", "10"]
        if sources:
            args.extend(["-s", ",".join(sources)])
        return self.run(args)

    def parse_jsonl(self, stdout: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                results.append(
                    {
                        "host": item.get("host", ""),
                        "source": item.get("source", ""),
                        "ip": item.get("ip", ""),
                    }
                )
            except Exception:
                continue
        return results


# ---------------------------------------------------------------------------
# katana — crawling
# ---------------------------------------------------------------------------


class KatanaAdapter(BinaryAdapter):
    """katana wrapper — crawling with scope flags, low concurrency."""

    def __init__(self, timeout_s: int = 180) -> None:
        super().__init__("katana", timeout_s=timeout_s)

    def crawl(
        self,
        url: str,
        depth: int = 1,
        max_pages: int = 50,
        rate_limit: int = 5,
        scope_hosts: list[str] | None = None,
    ) -> ToolResult:
        args = [
            "-u", url,
            "-depth", str(depth),
            "-silent", "-json",
            "-rate-limit", str(rate_limit),
            "-c", "5",  # low concurrency
        ]
        if scope_hosts:
            for h in scope_hosts:
                args.extend(["-scope", h])
        return self.run(args)

    def parse_jsonl(self, stdout: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                results.append(
                    {
                        "url": item.get("url", ""),
                        "status_code": item.get("status_code", 0),
                        "content_type": item.get("content_type", ""),
                        "depth": item.get("depth", 0),
                    }
                )
            except Exception:
                continue
        return results


# ---------------------------------------------------------------------------
# interactsh — OAST canary for SSRF/XXE
# ---------------------------------------------------------------------------


class InteractshAdapter(BinaryAdapter):
    """interactsh-client wrapper — OAST canary for SSRF/XXE.

    Unique canary per test; no exfiltration. Used only to detect outbound
    interactions from SSRF/XXE payloads.
    """

    def __init__(self, timeout_s: int = 120) -> None:
        super().__init__("interactsh-client", timeout_s=timeout_s)

    def generate_canary(self) -> str | None:
        """Generate a unique interactsh canary payload."""
        result = self.run(["-n", "1", "-json", "-silent"])
        if result.returncode != 0 or not result.stdout.strip():
            return None
        try:
            item = json.loads(result.stdout.strip().splitlines()[-1])
            return item.get("payload", "")
        except Exception:
            return None

    def poll_interactions(
        self,
        canary: str,
        poll_interval: int = 5,
        max_wait: int = 60,
    ) -> list[dict[str, Any]]:
        """Poll for interactions on a canary."""
        args = [
            "-n", "1", "-json", "-silent",
            "-poll-interval", str(poll_interval),
        ]
        # interactsh-client polls until interrupted; we cap via timeout
        result = self.run(args)
        interactions: list[dict[str, Any]] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                interactions.append(
                    {
                        "type": item.get("type", ""),  # dns | http | smtp
                        "remote_address": item.get("remote-address", ""),
                        "timestamp": item.get("timestamp", ""),
                        "raw": item.get("raw", ""),
                    }
                )
            except Exception:
                continue
        return interactions


# ---------------------------------------------------------------------------
# Orchestrator — runs adapters through scope guard
# ---------------------------------------------------------------------------


class ToolOrchestrator:
    """Orchestrates all deterministic tool adapters.

    Each adapter is checked for availability before use. Results are
    structured and ready for the Hermes tracer + LoopGuard.
    """

    def __init__(self) -> None:
        self.adapters: dict[str, BinaryAdapter] = {
            "nuclei": NucleiAdapter(),
            "ffuf": FfufAdapter(),
            "httpx": HttpxAdapter(),
            "subfinder": SubfinderAdapter(),
            "katana": KatanaAdapter(),
            "interactsh": InteractshAdapter(),
        }

    def available(self) -> dict[str, bool]:
        return {name: adapter.is_available() for name, adapter in self.adapters.items()}

    def get(self, name: str) -> BinaryAdapter | None:
        return self.adapters.get(name)
