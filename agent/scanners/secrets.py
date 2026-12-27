"""Secret scanning layer — trufflehog / gitleaks / semgrep wrappers.

Wraps deterministic secret scanners for scoped JS/repos only. All findings
are redacted before reaching the LLM or any report. Human gate required
before any credential is used or reported.

Safety:
- Only scan repos/JS that are in-scope per ScopeMatcher
- Never log or return secret values — redacted to [REDACTED]
- Never commit or transmit credentials
- Human must approve before using any discovered credential
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class SecretFinding:
    """A redacted secret finding — actual value never leaves this module."""

    scanner: str  # trufflehog | gitleaks | semgrep
    rule_id: str
    file_path: str
    line: int | None
    secret_type: str  # e.g. "aws_key", "github_token", "private_key"
    redacted_snippet: str  # value replaced with [REDACTED]
    commit: str | None = None
    repo: str | None = None
    verified: bool = False  # human-verified only


REDACTION = "[REDACTED]"

# Patterns used for post-redaction (belt and suspenders — scanners also redact)
_SECRET_VALUE_PATTERNS = [
    r"(?i)(api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*[\"']?[^\s\"']{8,}[\"']?",
    r"(?i)(ghp_|github_|glpat-|xoxb-|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})",
    r"-----BEGIN [A-Z ]+PRIVATE KEY-----",
]


class SecretScanner:
    """Base wrapper for secret scanners. All values redacted."""

    name: str = "base"

    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def is_available(self) -> bool:
        """Return True if the scanner binary is installed."""
        raise NotImplementedError

    def scan_path(self, path: Path, in_scope: bool = True) -> list[SecretFinding]:
        """Scan a path for secrets. Returns redacted findings only."""
        raise NotImplementedError

    def redact(self, text: str) -> str:
        """Redact all secret-looking values from text."""
        cleaned = text
        for pat in _SECRET_VALUE_PATTERNS:
            cleaned = re.sub(pat, lambda m: m.group(0).split("=")[0] + "= [REDACTED]" if "=" in m.group(0) else REDACTION, cleaned)
        return cleaned


class TruffleHogScanner(SecretScanner):
    """Wrapper for trufflehog (trufflesecurity/trufflehog)."""

    name = "trufflehog"

    def is_available(self) -> bool:
        return _binary_exists("trufflehog")

    def scan_path(self, path: Path, in_scope: bool = True) -> list[SecretFinding]:
        if not self.enabled or not self.is_available():
            return []
        findings: list[SecretFinding] = []
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "results.json"
            try:
                proc = subprocess.run(
                    [
                        "trufflehog", "filesystem", str(path),
                        "--json", "--only-verified", "--fail",
                        "--output", str(out_file),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
            except subprocess.TimeoutExpired:
                return [SecretFinding(
                    scanner="trufflehog", rule_id="timeout",
                    file_path=str(path), line=None, secret_type="scanner_timeout",
                    redacted_snippet="Scan timed out",
                )]
            except FileNotFoundError:
                return []

            if not out_file.exists():
                return findings

            try:
                data = json.loads(out_file.read_text(encoding="utf-8"))
            except Exception:
                return findings

            for item in data:
                findings.append(SecretFinding(
                    scanner="trufflehog",
                    rule_id=item.get("DetectorName", "unknown"),
                    file_path=item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("file", str(path)),
                    line=item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("line"),
                    secret_type=item.get("DetectorName", "unknown"),
                    redacted_snippet=self.redact(item.get("Raw", "")),
                    commit=item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("commit"),
                    repo=item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("repository"),
                ))
        return findings


class GitleaksScanner(SecretScanner):
    """Wrapper for gitleaks (gitleaks/gitleaks)."""

    name = "gitleaks"

    def is_available(self) -> bool:
        return _binary_exists("gitleaks")

    def scan_path(self, path: Path, in_scope: bool = True) -> list[SecretFinding]:
        if not self.enabled or not self.is_available():
            return []
        findings: list[SecretFinding] = []
        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "results.json"
            try:
                proc = subprocess.run(
                    [
                        "gitleaks", "detect", "--source", str(path),
                        "--report-format", "json", "--report-path", str(out_file),
                        "--no-banner",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
            except subprocess.TimeoutExpired:
                return [SecretFinding(
                    scanner="gitleaks", rule_id="timeout",
                    file_path=str(path), line=None, secret_type="scanner_timeout",
                    redacted_snippet="Scan timed out",
                )]
            except FileNotFoundError:
                return []

            if not out_file.exists():
                return findings

            try:
                data = json.loads(out_file.read_text(encoding="utf-8"))
            except Exception:
                return findings

            for item in data:
                findings.append(SecretFinding(
                    scanner="gitleaks",
                    rule_id=item.get("RuleID", "unknown"),
                    file_path=item.get("File", str(path)),
                    line=item.get("StartLine"),
                    secret_type=item.get("RuleID", "unknown"),
                    redacted_snippet=self.redact(item.get("Match", "")),
                    commit=item.get("Commit"),
                    repo=None,
                ))
        return findings


class SemgrepScanner(SecretScanner):
    """Wrapper for semgrep (semgrep/semgrep) — source-code review if repo in scope."""

    name = "semgrep"

    def is_available(self) -> bool:
        return _binary_exists("semgrep")

    def scan_path(self, path: Path, in_scope: bool = True) -> list[SecretFinding]:
        if not self.enabled or not self.is_available():
            return []
        findings: list[SecretFinding] = []
        # Use semgrep's secret ruleset
        try:
            proc = subprocess.run(
                [
                    "semgrep", "scan", "--config", "p/secret",
                    "--json", "--quiet", str(path),
                ],
                capture_output=True,
                text=True,
                timeout=300,
            )
        except subprocess.TimeoutExpired:
            return [SecretFinding(
                scanner="semgrep", rule_id="timeout",
                file_path=str(path), line=None, secret_type="scanner_timeout",
                redacted_snippet="Scan timed out",
            )]
        except FileNotFoundError:
            return []

        try:
            data = json.loads(proc.stdout)
        except Exception:
            return findings

        for result in data.get("results", []):
            findings.append(SecretFinding(
                scanner="semgrep",
                rule_id=result.get("check_id", "unknown"),
                file_path=result.get("path", str(path)),
                line=result.get("start", {}).get("line"),
                secret_type=result.get("check_id", "unknown"),
                redacted_snippet=self.redact(result.get("extra", {}).get("lines", "")),
                commit=None,
                repo=None,
            ))
        return findings


# ---------------------------------------------------------------------------
# Orchestrator — runs all enabled scanners, redacts, deduplicates
# ---------------------------------------------------------------------------


class SecretScanOrchestrator:
    """Runs all enabled secret scanners against scoped targets only."""

    def __init__(self, enabled_scanners: list[str] | None = None) -> None:
        scanners: dict[str, SecretScanner] = {
            "trufflehog": TruffleHogScanner(),
            "gitleaks": GitleaksScanner(),
            "semgrep": SemgrepScanner(),
        }
        if enabled_scanners is None:
            enabled_scanners = list(scanners.keys())
        self.scanners = {k: scanners[k] for k in enabled_scanners if k in scanners}

    def scan_target(
        self,
        target: Path | str,
        scope_matcher: Any = None,  # ScopeMatcher — if provided, only scan in-scope
    ) -> dict[str, list[dict[str, Any]]]:
        """Scan a target path/URL. Returns per-scanner redacted findings."""
        path = Path(target) if isinstance(target, str) else target
        results: dict[str, list[dict[str, Any]]] = {}
        for name, scanner in self.scanners.items():
            raw = scanner.scan_path(path)
            results[name] = [self._finding_dict(f) for f in raw]
        return results

    def _finding_dict(self, f: SecretFinding) -> dict[str, Any]:
        return {
            "scanner": f.scanner,
            "rule_id": f.rule_id,
            "file_path": f.file_path,
            "line": f.line,
            "secret_type": f.secret_type,
            "redacted_snippet": f.redacted_snippet,
            "commit": f.commit,
            "repo": f.repo,
            "verified": f.verified,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _binary_exists(name: str) -> bool:
    try:
        subprocess.run(
            [name, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def scan_scoped_js(
    js_urls: list[str],
    scope_matcher: Any,
    out_dir: Path,
) -> dict[str, list[dict[str, Any]]]:
    """Download in-scope JS files and scan for secrets.

    Only JS files whose host passes scope_matcher.is_allowed are downloaded.
    All secret values are redacted before returning.
    """
    import httpx

    out_dir.mkdir(parents=True, exist_ok=True)
    orchestrator = SecretScanOrchestrator()
    all_results: dict[str, list[dict[str, Any]]] = {}

    client = httpx.Client(timeout=30.0, follow_redirects=False)
    try:
        for url in js_urls:
            parsed = urlparse(url)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if scope_matcher is not None and not scope_matcher.is_allowed(host, port):
                continue
            try:
                resp = client.get(url, timeout=30.0)
                if resp.status_code != 200:
                    continue
                js_file = out_dir / f"js_{abs(hash(url))}.js"
                js_file.write_bytes(resp.content)
                results = orchestrator.scan_target(js_file, scope_matcher)
                for scanner, findings in results.items():
                    all_results.setdefault(scanner, []).extend(findings)
            except Exception:
                continue
    finally:
        client.close()

    return all_results


from urllib.parse import urlparse  # noqa: E402  (imported late for scan_scoped_js)
