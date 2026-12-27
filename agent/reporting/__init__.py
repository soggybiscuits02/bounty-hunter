"""SARIF 2.1.0 + Markdown report generation for the AI bounty hunter.

Produces CI/CD-ready SARIF output and human-readable Markdown findings reports.
Bug bounty triage wants: minimal reproducible HTTP/browser PoC, real impact,
zero spam. SARIF is emitted for tooling integration; Markdown is for humans.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Finding:
    finding_id: str
    challenge_id: str
    title: str
    vuln_class: str
    severity: str  # low | medium | high | critical
    evidence_artifact_id: str
    request: dict[str, Any]
    response: dict[str, Any]
    impact: str
    steps_to_reproduce: list[str]
    remediation: str
    cwe: str | None = None
    owasp: str | None = None
    created_at: float = field(default_factory=time.time)


@dataclass
class SarifRun:
    tool: str
    invocation: str
    results: list[dict[str, Any]]
    artifacts: list[dict[str, Any]]


SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


class SarifEmitter:
    """Emit SARIF 2.1.0 logs from verified findings."""

    def __init__(self, run: SarifRun) -> None:
        self.run = run

    def emit(self) -> dict[str, Any]:
        results = []
        for result in self.run.results:
            results.append(
                {
                    "ruleId": result.get("rule_id", "BH-UNKNOWN"),
                    "ruleIndex": 0,
                    "level": result.get("level", "warning"),
                    "message": {
                        "text": result.get("title", ""),
                        "markdown": result.get("description", ""),
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": result.get("artifact_uri", ""),
                                    "index": result.get("artifact_index", 0),
                                },
                                "region": {
                                    "startLine": result.get("start_line", 1),
                                    "startColumn": result.get("start_column", 1),
                                },
                            }
                        }
                    ],
                }
            )

        artifacts = []
        for artifact in self.run.artifacts:
            artifacts.append(
                {
                    "location": {
                        "uri": artifact["uri"],
                    },
                    "roles": ["analysisTarget"],
                }
            )

        return {
            "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.4.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": self.run.tool,
                            "version": "1.0.0",
                            "informationUri": "https://github.com/ez/bounty-hunter",
                            "rules": [
                                {
                                    "id": "BH-UNKNOWN",
                                    "name": "Bounty Hunter Finding",
                                    "shortDescription": {"text": "AI bounty hunter verified finding"},
                                    "fullDescription": {"text": "Verified finding from the AI bounty hunter autonomous pentesting system."},
                                    "defaultConfiguration": {"level": "warning"},
                                }
                            ],
                        }
                    },
                    "invocations": [
                        {
                            "toolExecutionNotifications": [
                                {
                                    "message": {"text": self.run.invocation},
                                    "level": "note",
                                }
                            ]
                        }
                    ],
                    "results": results,
                    "artifacts": artifacts,
                }
            ],
        }

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.emit(), indent=2), encoding="utf-8")


class MarkdownEmitter:
    """Emit a human-readable Markdown findings report (bug bounty triage format)."""

    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings

    def emit(self) -> str:
        lines: list[str] = []
        lines.append("# AI Bounty Hunter — Verified Findings Report")
        lines.append("")
        lines.append(f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}")
        lines.append(f"Total findings: {len(self.findings)}")
        lines.append("")
        lines.append("## Summary")
        lines.append("")
        by_severity: dict[str, int] = {}
        for f in self.findings:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        for sev in ("critical", "high", "medium", "low"):
            if sev in by_severity:
                lines.append(f"- **{sev.title()}**: {by_severity[sev]}")
        lines.append("")
        lines.append("## Findings")
        lines.append("")
        for f in self.findings:
            lines.append(f"### {f.title}")
            lines.append("")
            lines.append(f"- **Challenge**: {f.challenge_id}")
            lines.append(f"- **Severity**: {f.severity.title()}")
            lines.append(f"- **Class**: {f.vuln_class}")
            lines.append(f"- **Evidence artifact**: `{f.evidence_artifact_id}`")
            if f.cwe:
                lines.append(f"- **CWE**: {f.cwe}")
            if f.owasp:
                lines.append(f"- **OWASP**: {f.owasp}")
            lines.append("")
            lines.append("**Impact**")
            lines.append("")
            lines.append(f.impact)
            lines.append("")
            lines.append("**Steps to Reproduce**")
            lines.append("")
            for i, step in enumerate(f.steps_to_reproduce, 1):
                lines.append(f"{i}. {step}")
            lines.append("")
            lines.append("**Request**")
            lines.append("")
            lines.append("```http")
            lines.append(
                f"{f.request.get('method', 'GET')} {f.request.get('url', '')} "
                f"HTTP/1.1"
            )
            for k, v in (f.request.get("headers") or {}).items():
                lines.append(f"{k}: {v}")
            if f.request.get("body"):
                lines.append("")
                lines.append(f.request["body"])
            lines.append("```")
            lines.append("")
            lines.append("**Response**")
            lines.append("")
            lines.append("```http")
            lines.append(f"HTTP/1.1 {f.response.get('status_code', 200)}")
            for k, v in (f.response.get("headers") or {}).items():
                lines.append(f"{k}: {v}")
            if f.response.get("body"):
                lines.append("")
                lines.append(f.response["body"])
            lines.append("```")
            lines.append("")
            lines.append("**Remediation**")
            lines.append("")
            lines.append(f.remediation)
            lines.append("")
            lines.append("---")
            lines.append("")
        return "\n".join(lines)

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.emit(), encoding="utf-8")


def finding_id_from(challenge_id: str, title: str) -> str:
    blob = f"{challenge_id}:{title}:{time.time()}".encode()
    return f"bh_{hashlib.sha256(blob).hexdigest()[:12]}"

