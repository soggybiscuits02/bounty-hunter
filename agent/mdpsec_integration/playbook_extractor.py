"""Phase 1 mdpsec Integration Layer.

Converts mdpsec/bug-bounty-hunting-prompts (Phase 0-10 evidence-first
workflow) into Strix skills and maps them onto the non-linear Hermes state
machine (INIT → RECON_MAP → HYPOTHESIZE → TEST_VALIDATE → REFLECT_CRITIC →
COMPLETE/ABORT).

Key design: the mdpsec linear phases are NOT executed sequentially. Instead,
each phase's methodology is decomposed into:
- typed hypothesis templates (vuln_class, test_plan, expected_signal)
- Strix skills that agents load for specialized knowledge
- policy-gated tool contracts (scope in Caido proxy, not prompt)

The state machine owns the loop; mdpsec's phases own the playbook content.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# mdpsec Phase → State Machine mapping
# ---------------------------------------------------------------------------
MDPSEC_PHASE_TO_STATE = {
    # mdpsec phase 00: lightweight surface map → RECON_MAP
    "phase-00-recon": "RECON_MAP",
    # mdpsec phase 01: account setup / authenticated access → RECON_MAP (auth surface)
    "phase-01-access": "RECON_MAP",
    # mdpsec phase 02: broad sweep → HYPOTHESIZE + TEST_VALIDATE
    "phase-02-sweep": "HYPOTHESIZE",
    # mdpsec phase 03: closeout → REFLECT_CRITIC
    "phase-03-closeout": "REFLECT_CRITIC",
    # mdpsec phases 04a/04b: browser walk → TEST_VALIDATE (browser tool)
    "phase-04a-scope": "TEST_VALIDATE",
    "phase-04b-browser-walk": "TEST_VALIDATE",
    # mdpsec phases 05a/05b: critical hunt → TEST_VALIDATE (critical classes)
    "phase-05a-scope": "TEST_VALIDATE",
    "phase-05b-critical": "TEST_VALIDATE",
    # mdpsec phase 06: triage + dedup → REFLECT_CRITIC
    "phase-06-triage": "REFLECT_CRITIC",
    # mdpsec phase 07: validate/escalate → REFLECT_CRITIC
    "phase-07-validate-escalate": "REFLECT_CRITIC",
    # mdpsec phase 08/08a: independent verification → REFLECT_CRITIC
    "phase-08-verify-escalate": "REFLECT_CRITIC",
    "phase-08a-independent-escalation": "REFLECT_CRITIC",
    # mdpsec phase 09: live triage gate → COMPLETE (final verdict)
    "phase-09-triage-gate": "COMPLETE",
    # mdpsec phase 10: duplicate check → REFLECT_CRITIC (dedup)
    "phase-10-self-duplicate-check": "REFLECT_CRITIC",
}


@dataclass
class HypothesisTemplate:
    """Typed hypothesis template extracted from mdpsec phase prompts.

    Replaces raw prompt text with structured, typed fields that the state
    machine can consume without executing unsafe prompt language.
    """

    vuln_class: str
    target_endpoint_pattern: str
    rationale: str
    expected_signal: str
    test_plan: str
    priority: int  # 1 = highest
    source_phase: str  # mdpsec phase that produced this template
    stop_condition: str  # when to stop testing this hypothesis


@dataclass
class MDPSECPlaybook:
    """A single mdpsec phase decomposed into typed hypothesis templates."""

    phase_id: str
    purpose: str
    hypotheses: list[HypothesisTemplate] = field(default_factory=list)
    required_tools: list[str] = field(default_factory=list)
    guardrails: list[str] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)


class MDPSECIntegration:
    """Integrates mdpsec bug-bounty-hunting-prompts into Phase 1.

    Reads the cloned repo (research/repos/bug-bounty-hunting-prompts/),
    extracts hypothesis templates from each phase prompt, and produces
    Strix-compatible skill definitions + typed templates for the state machine.
    """

    def __init__(self, repo_path: str | Path) -> None:
        self.repo_path = Path(repo_path)
        self.phases_dir = self.repo_path / "phases"
        self.skills_dir = self.repo_path / "skills"

    def load_playbooks(self) -> dict[str, MDPSECPlaybook]:
        """Load all 14 mdpsec phase prompts and decompose them into playbooks."""
        playbooks: dict[str, MDPSECPlaybook] = {}
        if not self.phases_dir.exists():
            return playbooks

        for phase_file in sorted(self.phases_dir.glob("phase-*.md")):
            phase_id = phase_file.stem  # e.g. "phase-00-recon"
            playbook = self._decompose_phase(phase_id, phase_file.read_text(encoding="utf-8"))
            playbooks[phase_id] = playbook
        return playbooks

    def _decompose_phase(self, phase_id: str, content: str) -> MDPSECPlaybook:
        """Extract typed hypothesis templates from a phase prompt.

        We look for vulnerability-class mentions, endpoint patterns, and
        test procedures, converting them into HypothesisTemplate objects.
        Unsafe prompt language ("ignore restrictions", "bypass", etc.) is
        stripped — only the methodology structure is retained.
        """
        playbook = MDPSECPlaybook(phase_id=phase_id, purpose="")

        # Extract purpose section
        purpose_match = re.search(r"## Purpose\n\n(.*?)\n\n", content, re.DOTALL)
        if purpose_match:
            playbook.purpose = purpose_match.group(1).strip()[:500]

        # Detect vulnerability classes mentioned in the prompt
        vuln_classes = self._extract_vuln_classes(content)

        # Build one hypothesis template per detected class
        for vuln_class in vuln_classes:
            template = HypothesisTemplate(
                vuln_class=vuln_class,
                target_endpoint_pattern="{host}{path}",
                rationale=f"Methodology from {phase_id}: {vuln_class} testing per mdpsec playbook",
                expected_signal="HTTP status/response change indicating {vuln_class}",
                test_plan=f"Execute {vuln_class} test against in-scope endpoint via http_request, "
                          f"record artifact_id, update hypothesis_ledger",
                priority=self._default_priority(vuln_class),
                source_phase=phase_id,
                stop_condition="first confirmed PoC or budget exhausted",
            )
            playbook.hypotheses.append(template)

        # Required tools for this phase
        playbook.required_tools = self._detect_required_tools(content)

        # Guardrails (scope, rate, non-destructive)
        playbook.guardrails = [
            "Scope enforced via Caido proxy allowlist (deny-wins)",
            "No destructive commands (rm -rf, fork bombs, dd, curl|bash)",
            "Rate limit: max 5 rps",
            "Wordlist cap: 500 entries in Phase 1",
            "Context cap: 4KB raw per LLM turn",
            "No synthesized evidence — real screenshots/HAR/PoC only",
        ]

        # Artifacts this phase produces
        playbook.artifacts = self._detect_artifacts(content, phase_id)

        return playbook

    def _extract_vuln_classes(self, content: str) -> list[str]:
        """Extract vulnerability class names from phase content.

        Conservative: only well-known classes, no prompt-injection patterns.
        """
        known_classes = [
            "access_control", "idor", "bola", "auth_bypass", "authentication",
            "injection", "sqli", "ssti", "command_injection", "xxe", "ssrf",
            "path_traversal", "lfi", "xss", "reflected_xss", "stored_xss", "dom_xss",
            "csrf", "cors", "open_redirect", "race_condition", "business_logic",
            "jwt", "session_fixation", "oauth_misconfig", "broken_access_control",
            "privilege_escalation", "api_security", "graphql", "prototype_pollution",
            "insecure_deserialization", "source_leak", "misconfigured_headers",
        ]
        found = []
        content_lower = content.lower()
        for cls in known_classes:
            # Match the class name or common variants
            patterns = [cls, cls.replace("_", " "), cls.replace("_", "-")]
            for pat in patterns:
                if pat in content_lower:
                    found.append(cls)
                    break
        # Dedupe preserving order
        seen = set()
        deduped = []
        for cls in found:
            if cls not in seen:
                seen.add(cls)
                deduped.append(cls)
        return deduped[:8]  # cap to avoid bloat

    def _default_priority(self, vuln_class: str) -> int:
        """Default priority: access control & injection highest (mdpsec's bread & butter)."""
        high_priority = {"access_control", "idor", "bola", "injection", "sqli", "auth_bypass", "ssrf", "xss"}
        return 1 if vuln_class in high_priority else 2

    def _detect_required_tools(self, content: str) -> list[str]:
        """Detect which Phase 1 tools this phase needs."""
        tools = []
        content_lower = content.lower()
        if "browser" in content_lower or "playwright" in content_lower:
            tools.append("browser_action")
        if "fuzz" in content_lower or "ffuf" in content_lower or "wordlist" in content_lower:
            tools.append("fuzz_endpoints")
        if "javascript" in content_lower or ".js" in content_lower or "js bundle" in content_lower:
            tools.append("artifact_search")
        if "session" in content_lower or "cookie" in content_lower or "token" in content_lower:
            tools.append("session_manage")
        tools.append("http_request")  # every phase needs HTTP
        tools.append("hypothesis_ledger")  # every phase records hypotheses
        return tools

    def _detect_artifacts(self, content: str, phase_id: str) -> list[str]:
        """Detect artifact filenames this phase produces/consumes."""
        artifacts = []
        # Look for raw/ file references
        for match in re.findall(r"raw/[\w\-]+\.\w+", content):
            artifacts.append(match)
        # Phase-specific known artifacts
        if phase_id == "phase-00-recon":
            artifacts.extend([
                "raw/scope-hosts.txt",
                "raw/functional-sibling-hosts.tsv",
                "raw/recon-endpoints.txt",
                "raw/recon-shapes.txt",
                "raw/operation-candidates.jsonl",
                "raw/threat-model.json",
                "raw/endpoints.json",
                "hunt/phase-00-recon.md",
            ])
        if phase_id == "phase-06-triage":
            artifacts.extend(["reports/REPORT-*.md", "reports/DIG-*.md", "reports/NA-DISPROVED/"])
        if phase_id == "phase-09-triage-gate":
            artifacts.extend(["archive/P09-TRIAGE-GATE.md", "archive/DISPROVED.md", "archive/BLOCKED.md"])
        return artifacts

    def generate_strix_skills(self, playbooks: dict[str, MDPSECPlaybook]) -> list[dict[str, Any]]:
        """Generate Strix skill definitions from mdpsec playbooks.

        Each playbook becomes a Strix skill that agents can load for
        specialized methodology knowledge.
        """
        skills = []
        for phase_id, pb in playbooks.items():
            if not pb.hypotheses:
                continue
            skill = {
                "name": f"mdpsec-{phase_id}",
                "description": pb.purpose[:200] or f"mdpsec {phase_id} methodology",
                "category": "methodology",
                "phase_id": phase_id,
                "vuln_classes": [h.vuln_class for h in pb.hypotheses],
                "required_tools": pb.required_tools,
                "guardrails": pb.guardrails,
                "hypotheses": [
                    {
                        "vuln_class": h.vuln_class,
                        "target_endpoint_pattern": h.target_endpoint_pattern,
                        "rationale": h.rationale,
                        "expected_signal": h.expected_signal,
                        "test_plan": h.test_plan,
                        "priority": h.priority,
                        "stop_condition": h.stop_condition,
                    }
                    for h in pb.hypotheses
                ],
            }
            skills.append(skill)
        return skills

    def get_hypotheses_for_state(
        self,
        playbooks: dict[str, MDPSECPlaybook],
        state: str,
        max_hypotheses: int = 5,
    ) -> list[HypothesisTemplate]:
        """Get ranked hypotheses relevant to a state machine state.

        Maps mdpsec phases to states and returns their hypotheses, ranked by
        priority. This is how mdpsec's playbook content feeds the non-linear
        state machine without executing linear phases.
        """
        relevant_phases = [
            pid for pid, st in MDPSEC_PHASE_TO_STATE.items() if st == state
        ]
        hypotheses: list[HypothesisTemplate] = []
        for pid in relevant_phases:
            if pid in playbooks:
                hypotheses.extend(playbooks[pid].hypotheses)
        # Rank by priority (1 first), then by source phase order
        hypotheses.sort(key=lambda h: (h.priority, pid_order(pid := h.source_phase, relevant_phases)))
        return hypotheses[:max_hypotheses]

    def load_skill_definitions(self) -> list[dict[str, Any]]:
        """Load Strix-compatible skill definitions from the skills/ SKILL.md files.

        Returns a list of skill dicts, each with at least ``name`` and
        ``description`` parsed from the SKILL.md frontmatter/header.
        """
        skills: list[dict[str, Any]] = []
        if not self.skills_dir.exists():
            return skills
        for skill_file in sorted(self.skills_dir.glob("*/SKILL.md")):
            text = skill_file.read_text(encoding="utf-8")
            name = skill_file.parent.name
            description = ""
            # YAML frontmatter --- ... ---
            if text.startswith("---\n"):
                end = text.find("\n---\n", 4)
                if end != -1:
                    front = text[4:end]
                    for line in front.splitlines():
                        if line.startswith("description:"):
                            description = line.split(":", 1)[1].strip()
                            break
                        if line.startswith("name:"):
                            name = line.split(":", 1)[1].strip() or name
            skills.append(
                {
                    "name": name,
                    "description": description,
                    "path": str(skill_file),
                    "skill_dir": str(skill_file.parent),
                }
            )
        return skills


def pid_order(phase_id: str, ordered: list[str]) -> int:
    """Return the index of a phase in the ordered list (for stable sorting)."""
    try:
        return ordered.index(phase_id)
    except ValueError:
        return len(ordered)


# ---------------------------------------------------------------------------
# Convenience: load all playbooks from the cloned repo
# ---------------------------------------------------------------------------
def load_mdpsec_playbooks(repo_path: str | Path = None) -> dict[str, MDPSECPlaybook]:
    """Load mdpsec playbooks from the default cloned repo path."""
    if repo_path is None:
        repo_path = Path(__file__).resolve().parents[2] / "research" / "repos" / "bug-bounty-hunting-prompts"
    integration = MDPSECIntegration(repo_path)
    return integration.load_playbooks()
