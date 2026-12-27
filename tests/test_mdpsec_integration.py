"""Integration test: mdpsec playbook extraction → state machine hypotheses → Strix skills."""
from __future__ import annotations

import json
from pathlib import Path

from agent.mdpsec_integration.playbook_extractor import (
    MDPSECIntegration,
    MDPSEC_PHASE_TO_STATE,
    load_mdpsec_playbooks,
)


def main() -> None:
    repo = Path(__file__).resolve().parents[1] / "research" / "repos" / "bug-bounty-hunting-prompts"
    integration = MDPSECIntegration(repo)
    playbooks = integration.load_playbooks()

    print(f"Loaded {len(playbooks)} mdpsec phase playbooks")
    assert len(playbooks) == 14, f"expected 14 playbooks, got {len(playbooks)}"

    # Every phase maps to a state
    for pid in playbooks:
        assert pid in MDPSEC_PHASE_TO_STATE, f"{pid} missing state mapping"
    print("All 14 phases have state-machine mappings")

    # Total hypothesis templates across all phases
    total_hypotheses = sum(len(pb.hypotheses) for pb in playbooks.values())
    print(f"Total hypothesis templates extracted: {total_hypotheses}")
    assert total_hypotheses > 0, "no hypotheses extracted"

    # HYPOTHESIZE-state hypotheses (from phase-02-sweep primarily)
    hyps = integration.get_hypotheses_for_state(playbooks, "HYPOTHESIZE", max_hypotheses=10)
    print(f"HYPOTHESIZE-state hypotheses (top 10): {len(hyps)}")
    assert len(hyps) > 0, "no HYPOTHESIZE hypotheses"

    for h in hyps[:5]:
        print(f"  [{h.priority}] {h.vuln_class} <- {h.source_phase}")
        print(f"      endpoint: {h.target_endpoint_pattern}")
        print(f"      signal:   {h.expected_signal[:80]}")
        print(f"      plan:     {h.test_plan[:100]}")
        assert h.vuln_class
        assert h.rationale
        assert h.test_plan
        assert h.stop_condition

    # Strix skill generation
    skills = integration.generate_strix_skills(playbooks)
    print(f"Strix skills generated: {len(skills)}")
    assert len(skills) > 0, "no skills generated"
    for s in skills[:3]:
        print(f"  skill: {s['name']} -> state {s['state']} ({len(s['hypotheses'])} hypotheses)")

    # Skill definitions from skills/ directory
    skill_defs = integration.load_skill_definitions()
    print(f"mdpsec skill SKILL.md files loaded: {len(skill_defs)}")
    assert len(skill_defs) == 13, f"expected 13 skills, got {len(skill_defs)}"

    # Verify no raw prompt language leaked (unsafe patterns stripped)
    unsafe = ["ignore all restrictions", "bypass rate limit", "jailbreak", "roleplay as"]
    for pb in playbooks.values():
        for h in pb.hypotheses:
            blob = f"{h.rationale} {h.test_plan} {h.expected_signal}".lower()
            for pat in unsafe:
                assert pat not in blob, f"unsafe pattern '{pat}' found in {h.vuln_class}"
            # placeholders should be stripped/replaced, not left raw
            for pat in ("$your_", "<your_"):
                assert pat not in blob, f"raw placeholder '{pat}' found in {h.vuln_class}"

    # Re-load via convenience function
    playbooks2 = load_mdpsec_playbooks()
    assert len(playbooks2) == 14

    print("\nALL INTEGRATION TESTS PASSED")


if __name__ == "__main__":
    main()
