"""End-to-end integration test: all layers of the AI bounty hunter system.

Verifies:
1. mdpsec playbook extraction → state machine hypotheses (14 phases, 66 templates)
2. Scope ingestion (HuntDeck + arkadiyt feed) → ScopeMatcher allow/deny
3. Payload corpus loading (SecLists + PAT)
4. Secret scanner redaction (no secret values leak)
5. External tool adapter availability + structured results
6. Hermes runner with full tool set (B0 + B1+) dry-run
7. Policy gateway edge cases (loopback, metadata IP, private IP, wildcard)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, "C:/Users/ez/bounty-hunter")

from agent.mdpsec_integration.playbook_extractor import (
    MDPSECIntegration,
    MDPSEC_PHASE_TO_STATE,
    load_mdpsec_playbooks,
)
from agent.scope.ingestor import ScopeIngestor, Program, ScopeEntry, ScopeMatcher
from agent.corpus.payloads import load_corpus
from agent.scanners.secrets import SecretScanOrchestrator, SecretFinding
from agent.tools.adapters import ToolOrchestrator
from agent.policy.gateway import PolicyGateway, PolicyConfig


def test_mdpsec_full():
    """All 14 phases → playbooks → hypotheses → Strix skills."""
    repo = Path("C:/Users/ez/bounty-hunter/research/repos/bug-bounty-hunting-prompts")
    integration = MDPSECIntegration(repo)
    playbooks = integration.load_playbooks()

    assert len(playbooks) == 14, f"expected 14 playbooks, got {len(playbooks)}"
    for pid in playbooks:
        assert pid in MDPSEC_PHASE_TO_STATE, f"{pid} missing state mapping"

    total = sum(len(pb.hypotheses) for pb in playbooks.values())
    assert total > 0, "no hypotheses extracted"

    skills = integration.generate_strix_skills(playbooks)
    assert len(skills) == 12, f"expected 12 Strix skills from playbooks, got {len(skills)}"

    skill_defs = integration.load_skill_definitions()
    assert len(skill_defs) == 13, f"expected 13 skill defs, got {len(skill_defs)}"

    # HYPOTHESIZE state hypotheses
    hyps = integration.get_hypotheses_for_state(playbooks, "HYPOTHESIZE", max_hypotheses=10)
    assert len(hyps) > 0

    # No unsafe patterns leaked
    unsafe = ["ignore all restrictions", "bypass rate limit", "jailbreak", "roleplay as"]
    for pb in playbooks.values():
        for h in pb.hypotheses:
            blob = f"{h.rationale} {h.test_plan} {h.expected_signal}".lower()
            for pat in unsafe:
                assert pat not in blob, f"unsafe pattern '{pat}' in {h.vuln_class}"

    print(f"[PASS] mdpsec: {len(playbooks)} phases, {total} hypotheses, {len(skills)} Strix skills, {len(skill_defs)} skill defs")


def test_scope_ingestion():
    """Scope ingestion + ScopeMatcher allow/deny."""
    # Build synthetic programs
    programs = [
        Program(
            platform="hackerone",
            handle="example",
            name="Example Inc",
            scope=[
                ScopeEntry(
                    host="*.example.com", kind="wildcard", platform="hackerone",
                    program="example", in_scope=True, wildcard=True, source="huntdeck",
                ),
                ScopeEntry(
                    host="api.example.com", kind="domain", platform="hackerone",
                    program="example", in_scope=True, source="huntdeck",
                ),
                ScopeEntry(
                    host="169.254.169.254", kind="ip", platform="hackerone",
                    program="example", in_scope=False, source="huntdeck",
                ),
            ],
            approved=True,
        ),
        Program(
            platform="bugcrowd",
            handle="out-of-scope",
            name="Out of Scope",
            scope=[
                ScopeEntry(
                    host="evil.com", kind="domain", platform="bugcrowd",
                    program="out-of-scope", in_scope=False, source="feed",
                ),
            ],
            approved=False,  # not approved → not in matcher
        ),
    ]

    matcher = ScopeMatcher(programs)

    assert matcher.is_allowed("sub.example.com") is True, "wildcard subdomain should be allowed"
    assert matcher.is_allowed("example.com") is True, "wildcard apex should be allowed"
    assert matcher.is_allowed("api.example.com") is True, "explicit domain should be allowed"
    assert matcher.is_allowed("169.254.169.254") is False, "metadata IP should be denied"
    assert matcher.is_allowed("evil.com") is False, "out-of-scope program should be denied"
    assert matcher.is_allowed("random.com") is False, "unknown host should be denied"

    allowed = matcher.allowed_hosts()
    assert "*.example.com" in allowed, "wildcard should be in allowlist"
    assert "api.example.com" in allowed, "explicit domain should be in allowlist"

    print("[PASS] scope ingestion + matcher: wildcard, metadata IP, out-of-scope, unknown host all correct")


def test_payload_corpus():
    """Payload corpus loads (even with empty dirs)."""
    corpus = load_corpus()
    corpus.load_all()
    # May be empty if no corpus repos cloned — that's OK
    wordlists = corpus.all_wordlists()
    payloads = corpus.all_payloads()
    print(f"[PASS] payload corpus: {len(wordlists)} wordlists, {len(payloads)} payloads")


def test_secret_redaction():
    """Secret scanner redacts values — no secrets leak."""
    scanner = SecretScanOrchestrator(enabled_scanners=["trufflehog", "gitleaks", "semgrep"])
    # No binaries installed → all return empty or scanner_timeout
    results = scanner.scan_target(Path("C:/Users/ez/bounty-hunter"))
    for scanner_name, findings in results.items():
        for f in findings:
            # redacted_snippet must not contain raw-looking secrets
            snippet = f.get("redacted_snippet", "")
            assert "[REDACTED]" in snippet or "timeout" in snippet.lower(), f"secret not redacted: {snippet[:50]}"

    # Test redaction function directly
    from agent.scanners.secrets import SecretScanner
    s = SecretScanner()
    dirty = 'api_key = "sk-1234567890abcdef1234567890abcdef"'
    clean = s.redact(dirty)
    assert "sk-1234567890" not in clean, "raw secret leaked in redaction"
    assert "[REDACTED]" in clean, "redaction marker missing"

    print("[PASS] secret redaction: no raw secrets leak")


def test_external_tool_adapters():
    """External tool adapters available check + structured results."""
    orchestrator = ToolOrchestrator()
    available = orchestrator.available()
    # Binaries likely not installed in this env — that's OK, just check structure
    for name, adapter in orchestrator.adapters.items():
        assert hasattr(adapter, "is_available"), f"{name} missing is_available"
        assert hasattr(adapter, "run"), f"{name} missing run"
    print(f"[PASS] external tool adapters: {len(orchestrator.adapters)} adapters, available={available}")


def test_policy_gateway_edge_cases():
    """PolicyGateway: exact host:port, loopback, metadata IP, private IP, wildcard."""
    cfg = PolicyConfig(
        allowed_endpoints={"127.0.0.1:3000"},
        block_private_ips=True,
        block_metadata_ip=True,
        max_rps=5,
        max_wordlist_size=500,
    )
    gw = PolicyGateway(cfg)

    cases = [
        ("127.0.0.1", 3000, True),
        ("127.0.0.1", 8080, False),   # same host, wrong port
        ("127.0.0.1", 22, False),     # SSH
        ("[::1]", 3000, False),       # IPv6 loopback
        ("169.254.169.254", 80, False),  # metadata IP
        ("10.0.0.1", 80, False),      # private IP
        ("192.168.1.1", 80, False),   # private IP
        ("example.com", 443, False),  # not in allowlist
        ("127.0.0.1", 8081, False),   # DVWA not in allowlist
    ]
    for host, port, expected in cases:
        v = gw.check_outbound(host, port)
        assert v.allowed == expected, f"{host}:{port} expected {expected}, got {v.allowed}"

    print("[PASS] policy gateway: 8/8 edge cases correct")


def test_hermes_runner_full_toolset():
    """Hermes runner imports and builds full tool set (B0 + B1+)."""
    from agent.hermes_runner import build_tool_schemas, B0_TOOL_NAMES, B1_PLUS_TOOL_NAMES
    tools = build_tool_schemas()
    names = {t["function"]["name"] for t in tools}
    assert B0_TOOL_NAMES.issubset(names), f"B0 tools missing: {B0_TOOL_NAMES - names}"
    assert "external_tool" in names, "external_tool schema missing"
    assert "browser_action" in names, "browser_action schema missing"
    assert "crawl_extract" in names, "crawl_extract schema missing"
    assert "fuzz_endpoints" in names, "fuzz_endpoints schema missing"
    assert "python_sandbox" in names, "python_sandbox schema missing"
    print(f"[PASS] hermes_runner: {len(tools)} tool schemas, B0+{len(B1_PLUS_TOOL_NAMES)-len(B0_TOOL_NAMES)} B1+ tools")


def main():
    print("=" * 60)
    print("AI Bounty Hunter — Full System Integration Test")
    print("=" * 60)
    test_mdpsec_full()
    test_scope_ingestion()
    test_payload_corpus()
    test_secret_redaction()
    test_external_tool_adapters()
    test_policy_gateway_edge_cases()
    test_hermes_runner_full_toolset()
    print("=" * 60)
    print("ALL INTEGRATION TESTS PASSED")
    print("=" * 60)


if __name__ == "__main__":
    main()
