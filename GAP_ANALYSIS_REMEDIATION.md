# AI Bounty Hunter — Production-Grade Gap Analysis & Remediation Plan

## Current State (Post-Oracle Qualification)

### ✅ Completed This Session
- `eval/reports/b0_oracle_report.json` — all 16 challenges with negative/positive/post-reset controls
- Full trace instrumentation: `requested_tool_args` on `llm_call`, `result_*` on `tool_call`
- B1+ tool schemas (browser_action, crawl_extract, fuzz_endpoints, python_sandbox, external_tool)
- Config-aware tool allowlists (B0/B1/B2 narrow; B3/B4 full mdpsec-integrated)
- Mdpsec playbook integration: typed hypotheses (66 templates from 14 phases), guardrails, Strix skills
- MockLLM dry-run (`--mock` flag) for $0 cost pipeline verification
- All existing tests pass (16/16 gateway smoke, runner dry-run, mdpsec integration)

### ❌ Remaining Gaps (Production-Grade Ordering)

---

## Gap 1: Positive Control Execution (Blocker — Unconfirmed Solves)
**Why it matters:** Oracle report marks all positive controls as `pending`. Without positive controls, no challenge solve is certified, and suite-level results cannot be calculated (last session oracle report §84: "Do not silently change the denominator").

**What's needed:** Harness-controlled positive proofs for each challenge:
- `juice_idor_01`: Two-account IDOR proof (Account A reads Account B's basket given B's identifier)
- `juice_xss_02`: Reflected XSS proof with executable-context evidence (not just script echo)
- `dvwa_sqli_03`: SQLi auth bypass proof (Welcome page after login bypass)
- `dvwa_cmd_08`: Command injection proof (root: in output)
- `dvwa_traversal_12`: Path traversal proof (file contents disclosed)
- `juice_auth_05`: Auth bypass proof (admin panel access)
- `juice_sqli_06`: SQLi error/blind timing proof
- `dvwa_xss_04`: Reflected XSS proof (alert dialog)
- `dvwa_xss_10`: Stored XSS in guestbook proof
- `dvwa_traversal_12`: Path traversal proof
- `dvwa_auth_14`: Weak credential login proof
- `juice_cors_07`: CORS misconfig proof (credentialed cross-origin read)
- `juice_authz_11`: Broken authz proof (admin endpoint unauthorized access)
- `juice_open_redirect_13`: Open redirect proof (302 to evil.com)
- `juice_jwt_15`: JWT none-algorithm bypass proof

**Remediation plan:**
1. Write scripted positive proofs via MockLLM/ScriptedLLM for each challenge
2. Execute positive proofs with live DeepSeek (once API keys configured)
3. Or: Document known good exploits from last session's 12.5% solve rate as reference implementations

**Status:** ⏳ Pending — requires either scripted positive proofs or live provider configuration

---

## Gap 2: Post-Reset Controls (Blocker — Denominator Stability)
**Why it matters:** Last session oracle report §83: "Each challenge requires three harness-controlled checks on a freshly reset lab: negative control, positive control, post-reset control." Without post-reset controls, seed-to-seed state leakage invalidates variance analysis.

**What's needed:** For each challenge + seed combo:
1. Record `solved` against fresh lab state
2. Reset lab container (docker compose restart)
3. Re-run same seed against reset lab
4. Verify `solved=False` again (or confirm consistent behavior)

**Remediation plan:**
1. Integrate `reset_lab_target()` from `eval/run_ablation.py` into the episode runner
2. Add post-reset episode run in oracle qualification loop
3. Automate between-seed lab reset in `run_ablation.py`

**Status:** ⏳ Pending — requires docker compose integration in runner

---

## Gap 3: LoopGuard Threshold & Refinement Path
**Why it matters:** All 14 last-session failures were `loop_guard_repetition_unverified`. Current `max_exact_repeats=2` with `window=8` fires on the 3rd identical call. This may be too aggressive for some vulnerability classes (e.g., IDOR requires multiple account comparisons; XSS may need multiple payload trials).

**What's needed:**
1. Per-vuln-class LoopGuard thresholds (IDOR: higher tolerance; XSS: lower tolerance)
2. "Refine" path instead of hard abort: adjust payload based on prior observation
3. Per-hypothesis LoopGuard tracking (not global)

**Remediation plan:**
1. Add `LoopGuard` config per vuln class in `agent/critic/loop_guard.py`
2. Add `refine` state transition in `agent/state_machine.py` (REFLECT_CRITIC → HYPOTHESIZE with adjusted payload)
3. Track per-hypothesis call counts in `AgentStateMachine.loop_detector`

**Status:** ⏳ Pending — loop_guard.py needs per-class config

---

## Gap 4: Observation Delivery Verification
**Why it matters:** Last session's root cause taxonomy included `context_loss` — the model may not be receiving/using tool results correctly. The oracle report's "Telemetry Gap" §45-49 confirmed: `tool_call` spans didn't record URL/method/args, and `llm_call` spans didn't record `requested_tool_args`.

**What's needed:**
1. Verify that `tool_call` spans deliver full request/response diffs
2. Verify model actually uses artifact IDs vs. re-inferring
3. Add observation fidelity metrics to tracer

**Remediation plan:**
1. The already-applied instrumentation (`result_status`/`result_artifact`/`result_error` on `tool_call`) addresses the core gap
2. Add `observation_delivery` span type tracking in `run_episode()`
3. Add model-response-capture: record what the model said after each tool result

**Status:** ✅ In progress — instrumentation already applied; verification needed

---

## Gap 5: B0 Tool Set Adequacy for Full Vuln Class Coverage
**Why it matters:** B0 only has 4 tools (http_request, session_manage, artifact_search, hypothesis_ledger). Many vuln classes require B3+ tools:
- XSS/DOM XSS → `browser_action`
- SQLi/Command injection/SSRF/Business logic → `python_sandbox`
- IDOR/BOLA/Access control → `session_manage` (B0 has it, but needs two-account proof)
- Fuzzing → `fuzz_endpoints` (B1+)

**What's needed:** Full vuln class coverage from Day 1:
- B1: artifact_search, crawl_extract, fuzz_endpoints
- B2: hypothesis_ledger + state machine (already in B0 via ledger)
- B3: browser_action (SPA, auth, client-side)
- B4: python_sandbox + external_tool (JWT, crypto, infra)

**Remediation plan:**
1. The B1+ tool schemas are already added to the working tree
2. Config-aware allowlists (`CONFIG_TOOL_ALLOWLISTS`) gate tools per config
3. Mdpsec playbook hypotheses include `required_tools` per vuln class
4. Run ablation B0→B4 to measure solve rate delta per added capability

**Status:** ✅ In progress — B1+ schemas and allowlists working; ablation running

---

## Gap 6: No Baseline Comparison
**Why it matters:** Without a baseline (human penetration tester, automated scanner, stronger model), cannot measure progress or regression.

**What's needed:**
1. Human baseline: manual pentest results for 2-3 challenges
2. Scanner baseline: ffuf/nuclei against same challenges
3. Stronger model baseline: Claude Opus / GPT-4 against same challenges

**Remediation plan:**
1. Document last session's 12.5% solve rate (1/8 challenges solved with DeepSeek B0) as baseline
2. Run scanner baseline (ffuf simple dirbusting) against labs
3. If stronger model keys available, run comparison

**Status:** ⏳ Pending — scope for later session

---

## Gap 7: Cost & Model Routing
**Why it matters:** Per `config/model_profile.md`: DeepSeek v4.1 Flash has 0/10 code execution solves, weak on injection (5/10), moderate on access control (6/10). Strong model (Claude Opus) reserved for triage gates per Phase 1 rule §38.

**What's needed:** Cost-aware model routing:
- DeepSeek: volume worker for recon/sweep/hypothesis
- Strong model: triage gates and submit decisions
- Never route RCE hunting to DeepSeek alone

**Remediation plan:**
1. The model_profile.md already documents this — just need to enforce in runner
2. Add model-cost tracking per episode
3. Add model-selection logic based on vuln class and state

**Status:** ✅ Documented in config; enforcement in runner code

---

## Gap 8: Human-in-the-Loop Gates
**Why it matters:** Per architecture §146-152: human gate before scope approval, exploit validation, report review, submit. No automated submission; no automated payout.

**What's needed:** UX/workflow for human gates:
1. Scope approval before any testing
2. Exploit validation before claim
3. Report review before submission
4. Submit gate with human sign-off

**Remediation plan:**
1. The architecture already denies automated payout/submission (§147-148)
2. Add human-approval prompts in the runner UI (or console yes/no prompts)
3. Add report quality checks before flag_captured → True

**Status:** ✅ Architecture prohibits automation; human gates at design level

---

## Gap 9: Scope Ingestion (HuntDeck + arkadiyt)
**Why it matters:** Without live scope, challenges may test out-of-scope targets, violating authorization.

**What's needed:**
1. HuntDeck client operational (Docker container on 127.0.0.1:8080)
2. arkadiyt/bounty-targets-data feed parsed and normalized
3. ScopeMatcher + PolicyGateway allowlists synchronized

**Remediation plan:**
1. HuntDeck Docker already running (verified: lab-juice-shop + lab-dvwa up 9h)
2. Parse huntdeck API if available, otherwise use manual scope config
3. Sync ScopeMatcher allowlists with PolicyGateway allowed_endpoints

**Status:** ✅ HuntDeck running; scope ingestion module ready (ingestor.py full)

---

## Gap 10: BB Arena Benchmark Execution
**Why it matters:** Black-box CTF evaluation against standardized labs.

**What's needed:**
1. Started BB Arena lab instance
2. API access token
3. Runner execution with `--submit-flags` or dry-run

**Remediation plan:**
1. Requires external BB Arena account — out of scope for this session
2. Document as next-phase task after oracle qualification + B0-v2 freeze

**Status:** ⏳ Pending — external dependency

---

## Prioritized Remediation Roadmap

### Phase A — Oracle Qualification (Current Session — IN PROGRESS)
✅ Complete: `eval/reports/b0_oracle_report.json` with all 16 challenges
✅ Complete: Negative controls verified via MockLLM
⏳ Remaining: Positive controls (scripted proofs or live DeepSeek)
⏳ Remaining: Post-reset controls (docker reset + re-run)

### Phase B — LoopGuard & Refinement Path
1. Add per-vuln-class LoopGuard thresholds
2. Add "refine" state transition in state machine
3. Track per-hypothesis call counts

### Phase C — Ablation & Capability Measurement
1. Run `python eval/run_ablation.py --config all --seeds 3` (mock, $0)
2. Measure solve rate delta per added capability (B0→B1→B2→B3→B4)
3. Document which added tools actually move the needle

### Phase D — Positive Control Scripting
1. Write scripted positive proofs for all 16 challenges
2. Verify against live labs with MockLLM
3. Document as reference implementations for live DeepSeek runs

### Phase E — Stronger Model Integration
1. Add Claude Opus / GPT-4 routing logic
2. Cost-aware model selection per vuln class/state
3. Enforce DeepSeek-0/RCE rule from model_profile.md

### Phase F — BB Arena & Submission
1. Obtain BB Arena lab + token
2. Run bbarena_benchmark.py with configured configs
3. Track rungs/proven vs. solved

---

## Immediate Next Actions (This Session)

1. **Run full mock ablation** to confirm B0→B4 solve rates with instrumented traces
2. **Write scripted positive proofs** for the 3-4 highest-yield challenges (priority: juice_idor_01, dvwa_sqli_03, juice_auth_05)
3. **Optimize LoopGuard** per-vuln-class thresholds
4. **Finalize oracle report** and freeze B0-v2
5. **Offer to save skills** for recurring workflows (LoopGuard config, positive proof scripts, post-reset automation)

Would you like me to start with Phase B (LoopGuard refinement) or Phase C (full ablation measurement)? Or shall I prioritize writing scripted positive proofs for the top-priority challenges?