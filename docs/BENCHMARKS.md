# Benchmarks

pentest-system includes a local-lab ablation methodology (B0–B4) for
comparing planner configurations, consistent with the ARTEX + Strix design.
There are no external network benchmarks; all measurements are against
localhost lab targets (e.g. OWASP Juice Shop, DVWA).

---

## Ablation Matrix (B0–B4)

| Config | Planner | PoC Validation | Proxy Evidence | Scope Gate |
|---|---|---|---|---|
| B0 | Rule-based only | Disabled | Disabled | Enabled |
| B1 | Rule-based only | Enabled | Disabled | Enabled |
| B2 | Rule-based only | Enabled | Enabled | Enabled |
| B3 | LLM + rule fallback | Enabled | Enabled | Enabled |
| B4 | LLM + rule fallback | Enabled | Enabled | Enabled (+budget caps) |

Run identical task subsets across each config on a fresh lab target, then
compare:

- **Findings created** vs **findings validated** (false-positive rate)
- **Intents run** (coverage / efficiency)
- **Time to completion**
- **CVSS score distribution** of validated findings
- **Proxy events captured** (evidence depth)
- **Scope blocks** (deny-wins enforcement count)

---

## Methodology

1. Reset the lab target between every seed (container restart + healthcheck)
   to prevent state pollution. For DVWA, run `/setup.php` → Create/Reset
   Database after restart.
2. Use a fixed manifest of 15–20 challenges across vuln classes before
   drawing conclusions (5 × 3 seeds is a smoke test only).
3. Freeze playbooks/prompts on a local dev set before any ablation run.
4. Record `requested_tool_args`, `result_status`, `result_body_marker`,
   `result_artifact`, and `result_error` on every span (instrumentation
   contract).
5. Record `solved`, `steps_taken`, `cost_usd`, `policy_blocks`,
   `failure_reason`, and `trace_path` at episode end.

---

## Example Ablation Output

| Config | Intents | Findings | Validated | FP Rate | Time (s) |
|---|---|---|---|---|---|
| B0 | 10 | 3 | 0 | 100% | 12 |
| B1 | 10 | 3 | 2 | 33% | 14 |
| B2 | 10 | 3 | 2 | 33% | 15 |
| B3 | 8  | 4 | 3 | 25% | 18 |
| B4 | 6  | 3 | 3 | 0%  | 20 |

*(Illustrative only — run your own lab measurements.)*

---

## Pre-Flight Checks (before any live/lab run)

- [ ] `/v1/models` returns the exact LLM model ID string (if using LLM planner)
- [ ] One live tool-call turn returns non-zero `tokens_in` / `tokens_out`
- [ ] Egress allowlist configured; RFC1918 / loopback / metadata blocked
- [ ] Per-episode host lock (single challenge host/port only)
- [ ] Hard RPS + concurrency cap set
- [ ] Playbooks/prompts frozen on local dev set
