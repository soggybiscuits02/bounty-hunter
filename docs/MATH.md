# Mathematics

pentest-system applies three quantitative models: CVSS scoring, severity
mapping, and cost accounting. All are deterministic and auditable.

---

## CVSS Scoring (v3.1 qualitative mapping)

The system maps qualitative severity to a CVSS base score via
`cvss_from_severity()` in `pentest_system/report.py`:

| Severity | CVSS Score |
|---|---|
| `info` | 0.0 |
| `low` | 3.9 |
| `medium` | 6.9 |
| `high` | 8.8 |
| `critical` | 9.3 |

These are the qualitative CVSS v3.1 anchors (none / low / medium / high /
critical), used for consistent severity-to-score conversion without the full
CVSS metric vector computation. The score is stored on each `Finding.cvss_score`
and applied at validation time via `score_finding()` in `pentest_system/engine.py`.

## Severity Distribution

For a set of findings `F`, let `n_s` be the count of findings with severity `s`.
The distribution is:

```
n_s = |{ f in F : f.severity == s }|
```

The summary report includes `by_severity` counts across all five levels plus
`total`, `validated`, and `false_positives`.

## False-Positive Rate

```
FPR = (false_positives) / (total findings)
```

Where a false positive is a finding whose PoC validation returned
`FindingStatus.FALSE_POSITIVE`.

## Coverage

Asset coverage is the fraction of discovered assets that have at least one
anchor linking an exploration node to them:

```
coverage = |{ a in assets : exists anchor with asset_id == a.id }| / |assets|
```

Intent coverage is the fraction of dispatched intents that reached
`COMPLETED`:

```
intent_coverage = |{ i in intents : i.status == COMPLETED }| / |intents|
```

## Cost Accounting (LLM planner)

When the LLM planner is enabled via LiteLLM, cost per call is:

```
cost_usd = (prompt_tokens / 1e6) * input_price_usd_per_1m
         + (completion_tokens / 1e6) * output_price_usd_per_1m
```

Prices are fetched per-model from the provider's `/v1/models` endpoint
(`input_usd_per_1m`, `output_usd_per_1m`). Free-tier models correctly yield
`$0.00`. If the provider omits `usage` in the response, confirm the fallback
pricing table computes cost accurately before treating `$0.00` as real.

Total episode cost is the sum across all `llm_call` spans:
`episode_cost = Σ cost_usd` over all LLM planner calls.

## Budgets

`Budget` enforces two caps per task:

```
within() = (max_tokens == 0 OR used_tokens < max_tokens)
         AND (max_turns == 0 OR used_turns < max_turns)
```

`0` means unlimited. Each worker step records `turns=1`; LLM token usage can
be recorded via `record(tokens=...)`.

---

## Instrumentation Contract (trace fields)

Every `llm_call` span records:
- `requested_tools` — list of tool names
- `requested_tool_args` — list of argument dicts

Every `tool_call` span records:
- `result_status` — exit/success status
- `result_body_marker` — first 200 chars of response body
- `result_artifact` — artifact ID (evidence/finding ID)
- `result_error` — error string, if any

Every `episode_end` span records:
- `solved` — boolean
- `steps_taken` — int
- `cost_usd` — float
- `policy_blocks` — int (ScopeGate denials)
- `failure_reason` — string, if any
- `trace_path` — path to the trace file

These fields are non-negotiable: they enable failure audits to distinguish
whether a hypothesis was disproven by HTTP status, body content, or tool
error.
