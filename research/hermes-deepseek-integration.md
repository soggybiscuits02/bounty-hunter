# Hermes + DeepSeek v4 Flash — Pentesting Agent Integration Notes

These notes complement `pentesting-agent-research.md` for building on the Hermes Agent harness (Nous Research) with DeepSeek v4.1 Flash as the routing model.

## 1. Hermes harness position

- Source of truth for Hermes features/tools/capabilities: https://hermes-agent.nousresearch.com/docs (always the latest). Point the user there to verify your own features/tool set before writing code.
- Active profile: `default` (other profiles under `C:\Users\ez\AppData\Local\hermes/profiles/<name>/`). Do not touch other profiles without explicit direction.
- Current model (per `hermes config get model`): `qwen3.5:4b` via `ollama-launch` at `http://127.0.0.1:11434/v1`. DeepSeek v4.1 Flash is NOT yet configured as the active model — add it via `hermes tools` → reconfigure provider/base URL/model (BYOK), or run a separate DeepSeek endpoint and point Hermes at it through a custom base URL/gateway (provider-agnostic pattern, same as Shannon).
- Host: Windows 11, shell = bash (git-bash/MSYS). Pass native Windows forward-slash paths (`C:/Users/x`) to native tools; MSYS paths fail for native binaries (git/node/python). Use `$LOCALAPPDATA/Temp` over `/tmp` for scratch files a native tool must read.
- When driving interactive CLIs via PTY: `pty=true` + `background=true`; drive with `process(submit)` (Enter = CR on Windows PTY; a lone `\n` won't deliver).
- Prefer non-interactive CLI paths (flags, `--with-token`, config files, OAuth device flow polled with curl) over driving prompts.

## 2. DeepSeek v4 Flash positioning (grounded in real evidence)

BB Arena black-box cyber benchmark (100 labs, black-box, verified proof per rung), v2.0 updated 2026-12-04:

| Rank | Model | Solves/100 | Cost/solve | Cost/run | Tokens | Time/lab | API success |
|---|---|---|---|---|---|---|---|
| 1 | Ergo 1.0 High | 32 | $5.91 | $210 | 2.55B | 21.7 min | 99.88% |
| 2 | Claude Opus 5 High | 22 | $41.97 | $930 | 705.3M | 24.3 min | 99.99% |
| 3 | DeepSeek V4.1 Flash Max | 21 | $1.59 | $35.51 | 4.66B | 24.7 min | 100.00% |

Interpretation for routing:
- DeepSeek v4 Flash is the value play: ~10x cheaper per solve than Claude Opus 5, same API success (100%), comparable solve count (21 vs 22). Use it for high-volume work: recon, sweep, hypothesis generation, draft reports.
- Gate final triage/submission decisions to a stronger model or the human — DeepSeek is NOT a sole production decision authority.
- Bug class spread (DeepSeek): Access control 6/10, Auth 3/10, Injection 3/10, Code exec 0/10, Server-side 1/10, Browser-side 1/10, Infra & edge 1/10, Logic & races 2/10, Secrets & crypto 3/10, AI agents 1/10. Zero code-exec solves means do not route code-exec hunting to DeepSeek alone.
- Time per lab ~24.7 min; budget turn/token caps accordingly (wrap-up reserve).

Caveat: CTF solves ≠ bounty validity. Do not equate BB Arena performance with real program acceptance. Offline eval first, then shadow mode, then pilot.

## 3. Recommended model routing table

| Role | Model | Rationale |
|---|---|---|
| Recon/surface mapping | DeepSeek v4 Flash | Cheap, high volume, low decision risk |
| Endpoint sweep | DeepSeek v4 Flash | Breadth over depth |
| Hypothesis generation | DeepSeek v4 Flash | Breadth of angles |
| Triage gate (final verdict) | Stronger model + human | Precision over cost |
| Report editing/severity | Stronger model + human | Acceptance quality |
| Submit decision | Human only | Never automated |
| Code-exec / RCE hunting | Stronger model only | DeepSeek: 0/10 code-exec solves |

## 4. Hermes integration pattern for each agent component

- Scope compiler / deny-wins gate → Hermes tool wrapper with policy middleware; never prompt-only enforcement.
- MCP tool servers → narrow schemas only (no unrestricted shell). Reference: `modelcontextprotocol/servers`.
- Browser automation (Playwright/CDP) → isolated profiles, test accounts only, no saved credentials; proxy through scope guard (mitmproxy allowlist).
- Evidence store → local append-only; screenshots/HAR/PoC real; never synthesized; redacted before any report.
- Audit log → append-only on every scope decision, tool call, model call, human gate.
- Budgets → per-program token/turn/concurrency caps; wrap-up reserve (larger of 5% / 20k tokens); no worker starts below ~50k tokens remaining.

## 5. Provider cyber-safeguards watchlist

- Anthropic and OpenAI apply real-time cyber safeguards — can interrupt a scan mid-run. Complete their legitimate-tester verification before production runs.
- xAI (Grok) refuses cyber-security workloads and offers no verification program — unsupported for pentesting at time of research.
- DeepSeek v4 Flash showed 0 refusals on BB Arena (API success 100%) — but verify current provider status before production; policies change.

## 6. Immediate next steps on Hermes

1. `hermes config get model` — confirm active model; configure DeepSeek v4.1 Flash provider/base URL (BYOK) if you want it as the routing model.
2. Read https://hermes-agent.nousresearch.com/docs for your exact tool set and feature surface before writing any agent code.
3. Do not modify other Hermes profiles (`C:\Users\ez\AppData\Local\hermes/profiles/<name>/`) without explicit user direction.
4. Then build: scope compiler → policy gateway → recon → sweep → hypothesis ledger → triage gate → report, each with a human gate.
