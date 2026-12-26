# Model Profile — Phase 1 (DeepSeek v4 Flash)

## Active Model Resolution

Hermes `config set` does not persist (runtime override layer). Use CLI flags per session:

    hermes chat -m deepseek-v4-flash --provider apinex

or via OpenRouter:

    hermes chat -m deepseek/deepseek-v4-flash --provider openrouter

## Model Configuration (to be confirmed against live endpoint)

| Field | Value | Source / Verification |
|---|---|---|
| Model ID | deepseek-v4-flash | apinex catalog lists `deepseek-v4-flash`, `free/deepseek-v4.1-flash` |
| Provider | apinex (or openrouter) | Hermes config.yaml: `providers.apinex` + `OPENROUTER_API_KEY` set |
| Base URL | https://api.apinex.bond/v1 | config.yaml providers.apinex.base_url |
| API Key env | HERMES_CUSTOM_APINEX_API_KEY | set in .env |
| OpenRouter model ID | deepseek/deepseek-v4-flash | OpenRouter catalog |
| Context window | TBD | Confirm via provider /v1/models or docs |
| Tool-calling format | TBD | Confirm OpenAI-compatible JSON schema |
| Reasoning mode | TBD | Confirm if reasoning tokens interfere with JSON/tool schemas |
| Temperature | 0.1-0.2 (tool calls) | Phase 1 default; higher only for hypothesis brainstorming |
| Max tokens | TBD | Per-step budget |
| Rate limits | TBD | Confirm provider limits |
| Pricing | TBD | Confirm cost per 1M tokens |

## DeepSeek Benchmark Position (BB Arena v2, 22 Dec 2026)

- DeepSeek V4.1 Flash 1214 Max: 37/100 solves, $1.08/solve, 0 refusals
- DeepSeek V4.1 Flash 1017 Max: 21/100 solves, $1.59/solve, 0 refusals
- Class spread: access control 6/10, auth & sessions 6/10, injection 5/10, code execution 2/10, server-side 1/10, browser-side 5/10, infra & edge 3/10, logic & races 5/10, secrets & crypto 2/10, AI agents 2/10

## Phase 1 Usage Rule

DeepSeek is the volume worker model (planner, recon, sweep, hypothesis generation). Stronger model (Anthropic Opus/Mythos) reserved for triage gates and submit decisions in Phase 2. Never use DeepSeek alone for code-exec/RCE hunting (0/10 code execution solves).
