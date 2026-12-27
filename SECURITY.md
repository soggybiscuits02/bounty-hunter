# Security Policy

## Authorized Use Only

AI Bounty Hunter is an autonomous penetration testing agent intended for use
**only against local lab targets you own or control** (OWASP Juice Shop
`:3000`, DVWA `:8081` via `labs/docker-compose.yml`). Unauthorized scanning,
probing, or exploitation of third-party systems is illegal and unethical.

## Scope Enforcement — Single Path

`PolicyGateway` (`agent/policy/gateway.py`) is the **sole scope enforcer**.
No execution path bypasses it. Every tool call is gated before execution:

1. **Exact allowlist** — only `host:port` pairs in `allowed_endpoints` are
   permitted. Anything not on the list is DENY.
2. **IP-level blocks** — private RFC1918, link-local, loopback, and metadata
   IPs (e.g. `169.254.169.254`) are blocked by resolved IP, not string match.
3. **Redirect re-validation** — every 3xx redirect target is re-checked
   against the same policy.
4. **Rate & size caps** — `max_rps`, `max_wordlist_size` (500 Phase 1),
   tool timeouts, context size limit (4 KB raw per LLM turn).
5. **Destructive command denial** — `rm -rf`, fork bombs, `dd`, `curl | bash`,
   `wget | sh` are blocked.
6. **Prompt-injection isolation** — all target-sourced content is wrapped in
   `<untrusted_target_output>` and injection patterns are stripped with
   `[REDACTED_INJECTION]` before reaching the model.

`SafeToolRunner` (`agent/tools/runner.py`) enforces the gateway on every
dispatch. External binaries (`nuclei`, `nmap`, `httpx`, `sqlmap`, etc.) run
only against PolicyGateway-approved targets, via `subprocess.run` with an
explicit argv list — never `shell=True`.

## Responsible Disclosure

If you discover a vulnerability in AI Bounty Hunter itself, report it
privately via a GitHub issue marked "SECURITY". Do not open public issues for
security bugs. Allow reasonable remediation time before disclosure.

## Data Handling

- Episode evidence (traffic exchanges, artifacts, assets, frontier items) is
  stored in SQLite via `EvidenceStore` under `.pentest-system/` or per-episode
  temp directories. The database may contain sensitive target data — restrict
  filesystem permissions accordingly.
- Traces (`JsonlTracer`) record full request/response metadata. Redact before
  sharing externally.
- No secrets are committed. API keys for live providers (TokenHarbor,
  OpenRouter, Ollama) come from environment variables only.

## Environment Variables

| Variable | Purpose |
|---|---|
| `TOKENHARBOR_BASE_URL` | Live provider base URL (default `https://api.apinex.bond/v1`) |
| `TOKENHARBOR_API_KEY` | Live provider API key |
| `TOKENHARBOR_MODEL_ID` | Model ID (default `deepseek-v4.1-flash:free`) |
| `OPENROUTER_BASE_URL` / `OPENROUTER_API_KEY` | Fallback provider (priority 1) |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL_ID` | Local provider (priority 2) |

Dry-run ablation (`--mock`) requires no API key and costs $0.

## Supported Versions

| Version | Status |
|---|---|
| Phase 1 (current) | Supported |
