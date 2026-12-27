# Security Policy

## Authorized Use Only

The pentest-system is an autonomous penetration testing platform intended for
use **only against systems you own or have explicit written authorization to
test**. Unauthorized scanning, probing, or exploitation of third-party systems
is illegal and unethical.

## Responsible Disclosure

If you discover a vulnerability in pentest-system itself, please report it
privately. Do not open a public issue for security bugs.

- Contact: file an issue marked "SECURITY" with minimal detail, or email the
  maintainer directly if a contact address is provided in the repository.
- Allow reasonable time for remediation before public disclosure.
- We will acknowledge receipt, investigate, and credit valid reports.

## Scope Enforcement

The system ships with three independent enforcement layers:

1. **ScopeGate** — allowlist/denylist matching on target values (fnmatch +
   substring). Deny-wins. Empty scope = allow-all except denied.
2. **ToolExecutor** — pre-execution scope check on every tool run; denied
   targets return a `-1` exit code with `DENIED by scope` and never execute.
3. **ApprovalGate** — human-in-the-loop for sensitive tools
   (`shell`, `exploit`, `injection`, `brute_force`, `fuzz`) unless
   `auto_approve` is set.

No execution path bypasses ScopeGate. External binaries are resolved via
`shutil.which` and executed with `asyncio.create_subprocess_exec` (no shell),
preventing shell injection.

## Data Handling

- All task, asset, finding, intent, evidence, and proxy traffic data is stored
  in a local SQLite database (`~/.pentest-system/pentest.db` by default).
- The database contains no secrets by design. API keys (e.g. for the LLM
  planner via LiteLLM) must be supplied through environment variables, never
  committed.
- Proxy traffic evidence captures full HTTP request/response bodies and may
  include sensitive data (credentials, PII). Treat the database as sensitive
  and restrict filesystem permissions accordingly.

## Environment Variables

| Variable | Purpose |
|---|---|
| `OPENAI_API_KEY` | LLM planner (LiteLLM) |
| `ANTHROPIC_API_KEY` | LLM planner (LiteLLM) |
| `LITELLM_API_KEY` | LLM planner (LiteLLM) |

See `.env.example`.

## Supported Versions

| Version | Status |
|---|---|
| 1.0.0 | Supported (current) |

## Acknowledgments

This tool is for defensive security research and authorized penetration
testing only. The maintainers accept no liability for misuse.
