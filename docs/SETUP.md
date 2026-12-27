# Setup

pentest-system is a Python 3.10+ package. Install into a virtual environment
and run via the `pentest` console script.

---

## Prerequisites

- Python 3.10 or newer
- `pip` or `uv`
- (Optional) External binaries for enhanced scanning: `nuclei`, `nmap`,
  `httpx`, `sqlmap`. The system includes built-in nuclei-style templates and
  runs fully without any external binary.

---

## Installation

```bash
# Clone / enter the project
cd C:/Users/ez/pentest-system

# Create a virtual environment
python -m venv .venv

# Activate it
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Windows (cmd):
.venv\Scripts\activate.bat
# Git Bash / MSYS:
source .venv/Scripts/activate

# Install the package in editable mode
pip install -e .
```

Verify:

```bash
pentest --help
```

---

## Configuration

Copy `.env.example` to `.env` and fill in values:

```bash
cp .env.example .env
# edit .env — add at least one LLM API key if you want the LLM planner
```

| Variable | Required | Purpose |
|---|---|---|
| `OPENAI_API_KEY` | no* | LLM planner via LiteLLM |
| `ANTHROPIC_API_KEY` | no* | LLM planner via LiteLLM |
| `LITELLM_API_KEY` | no* | LLM planner via LiteLLM |
| `PENTEST_DB_PATH` | no | Default `~/.pentest-system/pentest.db` |
| `PENTEST_AUTO_APPROVE` | no | Default `false` |

\* At least one is required to enable the LLM-driven planner; otherwise the
system falls back to the rule-based planner automatically.

---

## Verifying the Install

```bash
pentest summary
# Expected: a table of storage counts (all zeros on a fresh DB)

pentest run http://127.0.0.1:18787 --auto-approve
# Expected: runs the closed loop, prints findings + JSON report

pentest web
# Expected: API at http://127.0.0.1:8787
```

---

## Uninstall

```bash
pip uninstall pentest-system
rm -rf .venv
rm -rf ~/.pentest-system   # optional: removes the SQLite database
```
