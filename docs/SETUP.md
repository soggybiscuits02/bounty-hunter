# Setup

AI Bounty Hunter — Python 3.10+, single process, local lab targets.

---

## Prerequisites

- Python 3.10+
- `pip` or `uv`
- Docker + Docker Compose (for Juice Shop / DVWA labs)
- (Optional) External binaries: `nuclei`, `nmap`, `httpx`, `sqlmap`, `ffuf`,
  `subfinder`, `katana`, `interactsh` — gated by PolicyGateway; system runs
  without them.

---

## Installation

```bash
cd C:/Users/ez/bounty-hunter

python -m venv .venv
source .venv/Scripts/activate        # Git Bash / MSYS
# .venv\Scripts\activate.bat         # cmd
# .venv\Scripts\Activate.ps1         # PowerShell

pip install -e .
```

Verify:

```bash
python -m pytest tests/ -q
# 23 passed
```

---

## Start the Labs

```bash
docker compose -f labs/docker-compose.yml up -d
```

Targets:
- Juice Shop: `http://127.0.0.1:3000`
- DVWA: `http://127.0.0.1:8081`

Reset between seeds to prevent state leakage.

---

## Configuration

Copy `.env.example` to `.env` and fill in values:

```bash
cp .env.example .env
```

| Variable | Required | Purpose |
|---|---|---|
| `TOKENHARBOR_BASE_URL` | no | Live provider base URL |
| `TOKENHARBOR_API_KEY` | no | Live provider API key |
| `TOKENHARBOR_MODEL_ID` | no | Model ID |

Dry-run ablation (`--mock`) requires no API key — `$0` cost.

---

## Run

```bash
# Dry-run ablation (MockLLM, exercises SafeToolRunner + PolicyGateway + LoopGuard)
python eval/run_ablation.py --config B0 --mock --limit 3

# Full integration tests
python -m pytest tests/ -q

# Oracle qualification (positive controls, known solutions against live labs)
python agent/positive_controls.py --all
```

---

## Uninstall

```bash
pip uninstall ai-bounty-hunter
rm -rf .venv .pentest-system artifacts
```
