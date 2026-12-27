# Contributing to pentest-system

Thank you for contributing to pentest-system. This is a production-grade
autonomous penetration testing platform. Contributions should preserve its
architectural invariants: single enforcement path (ScopeGate), durable
audit trail (Storage), dual-graph memory (ARTEX), and PoC validation
(Strix).

## How to Contribute

1. **Fork** the repository and create a feature branch from `main`.
2. **Read** the project documentation (`README.md`, `docs/ARCHITECTURE.md`).
3. **Implement** your change following the coding conventions below.
4. **Test** locally: `python -m pytest tests/ -q` (when tests exist) and
   run the CLI against a local lab target (Juice Shop / DVWA).
5. **Submit** a pull request with a clear description of the problem and
   solution.

## Coding Conventions

- **Language:** Python 3.10+, ESM-style modules (not applicable to Python;
  use `__future__` annotations, type hints throughout).
- **Formatting:** Follow PEP 8; 4-space indentation; double quotes.
- **Imports:** `from __future__ import annotations` at the top of every
  module; relative imports within the package (`from .models import ...`).
- **Dataclasses/Models:** Pydantic `BaseModel` for domain entities;
  `dataclass` for internal result carriers.
- **Async:** All I/O-bound operations are `async`; use `aiosqlite` for DB,
  `httpx` for HTTP, `asyncio` for subprocesses.
- **No shell execution:** External binaries run via
  `asyncio.create_subprocess_exec` with an explicit argv list — never
  `shell=True`.
- **Docstrings:** Every public class and function must have a docstring
  stating purpose, args, and returns.

## Pull Request Guidelines

- Keep PRs small and focused on one concern.
- Include updated or new documentation for any user-facing change.
- Do not commit secrets, API keys, or credentials.
- Do not add third-party dependencies without justification.
- All PRs must pass `python -m py_compile pentest_system/*.py`.

## Code Review Focus

Reviewers check for:
1. Scope enforcement on every new tool or execution path.
2. Durable storage writes for any new state.
3. No shell injection or command concatenation.
4. Async correctness (no blocking calls in async functions).
5. Type hints and docstrings.

## Community

- Bug reports: open an issue with steps to reproduce, target environment,
  and relevant trace/storage output.
- Feature requests: open an issue describing the use case before
  implementing, so design can be aligned.
