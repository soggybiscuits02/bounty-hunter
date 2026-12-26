"""Phase 1 Narrow Tool Contract.

8 high-leverage tools rather than raw unconstrained bash. Each tool returns
structured results with artifact IDs; raw output >4KB is never dumped into
LLM context — the agent uses artifact_search to inspect surgically.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolResult:
    ok: bool
    artifact_id: str | None = None
    data: dict[str, Any] | None = None
    error: str | None = None
    policy_verdict: str = "allow"
    timing_ms: float = 0.0


# ---------------------------------------------------------------- http_request
@dataclass
class HttpRequestParams:
    method: str
    url: str
    headers: dict[str, str] | None = None
    query: dict[str, str] | None = None
    body: str | None = None
    follow_redirects: bool = True
    session_id: str | None = None


# --------------------------------------------------------------- session_manage
@dataclass
class SessionManageParams:
    action: str  # create | login | export | switch
    session_id: str | None = None
    credentials: dict[str, str] | None = None
    target_url: str | None = None


# ------------------------------------------------------------- browser_action
@dataclass
class BrowserActionParams:
    action: str  # goto | click | fill | eval_js | get_dom | cookies
    session_id: str | None = None
    selector: str | None = None
    value: str | None = None
    script: str | None = None
    url: str | None = None


# ------------------------------------------------------------- crawl_extract
@dataclass
class CrawlExtractParams:
    url: str
    depth: int = 1
    max_pages: int = 20


# ------------------------------------------------------------- fuzz_endpoints
@dataclass
class FuzzEndpointsParams:
    base_url: str
    wordlist_tier: str = "small"  # small | medium
    mode: str = "path"  # path | param
    max_requests: int = 100


# ------------------------------------------------------------ artifact_search
@dataclass
class ArtifactSearchParams:
    artifact_id: str
    regex: str | None = None
    line_start: int | None = None
    line_count: int | None = None
    grep_pattern: str | None = None


# ------------------------------------------------------------ python_sandbox
@dataclass
class PythonSandboxParams:
    script: str
    timeout_s: int = 30


# ---------------------------------------------------------- hypothesis_ledger
@dataclass
class HypothesisLedgerParams:
    op: str  # add | update | list
    hypothesis_id: str | None = None
    vuln_class: str | None = None
    confidence: float | None = None
    status: str | None = None  # open | testing | confirmed | refuted
    evidence_artifact: str | None = None


TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "http_request": {
        "description": "HTTP request to in-scope target only. Returns status, headers, truncated/parsed body, timing, artifact_id.",
        "params": HttpRequestParams,
    },
    "session_manage": {
        "description": "Manage clean multi-user cookies/tokens (essential for IDOR/BAC/CSRF tests).",
        "params": SessionManageParams,
    },
    "browser_action": {
        "description": "Playwright headless browser action for SPAs, client-side routing, DOM XSS, OAuth flows.",
        "params": BrowserActionParams,
    },
    "crawl_extract": {
        "description": "Lightweight endpoint/form/JS-route extractor.",
        "params": CrawlExtractParams,
    },
    "fuzz_endpoints": {
        "description": "Strictly bounded fuzzer with automatic 429/timeout backoff.",
        "params": FuzzEndpointsParams,
    },
    "artifact_search": {
        "description": "Surgical inspection of large JS/HTML files without blowing context window.",
        "params": ArtifactSearchParams,
    },
    "python_sandbox": {
        "description": "Isolated Python 3 container with requests, pyjwt, beautifulsoup4, cryptography, pwntools.",
        "params": PythonSandboxParams,
    },
    "hypothesis_ledger": {
        "description": "Force agent to track what it tested and why, preventing circular guessing.",
        "params": HypothesisLedgerParams,
    },
}

TOOL_TIMEOUT_SECONDS = 30
MAX_CONTEXT_BYTES = 4096
MAX_WORDLIST_SIZE = 500
