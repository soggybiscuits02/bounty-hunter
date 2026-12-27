"""Client-side greybox reconstruction (Shannon's whitebox equivalent for blackbox bounty).

Modern SPAs leak hidden admin routes, feature flags, parameter names, GraphQL
operations, OpenAPI/Swagger specs, and source maps in client-side JS bundles.
This module extracts those from captured HTTP exchanges (artifacts) and feeds
them straight into EvidenceStore.assets so the agent stops guessing URLs.

No backend source code required — purely blackbox JS/API-spec mining.
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from bs4 import BeautifulSoup
except Exception:  # pragma: no cover - bs4 is a hard dependency
    BeautifulSoup = None  # type: ignore


@dataclass
class ExtractedAsset:
    """A discovered application asset (endpoint, parameter, route, etc.)."""

    host: str
    method: str
    path: str
    params: list[str]
    auth_required: bool | None
    tech_hints: list[str]
    source: str  # "js_bundle", "sourcemap", "openapi", "graphql", "html_form", "link"
    evidence_artifact_id: str | None = None
    notes: str = ""


@dataclass
class ExtractionResult:
    assets: list[ExtractedAsset]
    js_files: list[str]
    sourcemaps: list[str]
    openapi_specs: list[str]
    graphql_endpoints: list[str]
    forms: list[dict[str, Any]]


class SurfaceExtractor:
    """Extracts application surface from HTML/JS artifacts captured by http_request."""

    # Common JS bundle / sourcemap references
    _SCRIPT_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.I)
    _LINK_RE = re.compile(r'<link[^>]+href=["\']([^"\']+)["\']', re.I)
    _SOURCEMAP_URL_RE = re.compile(r'//#\s*sourceMappingURL\s*=\s*([^\s]+)', re.M)
    _SOURCEMAP_JSON_RE = re.compile(r'"sources"\s*:\s*\[(.*?)\]', re.S)

    # Endpoint-like strings in JS
    _ENDPOINT_RE = re.compile(
        r'["\']((?:/[A-Za-z0-9_\-./{}:]+)+)["\']',
    )
    # GraphQL operation names / queries
    _GRAPHQL_RE = re.compile(r'(?:query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)', re.I)
    # API-ish paths
    _API_PATH_RE = re.compile(r'/(?:api|graphql|v\d+/)(?:[A-Za-z0-9_\-./{}:]+)+')

    def __init__(self) -> None:
        self._visited_sourcemaps: set[str] = set()

    # ------------------------------------------------------------------ entry
    def extract_from_html(
        self,
        host: str,
        html: str,
        artifact_id: str | None = None,
        base_url: str | None = None,
    ) -> ExtractionResult:
        """Extract scripts, links, forms, and inline endpoints from HTML."""
        assets: list[ExtractedAsset] = []
        js_files: list[str] = []
        sourcemaps: list[str] = []
        openapi_specs: list[str] = []
        graphql_endpoints: list[str] = []
        forms: list[dict[str, Any]] = []

        if BeautifulSoup is None:
            return ExtractionResult([], [], [], [], [], [])

        soup = BeautifulSoup(html, "html.parser")

        # Script tags -> JS bundles
        for script in soup.find_all("script", src=True):
            src = urllib.parse.urljoin(base_url or f"http://{host}/", script["src"])
            js_files.append(src)
            assets.append(
                ExtractedAsset(
                    host=host,
                    method="GET",
                    path=urllib.parse.urlparse(src).path,
                    params=[],
                    auth_required=None,
                    tech_hints=["javascript"],
                    source="js_bundle",
                    evidence_artifact_id=artifact_id,
                    notes="External JS bundle referenced from HTML",
                )
            )

        # Link tags -> possible sourcemaps / openapi
        for link in soup.find_all("link", href=True):
            href = urllib.parse.urljoin(base_url or f"http://{host}/", link["href"])
            if href.endswith(".map"):
                sourcemaps.append(href)
            if "swagger" in href.lower() or "openapi" in href.lower():
                openapi_specs.append(href)

        # Forms -> parameter discovery
        for form in soup.find_all("form"):
            action = form.get("action") or "/"
            method = (form.get("method") or "GET").upper()
            form_url = urllib.parse.urljoin(base_url or f"http://{host}/", action)
            inputs = []
            for inp in form.find_all(["input", "select", "textarea"]):
                name = inp.get("name")
                if name:
                    inputs.append(
                        {
                            "name": name,
                            "type": inp.get("type", "text"),
                            "value": inp.get("value", ""),
                        }
                    )
            forms.append(
                {
                    "action": form_url,
                    "method": method,
                    "inputs": inputs,
                }
            )
            assets.append(
                ExtractedAsset(
                    host=host,
                    method=method,
                    path=urllib.parse.urlparse(form_url).path,
                    params=[i["name"] for i in inputs],
                    auth_required=None,
                    tech_hints=["html_form"],
                    source="html_form",
                    evidence_artifact_id=artifact_id,
                    notes=f"Form with {len(inputs)} input(s)",
                )
            )

        # Anchor links
        for a in soup.find_all("a", href=True):
            href = urllib.parse.urljoin(base_url or f"http://{host}/", a["href"])
            parsed = urllib.parse.urlparse(href)
            if parsed.netloc == urllib.parse.urlparse(base_url or f"http://{host}/").netloc:
                assets.append(
                    ExtractedAsset(
                        host=host,
                        method="GET",
                        path=parsed.path,
                        params=list(urllib.parse.parse_qs(parsed.query).keys()),
                        auth_required=None,
                        tech_hints=["link"],
                        source="link",
                        evidence_artifact_id=artifact_id,
                        notes="Hyperlink",
                    )
                )

        # Inline JS endpoints + GraphQL operations
        for m in self._ENDPOINT_RE.finditer(html):
            path = m.group(1)
            if self._is_likely_endpoint(path):
                assets.append(
                    ExtractedAsset(
                        host=host,
                        method="GET",
                        path=path,
                        params=[],
                        auth_required=None,
                        tech_hints=["inline_js"],
                        source="js_bundle",
                        evidence_artifact_id=artifact_id,
                        notes="Inline endpoint string",
                    )
                )

        # Inline GraphQL operations in script tags
        for m in self._GRAPHQL_RE.finditer(html):
            graphql_endpoints.append(m.group(1))
            assets.append(
                ExtractedAsset(
                    host=host,
                    method="POST",
                    path="/graphql",
                    params=[],
                    auth_required=None,
                    tech_hints=["graphql"],
                    source="graphql",
                    evidence_artifact_id=artifact_id,
                    notes=f"Inline GraphQL operation: {m.group(1)}",
                )
            )

        return ExtractionResult(
            assets=assets,
            js_files=js_files,
            sourcemaps=sourcemaps,
            openapi_specs=openapi_specs,
            graphql_endpoints=graphql_endpoints,
            forms=forms,
        )

    def extract_from_js_bundle(
        self,
        host: str,
        js_content: str,
        source_url: str,
        artifact_id: str | None = None,
    ) -> ExtractionResult:
        """Extract endpoints, sourcemaps, GraphQL, and OpenAPI refs from a JS bundle."""
        assets: list[ExtractedAsset] = []
        js_files: list[str] = []
        sourcemaps: list[str] = []
        openapi_specs: list[str] = []
        graphql_endpoints: list[str] = []
        forms: list[dict[str, Any]] = []

        # Sourcemap reference
        sm = self._SOURCEMAP_URL_RE.search(js_content)
        if sm:
            sm_url = urllib.parse.urljoin(source_url, sm.group(1))
            sourcemaps.append(sm_url)

        # GraphQL endpoints
        for m in self._GRAPHQL_RE.finditer(js_content):
            graphql_endpoints.append(m.group(1))
            assets.append(
                ExtractedAsset(
                    host=host,
                    method="POST",
                    path="/graphql",
                    params=[],
                    auth_required=None,
                    tech_hints=["graphql"],
                    source="graphql",
                    evidence_artifact_id=artifact_id,
                    notes=f"GraphQL operation: {m.group(1)}",
                )
            )

        # API-like paths
        for m in self._API_PATH_RE.finditer(js_content):
            path = m.group(0).strip('"\'')
            if self._is_likely_endpoint(path):
                assets.append(
                    ExtractedAsset(
                        host=host,
                        method="GET",
                        path=path,
                        params=[],
                        auth_required=None,
                        tech_hints=["api_path"],
                        source="js_bundle",
                        evidence_artifact_id=artifact_id,
                        notes="API path from JS bundle",
                    )
                )

        # Quoted endpoint strings
        for m in self._ENDPOINT_RE.finditer(js_content):
            path = m.group(1)
            if self._is_likely_endpoint(path) and not path.startswith("data:"):
                assets.append(
                    ExtractedAsset(
                        host=host,
                        method="GET",
                        path=path,
                        params=[],
                        auth_required=None,
                        tech_hints=["string_literal"],
                        source="js_bundle",
                        evidence_artifact_id=artifact_id,
                        notes="Quoted endpoint string in JS",
                    )
                )

        # OpenAPI / swagger references
        for kw in ("swagger", "openapi", "/api-docs", "/swagger.json", "/openapi.json"):
            if kw in js_content.lower():
                openapi_specs.append(kw)

        return ExtractionResult(
            assets=assets,
            js_files=[source_url],
            sourcemaps=sourcemaps,
            openapi_specs=openapi_specs,
            graphql_endpoints=graphql_endpoints,
            forms=forms,
        )

    def extract_from_sourcemap(
        self,
        host: str,
        sourcemap_content: str,
        source_url: str,
        artifact_id: str | None = None,
    ) -> ExtractionResult:
        """Extract original source filenames from a sourcemap (reveals dev routes)."""
        assets: list[ExtractedAsset] = []
        try:
            sm = json.loads(sourcemap_content)
        except Exception:
            return ExtractionResult([], [], [], [], [], [])

        sources = sm.get("sources", [])
        for src in sources:
            # Treat each original source as a potential route/module hint
            if src.endswith((".js", ".ts", ".jsx", ".tsx")):
                assets.append(
                    ExtractedAsset(
                        host=host,
                        method="GET",
                        path=src,
                        params=[],
                        auth_required=None,
                        tech_hints=["sourcemap_source"],
                        source="sourcemap",
                        evidence_artifact_id=artifact_id,
                        notes=f"Original source from sourcemap: {src}",
                    )
                )

        return ExtractionResult(
            assets=assets,
            js_files=[],
            sourcemaps=[source_url],
            openapi_specs=[],
            graphql_endpoints=[],
            forms=[],
        )

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _is_likely_endpoint(path: str) -> bool:
        if not path or path.startswith(("http:", "https:", "mailto:", "tel:", "data:", "javascript:")):
            return False
        if path in ("/", "#") or path.startswith("#"):
            return False
        # Skip common non-endpoint assets
        lower = path.lower()
        if lower.endswith(
            (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3")
        ):
            return False
        if len(path) > 200:
            return False
        return True


def extract_assets_from_artifact(
    host: str,
    content: str,
    content_type: str,
    artifact_id: str | None = None,
    base_url: str | None = None,
) -> ExtractionResult:
    """Convenience: dispatch extraction by content type."""
    extractor = SurfaceExtractor()
    ct = (content_type or "").lower()
    if "html" in ct:
        return extractor.extract_from_html(host, content, artifact_id, base_url)
    if "javascript" in ct or content.endswith(".js"):
        return extractor.extract_from_js_bundle(host, content, base_url or f"http://{host}/", artifact_id)
    if "json" in ct:
        # Could be a sourcemap or OpenAPI spec
        try:
            json.loads(content)
            return extractor.extract_from_sourcemap(host, content, base_url or f"http://{host}/", artifact_id)
        except Exception:
            pass
    return ExtractionResult([], [], [], [], [], [])

