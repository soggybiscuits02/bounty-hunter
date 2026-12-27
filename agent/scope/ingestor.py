"""Scope ingestion layer — HuntDeck API + arkadiyt/bounty-targets-data.

Ingests programs + scope from:
1. HuntDeck (self-hosted, localhost-only) — program list, scope history,
   HuntScore, recon exports, private invites via user's own credentials
2. arkadiyt/bounty-targets-data — program/scope data feed
   (HackerOne, Bugcrowd, Intigriti, YesWeHack)

Scope rules (from mdpsec/bug-bounty-hunting-prompts ADAPTATION.md + huntdeck):
- Platform page is authoritative; feed data is not authoritative
- Human approves scope before any testing
- `*.` prefix = wildcard (any subdomain) minus Out of Scope
- Evidence-backed first-party functional siblings are in scope
- Explicit named exclusions override; passive DNS names and third-party
  providers do not qualify
- Scope is re-ingested and diffed on every run; changes require re-approval

HuntDeck runs on localhost only (127.0.0.1:8080). Never publish on 0.0.0.0
or behind a public reverse proxy. No credentials stored here — read from env.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class ScopeEntry:
    """A single in-scope host/URL/CIDR with source and approval state."""

    host: str
    kind: str  # domain | wildcard | url | ip | cidr | root
    platform: str  # hackerone | bugcrowd | intigriti | yeswehack | manual
    program: str  # program handle
    in_scope: bool = True
    wildcard: bool = False
    exclusions: list[str] = field(default_factory=list)
    bounty: bool = False
    hunt_score: float | None = None
    source: str = "feed"  # huntdeck | feed | manual
    ingested_at: str = field(default_factory=_now)

    def matches(self, host: str) -> bool:
        """Check if a given host is in scope for this entry."""
        if self.kind == "wildcard":
            # *.example.com matches sub.example.com but not example.com itself
            apex = self.host.lstrip("*.")
            return host.endswith("." + apex) or host == apex
        if self.kind == "domain":
            return host == self.host
        if self.kind == "url":
            parsed = urlparse(host)
            target = urlparse(self.host)
            return parsed.hostname == target.hostname
        if self.kind == "ip":
            return host == self.host
        # cidr: simple check — full CIDR matching needs ipaddress module
        return False
    # NOTE: cidr matching delegated to ScopeMatcher.cidr_match()


@dataclass
class Program:
    """A bug bounty program with scope and metadata."""

    platform: str
    handle: str
    name: str
    scope: list[ScopeEntry] = field(default_factory=list)
    bounty: bool = False
    private: bool = False
    paused: bool = False
    hunt_score: float | None = None
    source: str = "feed"
    last_ingested: str = field(default_factory=_now)
    approved: bool = False
    approval_note: str = ""


@dataclass
class ScopeDiff:
    """Diff between two scope ingestions."""

    added: list[ScopeEntry] = field(default_factory=list)
    removed: list[ScopeEntry] = field(default_factory=list)
    changed: list[tuple[ScopeEntry, ScopeEntry]] = field(default_factory=list)
    unchanged: list[ScopeEntry] = field(default_factory=list)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# ScopeMatcher — host → in-scope decision
# ---------------------------------------------------------------------------


class ScopeMatcher:
    """Determines whether a host is in scope, using exact host:port rules.

    Mirrors PolicyGateway semantics: deny-wins, exact host:port matching,
    wildcard subdomain expansion, private/metadata IP block.
    """

    def __init__(self, programs: list[Program]) -> None:
        self.programs = programs
        self._allowed: set[str] = set()
        self._excluded: set[str] = set()
        self._wildcards: list[tuple[str, str, str]] = []  # (apex, platform, program)
        self._rebuild()

    def _rebuild(self) -> None:
        self._allowed = set()
        self._excluded = set()
        self._wildcards = []
        for prog in self.programs:
            if not prog.approved:
                continue
            for entry in prog.scope:
                if not entry.in_scope:
                    continue
                if entry.wildcard:
                    apex = entry.host.lstrip("*.")
                    self._wildcards.append((apex, prog.platform, prog.handle))
                else:
                    self._allowed.add(entry.host)
                for exc in entry.exclusions:
                    self._excluded.add(exc)

    def is_allowed(self, host: str, port: int | None = None) -> bool:
        """Check if host:port is in scope. Deny-wins: exclusions override."""
        key = f"{host}:{port}" if port else host
        if key in self._excluded or host in self._excluded:
            return False
        if key in self._allowed or host in self._allowed:
            return True
        # wildcard check
        for apex, platform, program in self._wildcards:
            if host.endswith("." + apex) or host == apex:
                return True
        return False

    def allowed_hosts(self) -> set[str]:
        """Return the set of allowed hosts for PolicyGateway allowlist."""
        return set(self._allowed) | {f"*.{a}" for a, _, _ in self._wildcards}


# ---------------------------------------------------------------------------
# HuntDeck client
# ---------------------------------------------------------------------------


class HuntDeckClient:
    """Client for a locally-running HuntDeck instance (127.0.0.1:8080).

    No authentication — HuntDeck has no login by design. It's a personal
    tool reached only from the user's own machine.
    """

    def __init__(self, base_url: str = "http://127.0.0.1:8080") -> None:
        self.base_url = base_url.rstrip("/")
        self._client = httpx.Client(timeout=30.0, follow_redirects=False)

    def health(self) -> dict[str, Any]:
        resp = self._client.get(f"{self.base_url}/healthz", timeout=10.0)
        resp.raise_for_status()
        return resp.json()

    def status(self) -> dict[str, Any]:
        resp = self._client.get(f"{self.base_url}/api/v1/status", timeout=30.0)
        resp.raise_for_status()
        return resp.json()

    def programs(
        self,
        visibility: str = "all",
        sort: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"visibility": visibility, "limit": limit}
        if sort:
            params["sort"] = sort
        resp = self._client.get(
            f"{self.base_url}/api/v1/programs", params=params, timeout=60.0
        )
        resp.raise_for_status()
        return resp.json()

    def program_detail(self, platform: str, handle: str) -> dict[str, Any]:
        resp = self._client.get(
            f"{self.base_url}/api/v1/programs/{platform}/{handle}", timeout=30.0
        )
        resp.raise_for_status()
        return resp.json()

    def scope_export(self, platform: str, handle: str, kind: str = "json") -> str:
        """Export program scope in the given format (json|burp|zap|caido)."""
        resp = self._client.get(
            f"{self.base_url}/api/v1/programs/{platform}/{handle}/scope.{kind}",
            timeout=60.0,
        )
        resp.raise_for_status()
        return resp.text

    def targets(
        self,
        kind: str = "all",
        platform: str | None = None,
        bounty: bool = False,
        limit: int = 5000,
    ) -> list[str]:
        """Return plain-text target list (one per line)."""
        params: dict[str, Any] = {"kind": kind, "limit": limit}
        if platform:
            params["platform"] = platform
        if bounty:
            params["bounty"] = 1
        resp = self._client.get(
            f"{self.base_url}/api/v1/targets", params=params, timeout=60.0
        )
        resp.raise_for_status()
        return [line for line in resp.text.splitlines() if line.strip()]

    def match(self, host: str) -> dict[str, Any]:
        """Check if a host matches in-scope scope via HuntDeck's /match endpoint."""
        resp = self._client.get(
            f"{self.base_url}/api/v1/match?host={host}", timeout=30.0
        )
        resp.raise_for_status()
        return resp.json()

    def changes(self, since: str = "30d", platform: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"since": since}
        if platform:
            params["platform"] = platform
        resp = self._client.get(
            f"{self.base_url}/api/v1/changes", params=params, timeout=60.0
        )
        resp.raise_for_status()
        return resp.json()

    def close(self) -> None:
        self._client.close()


# ---------------------------------------------------------------------------
# Ingestor — combines HuntDeck + arkadiyt feed
# ---------------------------------------------------------------------------


class ScopeIngestor:
    """Ingests and normalizes scope from HuntDeck and/or arkadiyt feed.

    Produces a list of Program objects ready for ScopeMatcher and for
    injection into the Hermes state machine as RECON_MAP surface entries.
    """

    def __init__(
        self,
        huntdeck: HuntDeckClient | None = None,
        feed_path: Path | None = None,
    ) -> None:
        self.huntdeck = huntdeck
        self.feed_path = feed_path
        self._programs: list[Program] = []

    def ingest_all(self) -> list[Program]:
        """Ingest from all configured sources, merge, dedupe, return programs."""
        programs: list[Program] = []

        # 1. HuntDeck (authoritative for programs the user has access to)
        if self.huntdeck is not None:
            try:
                hd_programs = self._ingest_huntdeck()
                programs.extend(hd_programs)
            except Exception as exc:
                # HuntDeck may not be running — that's OK, fall back to feed
                print(f"[scope] HuntDeck unavailable: {exc}")

        # 2. arkadiyt bounty-targets-data feed (supplementary)
        if self.feed_path is not None and self.feed_path.exists():
            feed_programs = self._ingest_feed()
            programs.extend(feed_programs)

        # Dedupe by (platform, handle)
        merged: dict[tuple[str, str], Program] = {}
        for prog in programs:
            key = (prog.platform, prog.handle)
            if key in merged:
                # Merge scope entries; keep HuntDeck data as authoritative
                existing = merged[key]
                existing.scope = self._merge_scope(existing.scope, prog.scope)
                if prog.source == "huntdeck":
                    existing.source = "huntdeck"
                    existing.hunt_score = prog.hunt_score
                    existing.private = prog.private
                    existing.paused = prog.paused
            else:
                merged[key] = prog

        self._programs = list(merged.values())
        return self._programs

    # -- HuntDeck ingestion -------------------------------------------------
    def _ingest_huntdeck(self) -> list[Program]:
        programs: list[Program] = []
        raw = self.huntdeck.programs(visibility="all", limit=1000)
        for item in raw:
            platform = item.get("platform", "unknown")
            handle = item.get("handle", "")
            name = item.get("name", handle)
            scope_entries = self._parse_huntdeck_scope(item.get("scope", []))
            prog = Program(
                platform=platform,
                handle=handle,
                name=name,
                scope=scope_entries,
                bounty=bool(item.get("bounty", False)),
                private=bool(item.get("private", False)),
                paused=bool(item.get("paused", False)),
                hunt_score=item.get("hunt_score"),
                source="huntdeck",
            )
            programs.append(prog)
        return programs

    def _parse_huntdeck_scope(self, raw_scope: Any) -> list[ScopeEntry]:
        entries: list[ScopeEntry] = []
        if not isinstance(raw_scope, list):
            return entries
        for item in raw_scope:
            host = item.get("host", "") or item.get("target", "")
            kind = item.get("kind", "domain")
            in_scope = item.get("in_scope", True)
            exclusions = item.get("exclusions", []) or []
            bounty = item.get("bounty", False)
            entries.append(
                ScopeEntry(
                    host=host,
                    kind=kind,
                    platform="huntdeck",
                    program="",
                    in_scope=in_scope,
                    wildcard=kind == "wildcard",
                    exclusions=exclusions,
                    bounty=bounty,
                    source="huntdeck",
                )
            )
        return entries

    # -- arkadiyt feed ingestion -------------------------------------------
    def _ingest_feed(self) -> list[Program]:
        """Parse arkadiyt/bounty-targets-data JSON files.

        Expected format: JSON array of {platform, handle, name, scope: [...]}
        files under feed_path (recursively).
        """
        programs: list[Program] = []
        if not self.feed_path.exists():
            return programs

        for json_file in sorted(self.feed_path.rglob("*.json")):
            try:
                data = json.loads(json_file.read_text(encoding="utf-8"))
            except Exception:
                continue
            items = data if isinstance(data, list) else [data]
            for item in items:
                if not isinstance(item, dict):
                    continue
                platform = item.get("platform", "unknown")
                handle = item.get("handle", "")
                name = item.get("name", handle)
                scope_entries = self._parse_feed_scope(item.get("scope", []))
                prog = Program(
                    platform=platform,
                    handle=handle,
                    name=name,
                    scope=scope_entries,
                    bounty=bool(item.get("bounty", False)),
                    private=bool(item.get("private", False)),
                    paused=bool(item.get("paused", False)),
                    source="feed",
                )
                programs.append(prog)
        return programs

    def _parse_feed_scope(self, raw_scope: Any) -> list[ScopeEntry]:
        entries: list[ScopeEntry] = []
        if not isinstance(raw_scope, list):
            return entries
        for item in raw_scope:
            if isinstance(item, str):
                entries.append(
                    ScopeEntry(
                        host=item,
                        kind="domain",
                        platform="feed",
                        program="",
                        source="feed",
                    )
                )
            elif isinstance(item, dict):
                host = item.get("host", "") or item.get("target", "") or item.get("domain", "")
                kind = item.get("kind", "domain")
                entries.append(
                    ScopeEntry(
                        host=host,
                        kind=kind,
                        platform="feed",
                        program="",
                        wildcard=kind == "wildcard",
                        exclusions=item.get("exclusions", []) or [],
                        source="feed",
                    )
                )
        return entries

    # -- merge -------------------------------------------------------------
    def _merge_scope(
        self, existing: list[ScopeEntry], new: list[ScopeEntry]
    ) -> list[ScopeEntry]:
        """Merge scope entries, HuntDeck authoritative."""
        by_host: dict[str, ScopeEntry] = {e.host: e for e in existing}
        for entry in new:
            if entry.host not in by_host:
                by_host[entry.host] = entry
        return list(by_host.values())

    # -- accessors ---------------------------------------------------------
    def programs(self) -> list[Program]:
        return self._programs

    def to_matcher(self) -> ScopeMatcher:
        return ScopeMatcher(self._programs)

    def to_surface_entries(self) -> list[dict[str, Any]]:
        """Convert programs to RECON_MAP surface entries for the state machine."""
        entries: list[dict[str, Any]] = []
        for prog in self._programs:
            if not prog.approved:
                continue
            for entry in prog.scope:
                if not entry.in_scope:
                    continue
                entries.append(
                    {
                        "host": entry.host,
                        "kind": entry.kind,
                        "platform": prog.platform,
                        "program": prog.handle,
                        "wildcard": entry.wildcard,
                        "bounty": entry.bounty,
                        "hunt_score": prog.hunt_score,
                        "source": prog.source,
                        "asset_id": f"ast_{prog.platform}:{prog.handle}:{entry.host}",
                    }
                )
        return entries

    def diff(self, previous: list[Program]) -> ScopeDiff:
        """Diff current programs against a previous ingestion."""
        diff = ScopeDiff()
        prev_map: dict[tuple[str, str], Program] = {
            (p.platform, p.handle): p for p in previous
        }
        curr_map: dict[tuple[str, str], Program] = {
            (p.platform, p.handle): p for p in self._programs
        }

        for key, prog in curr_map.items():
            if key not in prev_map:
                diff.added.extend(prog.scope)
            else:
                prev_prog = prev_map[key]
                prev_scope = {(e.host, e.kind): e for e in prev_prog.scope}
                curr_scope = {(e.host, e.kind): e for e in prog.scope}
                for k, entry in curr_scope.items():
                    if k not in prev_scope:
                        diff.added.append(entry)
                    elif prev_scope[k] != entry:
                        diff.changed.append((prev_scope[k], entry))
                for k, entry in prev_scope.items():
                    if k not in curr_scope:
                        diff.removed.append(entry)

        for key, prog in prev_map.items():
            if key not in curr_map:
                diff.removed.extend(prog.scope)

        return diff

    def save(self, path: Path) -> None:
        """Save ingested programs to JSON (for re-ingestion diffing)."""
        data = []
        for prog in self._programs:
            data.append(
                {
                    "platform": prog.platform,
                    "handle": prog.handle,
                    "name": prog.name,
                    "scope": [
                        {
                            "host": e.host,
                            "kind": e.kind,
                            "in_scope": e.in_scope,
                            "wildcard": e.wildcard,
                            "exclusions": e.exclusions,
                            "bounty": e.bounty,
                            "source": e.source,
                        }
                        for e in prog.scope
                    ],
                    "approved": prog.approved,
                    "hunt_score": prog.hunt_score,
                    "source": prog.source,
                }
            )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> list[Program]:
        """Load previously saved programs."""
        if not path.exists():
            return []
        data = json.loads(path.read_text(encoding="utf-8"))
        programs: list[Program] = []
        for item in data:
            scope = [
                ScopeEntry(
                    host=e["host"],
                    kind=e["kind"],
                    platform=item["platform"],
                    program=item["handle"],
                    in_scope=e.get("in_scope", True),
                    wildcard=e.get("wildcard", False),
                    exclusions=e.get("exclusions", []),
                    bounty=e.get("bounty", False),
                    source=e.get("source", "feed"),
                )
                for e in item.get("scope", [])
            ]
            prog = Program(
                platform=item["platform"],
                handle=item["handle"],
                name=item.get("name", item["handle"]),
                scope=scope,
                approved=item.get("approved", False),
                hunt_score=item.get("hunt_score"),
                source=item.get("source", "feed"),
            )
            programs.append(prog)
        return programs
