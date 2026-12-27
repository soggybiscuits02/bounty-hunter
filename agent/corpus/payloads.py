"""Payload / wordlist corpus loader — SecLists + PayloadsAllTheThings.

Loads bounded wordlists and payloads from local clones of:
- danielmiessler/SecLists (wordlists: usernames, passwords, URLs, fuzzing payloads)
- swisskyrepo/PayloadsAllTheThings (payloads + bypasses per vuln class)

All payloads are dual-use — gated behind human approval, rate-limited, and
never run in bulk against out-of-scope targets. Wordlist cap: 500 entries
in Phase 1 (mdpsec guardrail).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class PayloadEntry:
    """A single payload with metadata."""

    vuln_class: str  # sqli | xss | ssrf | idor | open_redirect | etc.
    payload: str
    source: str  # seclists | payloadsallthethings
    category: str  # e.g. "In-band", "Blind", "Bypass"
    description: str = ""
    risk: str = "medium"  # low | medium | high
    encoded: bool = False


@dataclass
class Wordlist:
    """A bounded wordlist for fuzzing / discovery."""

    name: str
    category: str  # subdomains | directories | parameters | passwords | usernames
    entries: list[str]
    source: str = "seclists"
    max_entries: int = 500  # Phase 1 cap

    def bounded(self, max_entries: int | None = None) -> list[str]:
        cap = max_entries or self.max_entries
        return self.entries[:cap]


# ---------------------------------------------------------------------------
# Corpus loader
# ---------------------------------------------------------------------------


class PayloadCorpus:
    """Loads and indexes payloads + wordlists from local corpus clones."""

    # Vuln-class → directory patterns in PayloadsAllTheThings
    PAT_DIRS = {
        "sqli": ["SQL Injection", "SQL Injection (MySQL)", "SQL Injection (PostgreSQL)"],
        "xss": ["XSS Injection", "XSS"],
        "ssrf": ["Server Side Request Forgery"],
        "idor": ["Insecure Direct Object References"],
        "open_redirect": ["Open Redirect"],
        "path_traversal": ["Directory Traversal", "File Inclusion"],
        "ssti": ["Server Side Template Injection"],
        "command_injection": ["Command Injection"],
        "xxe": ["XXE Injection"],
        "jwt": ["JSON Web Token"],
        "oauth": ["OAuth Misconfiguration"],
        "csrf": ["Cross-Site Request Forgery"],
        "cors": ["CORS Misconfiguration"],
        "deserialization": ["Insecure Deserialization"],
        "prototype_pollution": ["Prototype Pollution"],
        "graphql": ["GraphQL Injection"],
        "race_condition": ["Race Condition"],
        "business_logic": ["Business Logic Errors"],
    }

    # SecLists wordlist paths relative to repo root
    SECLISTS_WORDLISTS = {
        "subdomains": "Subnames/Top1000.txt",
        "directories": "Discovery/Web-Content/Top1000.txt",
        "parameters": "Discovery/Web-Content/burp-parameter-names.txt",
        "passwords": "Passwords/Common-Credentials/10-million-password-list-top-1000.txt",
        "usernames": "Usernames/top-usernames-shortlist.txt",
        "urls": "Discovery/Web-Content/raft-small-directories-lowercase.txt",
    }

    def __init__(
        self,
        seclists_path: Path | None = None,
        payloads_path: Path | None = None,
    ) -> None:
        self.seclists_path = seclists_path
        self.payloads_path = payloads_path
        self._payloads: list[PayloadEntry] = []
        self._wordlists: dict[str, Wordlist] = {}
        self._loaded = False

    def load_all(self) -> None:
        """Load all available corpus data."""
        if self._loaded:
            return
        self._load_seclists()
        self._load_payloads_all_the_things()
        self._loaded = True

    # -- SecLists ----------------------------------------------------------
    def _load_seclists(self) -> None:
        if not self.seclists_path or not self.seclists_path.exists():
            return

        # Wordlists
        for category, rel_path in self.SECLISTS_WORDLISTS.items():
            file_path = self.seclists_path / rel_path
            if file_path.exists():
                try:
                    entries = self._read_lines(file_path)
                    self._wordlists[category] = Wordlist(
                        name=rel_path,
                        category=category,
                        entries=entries,
                        source="seclists",
                    )
                except Exception:
                    continue

    # -- PayloadsAllTheThings ---------------------------------------------
    def _load_payloads_all_the_things(self) -> None:
        if not self.payloads_path or not self.payloads_path.exists():
            return

        for vuln_class, dir_patterns in self.PAT_DIRS.items():
            for pattern in dir_patterns:
                # Search for matching directories (case-insensitive)
                for candidate in self.payloads_path.rglob(pattern):
                    if candidate.is_dir():
                        self._index_payload_dir(candidate, vuln_class)
                        break  # first match per pattern

    def _index_payload_dir(self, dir_path: Path, vuln_class: str) -> None:
        """Index all payload files in a PAT directory."""
        for md_file in sorted(dir_path.glob("*.md")):
            try:
                content = md_file.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            payloads = self._extract_payloads_from_md(content, vuln_class, md_file.name)
            self._payloads.extend(payloads)

    def _extract_payloads_from_md(
        self, content: str, vuln_class: str, filename: str
    ) -> list[PayloadEntry]:
        """Extract payload strings from a markdown file.

        Looks for code blocks and inline payload-like strings.
        """
        payloads: list[PayloadEntry] = []
        # Extract fenced code blocks
        code_blocks = re.findall(r"```[\s\S]*?```", content)
        for block in code_blocks:
            lines = [l.strip() for l in block.strip("```").splitlines() if l.strip()]
            for line in lines:
                if self._looks_like_payload(line):
                    payloads.append(PayloadEntry(
                        vuln_class=vuln_class,
                        payload=line[:500],  # cap length
                        source="payloadsallthethings",
                        category=filename,
                        description=f"From {filename}",
                    ))
        # Also extract inline payloads (single-line strings that look like payloads)
        for line in content.splitlines():
            line = line.strip()
            if self._looks_like_payload(line) and len(line) < 500:
                payloads.append(PayloadEntry(
                    vuln_class=vuln_class,
                    payload=line,
                    source="payloadsallthethings",
                    category=filename,
                    description=f"Inline from {filename}",
                ))

        # Dedupe by payload string
        seen: set[str] = set()
        deduped: list[PayloadEntry] = []
        for p in payloads:
            if p.payload not in seen:
                seen.add(p.payload)
                deduped.append(p)
        return deduped[:200]  # cap per file

    def _looks_like_payload(self, text: str) -> bool:
        """Heuristic: is this line a payload worth testing?"""
        if len(text) < 3 or len(text) > 500:
            return False
        # Must contain at least one payload-like character
        payload_chars = set("<>'\"`();${}[]\\|&!")
        if not any(c in text for c in payload_chars):
            return False
        # Reject obvious non-payloads
        if text.startswith(("http", "www.", "#", "-", "*", "1.", "2.", "3.")):
            return False
        if any(w in text.lower() for w in ["example", "placeholder", "todo", "fixme", "note:"]):
            return False
        return True

    # -- accessors ---------------------------------------------------------
    def payloads_for(self, vuln_class: str, max_entries: int = 50) -> list[PayloadEntry]:
        """Get payloads for a vuln class, bounded."""
        matches = [p for p in self._payloads if p.vuln_class == vuln_class]
        return matches[:max_entries]

    def wordlist(self, category: str) -> Wordlist | None:
        """Get a wordlist by category."""
        return self._wordlists.get(category)

    def all_wordlists(self) -> dict[str, Wordlist]:
        return dict(self._wordlists)

    def all_payloads(self) -> list[PayloadEntry]:
        return list(self._payloads)


# ---------------------------------------------------------------------------
# Convenience: load from default corpus locations
# ---------------------------------------------------------------------------


def load_corpus(
    seclists_path: str | Path | None = None,
    payloads_path: str | Path | None = None,
) -> PayloadCorpus:
    """Load corpus from default locations under research/corpus/."""
    base = Path(__file__).resolve().parents[2] / "research" / "corpus"
    if seclists_path is None:
        seclists_path = base / "SecLists"
    if payloads_path is None:
        payloads_path = base / "PayloadsAllTheThings"
    corpus = PayloadCorpus(
        seclists_path=Path(seclists_path) if seclists_path else None,
        payloads_path=Path(payloads_path) if payloads_path else None,
    )
    corpus.load_all()
    return corpus
