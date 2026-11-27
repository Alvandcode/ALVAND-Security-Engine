"""IOC intelligence engine: URLs, domains and IPs found in file content,
checked against the local intelligence database.

Applies to any file that has readable text (binary files are skipped by
``read_text_prefix``). Content is read once, capped, and never executed.
"""

from __future__ import annotations

import re
from typing import Any

from .base import EngineResult, Finding, read_text_prefix

_WEIGHTS = {"high": 85, "medium": 60, "low": 35}

#: Conservative extraction patterns (over-broad regexes create noise).
_URL_RE = re.compile(r"https?://[^\s\"'<>]{4,200}", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|io|info|xyz|top|ru|cn|tk|ml|ga|cf|biz|online|site)\b",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

_MAX_LOOKUPS = 100


class IocIntelEngine:
    name = "ioc_intel"

    def applies_to(self, file_info: dict[str, Any]) -> bool:
        return True

    def run(self, ctx) -> EngineResult:
        if ctx.conn is None:
            return EngineResult(
                engine=self.name,
                status="unavailable",
                error="local intelligence database not configured",
            )
        text = read_text_prefix(ctx.path)
        if text is None:
            return EngineResult(engine=self.name, status="ok", findings=[])

        candidates: set[tuple[str, str]] = set()
        for match in _URL_RE.findall(text):
            candidates.add(("url", match.rstrip(".,;)").lower()))
        for match in _DOMAIN_RE.findall(text):
            # _DOMAIN_RE has one group; finditer gives full spans instead.
            pass
        for match in _DOMAIN_RE.finditer(text):
            candidates.add(("domain", match.group(0).lower().rstrip(".")))
        for match in _IPV4_RE.findall(text):
            candidates.add(("ipv4", match))
        candidates = set(list(candidates)[:_MAX_LOOKUPS])

        findings: list[Finding] = []
        for rtype, value in sorted(candidates):
            rows = ctx.conn.execute(
                "SELECT source, confidence, source_ref FROM intel_records "
                "WHERE record_type = ? AND value = ?",
                (rtype, value),
            ).fetchall()
            for source, confidence, source_ref in rows:
                findings.append(
                    Finding(
                        engine=self.name,
                        kind=f"ioc_match:{rtype}",
                        detail=(
                            f"{rtype} in file content matches local intelligence: "
                            f"{value} (source={source}, confidence={confidence})"
                        ),
                        weight=_WEIGHTS.get(confidence, 35),
                        confidence=confidence,
                    )
                )
        return EngineResult(engine=self.name, status="ok", findings=findings)
