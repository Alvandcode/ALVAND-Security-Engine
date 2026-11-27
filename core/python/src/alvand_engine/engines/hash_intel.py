"""Hash intelligence engine: exact known-malware lookup in the local DB.

The strongest evidence the engine can produce: an exact sha256/sha1/md5
match against the local intelligence database. A hash that is NOT in the
database produces NO finding — absence of intelligence is never evidence of
safety (the pipeline adds the NO_KNOWN_MATCH warning instead).
"""

from __future__ import annotations

import hashlib
from typing import Any

from .base import EngineResult, Finding, read_text_prefix

#: Evidential weight per confidence level of the intelligence source.
_WEIGHTS = {"high": 95, "medium": 70, "low": 40}

_HASHES: tuple[tuple[str, str], ...] = (
    ("sha256", hashlib.sha256),
    ("sha1", hashlib.sha1),
    ("md5", hashlib.md5),
)


class HashIntelEngine:
    name = "hash_intel"

    def applies_to(self, file_info: dict[str, Any]) -> bool:
        return True  # every file has hashes

    def run(self, ctx) -> EngineResult:
        if ctx.conn is None:
            return EngineResult(
                engine=self.name,
                status="unavailable",
                error="local intelligence database not configured",
            )
        findings: list[Finding] = []
        for rtype, hasher in _HASHES:
            h = hasher()
            with ctx.path.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    h.update(chunk)
            digest = h.hexdigest()
            rows = ctx.conn.execute(
                """
                SELECT source, confidence, source_ref, license
                  FROM intel_records
                 WHERE record_type = ? AND value = ?
                """,
                (rtype, digest),
            ).fetchall()
            for source, confidence, source_ref, license_ in rows:
                weight = _WEIGHTS.get(confidence, 40)
                detail = (
                    f"{rtype} exact match in local intelligence: "
                    f"source={source}, confidence={confidence}"
                    + (f", source_ref={source_ref}" if source_ref else "")
                    + (f", license={license_}" if license_ else ", license=unreviewed")
                )
                findings.append(
                    Finding(
                        engine=self.name,
                        kind=f"hash_match:{rtype}",
                        detail=detail,
                        weight=weight,
                        confidence=confidence,
                    )
                )
        return EngineResult(engine=self.name, status="ok", findings=findings)
