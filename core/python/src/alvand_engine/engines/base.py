"""Detection engines: independent modules with a uniform contract.

Every engine:
- declares which inputs it applies to (``applies_to``),
- returns a normalized :class:`EngineResult` (never raises past the pipeline),
- reports ``unavailable`` honestly when its dependency is missing —
  an unavailable engine is never treated as a clean result.

Engines that require external tools (ClamAV, YARA, Semgrep, Gitleaks, OSV)
are implemented in later Phase 4 groups with real integrations; only engines
listed here actually run.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol


@dataclass
class Finding:
    """One normalized finding produced by an engine."""

    engine: str
    kind: str
    detail: str
    weight: int  # 0-100 evidential weight (0 = informational)
    confidence: str = "medium"  # high / medium / low

    def to_evidence(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "kind": self.kind,
            "detail": self.detail,
            "weight": self.weight,
            "confidence": self.confidence,
        }


@dataclass
class EngineResult:
    """Normalized outcome of one engine run."""

    engine: str
    #: ok | unavailable | failed | timed_out
    status: str
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    duration_ms: int = 0
    #: Non-fatal notes (e.g. skipped malformed rules) surfaced as warnings.
    notes: list[str] = field(default_factory=list)


class ScanContext(Protocol):
    """What engines may rely on from the pipeline."""

    path: Path
    file_info: dict[str, Any]  # from core inspect (name/sha256/size/type)
    database_version: str | None
    conn: Any  # sqlite3.Connection | None (local intelligence DB)
    limits: Any


class Engine(Protocol):
    """The contract every detection engine implements."""

    name: str

    def applies_to(self, file_info: dict[str, Any]) -> bool: ...

    def run(self, ctx: ScanContext) -> EngineResult: ...


def read_text_prefix(path: Path, max_bytes: int = 1024 * 1024) -> str | None:
    """Read at most ``max_bytes`` of a file as text (lossy, safe).

    Returns None when the file looks binary (contains NUL in the head).
    """
    try:
        with Path(path).open("rb") as fh:
            head = fh.read(max_bytes)
    except OSError:
        return None
    if b"\x00" in head:
        return None
    return head.decode("utf-8", errors="replace")
