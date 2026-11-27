"""Standardized JSON scan report (schema version 1).

Every integration — CLI, Idol Store adapter, the Windows antivirus — must
consume this exact shape. A scan status distinguishes COMPLETED from
SCAN_INCOMPLETE / SCAN_FAILED / CANCELLED; a classification of
``NO_KNOWN_MATCH`` explicitly does NOT mean "clean" or "safe".
"""

from __future__ import annotations

import time
import uuid
from enum import Enum
from typing import Any

SCHEMA_VERSION = 1

#: Documented, engineering-threshold classifications (not guarantees).
CLASSIFICATIONS = (
    "NO_KNOWN_MATCH",  # unknown-but-not-clean; may still contain threats
    "SAFE_INDICATORS",
    "LOW_RISK",
    "SUSPICIOUS",
    "HIGH_RISK",
    "MALICIOUS_INDICATORS",
)


class ScanStatus(str, Enum):
    """Lifecycle of a scan. Never merge failure with completion."""

    COMPLETED = "COMPLETED"
    SCAN_INCOMPLETE = "SCAN_INCOMPLETE"
    SCAN_FAILED = "SCAN_FAILED"
    CANCELLED = "CANCELLED"


def classification_from_score(score: int) -> str:
    """Map a 0-100 risk score onto its documented classification band."""
    if score < 0 or score > 100:
        raise ValueError(f"risk score out of range: {score}")
    if score >= 90:
        return "MALICIOUS_INDICATORS"
    if score >= 70:
        return "HIGH_RISK"
    if score >= 40:
        return "SUSPICIOUS"
    if score >= 20:
        return "LOW_RISK"
    return "SAFE_INDICATORS"


def new_report(
    *,
    file_info: dict[str, Any],
    database_version: str | None,
    started_at: float,
) -> dict[str, Any]:
    """Create an empty report skeleton with generated identity fields."""
    return {
        "schema_version": SCHEMA_VERSION,
        "scan_id": str(uuid.uuid4()),
        "file": file_info,
        "status": ScanStatus.SCAN_INCOMPLETE.value,
        "classification": None,
        "risk_score": None,
        "confidence": None,
        "engines_used": [],
        "evidence": [],
        "warnings": [],
        "database_version": database_version,
        "started_at": _iso(started_at),
        "completed_at": None,
        "duration_ms": None,
    }


def finish_report(
    report: dict[str, Any],
    *,
    status: ScanStatus,
    started_at: float,
) -> dict[str, Any]:
    """Close out a report with timing and final status."""
    report["status"] = status.value
    report["completed_at"] = _iso(time.time())
    report["duration_ms"] = max(0, int((time.time() - started_at) * 1000))
    return report


def add_warning(report: dict[str, Any], warning: str) -> None:
    """Append a warning if not already present (deduplicated on purpose)."""
    if warning not in report["warnings"]:
        report["warnings"].append(warning)


def add_evidence(
    report: dict[str, Any],
    *,
    engine: str,
    kind: str,
    detail: str,
    weight: int = 0,
) -> None:
    """Record one piece of evidence with its explaining engine and weight."""
    report["evidence"].append(
        {
            "engine": engine,
            "kind": kind,
            "detail": detail,
            "weight": weight,
        }
    )


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
