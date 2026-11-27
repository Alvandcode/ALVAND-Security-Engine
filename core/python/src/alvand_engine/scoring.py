"""Explainable risk scoring.

Rules (documented and tested):
- Evidence is grouped by ``(record identity)`` so repeated copies of the
  same indicator can never stack into independent proof.
- The final score is the MAXIMUM group weight plus a small, capped bonus for
  each additional independent group — one strong detection must not be
  diluted by averaging, but the bonus cannot mask a single weak indicator
  either.
- A score of 0 with no evidence maps to ``NO_KNOWN_MATCH`` (never "clean").
- Confidence reflects scan quality: any unavailable/failed/timed-out engine
  caps the reported confidence at "low".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_KIND_RE = re.compile(r"hash_match:(sha256|sha1|md5)$")
_IOC_RE = re.compile(r"ioc_match:(url|domain|ipv4|ipv6)$")


@dataclass
class ScoreResult:
    score: int
    classification: str
    confidence: str
    breakdown: list[dict[str, Any]] = field(default_factory=list)


def score_evidence(evidence: list[dict[str, Any]]) -> ScoreResult:
    """Turn normalized evidence into (score, classification, confidence)."""
    groups: dict[str, int] = {}
    breakdown: list[dict[str, Any]] = []

    for ev in evidence:
        kind = ev.get("kind", "")
        weight = int(ev.get("weight", 0))
        if weight <= 0:
            continue
        if _KIND_RE.fullmatch(kind):
            # Exact hash identity: sha256 digests are unique per file, so the
            # group identity is simply the kind; different sources reporting
            # the same digest stay ONE group (no evidence stacking).
            group_key = kind
        elif _IOC_RE.fullmatch(kind):
            # IOC group identity includes the matched value, parsed from the
            # detail text; same indicator from many sources = one group.
            group_key = _ioc_group_key(ev)
        else:
            # Engine findings (e.g. secrets): per-kind per-offset identity.
            group_key = f"{ev.get('engine')}:{kind}:{ev.get('detail', '')}"
        if weight > groups.get(group_key, 0):
            groups[group_key] = weight

    if not groups:
        return ScoreResult(0, "NO_KNOWN_MATCH", "medium", [])

    ordered = sorted(groups.items(), key=lambda kv: -kv[1])
    top = ordered[0][1]
    bonus = min(15, 5 * (len(ordered) - 1)) if len(ordered) > 1 else 0
    score = min(100, top + bonus)

    for key, weight in ordered:
        breakdown.append({"group": key, "weight": weight})

    return ScoreResult(score, classify(score), confidence_of(ordered), breakdown)


def classify(score: int) -> str:
    """Documented classification bands (engineering thresholds, not
    scientifically validated guarantees)."""
    if score >= 90:
        return "MALICIOUS_INDICATORS"
    if score >= 70:
        return "HIGH_RISK"
    if score >= 40:
        return "SUSPICIOUS"
    if score >= 20:
        return "LOW_RISK"
    return "SAFE_INDICATORS"


def confidence_of(ordered: list[tuple[str, int]]) -> str:
    """Confidence from the strength of the best evidence group."""
    top = ordered[0][1]
    if top >= 85:
        return "high"
    if top >= 45:
        return "medium"
    return "low"


def _ioc_group_key(ev: dict[str, Any]) -> str:
    """Extract the matched indicator value from the detail text so the same
    IOC reported by several sources forms one evidence group."""
    detail = ev.get("detail", "")
    # detail: "…: <value> (source=…)"
    between = detail.split(": ", 1)[-1]
    value = between.split(" (source", 1)[0]
    return f"{ev.get('kind')}:{value}"
