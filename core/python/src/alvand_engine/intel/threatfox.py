"""ThreatFox collector (abuse.ch) — indicators of compromise.

TERMS (verified 2026-11-27, see docs/INTEL-SOURCES.md):
- Same regime as MalwareBazaar: not-for-profit within fair-use; commercial
  use may need a paid subscription (Spamhaus). NOT CC0.
- allow_publish=False — store locally only.

Confidence: the feed provides an explicit confidence_level (0-100) per IOC —
mapped to high/medium/low with documented thresholds, never invented.
"""

from __future__ import annotations

from typing import Any, Iterator

from .base import CollectorError, http_post_json, normalize, to_iso_utc

API_URL = "https://threatfox-api.abuse.ch/api/v1/"

SOURCE_NAME = "threatfox"
LICENSE = None
ALLOW_PUBLISH = False

_TYPE_MAP = {
    "ip:port": "ipv4",
    "domain": "domain",
    "url": "url",
    "md5_hash": "md5",
    "sha1_hash": "sha1",
    "sha256_hash": "sha256",
}


def fetch() -> Iterator[dict[str, Any]]:
    data = http_post_json(API_URL, {"query": "iocs", "days": "1"})
    if not isinstance(data, dict) or data.get("query_status") not in ("ok", "no_result"):
        status = data.get("query_status") if isinstance(data, dict) else "?"
        raise CollectorError(f"threatfox query_status={status!r}")
    items = data.get("data") or []
    if not isinstance(items, list):
        raise CollectorError("threatfox returned unexpected data shape")
    yield from items


def normalize_record(raw: dict[str, Any]):
    ioc_type = str(raw.get("ioc_type", "")).lower()
    record_type = _TYPE_MAP.get(ioc_type)
    if record_type is None:
        raise CollectorError(f"unsupported ioc_type: {raw.get('ioc_type')!r}")
    value = raw.get("ioc")
    if record_type == "ipv4" and isinstance(value, str) and ":" in value:
        value = value.split(":", 1)[0]
    if not isinstance(value, str) or not value.strip():
        raise CollectorError("entry has no ioc value")
    confidence_raw = raw.get("confidence_level")
    try:
        level = int(confidence_raw)
    except (TypeError, ValueError):
        raise CollectorError(f"confidence_level not numeric: {confidence_raw!r}")
    confidence = "high" if level >= 75 else "medium" if level >= 40 else "low"
    return normalize(
        {
            "record_type": record_type,
            "value": value,
            "source": SOURCE_NAME,
            "source_ref": raw.get("id"),
            "collected_at": to_iso_utc(raw.get("first_seen")),
            "confidence": confidence,
            "license": LICENSE,
            "metadata": {
                "malware": raw.get("malware"),
                "confidence_level_raw": level,
            },
        }
    )


def finish_notes() -> list[str]:
    return [
        "TERMS: not-for-profit use within fair-use; commercial use may need a "
        "paid subscription (Spamhaus). Data stored locally only; "
        "allow_publish=False.",
    ]


IDENTIFIER_FIELD = "ioc"
