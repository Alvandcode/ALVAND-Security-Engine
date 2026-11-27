"""Feodo Tracker collector (abuse.ch) — botnet C2 infrastructure.

TERMS (verified 2026-11-27, see docs/INTEL-SOURCES.md):
- License: CC0 (public domain) — free for commercial AND non-commercial use.
- No API key required. JSON blocklist at feodotracker.abuse.ch/downloads/.
- Redistribution IS permitted (CC0). license field is stored as "CC0-1.0".

Confidence: the JSON blocklist does not carry a per-entry confidence
field — entries are verified C2 infrastructure, so a documented default of
"medium" is used (never "high"). When a confidence_level field IS present,
it is mapped directly.
"""

from __future__ import annotations

from typing import Any, Iterator

from .base import CollectorError, http_get_json, normalize, to_iso_utc

SOURCE_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

SOURCE_NAME = "feodo-tracker"
LICENSE = "CC0-1.0"
ALLOW_PUBLISH = True

_CONFIDENCE = {"high": "high", "medium": "medium", "low": "low"}


def fetch() -> Iterator[dict[str, Any]]:
    """Fetch the JSON blocklist and yield raw entries."""
    data = http_get_json(SOURCE_URL)
    if not isinstance(data, list):
        raise CollectorError("feodo blocklist returned unexpected shape")
    yield from data


def normalize_record(raw: dict[str, Any]):
    ip = raw.get("ip_address")
    if not isinstance(ip, str) or not ip.strip():
        raise CollectorError("entry has no ip_address")
    confidence_field = str(raw.get("confidence_level", "")).lower()
    if confidence_field:
        confidence = _CONFIDENCE.get(confidence_field)
        if confidence is None:
            raise CollectorError(
                f"unknown confidence_level: {raw.get('confidence_level')!r}"
            )
    else:
        # Documented default: the JSON blocklist has no per-entry confidence
        # field; verified C2s get "medium", never "high".
        confidence = "medium"
    first_seen = raw.get("first_seen") or None
    source_ref = f"{raw.get('malware', 'unknown')}"
    if first_seen:
        source_ref += f"@{first_seen}"
    return normalize(
        {
            "record_type": "ipv4",
            "value": ip,
            "source": SOURCE_NAME,
            "source_ref": source_ref,
            "collected_at": to_iso_utc(first_seen),
            "confidence": confidence,
            "license": LICENSE,
            "metadata": {
                "malware": raw.get("malware"),
                "port": raw.get("port"),
                "last_online": raw.get("last_online"),
            },
        }
    )


def finish_notes() -> list[str]:
    return ["license CC0-1.0: local storage and redistribution permitted"]


IDENTIFIER_FIELD = "ip_address"
