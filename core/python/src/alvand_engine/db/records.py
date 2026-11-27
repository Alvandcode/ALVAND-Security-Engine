"""Intelligence record model, validation and normalization.

Every record entering the local database is validated here first — data from
any external source is untrusted until proven otherwise. Validation is
fail-loud: a rejected record always carries the list of concrete reasons.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .timefmt import iso_utc

#: Record types supported in Phase 2. Hash-based types cover the feeds we
#: plan to integrate (MalwareBazaar/ThreatFox give sha256/sha1/md5).
RECORD_TYPES = ("sha256", "sha1", "md5", "url", "domain", "ipv4", "ipv6")

CONFIDENCE_LEVELS = ("high", "medium", "low")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_MD5_RE = re.compile(r"^[0-9a-f]{32}$")
# RFC 1123-style hostname, one label minimum, no IP-looking strings here.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\.?$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.?$",
    re.IGNORECASE,
)


class RecordValidationError(ValueError):
    """Raised when a record fails validation; ``reasons`` lists each problem."""

    def __init__(self, reasons: list[str]) -> None:
        self.reasons = reasons
        super().__init__("; ".join(reasons))


@dataclass
class Record:
    """One normalized intelligence record."""

    record_type: str
    value: str
    source: str
    collected_at: str
    confidence: str
    source_ref: str | None = None
    first_seen: str | None = None
    last_seen: str | None = None
    license: str | None = None  # None = not reviewed yet; never invented
    metadata: dict = field(default_factory=dict)
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = uuid.uuid4().hex

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "record_type": self.record_type,
            "value": self.value,
            "source": self.source,
            "source_ref": self.source_ref,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "collected_at": self.collected_at,
            "license": self.license,
            "confidence": self.confidence,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Record":
        known = {
            "record_type", "value", "source", "source_ref", "first_seen",
            "last_seen", "collected_at", "license", "confidence", "metadata", "id",
        }
        unknown = set(data) - known
        if unknown:
            raise RecordValidationError([f"unknown fields: {sorted(unknown)}"])
        return cls(**data)


def _validate_iso_utc(value: str, field_name: str, reasons: list[str]) -> None:
    try:
        time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError):
        reasons.append(f"{field_name} is not ISO-8601 UTC (…Z): {value!r}")


def _normalize_value(record_type: str, raw: str) -> str:
    value = raw.strip()
    if record_type in ("sha256", "sha1", "md5"):
        value = value.lower()
    elif record_type == "domain":
        value = value.lower().rstrip(".")
    elif record_type == "url":
        pass
    elif record_type in ("ipv4", "ipv6"):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            # Leave as-is; _check_value turns this into a validation reason.
            return value
    return value


def _check_value(record_type: str, value: str, reasons: list[str]) -> None:
    if record_type == "sha256" and not _SHA256_RE.match(value):
        reasons.append(f"not a lowercase hex sha256: {value!r}")
    elif record_type == "sha1" and not _SHA1_RE.match(value):
        reasons.append(f"not a lowercase hex sha1: {value!r}")
    elif record_type == "md5" and not _MD5_RE.match(value):
        reasons.append(f"not a lowercase hex md5: {value!r}")
    elif record_type == "domain":
        if len(value) > 253 or not _DOMAIN_RE.match(value):
            reasons.append(f"not a valid domain name: {value!r}")
    elif record_type == "ipv4":
        try:
            addr = ipaddress.ip_address(value)
            if addr.version != 4:
                reasons.append(f"expected ipv4, got ipv{addr.version}: {value!r}")
        except ValueError:
            reasons.append(f"not a valid ipv4 address: {value!r}")
    elif record_type == "ipv6":
        try:
            addr = ipaddress.ip_address(value)
            if addr.version != 6:
                reasons.append(f"expected ipv6, got ipv{addr.version}: {value!r}")
        except ValueError:
            reasons.append(f"not a valid ipv6 address: {value!r}")
    elif record_type == "url":
        parsed = urlparse(value)
        if parsed.scheme not in ("http", "https"):
            reasons.append(f"url scheme must be http/https: {value!r}")
        elif not parsed.hostname:
            reasons.append(f"url has no host: {value!r}")


def validate_record(data: dict) -> Record:
    """Validate + normalize a raw record dict. Raises ``RecordValidationError``.

    Normalization performed: hash values lowercased, domains lowercased and
    de-dotted, IPs canonicalized. Timestamps default to "now" when absent.
    """
    reasons: list[str] = []

    known_fields = {
        "record_type", "value", "source", "source_ref", "first_seen",
        "last_seen", "collected_at", "license", "confidence", "metadata", "id",
    }
    unknown = set(data) - known_fields
    if unknown:
        reasons.append(f"unknown fields: {sorted(unknown)}")

    record_type = data.get("record_type")
    if record_type not in RECORD_TYPES:
        reasons.append(
            f"record_type must be one of {RECORD_TYPES}, got {record_type!r}"
        )

    raw_value = data.get("value")
    if not isinstance(raw_value, str) or not raw_value.strip():
        reasons.append("value must be a non-empty string")
        value = ""
    else:
        value = _normalize_value(record_type, raw_value) if record_type else ""
        if record_type:
            _check_value(record_type, value, reasons)

    source = data.get("source")
    if not isinstance(source, str) or not source.strip() or len(source) > 100:
        reasons.append(f"source must be a non-empty string (<=100 chars): {source!r}")

    confidence = data.get("confidence")
    if confidence not in CONFIDENCE_LEVELS:
        reasons.append(
            f"confidence must be one of {CONFIDENCE_LEVELS}, got {confidence!r}"
        )

    now = iso_utc(time.time())
    collected_at = data.get("collected_at") or now
    _validate_iso_utc(collected_at, "collected_at", reasons)

    first_seen = data.get("first_seen") or collected_at
    last_seen = data.get("last_seen") or collected_at
    _validate_iso_utc(first_seen, "first_seen", reasons)
    _validate_iso_utc(last_seen, "last_seen", reasons)

    metadata = data.get("metadata", {})
    if not isinstance(metadata, dict):
        reasons.append("metadata must be a JSON object")
        metadata = {}

    if reasons:
        raise RecordValidationError(reasons)

    rec = Record(
        record_type=record_type,
        value=value,
        source=source.strip(),
        source_ref=data.get("source_ref"),
        collected_at=collected_at,
        first_seen=first_seen,
        last_seen=last_seen,
        license=data.get("license"),
        confidence=confidence,
        metadata=metadata,
    )
    if data.get("id"):
        rec.id = data["id"]
    return rec


def metadata_json(record: Record) -> str:
    """Canonical JSON serialization for storage."""
    return json.dumps(record.metadata, sort_keys=True, separators=(",", ":"))
