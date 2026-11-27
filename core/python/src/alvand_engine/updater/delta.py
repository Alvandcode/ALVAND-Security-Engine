"""Delta packages: versioned, minimal changes between database versions.

Package format (JSON document):

    {
      "schema_version": 1,
      "from_version": "1.0.0",
      "to_version": "1.0.1",
      "created_at": "...Z",
      "add":    [record dicts],
      "update": [record dicts],
      "remove": [{"record_type","value","source"}]
    }

Every record in add/update is validated with the same strict validator used
at import time; remove entries are validated as full triples. No version
may go backwards (rollback prevention) and versions must be `X.Y.Z`.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from ..db.records import RecordValidationError, validate_record
from ..db.timefmt import iso_utc
from ..errors import AlvandError
from .manifest import canonical_json

DELTA_SCHEMA_VERSION = 1

_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


class DeltaError(AlvandError):
    """Raised for malformed, inconsistent or replayed delta packages."""

    code = "delta_error"


class VersionError(DeltaError):
    """Version string/chain problems (replay, rollback, bad format)."""


def parse_version(version: str) -> tuple[int, int, int]:
    """Parse ``X.Y.Z`` strictly; raises VersionError otherwise."""
    if not isinstance(version, str) or not _VERSION_RE.match(version):
        raise VersionError(f"version must be X.Y.Z, got {version!r}")
    major, minor, patch = (int(x) for x in version.split("."))
    return (major, minor, patch)


@dataclass
class DeltaPackage:
    """A validated delta package."""

    from_version: str
    to_version: str
    created_at: str
    add: list[dict] = field(default_factory=list)
    update: list[dict] = field(default_factory=list)
    remove: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "schema_version": DELTA_SCHEMA_VERSION,
            "from_version": self.from_version,
            "to_version": self.to_version,
            "created_at": self.created_at,
            "add": self.add,
            "update": self.update,
            "remove": self.remove,
        }


def _validate_remove(entry: dict, reasons: list[str]) -> None:
    if not isinstance(entry, dict):
        reasons.append("remove entry must be an object")
        return
    for key in ("record_type", "value", "source"):
        if not isinstance(entry.get(key), str) or not entry[key].strip():
            reasons.append(f"remove entry missing valid {key!r}")


def validate_delta(data: dict) -> DeltaPackage:
    """Validate a raw delta document. Raises DeltaError with all reasons."""
    if not isinstance(data, dict):
        raise DeltaError("delta must be a JSON object")
    reasons: list[str] = []

    if data.get("schema_version") != DELTA_SCHEMA_VERSION:
        reasons.append(
            f"schema_version must be {DELTA_SCHEMA_VERSION}, "
            f"got {data.get('schema_version')!r}"
        )

    from_version = data.get("from_version")
    to_version = data.get("to_version")
    try:
        fv = parse_version(from_version)
        tv = parse_version(to_version)
        if tv <= fv:
            reasons.append(
                f"to_version {to_version!r} must be greater than "
                f"from_version {from_version!r} (rollback/replay rejected)"
            )
    except VersionError as exc:
        reasons.append(str(exc))

    created_at = data.get("created_at")
    if not isinstance(created_at, str):
        reasons.append("created_at must be an ISO-8601 UTC string")
        created_at = ""
    else:
        try:
            import time

            time.strptime(created_at, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            reasons.append(f"created_at is not ISO-8601 UTC: {created_at!r}")

    for key in ("add", "update"):
        records = data.get(key, [])
        if not isinstance(records, list):
            reasons.append(f"{key!r} must be a list")
            continue
        for i, rec in enumerate(records):
            try:
                validate_record(rec)
            except RecordValidationError as exc:
                reasons.append(f"{key}[{i}]: {exc.reasons}")

    removes = data.get("remove", [])
    if not isinstance(removes, list):
        reasons.append("'remove' must be a list")
    else:
        for i, entry in enumerate(removes):
            _validate_remove(entry, reasons)
            reasons_line = reasons and None  # noqa: F841 (clarity only)

    if reasons:
        raise DeltaError("; ".join(str(r) for r in reasons))

    return DeltaPackage(
        from_version=from_version,
        to_version=to_version,
        created_at=created_at,
        add=list(data.get("add", [])),
        update=list(data.get("update", [])),
        remove=list(data.get("remove", [])),
    )


def build_delta(
    *,
    existing_values: set[tuple[str, str]],
    new_records: list[dict],
    from_version: str,
    to_version: str,
    created_at: str | None = None,
    removals: list[dict] | None = None,
) -> dict:
    """Generate a delta from new records versus the known ``(type, value)``
    set of the base database. Records already present become ``update``
    entries (refresh); the rest become ``add`` entries."""
    if parse_version(to_version) <= parse_version(from_version):
        raise VersionError(
            f"to_version {to_version!r} must be greater than {from_version!r}"
        )
    add: list[dict] = []
    update: list[dict] = []
    for rec in new_records:
        validated = validate_record(rec)
        key = (validated.record_type, validated.value)
        (update if key in existing_values else add).append(rec)
    package = DeltaPackage(
        from_version=from_version,
        to_version=to_version,
        created_at=created_at or iso_utc(time.time()),
        add=add,
        update=update,
        remove=list(removals or []),
    )
    # Round-trip through the validator before shipping anything.
    return validate_delta(package.to_dict()).to_dict()


def delta_bytes(package: dict) -> bytes:
    """Canonical bytes of a delta package (what gets hashed and signed)."""
    return canonical_json(package)
