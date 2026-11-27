"""Applying delta packages safely.

Client-side protocol (all checks before ANY write):

1. Verify the manifest signature against the pinned public key.
2. Verify the delta file's SHA-256 matches the manifest entry.
3. Validate the delta schema and every record.
4. Check the chain: ``from_version`` must equal the installed version and
   ``to_version`` must be strictly greater (replay + rollback rejected).
5. Apply inside one SQLite transaction; verify database integrity before
   commit. Any failure rolls back — the last known good database survives.
6. Stamp the new version and append to ``update_history``.

Production mode (default) fails closed on unsigned packages. A dev mode
exists ONLY for local testing and records an explicit warning; it must
never be enabled by release consumers.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from sqlite3 import Connection

from ..db import connection as db_connection
from ..db.connection import integrity_ok
from ..db.records import RecordValidationError, validate_record
from ..db.timefmt import iso_utc
from ..errors import AlvandError
from . import manifest as manifest_mod
from .delta import DELTA_SCHEMA_VERSION, DeltaError, VersionError, validate_delta
from .manifest import ManifestError


class UpdateError(AlvandError):
    """Generic update failure (details in the message)."""

    code = "update_error"


class MissingDeltaError(UpdateError):
    """The next package in the chain does not continue from the installed
    version — a delta is missing or packages are out of order."""

    code = "missing_delta"


@dataclass
class ApplyReport:
    """Honest accounting of one apply operation."""

    from_version: str | None = None
    to_version: str | None = None
    added: int = 0
    updated: int = 0
    removed: int = 0
    skipped: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "from_version": self.from_version,
            "to_version": self.to_version,
            "added": self.added,
            "updated": self.updated,
            "removed": self.removed,
            "warnings": self.warnings,
        }


def _check_version_chain(
    installed: str | None, from_version: str, to_version: str
) -> None:
    if installed is None:
        raise UpdateError(
            "installed database has no version recorded; "
            "run the full snapshot installation first"
        )
    if installed != from_version:
        raise MissingDeltaError(
            f"delta expects version {from_version!r} but {installed!r} is installed "
            "(a delta package is missing or out of order)"
        )
    # to_version > from_version is already enforced by validate_delta; the
    # replay case (re-applying an already-applied delta) is caught above.


def _apply_records(
    conn: Connection, delta: dict, report: ApplyReport
) -> None:
    """Apply add/update/remove lists inside the caller's open transaction."""
    for rec in delta["add"]:
        validated = validate_record(rec)
        existing = conn.execute(
            "SELECT 1 FROM intel_records WHERE record_type=? AND value=? AND source=?",
            (validated.record_type, validated.value, validated.source),
        ).fetchone()
        if existing:
            # The publisher thought it was new; treat conservatively as refresh.
            report.warnings.append(
                f"add-listed record already exists, refreshed: "
                f"{validated.record_type}/{validated.value[:12]}"
            )
            conn.execute(
                "UPDATE intel_records SET last_seen=?, metadata=? "
                "WHERE record_type=? AND value=? AND source=?",
                (
                    validated.last_seen,
                    json.dumps(validated.metadata, sort_keys=True, separators=(",", ":")),
                    validated.record_type,
                    validated.value,
                    validated.source,
                ),
            )
            report.updated += 1
        else:
            conn.execute(
                """
                INSERT INTO intel_records
                    (id, record_type, value, source, source_ref, first_seen,
                     last_seen, collected_at, license, confidence, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    validated.id, validated.record_type, validated.value,
                    validated.source, validated.source_ref, validated.first_seen,
                    validated.last_seen, validated.collected_at,
                    validated.license, validated.confidence,
                    json.dumps(validated.metadata, sort_keys=True, separators=(",", ":")),
                ),
            )
            report.added += 1

    for rec in delta["update"]:
        validated = validate_record(rec)
        cur = conn.execute(
            """
            UPDATE intel_records
               SET last_seen = ?, source_ref = ?, license = ?, confidence = ?,
                   metadata = ?
             WHERE record_type = ? AND value = ? AND source = ?
            """,
            (
                validated.last_seen, validated.source_ref, validated.license,
                validated.confidence,
                json.dumps(validated.metadata, sort_keys=True, separators=(",", ":")),
                validated.record_type, validated.value, validated.source,
            ),
        )
        if cur.rowcount == 0:
            # Update of a record the client does not have: insert instead so
            # the database converges to the publisher's state.
            conn.execute(
                """
                INSERT INTO intel_records
                    (id, record_type, value, source, source_ref, first_seen,
                     last_seen, collected_at, license, confidence, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    validated.id, validated.record_type, validated.value,
                    validated.source, validated.source_ref, validated.first_seen,
                    validated.last_seen, validated.collected_at,
                    validated.license, validated.confidence,
                    json.dumps(validated.metadata, sort_keys=True, separators=(",", ":")),
                ),
            )
            report.added += 1
            report.warnings.append(
                f"update-listed record was unknown, inserted: "
                f"{validated.record_type}/{validated.value[:12]}"
            )
        else:
            report.updated += 1

    for entry in delta["remove"]:
        cur = conn.execute(
            "DELETE FROM intel_records WHERE record_type=? AND value=? AND source=?",
            (entry["record_type"], entry["value"], entry["source"]),
        )
        report.removed += cur.rowcount


def apply_delta(
    conn: Connection,
    delta: dict,
    *,
    database_version_before: str | None = None,
    extra_warnings: list[str] | None = None,
) -> ApplyReport:
    """Apply one validated delta atomically.

    The caller is responsible for schema/record validation and the version
    chain check; this function guarantees atomicity, integrity verification
    and honest history recording.
    """
    report = ApplyReport(
        from_version=database_version_before,
        to_version=delta["to_version"],
        warnings=list(extra_warnings or []),
    )
    try:
        conn.execute("BEGIN")
        _apply_records(conn, delta, report)
        db_connection.set_meta(conn, "database_version", delta["to_version"])
        if not integrity_ok(conn):
            raise UpdateError("database integrity check failed after applying delta")
        _record_history(conn, report, status="applied")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return report


def _record_history(
    conn: Connection, report: ApplyReport, *, status: str, details: dict | None = None
) -> None:
    conn.execute(
        """
        INSERT INTO update_history
            (from_version, to_version, applied_at, status, records_added,
             records_updated, records_removed, details)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            report.from_version, report.to_version, iso_utc(_now()),
            status, report.added, report.updated, report.removed,
            json.dumps(details or {"warnings": report.warnings}, sort_keys=True),
        ),
    )


def install_snapshot(
    conn: Connection,
    snapshot_path: str | Path,
    trusted_public_key_hex: str,
    *,
    production: bool = True,
) -> ApplyReport:
    """Bootstrap a fresh client from a signed JSONL snapshot (initial
    installation only — normal updates are always deltas).

    Same verification pipeline as packages: manifest signature against the
    pinned key, file hash binding, strict record validation, atomic apply,
    update-history row.
    """
    snapshot_path = Path(snapshot_path)
    manifest_path = snapshot_path.with_suffix(
        snapshot_path.suffix + ".manifest.json"
    )
    if not manifest_path.exists():
        raise ManifestError(f"manifest file missing: {manifest_path.name}")
    signed = json.loads(manifest_path.read_text(encoding="utf-8"))
    if production and "signature" not in signed:
        raise ManifestError("production clients reject unsigned packages")
    if "signature" in signed:
        content = manifest_mod.verify_manifest(signed, trusted_public_key_hex)
    else:
        content = {k: v for k, v in signed.items() if k != "signature"}
        if not isinstance(content.get("files"), list):
            raise ManifestError("unsigned dev snapshot must list files")

    entry = next(
        (f for f in content["files"] if f["path"] == snapshot_path.name), None
    )
    if entry is None:
        raise ManifestError(f"manifest does not cover: {snapshot_path.name}")
    sha, size = manifest_mod.hash_file(snapshot_path)
    if sha != entry["sha256"] or size != entry["size_bytes"]:
        raise ManifestError("snapshot hash mismatch (tampered or corrupted)")

    from ..db import jsonl as jsonl_mod
    from ..db.timefmt import iso_utc

    to_version = content["database_version"]
    report = ApplyReport(from_version=None, to_version=to_version)
    try:
        conn.execute("BEGIN")
        for record in jsonl_mod.iter_jsonl(snapshot_path):
            validated = validate_record(record)
            cur = conn.execute(
                "SELECT 1 FROM intel_records WHERE record_type=? AND value=? AND source=?",
                (validated.record_type, validated.value, validated.source),
            ).fetchone()
            if cur:
                report.skipped += 1
                continue
            conn.execute(
                """
                INSERT INTO intel_records
                    (id, record_type, value, source, source_ref, first_seen,
                     last_seen, collected_at, license, confidence, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    validated.id, validated.record_type, validated.value,
                    validated.source, validated.source_ref, validated.first_seen,
                    validated.last_seen, validated.collected_at,
                    validated.license, validated.confidence,
                    json.dumps(validated.metadata, sort_keys=True, separators=(",", ":")),
                ),
            )
            report.added += 1
        db_connection.set_meta(conn, "database_version", to_version)
        if not integrity_ok(conn):
            raise UpdateError("integrity check failed after snapshot install")
        _record_history(conn, report, status="applied")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return report


def apply_signed_package(
    conn: Connection,
    package_path: str | Path,
    trusted_public_key_hex: str,
    *,
    production: bool = True,
) -> ApplyReport:
    """Full secure path: verify manifest + hash, validate, apply atomically.

    In production mode (default) an unsigned or incorrectly signed package is
    ALWAYS rejected — fail closed.
    """
    package_path = Path(package_path)
    manifest_path = package_path.with_suffix(package_path.suffix + ".manifest.json")
    if not manifest_path.exists():
        raise ManifestError(f"manifest file missing: {manifest_path.name}")
    try:
        signed = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}")

    if production and "signature" not in signed:
        raise ManifestError("production clients reject unsigned packages")

    if "signature" in signed:
        content = manifest_mod.verify_manifest(signed, trusted_public_key_hex)
    else:
        # Dev mode only (production already raised above). The manifest is
        # not authenticated — the resulting warning is recorded in history.
        content = {k: v for k, v in signed.items() if k != "signature"}
        if not isinstance(content.get("files"), list):
            raise ManifestError("unsigned dev manifest must list files")

    entry = next(
        (f for f in content["files"] if f["path"] == package_path.name), None
    )
    if entry is None:
        raise ManifestError(
            f"manifest does not cover this file: {package_path.name}"
        )
    sha, size = manifest_mod.hash_file(package_path)
    if sha != entry["sha256"] or size != entry["size_bytes"]:
        raise ManifestError("package file hash mismatch (tampered or corrupted)")

    try:
        delta = json.loads(package_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DeltaError(f"delta package is not valid JSON: {exc}")
    validated = validate_delta(delta)

    installed = db_connection.get_meta(conn, "database_version")
    _check_version_chain(installed, validated.from_version, validated.to_version)

    report = apply_delta(
        conn,
        validated.to_dict(),
        database_version_before=installed,
        extra_warnings=[] if "signature" in signed
        else ["unsigned package applied in development mode"],
    )
    return report


def apply_chain(
    conn: Connection,
    package_paths: list[str | Path],
    trusted_public_key_hex: str,
    *,
    production: bool = True,
) -> list[ApplyReport]:
    """Apply an ordered chain of signed packages.

    Every step must continue from the version left by the previous step; a
    gap raises :class:`MissingDeltaError` and nothing further is applied
    (already-applied steps stay applied — they were each atomic).
    """
    reports: list[ApplyReport] = []
    for path in package_paths:
        reports.append(
            apply_signed_package(
                conn, path, trusted_public_key_hex, production=production
            )
        )
    return reports


def _now() -> float:
    import time

    return time.time()
