#!/usr/bin/env python3
"""Collect Feodo Tracker (CC0) intelligence and publish a signed delta.

This script is the Phase 6 CI publisher. It is idempotent:

- Run 1 (no existing snapshot): builds the initial snapshot database
  version 1.0.0 (a complete snapshot is allowed ONLY for initial
  installation — documented in docs/UPDATE-SYSTEM.md).
- Later runs: collect new/updated C2 IPs, then emit a signed delta package
  ``deltas/feodo_<from>_<to>.json`` + Ed25519 manifest. If nothing changed,
  it exits without writing anything.

Signing: the private key hex MUST come from the ``ALVAND_SIGNING_KEY``
environment variable (GitHub Secrets in CI). Without it the script fails
closed — nothing unsigned is ever published.

Usage (from the repository root):
    python scripts/publish_feodo_delta.py            # normal run
    python scripts/publish_feodo_delta.py --force    # skip no-change exit
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core" / "python" / "src"))

from alvand_engine.db import connection as db_connection  # noqa: E402
from alvand_engine.db import jsonl as jsonl_mod  # noqa: E402
from alvand_engine.db import store  # noqa: E402
from alvand_engine.intel import base as intel_base  # noqa: E402
from alvand_engine.intel import feodo  # noqa: E402
from alvand_engine.intel.base import run_collector  # noqa: E402
from alvand_engine.updater import ed25519  # noqa: E402
from alvand_engine.updater.manifest import (  # noqa: E402
    FileEntry,
    build_manifest,
    hash_file,
    sign_manifest,
)

BASE_DIR = ROOT / "database" / "base"
DELTAS_DIR = ROOT / "deltas" / "releases"
JSONL_PATH = BASE_DIR / "feodo.jsonl"
VERSION_PATH = BASE_DIR / "version.txt"


def now_iso() -> str:
    from alvand_engine.db.timefmt import iso_utc

    return iso_utc(time.time())


def bump(version: str) -> str:
    major, minor, patch = (int(x) for x in version.split("."))
    return f"{major}.{minor}.{patch + 1}"


def write_signed_manifest(payload_path: Path, database_version: str, key_hex: str) -> Path:
    sha, size = hash_file(payload_path)
    manifest = build_manifest(
        database_version=database_version,
        files=[FileEntry(payload_path.name, sha, size)],
        created_at=intel_base.to_iso_utc(str(intel_base.time.time())) if False else __import__("alvand_engine.db.timefmt", fromlist=["iso_utc"]).iso_utc(__import__("time").time()),
    )
    signed = sign_manifest(manifest, key_hex)
    manifest_path = payload_path.with_suffix(payload_path.suffix + ".manifest.json")
    manifest_path.write_text(json.dumps(signed, indent=2), encoding="utf-8")
    return manifest_path


def main() -> int:
    key_hex = os.environ.get("ALVAND_SIGNING_KEY", "").strip()
    force = "--force" in sys.argv
    if not key_hex:
        # Fail closed: never publish unsigned packages.
        print("error: ALVAND_SIGNING_KEY not set; refusing to publish", file=sys.stderr)
        return 2
    try:
        ed25519.from_hex(key_hex)
    except ed25519.Ed25519Error:
        print("error: ALVAND_SIGNING_KEY is not valid hex", file=sys.stderr)
        return 2

    BASE_DIR.mkdir(parents=True, exist_ok=True)
    DELTAS_DIR.mkdir(parents=True, exist_ok=True)

    work_db = ROOT / "work" / "intel.sqlite"
    work_db.parent.mkdir(exist_ok=True)
    work_db.unlink(missing_ok=True)
    for suffix in ("-wal", "-shm"):
        (work_db.parent / (work_db.name + suffix)).unlink(missing_ok=True)

    conn = db_connection.open_database(work_db)

    previous_version = None
    if JSONL_PATH.exists() and VERSION_PATH.exists():
        previous_version = VERSION_PATH.read_text(encoding="utf-8").strip()
        jsonl_mod.import_jsonl(conn, JSONL_PATH, strict=True)
        db_connection.set_meta(conn, "database_version", previous_version)
        conn.commit()
    else:
        # Fresh database: migrations seed 0.2.0 by default; feed versioning
        # starts at 1.0.0 for the initial snapshot.
        db_connection.set_meta(conn, "database_version", "1.0.0")
        conn.commit()

    report = run_collector(feodo, str(work_db))
    print(json.dumps(report.to_dict(), indent=2))
    if report.fetched == 0:
        print("nothing fetched; aborting without publishing")
        return 1

    current_version = db_connection.get_meta(conn, "database_version")
    assert current_version is not None

    if previous_version is None:
        # Initial snapshot (allowed once).
        snapshot = DELTAS_DIR / f"feodo_snapshot_{current_version}.json"
        count = jsonl_mod.export_jsonl(conn, snapshot)
        write_signed_manifest(snapshot, current_version, key_hex)
        JSONL_PATH.write_text(snapshot.read_text(encoding="utf-8"), encoding="utf-8")
        VERSION_PATH.write_text(current_version + "\n", encoding="utf-8")
        print(f"initial snapshot published: {snapshot.name} ({count} records)")
        return 0

    # Delta path: diff previous snapshot vs current DB content.
    previous_keys = {
        (r["record_type"], r["value"], r["source"])
        for r in jsonl_mod.iter_jsonl(JSONL_PATH)
    }
    current_rows = conn.execute(
        "SELECT record_type, value, source, source_ref, first_seen, last_seen, "
        "collected_at, license, confidence, metadata FROM intel_records"
    ).fetchall()
    current_keys = {(r[0], r[1], r[2]) for r in current_rows}

    adds = [r for r in current_rows if (r[0], r[1], r[2]) not in previous_keys]
    updates = [
        {
            "record_type": r[0], "value": r[1], "source": r[2],
            "source_ref": r[3], "first_seen": r[4], "last_seen": r[5],
            "collected_at": r[6], "license": r[7], "confidence": r[8],
            "metadata": json.loads(r[9]),
        }
        for r in current_rows if (r[0], r[1], r[2]) in previous_keys
    ]
    removals = [
        {"record_type": t, "value": v, "source": s}
        for (t, v, s) in sorted(previous_keys - current_keys)
    ]

    if not adds and not removals and not force:
        # last_seen refreshes alone do not justify a release.
        print("no new or removed records; nothing to publish")
        return 0

    from alvand_engine.updater.delta import validate_delta

    new_version = bump(previous_version)
    delta = {
        "schema_version": 1,
        "from_version": previous_version,
        "to_version": new_version,
        "created_at": intel_base.to_iso_utc(str(intel_base.time.time())) if False else __import__("alvand_engine.db.timefmt", fromlist=["iso_utc"]).iso_utc(__import__("time").time()),
        "add": [
            {
                "record_type": r[0], "value": r[1], "source": r[2],
                "source_ref": r[3], "first_seen": r[4], "last_seen": r[5],
                "collected_at": r[6], "license": r[7], "confidence": r[8],
                "metadata": json.loads(r[9]),
            }
            for r in adds
        ],
        "update": updates,
        "remove": removals,
    }
    delta = validate_delta(delta).to_dict()  # validates + normalizes

    delta_path = DELTAS_DIR / f"feodo_{previous_version}_{new_version}.json"
    delta_path.write_text(json.dumps(delta, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    write_signed_manifest(delta_path, new_version, key_hex)

    # Refresh the committed full snapshot to the new version.
    jsonl_mod.export_jsonl(conn, JSONL_PATH)
    VERSION_PATH.write_text(new_version + "\n", encoding="utf-8")
    print(
        f"delta published: {delta_path.name} "
        f"(+{len(delta['add'])} add, {len(delta['remove'])} remove)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
