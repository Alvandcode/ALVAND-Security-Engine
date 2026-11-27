"""Secure application of delta packages: end-to-end adversarial tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from alvand_engine.db import connection
from alvand_engine.db import store
from alvand_engine.updater import apply as updater
from alvand_engine.updater import ed25519
from alvand_engine.updater.apply import (
    MissingDeltaError,
    UpdateError,
    apply_signed_package,
)
from alvand_engine.updater.delta import DeltaError, VersionError
from alvand_engine.updater.manifest import (
    FileEntry,
    ManifestError,
    build_manifest,
    hash_file,
    sign_manifest,
)

SECRET = bytes(range(32))
TRUSTED = ed25519.public_key(SECRET).hex()


def make_record(value="a" * 64, **kw) -> dict:
    return {
        "record_type": "sha256",
        "value": value,
        "source": "feed-test",
        "confidence": "high",
        "collected_at": "2026-01-01T00:00:00Z",
        **kw,
    }


def make_delta(
    from_version="0.2.0", to_version="0.2.1", add=None, update=None, remove=None
) -> dict:
    return {
        "schema_version": 1,
        "from_version": from_version,
        "to_version": to_version,
        "created_at": "2026-01-01T00:00:00Z",
        "add": add or [],
        "update": update or [],
        "remove": remove or [],
    }


def write_package(tmp_path: Path, delta: dict, *, sign=True) -> Path:
    """Write delta.json + delta.json.manifest.json; returns the delta path."""
    tmp_path = Path(tmp_path)
    tmp_path.mkdir(parents=True, exist_ok=True)
    pkg = tmp_path / "delta.json"
    pkg.write_text(json.dumps(delta), encoding="utf-8")
    sha, size = hash_file(pkg)
    manifest = build_manifest(
        database_version=delta["to_version"],
        files=[FileEntry(pkg.name, sha, size)],
        created_at="2026-01-01T00:00:00Z",
    )
    if sign:
        manifest = sign_manifest(manifest, SECRET.hex())
    manifest_path = tmp_path / (pkg.name + ".manifest.json")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return pkg


@pytest.fixture
def db(tmp_path: Path):
    conn = connection.open_database(tmp_path / "t.sqlite")
    # The migration seeds database_version = 0.2.0.
    assert connection.get_meta(conn, "database_version") == "0.2.0"
    yield conn
    conn.close()


def test_happy_path_applies_and_stamps_version(db, tmp_path: Path):
    pkg = write_package(tmp_path, make_delta(add=[make_record()]))
    report = apply_signed_package(db, pkg, TRUSTED)
    assert report.added == 1
    assert connection.get_meta(db, "database_version") == "0.2.1"
    assert store.count(db, "sha256") == 1
    row = db.execute(
        "SELECT status, to_version FROM update_history ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert row == ("applied", "0.2.1")


def test_unsigned_package_rejected_in_production(db, tmp_path: Path):
    pkg = write_package(tmp_path, make_delta(add=[make_record()]), sign=False)
    with pytest.raises(ManifestError):
        apply_signed_package(db, pkg, TRUSTED, production=True)
    # fail closed: database untouched
    assert connection.get_meta(db, "database_version") == "0.2.0"
    assert store.count(db) == 0


def test_unsigned_package_allowed_only_in_dev_with_warning(db, tmp_path: Path):
    pkg = write_package(tmp_path, make_delta(add=[make_record()]), sign=False)
    report = apply_signed_package(db, pkg, TRUSTED, production=False)
    assert report.added == 1


def test_tampered_package_rejected(db, tmp_path: Path):
    pkg = write_package(tmp_path, make_delta(add=[make_record()]))
    # Tamper AFTER signing.
    data = json.loads(pkg.read_text(encoding="utf-8"))
    data["add"][0]["confidence"] = "low"
    pkg.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ManifestError):
        apply_signed_package(db, pkg, TRUSTED)
    assert store.count(db) == 0


def test_wrong_key_rejected(db, tmp_path: Path):
    pkg = write_package(tmp_path, make_delta(add=[make_record()]))
    other = ed25519.public_key(bytes(range(32, 64))).hex()
    with pytest.raises(ManifestError):
        apply_signed_package(db, pkg, other)


def test_replay_rejected(db, tmp_path: Path):
    pkg = write_package(tmp_path, make_delta(add=[make_record()]))
    apply_signed_package(db, pkg, TRUSTED)
    assert connection.get_meta(db, "database_version") == "0.2.1"
    # Re-applying the same package: from_version 0.2.0 != installed 0.2.1.
    with pytest.raises(MissingDeltaError):
        apply_signed_package(db, pkg, TRUSTED)


def test_rollback_rejected(db, tmp_path: Path):
    pkg = write_package(tmp_path, make_delta(to_version="0.1.0"))
    with pytest.raises(DeltaError, match="greater than|rollback"):
        apply_signed_package(db, pkg, TRUSTED)
    assert connection.get_meta(db, "database_version") == "0.2.0"


def test_missing_chain_step_detected(db, tmp_path: Path):
    pkg = write_package(tmp_path, make_delta(from_version="0.3.0", to_version="0.3.1"))
    with pytest.raises(MissingDeltaError, match="missing or out of order"):
        apply_signed_package(db, pkg, TRUSTED)


def test_chain_applies_in_order(db, tmp_path: Path):
    p1 = write_package(tmp_path / "step1", make_delta(add=[make_record()]))
    p2 = write_package(
        tmp_path / "step2",
        make_delta(
            from_version="0.2.1",
            to_version="0.2.2",
            add=[make_record(value="b" * 64)],
        ),
    )
    reports = updater.apply_chain(db, [p1, p2], TRUSTED)
    assert [r.to_version for r in reports] == ["0.2.1", "0.2.2"]
    assert store.count(db) == 2


def test_chain_with_gap_stops(db, tmp_path: Path):
    p1 = write_package(tmp_path / "step1", make_delta(add=[make_record()]))
    p3 = write_package(
        tmp_path / "step3",
        make_delta(
            from_version="0.2.5",  # gap: 0.2.2 never existed
            to_version="0.2.6",
            add=[make_record(value="b" * 64)],
        ),
    )
    with pytest.raises(MissingDeltaError):
        updater.apply_chain(db, [p1, p3], TRUSTED)
    # Step 1 was applied atomically and stays; nothing partial from step 3.
    assert connection.get_meta(db, "database_version") == "0.2.1"
    assert store.count(db) == 1


def test_bad_records_rejected_before_any_write(db, tmp_path: Path):
    pkg = write_package(
        tmp_path, make_delta(add=[make_record(value="not-a-hash")])
    )
    with pytest.raises(DeltaError):
        apply_signed_package(db, pkg, TRUSTED)
    assert store.count(db) == 0
    assert connection.get_meta(db, "database_version") == "0.2.0"


def test_failed_apply_rolls_back_completely(db, tmp_path: Path, monkeypatch):
    # Two good records; sabotage integrity check mid-apply (simulates a
    # corrupted write) AFTER records are inserted but BEFORE commit.
    pkg = write_package(
        tmp_path, make_delta(add=[make_record(), make_record(value="b" * 64)])
    )
    monkeypatch.setattr(
        updater, "integrity_ok", lambda conn: False
    )
    with pytest.raises(UpdateError, match="integrity"):
        apply_signed_package(db, pkg, TRUSTED)

    # Rollback: no records, no version stamp, no history row.
    assert store.count(db) == 0
    assert connection.get_meta(db, "database_version") == "0.2.0"
    rows = db.execute("SELECT COUNT(*) FROM update_history").fetchone()[0]
    assert rows == 0
    assert connection.integrity_ok(db)


def test_remove_entries_work(db, tmp_path: Path):
    pkg1 = write_package(tmp_path, make_delta(add=[make_record()]))
    apply_signed_package(db, pkg1, TRUSTED)
    pkg2 = write_package(
        tmp_path / "rm",
        make_delta(
            from_version="0.2.1",
            to_version="0.2.2",
            remove=[
                {
                    "record_type": "sha256",
                    "value": "a" * 64,
                    "source": "feed-test",
                }
            ],
        ),
    )
    report = apply_signed_package(db, pkg2, TRUSTED)
    assert report.removed == 1
    assert store.count(db) == 0
