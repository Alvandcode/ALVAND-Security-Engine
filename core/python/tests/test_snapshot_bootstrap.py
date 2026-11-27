"""Snapshot bootstrap + full update-chain tests (network-free)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from alvand_engine.db import connection, store
from alvand_engine.updater import ed25519
from alvand_engine.updater.apply import (
    ManifestError,
    apply_signed_package,
    install_snapshot,
)
from alvand_engine.updater.manifest import (
    FileEntry,
    build_manifest,
    hash_file,
    sign_manifest,
)

SECRET = bytes(range(32))
TRUSTED = ed25519.public_key(SECRET).hex()


def write_signed_jsonl(tmp_path: Path, records: list[dict], version: str) -> Path:
    p = tmp_path / "feed_snapshot.json"
    p.write_text(
        "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in records)
        + "\n",
        encoding="utf-8",
    )
    sha, size = hash_file(p)
    manifest = build_manifest(
        database_version=version,
        files=[FileEntry(p.name, sha, size)],
        created_at="2026-01-01T00:00:00Z",
    )
    signed = sign_manifest(manifest, SECRET.hex())
    p.with_suffix(p.suffix + ".manifest.json").write_text(
        json.dumps(signed), encoding="utf-8"
    )
    return p


def rec(value: str, **kw) -> dict:
    return {
        "record_type": "ipv4",
        "value": value,
        "source": "feodo-tracker",
        "confidence": "medium",
        "license": "CC0-1.0",
        "collected_at": "2026-01-01T00:00:00Z",
        **kw,
    }


@pytest.fixture
def client(tmp_path: Path):
    conn = connection.open_database(tmp_path / "client.sqlite")
    yield conn
    conn.close()


def test_snapshot_bootstrap(client, tmp_path: Path):
    snap = write_signed_jsonl(tmp_path, [rec("1.2.3.4"), rec("5.6.7.8")], "1.0.0")
    report = install_snapshot(client, snap, TRUSTED)
    assert report.added == 2
    assert connection.get_meta(client, "database_version") == "1.0.0"
    assert store.find(client, "ipv4", "1.2.3.4") is not None
    row = client.execute(
        "SELECT status FROM update_history ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert row == ("applied",)


def test_snapshot_then_delta_chain(client, tmp_path: Path):
    snap = write_signed_jsonl(tmp_path, [rec("1.2.3.4")], "1.0.0")
    install_snapshot(client, snap, TRUSTED)

    # delta adds one, removes one
    delta = {
        "schema_version": 1,
        "from_version": "1.0.0",
        "to_version": "1.0.1",
        "created_at": "2026-01-02T00:00:00Z",
        "add": [rec("9.9.9.9")],
        "update": [],
        "remove": [{"record_type": "ipv4", "value": "1.2.3.4",
                    "source": "feodo-tracker"}],
    }
    pkg = tmp_path / "delta.json"
    pkg.write_text(json.dumps(delta, sort_keys=True, separators=(",", ":")))
    sha, size = hash_file(pkg)
    manifest = build_manifest(
        database_version="1.0.1",
        files=[FileEntry(pkg.name, sha, size)],
        created_at="2026-01-02T00:00:00Z",
    )
    pkg.with_suffix(pkg.suffix + ".manifest.json").write_text(
        json.dumps(sign_manifest(manifest, SECRET.hex()))
    )
    report = apply_signed_package(client, pkg, TRUSTED)
    assert report.to_version == "1.0.1"
    assert report.added == 1 and report.removed == 1
    assert store.find(client, "ipv4", "9.9.9.9") is not None
    assert store.find(client, "ipv4", "1.2.3.4") is None  # removed
    assert connection.get_meta(client, "database_version") == "1.0.1"


def test_snapshot_unsigned_rejected_in_production(client, tmp_path: Path):
    snap = write_signed_jsonl(tmp_path, [rec("1.2.3.4")], "1.0.0")
    mp = snap.with_suffix(snap.suffix + ".manifest.json")
    m = json.loads(mp.read_text())
    del m["signature"]
    mp.write_text(json.dumps(m))
    with pytest.raises(ManifestError):
        install_snapshot(client, snap, TRUSTED, production=True)


def test_snapshot_tampered_rejected(client, tmp_path: Path):
    snap = write_signed_jsonl(tmp_path, [rec("1.2.3.4")], "1.0.0")
    snap.write_text(snap.read_text() + json.dumps(rec("6.6.6.6")) + "\n")
    with pytest.raises(ManifestError, match="hash mismatch"):
        install_snapshot(client, snap, TRUSTED)


def test_snapshot_bad_records_rejected_atomically(client, tmp_path: Path):
    snap_path = tmp_path / "feed_snapshot.json"
    snap_path.write_text("{not json}\n")
    sha, size = hash_file(snap_path)
    manifest = build_manifest(
        database_version="1.0.0",
        files=[FileEntry(snap_path.name, sha, size)],
        created_at="2026-01-01T00:00:00Z",
    )
    snap_path.with_suffix(snap_path.suffix + ".manifest.json").write_text(
        json.dumps(sign_manifest(manifest, SECRET.hex()))
    )
    with pytest.raises(Exception):
        install_snapshot(client, snap_path, TRUSTED)
    assert store.count(client) == 0
    assert connection.get_meta(client, "database_version") == "0.2.0"
