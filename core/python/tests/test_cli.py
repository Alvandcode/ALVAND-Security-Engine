"""CLI tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from alvand_engine.cli import main


def test_version(capsys):
    assert main(["version"]) == 0
    assert "alvand-engine" in capsys.readouterr().out


def test_hash(text_file: Path, capsys):
    assert main(["hash", str(text_file)]) == 0
    out = capsys.readouterr().out.strip()
    assert out == hashlib.sha256(b"hello alvand\n").hexdigest()


def test_hash_missing_file(tmp_path: Path, capsys):
    assert main(["hash", str(tmp_path / "nope.bin")]) == 1
    assert "error" in capsys.readouterr().err.lower()


def test_scan_outputs_json_report(text_file: Path, capsys):
    assert main(["scan", str(text_file)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "COMPLETED"
    assert report["scan_id"]


def test_scan_missing_returns_nonzero(tmp_path: Path, capsys):
    assert main(["scan", str(tmp_path / "nope.bin")]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "SCAN_FAILED"


def test_usage_error():
    with pytest.raises(SystemExit):
        main(["bogus-command"])
