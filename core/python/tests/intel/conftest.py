"""Shared fixtures for collector tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from alvand_engine.db import connection


@pytest.fixture
def intel_db(tmp_path: Path) -> str:
    db = tmp_path / "intel.sqlite"
    connection.open_database(db).close()
    return str(db)
