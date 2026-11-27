"""Scanner orchestration: the Phase 1 scanning pipeline.

Pipeline (implemented today):

    validate -> identify -> sha256 -> [engine slots: Phase 2+]

Out of scope in Phase 1 (documented as pending, never claimed as done):
hash intelligence lookup, ClamAV, YARA, APK/source/dependency/secret/URL
engines, risk scoring beyond the classification band.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from .config import Config
from .errors import FileNotFoundError_, InputRejected, RustCoreError
from . import reporting, rust_bridge
from .reporting import ScanStatus


class Scanner:
    """Orchestrates one scan of one file."""

    def __init__(self, config: Config | None = None) -> None:
        self.config = config or Config()

    def scan(self, path: str | Path) -> dict[str, Any]:
        """Scan one file and return the standard JSON report dict."""
        started = time.time()
        target = Path(path)
        report = reporting.new_report(
            file_info={"name": target.name},
            database_version=self.config.database_version,
            started_at=started,
        )

        # Enforce configured size limits before any engine runs.
        try:
            size = target.stat().st_size
            if size == 0:
                raise InputRejected("empty file")
            if size > self.config.limits.max_file_size:
                raise InputRejected(
                    f"file exceeds configured maximum size "
                    f"({size} > {self.config.limits.max_file_size} bytes)"
                )
        except OSError as exc:
            reporting.add_warning(report, f"input not accessible: {exc}")
            reporting.finish_report(
                report, status=ScanStatus.SCAN_FAILED, started_at=started
            )
            report["error"] = "file_not_found"
            return report
        except InputRejected as exc:
            reporting.add_warning(report, f"input rejected: {exc}")
            reporting.finish_report(
                report, status=ScanStatus.SCAN_FAILED, started_at=started
            )
            report["error"] = "input_rejected"
            return report

        try:
            info = rust_bridge.inspect_file(target, self.config.rust_core_path)
        except FileNotFoundError_ as exc:
            reporting.add_warning(report, f"input rejected: not found ({target.name})")
            reporting.finish_report(report, status=ScanStatus.SCAN_FAILED, started_at=started)
            report["error"] = "file_not_found"
            return report
        except InputRejected as exc:
            reporting.add_warning(report, f"input rejected: {exc} ({target.name})")
            reporting.finish_report(report, status=ScanStatus.SCAN_FAILED, started_at=started)
            report["error"] = "input_rejected"
            return report
        except RustCoreError as exc:
            reporting.add_warning(report, f"rust core error: {exc}")
            reporting.finish_report(report, status=ScanStatus.SCAN_FAILED, started_at=started)
            report["error"] = "rust_core_error"
            return report

        report["file"] = {
            "name": info["name"],
            "sha256": info["sha256"],
            "size": info["size_bytes"],
            "type": info["file_type"],
            "extension": info["extension"],
        }
        report["engines_used"].append(
            {"name": "core.inspect", "hasher": info["hasher"], "status": "ok"}
        )

        # Phase 1 has no intelligence database yet: state this honestly.
        reporting.add_warning(
            report,
            "hash intelligence database not installed; "
            "NO_KNOWN_MATCH does not mean the file is clean",
        )
        if info["hasher"] != "rust-core":
            reporting.add_warning(
                report,
                "rust core binary unavailable; used python-hashlib fallback",
            )

        report["classification"] = "NO_KNOWN_MATCH"
        reporting.finish_report(report, status=ScanStatus.COMPLETED, started_at=started)
        return report
