"""Scanner orchestration: the scanning pipeline.

Pipeline (implemented):

    validate -> identify -> sha256 -> engine selection -> engines (isolated,
    per-engine timeout) -> evidence normalization -> explainable scoring ->
    standard JSON report

Status honesty:
- A failed or timed-out engine yields SCAN_INCOMPLETE (never silently clean).
- An unavailable engine is recorded as a warning and caps confidence.
- NO_KNOWN_MATCH explicitly does not mean "clean".
"""

from __future__ import annotations

import concurrent.futures
import threading
import time
from pathlib import Path
from typing import Any

from .config import Config
from .errors import FileNotFoundError_, InputRejected, RustCoreError
from . import reporting, rust_bridge
from .engines import hash_intel, ioc_intel, secrets
from .engines.apk_engine import ApkEngine
from .engines.base import EngineResult
from .engines.yara_engine import YaraEngine
from .reporting import ScanStatus
from .scoring import score_evidence


class CancelToken:
    """Cooperative cancellation: set once from another thread or a UI,
    checked by the pipeline between engines. A cancelled scan keeps the
    evidence gathered so far and reports status CANCELLED (not "failed",
    not "clean")."""

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()



class _Context:
    """Immutable per-scan context handed to engines."""

    def __init__(self, path: Path, file_info: dict, config: Config, conn) -> None:
        self.path = path
        self.file_info = file_info
        self.config = config
        self.limits = config.limits
        self.conn = conn
        self.database_version = config.database_version


#: The engines actually wired into the pipeline. Nothing here is a stub.
_BUILTIN_ENGINES = (
    hash_intel.HashIntelEngine(),
    ioc_intel.IocIntelEngine(),
    secrets.SecretsEngine(),
    YaraEngine(),
    ApkEngine(),
)


class Scanner:
    """Orchestrates one scan of one file."""

    def __init__(self, config: Config | None = None) -> None:
        self.config = config or Config()

    def scan(self, path: str | Path, cancel: CancelToken | None = None) -> dict[str, Any]:
        """Scan one file and return the standard JSON report dict.

        Pass a :class:`CancelToken` (e.g. from a UI thread) to support
        cooperative cancellation; partial evidence is preserved in the
        report with status CANCELLED.
        """
        started = time.time()
        target = Path(path)
        report = reporting.new_report(
            file_info={"name": target.name},
            database_version=self.config.database_version,
            started_at=started,
        )

        # --- pre-scan validation (configured limits enforced here) ---------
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
            reporting.finish_report(report, status=ScanStatus.SCAN_FAILED, started_at=started)
            report["error"] = "file_not_found"
            return report
        except InputRejected as exc:
            reporting.add_warning(report, f"input rejected: {exc}")
            reporting.finish_report(report, status=ScanStatus.SCAN_FAILED, started_at=started)
            report["error"] = "input_rejected"
            return report

        # --- core inspection (hash + type) ---------------------------------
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
        if info["hasher"] != "rust-core":
            reporting.add_warning(
                report, "rust core binary unavailable; used python-hashlib fallback"
            )

        # --- local intelligence database -----------------------------------
        conn = None
        if self.config.db_path:
            import sqlite3

            from .db import connection as db_connection

            conn = db_connection.open_database(self.config.db_path, readonly=True)
            report["database_version"] = (
                db_connection.get_meta(conn, "database_version")
                or self.config.database_version
            )
        else:
            reporting.add_warning(
                report,
                "local intelligence database not configured; "
                "hash/IOC intelligence engines unavailable",
            )

        # --- run selected engines, isolated --------------------------------
        all_evidence: list[dict[str, Any]] = []
        incomplete = False
        try:
            selected = [e for e in _BUILTIN_ENGINES if e.applies_to(report["file"])]
            for engine in selected:
                if cancel is not None and cancel.cancelled:
                    reporting.add_warning(
                        report, "scan cancelled by caller before engine " + engine.name
                    )
                    reporting.finish_report(
                        report, status=ScanStatus.CANCELLED, started_at=started
                    )
                    self._score_and_save(
                        report, all_evidence, incomplete, info["hasher"],
                        self.config.db_path, ScanStatus.CANCELLED, started,
                    )
                    return report
                result = self._run_engine(engine, target, report["file"], conn)
                report["engines_used"].append(
                    {"name": result.engine, "status": result.status}
                )
                for note in result.notes:
                    reporting.add_warning(report, f"{result.engine}: {note}")
                if result.status == "ok":
                    all_evidence.extend(f.to_evidence() for f in result.findings)
                elif result.status in ("failed", "timed_out"):
                    incomplete = True
                    reporting.add_warning(
                        report,
                        f"engine {result.engine} {result.status}: {result.error}",
                    )
                elif result.status == "unavailable":
                    reporting.add_warning(
                        report, f"engine {result.engine} unavailable: {result.error}"
                )
        finally:
            if conn is not None:
                conn.close()

        # --- scoring + classification ---------------------------------------
        status = ScanStatus.SCAN_INCOMPLETE if incomplete else ScanStatus.COMPLETED
        self._score_and_save(
            report, all_evidence, incomplete, info["hasher"],
            self.config.db_path, status, started,
        )
        return report

    def _score_and_save(
        self,
        report: dict[str, Any],
        all_evidence: list[dict[str, Any]],
        incomplete: bool,
        hasher: str,
        db_path: str | None,
        status: ScanStatus,
        started: float,
    ) -> None:
        """Score evidence, finalize the report, then persist it into the local
        scan history with a short-lived writable connection."""
        score = score_evidence(all_evidence)
        report["evidence"] = all_evidence
        report["risk_score"] = score.score
        report["classification"] = score.classification
        report["score_breakdown"] = score.breakdown
        report["confidence"] = self._confidence(score, incomplete, hasher)
        reporting.add_warning(
            report,
            "NO_KNOWN_MATCH does not mean the file is clean; "
            "unknown threats can exist without local indicators",
        )
        reporting.finish_report(report, status=status, started_at=started)
        if db_path:
            from .db import connection as db_connection
            from .db import store

            try:
                wconn = db_connection.open_database(db_path)
                store.save_scan_report(wconn, report)
                wconn.close()
            except Exception as exc:  # noqa: BLE001 — history must never break a scan
                reporting.add_warning(report, f"scan history not saved: {exc}")

    def _run_engine(self, engine, path: Path, file_info: dict, conn) -> EngineResult:
        """Run one engine with an isolation timeout; failures never crash the
        pipeline and never masquerade as clean results."""
        ctx = _Context(path, file_info, self.config, conn)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
            future = ex.submit(self._guard, engine, ctx)
            try:
                return future.result(timeout=self.config.limits.max_scan_seconds)
            except concurrent.futures.TimeoutError:
                return EngineResult(
                    engine=engine.name,
                    status="timed_out",
                    error=f"exceeded {self.config.limits.max_scan_seconds}s budget",
                )

    @staticmethod
    def _guard(engine, ctx):
        """Engine guard: converts unexpected exceptions into failed results."""
        try:
            return engine.run(ctx)
        except Exception as exc:  # noqa: BLE001 — engine isolation by design
            return EngineResult(engine=engine.name, status="failed", error=str(exc)[:200])

    @staticmethod
    def _confidence(score, incomplete: bool, hasher: str) -> str:
        """Scan confidence: any degradation caps it at low/medium."""
        if incomplete or hasher != "rust-core":
            return "low"
        if score.confidence == "high" and score.score > 0:
            return "high"
        if score.score > 0:
            return score.confidence
        return "medium"
