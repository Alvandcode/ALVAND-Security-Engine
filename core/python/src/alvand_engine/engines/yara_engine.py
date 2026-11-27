"""YARA rule scanning engine.

Rules are loaded from a configured directory. Rule provenance and license
matter (Phase 6 wires this into the intelligence database) — for now every
rule file's name is recorded with each match. A malformed rule NEVER breaks
the pipeline: it is skipped and surfaced as an engine note.

A YARA match is a strong heuristic indicator, not definitive malware —
weights stay below exact hash-intelligence weights.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .base import EngineResult, Finding

#: Weight per rule-declared confidence (meta key: ``confidence``).
_WEIGHTS = {"high": 85, "medium": 60, "low": 35}

_RULE_EXTENSIONS = (".yar", ".yara")


class YaraEngine:
    name = "yara"

    def applies_to(self, file_info: dict[str, Any]) -> bool:
        return True

    def run(self, ctx) -> EngineResult:
        try:
            import yara
        except ImportError:
            return EngineResult(
                engine=self.name, status="unavailable",
                error="yara-python not installed",
            )
        rules_dir = getattr(ctx.config, "yara_rules_dir", None)
        if not rules_dir or not Path(rules_dir).is_dir():
            return EngineResult(
                engine=self.name, status="unavailable",
                error="no YARA rules directory configured",
            )

        filepaths: dict[str, str] = {}
        notes: list[str] = []
        for path in sorted(Path(rules_dir).iterdir()):
            if path.suffix.lower() not in _RULE_EXTENSIONS:
                continue
            if not os.path.getsize(path):
                continue
            # Validate each rule file individually so one malformed rule
            # cannot break the whole ruleset.
            try:
                yara.compile(filepath=str(path))
                filepaths[path.name] = str(path)
            except yara.Error as exc:
                notes.append(f"malformed YARA rule skipped: {path.name} ({exc})")

        if not filepaths:
            return EngineResult(
                engine=self.name, status="unavailable",
                error="no valid YARA rules loaded",
                notes=notes,
            )

        rules = yara.compile(filepaths=filepaths)

        findings: list[Finding] = []
        try:
            matches = rules.match(str(ctx.path), timeout=60)
        except yara.TimeoutError:
            return EngineResult(engine=self.name, status="timed_out",
                                error="YARA scan exceeded 60s", notes=notes)
        except yara.Error as exc:
            return EngineResult(engine=self.name, status="failed",
                                error=f"YARA scan error: {exc}", notes=notes)

        for match in matches:
            meta = match.meta or {}
            confidence = meta.get("confidence", "medium")
            if confidence not in ("high", "medium", "low"):
                confidence = "medium"
            rule_id = f"{match.rule} ({', '.join(sorted(filepaths))})"
            findings.append(
                Finding(
                    engine=self.name,
                    kind=f"yara_match:{match.rule}",
                    detail=(
                        f"YARA rule matched: {rule_id}, confidence={confidence}, "
                        f"strings={len(match.strings or [])}"
                    ),
                    weight=_WEIGHTS[confidence],
                    confidence=confidence,
                )
            )
            if len(findings) >= 50:
                notes.append("YARA findings truncated at 50")
                break
        return EngineResult(engine=self.name, status="ok", findings=findings, notes=notes)
