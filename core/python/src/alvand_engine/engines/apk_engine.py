"""Android APK analyzer (Androguard).

Extracts manifest facts (package, version, SDKs, permissions, components,
native libraries, embedded URLs from DEX strings) and raises findings for
DANGEROUS PERMISSION COMBINATIONS only — a single ordinary permission never
produces a weighted finding (project rule: one permission is not evidence
of malware).

All facts are recorded as weight-0 evidence so every report explains what
was actually parsed, without inflating the score.
"""

from __future__ import annotations

import re
from typing import Any

from .base import EngineResult, Finding

_URL_RE = re.compile(r"https?://[^\s\"'<>]{4,200}", re.IGNORECASE)

#: Permission pairs that are strong malware/spyware indicators TOGETHER.
#: Single permissions in these sets are NOT findings on their own.
_DANGEROUS_COMBOS: tuple[tuple[frozenset[str], int, str], ...] = (
    (frozenset({"SEND_SMS", "RECEIVE_SMS"}), 55,
     "can intercept AND send SMS messages"),
    (frozenset({"SEND_SMS", "READ_CONTACTS"}), 60,
     "can send SMS to contacts (premium-fraud pattern)"),
    (frozenset({"READ_SMS", "RECEIVE_SMS", "SEND_SMS"}), 60,
     "full SMS control (interception + sending)"),
    (frozenset({"READ_SMS", "ACCESS_FINE_LOCATION"}), 50,
     "can correlate messages with location"),
    (frozenset({"RECORD_AUDIO", "ACCESS_FINE_LOCATION"}), 45,
     "can record audio with location (surveillance pattern)"),
    (frozenset({"READ_CONTACTS", "READ_CALL_LOG"}), 45,
     "full social graph + call history access"),
)


def _strip_perm(p: str) -> str:
    """``android.permission.SEND_SMS`` -> ``SEND_SMS``."""
    return p.rsplit(".", 1)[-1].upper()


def _dangerous_combos(perms: set[str]) -> list[tuple[int, str, frozenset[str]]]:
    """Pure helper: which dangerous combos does the permission set trigger?"""
    hits: list[tuple[int, str, frozenset[str]]] = []
    for combo, weight, why in _DANGEROUS_COMBOS:
        if combo <= perms:
            hits.append((weight, why, combo))
    return sorted(hits, reverse=True)


class ApkEngine:
    name = "apk_analysis"

    def applies_to(self, file_info: dict[str, Any]) -> bool:
        return (file_info.get("extension") or "").lower() == "apk"

    def run(self, ctx) -> EngineResult:
        try:
            from androguard.misc import AnalyzeAPK  # noqa: F401
        except ImportError:
            return EngineResult(
                engine=self.name, status="unavailable",
                error="androguard not installed",
            )
        # Silence androguard's very chatty logger (uses loguru).
        try:
            from loguru import logger as _lg

            _lg.remove()
        except Exception:  # noqa: BLE001 — logging must not break scanning
            pass

        try:
            a, d, dx = AnalyzeAPK(str(ctx.path))
        except Exception as exc:  # noqa: BLE001 — any parse failure is a finding-free failure
            return EngineResult(
                engine=self.name, status="failed",
                error=f"APK could not be parsed: {type(exc).__name__}",
            )

        findings: list[Finding] = []
        package = a.get_package() or "?"
        version = a.get_androidversion_name() or "?"
        permissions = [p for p in (a.get_permissions() or []) if isinstance(p, str)]
        stripped = {_strip_perm(p) for p in permissions}
        activities = len(a.get_activities() or [])
        services = len(a.get_services() or [])
        receivers = len(a.get_receivers() or [])
        providers = len(a.get_providers() or [])
        native_libs = [f for f in a.get_files() if "/lib/" in f and f.endswith(".so")]

        summary = (
            f"APK parsed: package={package}, version={version}, "
            f"minSdk={a.get_min_sdk_version()}, targetSdk={a.get_target_sdk_version()}, "
            f"permissions={len(permissions)}, activities={activities}, "
            f"services={services}, receivers={receivers}, providers={providers}, "
            f"native_libs={len(native_libs)}"
        )
        findings.append(
            Finding(engine=self.name, kind="apk_summary", detail=summary, weight=0)
        )

        for weight, why, combo in _dangerous_combos(stripped):
            findings.append(
                Finding(
                    engine=self.name,
                    kind="apk_permission_combo",
                    detail=(
                        f"dangerous permission combination: "
                        f"{'+'.join(sorted(combo))} — {why}"
                    ),
                    weight=weight,
                    confidence="medium",
                )
            )

        # Embedded URLs: informational only (weight 0) — the IOC engine
        # covers matching against intelligence; here we expose the facts.
        try:
            urls: list[str] = []
            for s in dx.get_strings():
                value = s.get_value()
                if value and value.startswith("http"):
                    urls.append(value)
            urls = sorted(set(urls))[:20]
            if urls:
                findings.append(
                    Finding(
                        engine=self.name, kind="apk_embedded_urls",
                        detail=f"embedded URLs ({len(urls)}): " + ", ".join(urls),
                        weight=0,
                    )
                )
        except Exception:  # noqa: BLE001 — string extraction is best-effort
            pass

        return EngineResult(engine=self.name, status="ok", findings=findings)
