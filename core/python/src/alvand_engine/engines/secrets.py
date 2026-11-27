"""Secret detection engine: high-precision credential patterns in content.

Phase 4 scope: built-in, zero-dependency patterns with very low false-
positive rates (AWS keys, PEM private keys, GitHub tokens, Google API keys,
Slack tokens). Discovered secrets are ALWAYS masked — full values never
appear in findings, logs or reports.
"""

from __future__ import annotations

import re
from typing import Any

from .base import EngineResult, Finding, read_text_prefix

#: (name, compiled regex, weight). Keep patterns high-precision; a generic
#: "looks like a password" heuristic belongs to review tooling, not scoring.
_PATTERNS: tuple[tuple[str, re.Pattern[str], int], ...] = (
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        45,
    ),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
        45,
    ),
    (
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
        45,
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        45,
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,250}\b"),
        45,
    ),
)


def _mask(value: str) -> str:
    """Show only the fixed prefix; never the secret body."""
    return value[:8] + "…[MASKED]"


class SecretsEngine:
    name = "secrets"

    def applies_to(self, file_info: dict[str, Any]) -> bool:
        # Any file may contain embedded secrets (scripts, configs, archives
        # are out of scope until an extraction engine exists).
        return True

    def run(self, ctx) -> EngineResult:
        text = read_text_prefix(ctx.path)
        if text is None:
            return EngineResult(engine=self.name, status="ok", findings=[])
        findings: list[Finding] = []
        for name, pattern, weight in _PATTERNS:
            for match in pattern.finditer(text):
                value = match.group(0)
                findings.append(
                    Finding(
                        engine=self.name,
                        kind=f"secret:{name}",
                        detail=(
                            f"possible {name} detected (masked): {_mask(value)} "
                            f"at offset {match.start()}"
                        ),
                        weight=weight,
                        confidence="medium",
                    )
                )
                if len(findings) >= 50:
                    return EngineResult(engine=self.name, status="ok", findings=findings)
        return EngineResult(engine=self.name, status="ok", findings=findings)
