"""Structured errors for the ALVAND engine.

Every failure mode that a caller (e.g. Idol Store) must distinguish has its
own exception type so that a failed engine is never silently treated as a
clean result.
"""

from __future__ import annotations


class AlvandError(Exception):
    """Base class for all engine errors."""

    #: Short machine-readable code used in JSON reports.
    code = "alvand_error"


class FileNotFoundError_(AlvandError):
    """The requested input path does not exist."""

    code = "file_not_found"


class InputRejected(AlvandError):
    """Input failed pre-scan validation (size, empty, unreadable...)."""

    code = "input_rejected"


class EngineError(AlvandError):
    """A detection engine failed while running."""

    code = "engine_error"


class RustCoreError(AlvandError):
    """The Rust core binary failed or produced an unexpected answer."""

    code = "rust_core_error"
