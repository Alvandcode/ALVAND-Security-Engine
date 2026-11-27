"""ALVAND Security Engine — Python orchestration layer.

This package coordinates the Rust core (hashing, file identification,
validation), the modular detection engines, and standardized JSON reporting.

It never executes scanned files and never claims a file is safe: a scan with
no known indicators is reported as ``NO_KNOWN_MATCH``.
"""

__version__ = "0.4.0"
__all__ = ["__version__"]
