"""Time formatting helpers (ISO-8601 UTC, shared convention)."""

from __future__ import annotations

import time


def iso_utc(ts: float) -> str:
    """Format a unix timestamp as ``YYYY-MM-DDTHH:MM:SSZ``."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
