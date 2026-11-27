"""URLhaus collector (abuse.ch) — malware distribution URLs.

TERMS (verified 2026-11-27, see docs/INTEL-SOURCES.md):
- Same regime as MalwareBazaar: not-for-profit within fair-use; commercial
  use may need a paid subscription (Spamhaus). NOT CC0.
- allow_publish=False — store locally only.
- The recent-URLs dump is generated every 5 minutes: do not fetch more
  often than every 5 minutes (a warning is added when you do).

Confidence: URLhaus verifies active malware distribution URLs → "high".
"""

from __future__ import annotations

import time
from typing import Any, Iterator
from urllib.parse import urlparse

from .base import CollectorError, http_post_json, normalize, to_iso_utc

API_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"

SOURCE_NAME = "urlhaus"
LICENSE = None
ALLOW_PUBLISH = False

#: Source terms: the recent dump refreshes every 5 minutes.
MIN_FETCH_INTERVAL_S = 300


def fetch() -> Iterator[dict[str, Any]]:
    data = http_post_json(API_URL, {"limit": "1000"})
    if not isinstance(data, dict) or data.get("query_status") != "ok":
        status = data.get("query_status") if isinstance(data, dict) else "?"
        raise CollectorError(f"urlhaus query_status={status!r}")
    urls = data.get("urls") or []
    if not isinstance(urls, list):
        raise CollectorError("urlhaus returned unexpected data shape")
    yield from urls


def normalize_record(raw: dict[str, Any]):
    url = raw.get("url")
    if not isinstance(url, str) or not url.strip():
        raise CollectorError("entry has no url")
    host = urlparse(url).hostname
    return normalize(
        {
            "record_type": "url",
            "value": url,
            "source": SOURCE_NAME,
            "source_ref": raw.get("id"),
            "collected_at": to_iso_utc(raw.get("date_added")),
            "confidence": "high",
            "license": LICENSE,
            "metadata": {
                "host": host,
                "url_status": raw.get("url_status"),
                "threat": raw.get("threat"),
                "tags": raw.get("tags") or [],
            },
        }
    )


def finish_notes() -> list[str]:
    return [
        "TERMS: not-for-profit use within fair-use; commercial use may need a "
        "paid subscription (Spamhaus). Data stored locally only; "
        "allow_publish=False. Feed refreshes every 5 min — do not poll faster.",
    ]


IDENTIFIER_FIELD = "url"
