"""Threat-intelligence collectors package.

Each collector is an independent module with:
- verified source terms (see docs/INTEL-SOURCES.md — never invented),
- normalization into validated engine records,
- deduplication via the store (repeat runs refresh, never double-count),
- an honest report of accepted/rejected/skipped counts.

Terms-restricted sources (MalwareBazaar/URLhaus/ThreatFox) are marked
``allow_publish=False``: their data may be stored locally but must NOT be
redistributed in the public threat-database releases until terms allow it.
"""
