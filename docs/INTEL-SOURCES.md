# Threat Intelligence Sources — License & Terms Review

**Reviewed: 2026-11-27** via multiple public references (abuse.ch terms page,
Spamhaus documentation, independent guides). Sources' terms can change —
re-verify before any redistribution decision. **Never store a license value
that has not been verified like this.**

| Source | License / terms | Auth key | Redistribution in ALVAND releases? | Collector |
|---|---|---|---|---|
| Feodo Tracker (abuse.ch) | **CC0-1.0** — free, commercial & non-commercial, no limits | not required | **YES** | `intel/feodo.py`, `license="CC0-1.0"`, `allow_publish=True` |
| MalwareBazaar (abuse.ch) | not-for-profit use within fair-use; commercial use may require paid subscription (Spamhaus) | Auth-Key (free, auth.abuse.ch), expected on requests | **NO** until terms confirmed | `intel/malwarebazaar.py`, `license=None`, `allow_publish=False` |
| URLhaus (abuse.ch) | same regime as MalwareBazaar; recent dump refreshes every 5 min — do not poll faster | yes | **NO** until terms confirmed | `intel/urlhaus.py`, `license=None`, `allow_publish=False` |
| ThreatFox (abuse.ch) | same regime as MalwareBazaar | yes | **NO** until terms confirmed | `intel/threatfox.py`, `license=None`, `allow_publish=False` |
| CISA KEV | US Government — public domain | no | YES (planned) | pending — needs `vulnerability` record type (migration) |
| OSV | Google OSV data is open but redistribution terms to be re-verified at integration time | no | TBD | not started |

## Rules enforced by the code

1. `allow_publish=False` sources are stored locally only. The delta/release
   pipeline (Phase 6 automation) must filter them out until terms allow it.
2. `license=None` means "not reviewed for redistribution" — never a
   fabricated value; every finding displays `license=unreviewed`.
3. Confidence values are mapped from source-provided fields (e.g. ThreatFox
   `confidence_level`, Feodo `confidence_level`) or justified in the
   collector's docstring — never invented.
4. Rate limits: URLhaus recent feed ≥5 min between fetches; abuse.ch
   fair-use volumes respected (one fetch per manual run; scheduled runs must
   follow the documented cadence).
5. No malware samples are downloaded — hashes, URLs, domains, IPs only.

## References (checked 2026-11-27)

- https://abuse.ch/terms-of-use/
- https://feodotracker.abuse.ch/blocklist/
- https://bazaar.abuse.ch/api/
- https://urlhaus.abuse.ch/api/
- https://threatfox.abuse.ch/api/
- https://docs.spamhaus.com/real-time-feeds/ (Spamhaus/abuse.ch partnership)
