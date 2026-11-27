# Detection Engines

Status of every engine — nothing here is claimed without a working
implementation and tests.

## Wired (Phase 4 group 1)

| Engine | Module | Needs | Honest unavailability |
|---|---|---|---|
| Hash intelligence | `engines/hash_intel` | local DB | `unavailable` without DB |
| IOC intel | `engines/ioc_intel` | local DB | `unavailable` without DB |
| Secret detection | `engines/secrets` | built-in patterns | always available |

## Wired (Phase 4 group 2)

| Engine | Module | Needs | Notes |
|---|---|---|---|
| YARA | `engines/yara_engine` | `pip install yara-python` + rules dir | malformed rules are skipped and surfaced as warnings; a match is a strong heuristic (≤85 weight), never proof |
| APK analysis | `engines/apk_engine` | `pip install androguard` | manifest facts as weight-0 evidence; findings only for dangerous permission COMBINATIONS (one permission is never evidence) |

## Not integrated yet (tracked in IMPLEMENTATION_CHECKLIST with [~])

- ClamAV (external engine/binary; Windows install + terms check)
- Semgrep source analysis
- OSV dependency scanning
- Gitleaks
- Online IOC enrichment (deliberately offline-only so far)

## Dependency licenses (inventory)

| Dependency | License | Use |
|---|---|---|
| yara-python | BSD-3-Clause (libyara LGPL-2.1) | optional engine |
| androguard | Apache-2.0 | optional engine |
| sha2, hex, serde, serde_json (Rust) | MIT/Apache-2.0 | core |

All are GPL-3.0-compatible dependencies; we use them, we do not redistribute
or modify them. Their terms allow unrestricted use in a GPL project.
