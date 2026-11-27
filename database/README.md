# Database Layout (this repository)

Provisional home of the published threat-database content until the separate
`ALVAND-Threat-Database` repository is created — the layout is designed to
move there unchanged.

```text
database/
├── PINNED-KEY.txt        # the ONLY trusted Ed25519 public key for updates
├── base/
│   ├── feodo.jsonl       # full current snapshot (Feodo Tracker, CC0)
│   └── version.txt       # current database version (X.Y.Z)
deltas/
└── releases/
    ├── feodo_snapshot_1.0.0.json + .manifest.json   # initial snapshot (once)
    └── feodo_1.0.0_1.0.1.json + .manifest.json      # signed delta packages
```

## Trust model

- Updates are ONLY trusted when: the manifest signature verifies against
  `PINNED-KEY.txt`, the file hash matches, and the version chain is intact.
- Production clients fail closed: unsigned or wrongly signed packages are
  rejected (see `updater/apply.py` — tested adversarially).
- The private signing key lives in GitHub Secrets (`ALVAND_SIGNING_KEY`)
  and is NEVER committed. If it is ever compromised: generate a new keypair,
  redistribute the pinned key out of band, and keep serving the last known
  good database until clients pin the new key.

## Client bootstrap

1. `install_snapshot(conn, "feodo_snapshot_1.0.0.json", pinned_key)` — once.
2. `apply_signed_package(conn, "feodo_1.0.0_1.0.1.json", pinned_key)` — per delta.

## Publishing pipeline

`scripts/publish_feodo_delta.py` (runs in CI every 12h + manual dispatch):

1. Rebuild the work database from the committed snapshot.
2. Collect Feodo Tracker (CC0) into it (dedup on rerun).
3. Diff vs the previous version → signed delta; no changes → no publish.
4. Refresh `feodo.jsonl` + `version.txt`; commit.

MalwareBazaar/URLhaus/ThreatFox collectors exist for LOCAL use only
(`allow_publish=False`): their terms (verified 2026-11-27, see
`docs/INTEL-SOURCES.md`) do not yet permit redistribution here.
