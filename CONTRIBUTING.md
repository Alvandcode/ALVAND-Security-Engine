# Contributing

## Ground rules

1. Never claim a feature is implemented without tests that actually run.
2. Never execute scanned files; analysis is static only.
3. Treat every input as untrusted; validate before processing.
4. Keep the Rust/Python interface documented in `docs/rust-core-cli.md` stable.
5. Update `PROJECT_STATUS.md` and `IMPLEMENTATION_CHECKLIST.md` after every
   meaningful change.

## Development

```bash
cd core/rust && cargo test          # Rust tests
cd core/python && python -m pytest  # Python tests
```

Python code uses type hints and structured errors (`alvand_engine.errors`).
Every bug fix that could recur gets a regression test.

## License

All contributions are GPL-3.0.
