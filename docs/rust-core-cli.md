# Rust Core CLI contract (stable interface)

`alvand-core` is the binary built from `core/rust`. The Python orchestrator
calls it via `subprocess`; there is no FFI.

## Command

```text
alvand-core inspect <path>
```

## Behavior

- One JSON object on stdout, one line.
- Human-readable diagnostics on stderr.
- Exit codes: `0` = operation ran (result inside JSON), `2` = bad arguments,
  `1` = unexpected internal failure.

## Response schema

```json
{
  "error": null,
  "sha256": "64 hex chars",
  "size_bytes": 123,
  "name": "file.exe",
  "file_type": "windows-pe",
  "extension": "exe"
}
```

`file_type` ∈ `zip | android-apk | windows-pe | elf | macho | pdf | png |
jpeg | gzip | generic`.

## Error object

```json
{"error": "not_found"}
```

`error` ∈ `not_found | unreadable | too_large | empty | invalid_path`.

## Rules

- File type is decided by content (magic bytes), never by extension.
- The file is read, never executed or modified.
- The default 512 MiB size limit is enforced inside the core; callers may
  only tighten limits in their own layer.
