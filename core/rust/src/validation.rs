//! Input validation and resource limits for untrusted files.
//!
//! The scanner must treat every input as hostile. This module enforces the
//! configurable limits documented in the engine threat model:
//! maximum file size, minimum sane size (e.g. zero-byte files), and path
//! sanity checks against traversal tricks before any other engine runs.

use std::path::Path;

/// Resource limits applied before scanning. Values are defaults; they can be
/// overridden by the orchestrator (which loads them from user configuration).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Limits {
    /// Maximum accepted file size in bytes.
    pub max_file_size: u64,
    /// Maximum scan time budget hint in seconds (advisory; enforced by the orchestrator).
    pub max_scan_seconds: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_file_size: 512 * 1024 * 1024, // 512 MiB
            max_scan_seconds: 600,            // 10 minutes
        }
    }
}

/// Why a file was rejected before scanning.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// Path does not exist or is not a regular file.
    NotFound,
    /// Path is not accessible (permissions, locked, etc.).
    Unreadable,
    /// File exceeds the configured maximum size.
    TooLarge,
    /// Empty files carry no analyzable content.
    Empty,
    /// The path string is invalid for the current platform.
    InvalidPath,
}

impl std::fmt::Display for RejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            RejectReason::NotFound => "not_found",
            RejectReason::Unreadable => "unreadable",
            RejectReason::TooLarge => "too_large",
            RejectReason::Empty => "empty",
            RejectReason::InvalidPath => "invalid_path",
        };
        write!(f, "{s}")
    }
}

/// Validate that `path` refers to an existing, readable, regular file that is
/// within the configured size limits.
pub fn validate_input(path: &Path, limits: &Limits) -> Result<u64, RejectReason> {
    let p = match path.to_str() {
        Some(s) if !s.is_empty() => s,
        _ => return Err(RejectReason::InvalidPath),
    };
    // Reject embedded NUL bytes and control characters early; such paths are
    // never legitimate user input and can confuse platform APIs.
    if p.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(RejectReason::InvalidPath);
    }
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(RejectReason::NotFound)
        }
        Err(_) => return Err(RejectReason::Unreadable),
    };
    if !meta.is_file() {
        return Err(RejectReason::NotFound);
    }
    let size = meta.len();
    if size == 0 {
        return Err(RejectReason::Empty);
    }
    if size > limits.max_file_size {
        return Err(RejectReason::TooLarge);
    }
    // Opening the file proves read access cheaply and fails fast.
    match std::fs::File::open(path) {
        Ok(_) => Ok(size),
        Err(_) => Err(RejectReason::Unreadable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;

    fn write_tmp(name: &str, data: &[u8]) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("alvand-test-{}-{}", std::process::id(), name));
        let mut f = File::create(&p).unwrap();
        f.write_all(data).unwrap();
        p
    }

    #[test]
    fn accepts_regular_file() {
        let p = write_tmp("ok.bin", b"hello");
        assert_eq!(validate_input(&p, &Limits::default()).unwrap(), 5);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn rejects_missing() {
        let p = std::env::temp_dir().join("alvand-missing.bin");
        assert_eq!(
            validate_input(&p, &Limits::default()).unwrap_err(),
            RejectReason::NotFound
        );
    }

    #[test]
    fn rejects_empty() {
        let p = write_tmp("zero.bin", b"");
        assert_eq!(
            validate_input(&p, &Limits::default()).unwrap_err(),
            RejectReason::Empty
        );
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn rejects_too_large() {
        let p = write_tmp("huge.bin", b"xx");
        let limits = Limits {
            max_file_size: 1,
            max_scan_seconds: 10,
        };
        assert_eq!(validate_input(&p, &limits).unwrap_err(), RejectReason::TooLarge);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn rejects_control_char_path() {
        let bad = std::path::PathBuf::from("bad\u{0}path");
        assert_eq!(
            validate_input(&bad, &Limits::default()).unwrap_err(),
            RejectReason::InvalidPath
        );
    }
}
