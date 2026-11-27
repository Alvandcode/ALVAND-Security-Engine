//! SHA-256 hashing for untrusted files.
//!
//! The file is read in fixed-size chunks so that arbitrarily large files do
//! not exhaust memory. No part of the file is ever executed or written back.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

/// Buffer size for streamed hashing (64 KiB, a multiple of the SHA-256 block size).
const CHUNK: usize = 64 * 1024;

/// Result of hashing a file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Sha256Digest {
    /// Lowercase hexadecimal SHA-256 digest.
    pub sha256: String,
    /// File size in bytes observed while reading.
    pub size_bytes: u64,
}

/// Compute the SHA-256 of a file by streaming it in chunks.
///
/// Returns an error if the file cannot be opened or read; it never returns a
/// partial or fabricated digest.
pub fn sha256_file(path: &Path) -> io::Result<Sha256Digest> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(CHUNK, file);
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut buf = [0u8; CHUNK];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok(Sha256Digest {
        sha256: hex::encode(hasher.finalize()),
        size_bytes: size,
    })
}

/// Hash an in-memory byte slice (used by tests and small inputs).
pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_tmp(name: &str, data: &[u8]) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("alvand-test-{}-{}", std::process::id(), name));
        let mut f = File::create(&p).unwrap();
        f.write_all(data).unwrap();
        p
    }

    #[test]
    fn empty_file_digest() {
        // Well-known SHA-256 of the empty string.
        let p = write_tmp("empty.bin", b"");
        let d = sha256_file(&p).unwrap();
        assert_eq!(
            d.sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(d.size_bytes, 0);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn known_vector_abc() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn large_streaming_matches_bytes() {
        // 1 MiB of a repeating pattern: exercises chunked reading.
        let data: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        let p = write_tmp("big.bin", &data);
        let d = sha256_file(&p).unwrap();
        assert_eq!(d.sha256, sha256_bytes(&data));
        assert_eq!(d.size_bytes, data.len() as u64);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn missing_file_is_error() {
        let p = std::env::temp_dir().join("alvand-definitely-missing-file.bin");
        assert!(sha256_file(&p).is_err());
    }
}
