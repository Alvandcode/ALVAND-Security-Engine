//! ALVAND Security Engine — Rust core library.
//!
//! Performance-critical primitives used by the Python orchestration layer:
//! - SHA-256 hashing (`hashing`)
//! - File metadata and type identification (`file_info`)
//! - Input validation and size limits (`validation`)
//!
//! This crate is deliberately small and dependency-light. All functions
//! treat input files as untrusted data and never execute them.

pub mod file_info;
pub mod hashing;
pub mod validation;

pub use file_info::FileInfo;
pub use hashing::Sha256Digest;
pub use validation::Limits;
