//! `alvand-core` — minimal JSON CLI used by the Python orchestrator.
//!
//! Interface contract (stable, documented in docs/rust-core-cli.md):
//!
//! ```text
//! alvand-core inspect <path>          -> {"sha256": "...", "size_bytes": N,
//!                                         "name": "...", "file_type": "...",
//!                                         "extension": "..." , "error": null}
//! ```
//!
//! All output is a single JSON object on stdout; human-readable errors go to
//! stderr. Exit code 0 means the operation ran (even if the file was
//! rejected — that is reported inside JSON as `"error"`), exit code 2 means
//! the command itself could not be understood.

use alvand_core::{file_info, hashing, validation, Limits};
use serde_json::json;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 || args[1] != "inspect" {
        eprintln!("usage: alvand-core inspect <path>");
        return ExitCode::from(2);
    }
    let path = Path::new(&args[2]);
    let limits = Limits::default();

    let out = match validation::validate_input(path, &limits) {
        Err(reason) => json!({
            "error": reason.to_string(),
        }),
        Ok(size) => {
            let info = match file_info::identify(path) {
                Ok(i) => i,
                Err(e) => {
                    eprintln!("inspect: file info failed: {e}");
                    return ExitCode::from(1);
                }
            };
            let digest = match hashing::sha256_file(path) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("inspect: hashing failed: {e}");
                    return ExitCode::from(1);
                }
            };
            debug_assert_eq!(size, digest.size_bytes);
            json!({
                "error": null,
                "sha256": digest.sha256,
                "size_bytes": digest.size_bytes,
                "name": info.name,
                "file_type": info.file_type.as_str(),
                "extension": info.extension,
            })
        }
    };
    println!("{out}");
    ExitCode::SUCCESS
}
