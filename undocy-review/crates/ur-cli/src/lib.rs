//! Pure-Rust CLI front end and multi-pass orchestration pipeline for `undocy-review`.
//!
//! All analysis artifacts, manifests, metadata, and run logs are written strictly
//! outside the scanned target repository with fail-closed secret redaction.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

pub mod args;
pub mod commands;
pub mod pipeline;

use std::fmt;

pub use args::{
    CheckArgs, Command, DiffArgs, ExplainArgs, HotspotsArgs, ProveArgs, ScanArgs, ScanMode,
    parse_args, usage_for,
};
pub use commands::{
    execute_check, execute_command, execute_diff, execute_explain, execute_hotspots, execute_prove,
    execute_scan,
};
pub use pipeline::{
    FILE_DIFF_JSON, FILE_MANIFEST_JSON, FILE_META_JSON, ReviewMeta, ScanOptions, ScanSummary,
    run_scan,
};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exit code for successful execution (`APPROVE`, `APPROVE_WITH_NOTES`, or passing gate).
pub const EXIT_OK: i32 = 0;

/// Exit code for `REQUEST_CHANGES`, score below `--min-score`, or failed proof verification.
pub const EXIT_REQUEST_CHANGES: i32 = 1;

/// Exit code for `BLOCK`, exceeded `--max-critical`, or detected critical/secret finding.
pub const EXIT_BLOCK: i32 = 2;

/// Exit code for invalid arguments, forbidden paths, missing inputs, or config errors.
pub const EXIT_INVALID: i32 = 3;

/// Structured CLI error carrying a deterministic process exit code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CliError {
    pub exit_code: i32,
    pub message: String,
}

impl CliError {
    /// Creates an error mapped to exit code `3` (invalid arguments, path, config, or I/O error).
    #[must_use]
    pub fn invalid(message: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_INVALID,
            message: message.into(),
        }
    }

    /// Creates an error with an explicit exit code.
    #[must_use]
    pub fn with_code(exit_code: i32, message: impl Into<String>) -> Self {
        Self {
            exit_code,
            message: message.into(),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}
