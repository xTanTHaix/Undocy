//! Intraprocedural taint lattice analysis crate for `undocy-review`.
//!
//! Combines a 4-point taint certainty lattice ([`ur_core::TaintLevel`]) with a
//! `u8` sanitizer bitset ([`ur_core::SanitizerMask`]) across diamond `if`/`else`
//! branch snapshots and bounded fixed-point loop iteration (`MAX_LOOP_ITERS = 8`).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod analyzer;
mod classify;

pub use analyzer::{TaintState, analyze_module_taint, analyze_workspace_taint};
pub use classify::{classify_sanitizer, classify_sink, classify_source};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests;
