//! Lightweight `i128` interval, container-bounds, and nullability flow verifier
//! for `undocy-review`.
//!
//! Performs iterative intraprocedural path-sensitive analysis over flat
//! [`ur_core::UirOp`] arenas with bounded widening and cross-file optionality
//! propagation via [`ur_effects::resolve_callee_effects`].

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

pub mod analyzer;
mod guard;
pub mod interval;

pub use analyzer::{
    RULE_DIV_BY_ZERO, RULE_INDEX_OOB, RULE_NULL_DEREF, analyze_module_invariants,
    analyze_workspace_invariants,
};
pub use interval::{Interval, MAX_WIDENING_ITERS, Nullability};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests;
