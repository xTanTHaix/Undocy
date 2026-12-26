//! Flat UIR finalization, deterministic symbol interning, complexity scoring,
//! and SHA-256 atomic incremental module caching for `undocy-review`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod cache;
mod codec;
mod complexity;
mod intern;

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use cache::{CACHE_SCHEMA_VERSION, ModuleCache};
pub use complexity::{apply_complexity_metrics, compute_body_hash, score_function_complexity};
pub use intern::{
    FrozenSymbols, SymbolInterner, finalize_workspace_ir, finalize_workspace_ir_prescored,
};
