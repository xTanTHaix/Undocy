//! Deterministic filesystem sandboxing, BOM-safe bounded I/O, atomic writes,
//! line indexing, and iterative repository traversal for Undocy Review.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod error;
mod io;
mod jail;
mod line_index;
mod walk;

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub use error::FsError;
pub use io::{
    atomic_write_bytes, atomic_write_str, decode_utf8_lossy_stripped, read_file_bounded,
    strip_utf8_bom,
};
pub use jail::{PathJail, is_forbidden_windows_path};
pub use line_index::LineIndex;
pub use walk::{
    DEFAULT_MAX_FILE_BYTES, WalkEntry, WalkOptions, derive_isolated_log_dir, walk_repo,
};
