//! Iterative, zero-recursion Python parser lowering source files to flat UIR.
//!
//! All scopes, brackets, and expressions are processed using explicit heap stacks
//! (`Vec`) so arbitrarily deep nesting never overflows the call stack during parsing
//! or `Drop`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod expr;
mod hash;
mod parser;
mod types;

#[cfg(test)]
mod tests;

pub use crate::parser::{parse_python, parse_python_tokens};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");
