//! Iterative, zero-recursion Rust parser lowering source files to flat [`UirModule`].
//!
//! All scope nesting, delimiter matching, `use` trees, and expression lowering
//! execute on explicit heap stacks (`Vec`) so arbitrarily deep nesting never
//! overflows the call stack during parsing or `Drop`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod expr;
mod parser;
mod types_and_imports;
mod util;

#[cfg(test)]
mod tests;

use ur_core::UirModule;
use ur_lexer::{LexOutput, lex_rust};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Lexes and parses a Rust source buffer into a flat [`UirModule`].
pub fn parse_rust(rel_path: &str, src: &[u8], sha256: &str) -> UirModule {
    let lex = lex_rust(src);
    parse_rust_tokens(rel_path, src, sha256, &lex)
}

/// Parses pre-lexed Rust tokens into a flat [`UirModule`].
pub fn parse_rust_tokens(rel_path: &str, src: &[u8], sha256: &str, lex: &LexOutput) -> UirModule {
    parser::parse_module(rel_path, src, sha256, lex)
}
