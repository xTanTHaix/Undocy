//! Read-only pure-Rust JSON-RPC 2.0 MCP server for `undocy-review`.
//!
//! Exposes 9 deterministic, read-only tools over stdio using either modern
//! newline-delimited JSON framing or `Content-Length` header framing. All
//! tool outputs pass through the `ur-redact` secret airlock before emission.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod codec;
pub mod server;
pub mod stdio;
pub mod tools;
mod workspace;

pub use server::{
    DEFAULT_PROTOCOL_VERSION, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
    ERR_PARSE, McpServer, SERVER_NAME,
};
pub use stdio::{
    FrameError, FramingMode, MAX_MESSAGE_BYTES, read_frame, run_stdio_loop, write_frame,
};
pub use tools::TOOL_NAMES;
pub use workspace::MAX_ARTIFACT_BYTES;

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests;
