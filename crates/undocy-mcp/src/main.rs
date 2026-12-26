//! Pure MCP-Only stdio server entrypoint for Undocy.
//!
//! Strictly rejects arbitrary CLI subcommands/flags (zero bytes emitted to stdout) and routes
//! all tracing diagnostics exclusively to `stderr` (Trap #1).

#![forbid(unsafe_code)]

mod badge;
mod mcp_app;
mod prompts;
mod protocol;
mod resources;
mod review_proxy;
mod roots;
mod schemas;
mod session_store;
mod telemetry;
mod tools;

use std::io::Write;
use std::process::ExitCode;

use crate::protocol::McpServer;
use crate::roots::cwd_fallback_binding;

fn main() -> ExitCode {
    // Enforce Pure MCP-Only contract: zero CLI subcommands or flags allowed.
    let extra_args: Vec<String> = std::env::args().skip(1).collect();
    if !extra_args.is_empty() {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "undocy-mcp is a Pure MCP-Only stdio server and accepts no CLI arguments (got: {}). Register it in your MCP client config with args: [].",
            extra_args.join(" ")
        );
        return ExitCode::from(2);
    }

    // Route tracing strictly to stderr so stdout carries pure JSON-RPC 2.0 frames only.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_target(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let binding = cwd_fallback_binding();
    let mut server = match McpServer::new(binding) {
        Ok(srv) => srv,
        Err(err) => {
            tracing::error!(error = %err, "failed to initialize undocy-mcp server");
            return ExitCode::FAILURE;
        }
    };

    let res = server.run_stdio();
    review_proxy::shutdown();
    if let Err(err) = res {
        tracing::error!(error = %err, "undocy-mcp stdio loop terminated with error");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
