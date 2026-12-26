//! Binary entry point for `undocy-review-mcp`.
//!
//! `stdout` carries strictly JSON-RPC 2.0 responses; all diagnostics go to `stderr`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::io::{self, BufReader, BufWriter, Write};
use std::process::ExitCode;

use ur_mcp::{McpServer, run_stdio_loop};

fn main() -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    let mut server = McpServer::from_env();

    match run_stdio_loop(&mut reader, &mut writer, &mut server) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "undocy-review-mcp: fatal stdio error: {err}");
            ExitCode::FAILURE
        }
    }
}
