//! `undocy-review` binary entry point.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::io::{self, Write};
use std::process::ExitCode;

use ur_cli::{EXIT_INVALID, execute_command, parse_args};
use ur_core::RedactionConfig;

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let code = match parse_args(raw_args) {
        Ok(cmd) => match execute_command(cmd) {
            Ok(code) => code,
            Err(err) => {
                let safe = ur_redact::redact_text(&err.message, &RedactionConfig::default()).text;
                let _ = writeln!(io::stderr(), "error: {safe}");
                err.exit_code
            }
        },
        Err(err) => {
            let safe = ur_redact::redact_text(&err.message, &RedactionConfig::default()).text;
            let _ = writeln!(io::stderr(), "error: {safe}");
            err.exit_code
        }
    };

    let clamped = if (0..=255).contains(&code) {
        code as u8
    } else {
        EXIT_INVALID as u8
    };
    ExitCode::from(clamped)
}
