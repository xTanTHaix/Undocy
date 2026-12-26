//! Representative PyO3 export marker scanned by discovery tests (not built standalone).

use pyo3::prelude::*;

/// Execute a single legacy session transition exported across the Python/Rust boundary.
#[pyfunction]
pub fn legacy_session_step(action: &str, active: bool, refreshed: bool) -> &'static str {
    match action {
        "login_ok" => "200_LOGIN",
        "refresh" if active => "200_REFRESH",
        "logout" => "200_LOGGED_OUT",
        "fetch" if active || refreshed => "200_DATA",
        "refresh" | "fetch" => "401_UNAUTHORIZED",
        _ => "404_UNKNOWN_ACTION",
    }
}
