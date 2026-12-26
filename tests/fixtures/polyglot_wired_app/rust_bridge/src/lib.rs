//! Standalone Rust bridge fixture with PyO3 markers for PyO3Link detection.
//! Not wired into the root Cargo workspace and not compiled during workspace builds.

use pyo3::prelude::*;

/// Doubles an integer value across the Python/Rust boundary.
#[pyfunction]
fn double_value(value: i64) -> PyResult<i64> {
    Ok(value * 2)
}

/// Registers fixture bridge functions for PyO3 link detection.
#[pymodule]
fn rust_bridge(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(double_value, m)?)?;
    Ok(())
}
