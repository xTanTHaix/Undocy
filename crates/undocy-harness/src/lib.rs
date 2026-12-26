//! Hermetic side-effect quarantine, Python PEP 669 probe pool, and driver abstractions.

pub mod coverage_shm;
pub mod flakiness;
pub mod normalizer;
pub mod python_driver;
pub mod quarantine;
pub mod rust_driver;
pub mod snapshot_reset;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use undocy_automata::{ActionSpec, AutomataError, EdgeBitmapView, OracleTarget, SymbolId};

pub use coverage_shm::{COVERAGE_MAP_SIZE, CoverageShm};
pub use flakiness::{FlakinessClassifier, FlakinessVerdict, TimingStats};
pub use normalizer::{NormalizedOutput, NormalizerRule, OutputNormalizer};
pub use python_driver::{PythonDriver, PythonTargetSpec};
pub use quarantine::{
    EphemeralSandbox, ProcessGuard, QuarantineAudit, QuarantineMode, QuarantinePolicy,
    is_loopback_host,
};
pub use rust_driver::{RustDriver, RustTargetSpec, RustTargetTransport};
pub use snapshot_reset::{ResetBackend, ResetPool, WorkerConfig, WorkerHandle};

/// Embedded zero-dependency Python 3.12+ probe worker shim source.
pub const PY_PROBE_WORKER_SRC: &str = include_str!("shims/py_probe_worker.py");

/// Embedded Rust 2024 Edition SanCov bridge template source (`#[unsafe(no_mangle)]`).
pub const RS_SANCOV_PRELOAD_SRC: &str = include_str!("shims/rs_sancov_preload.rs");

/// Errors produced by quarantine orchestration or target drivers.
#[derive(Debug, Error)]
pub enum HarnessError {
    /// Failed to locate a usable Python interpreter or target executable.
    #[error("runtime binary not found: {reason}")]
    RuntimeNotFound {
        /// Diagnostic detail.
        reason: String,
    },

    /// Worker process failed to start or crashed unexpectedly.
    #[error("target worker error: {reason}")]
    WorkerFailure {
        /// Failure detail.
        reason: String,
    },

    /// Target step exceeded its configured quarantine timeout.
    #[error("target probe timed out after {timeout_ms}ms")]
    Timeout {
        /// Configured hard step timeout.
        timeout_ms: u64,
    },

    /// Wire protocol deserialization/serialization failure between driver and worker.
    #[error("worker IPC protocol error: {reason}")]
    Protocol {
        /// Failure detail.
        reason: String,
    },

    /// Underlying filesystem or process I/O error.
    #[error("harness io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Outcome of executing a single action inside a quarantined driver.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepOutcome {
    /// Canonicalized abstract output label used by TTT.
    pub output_label: String,
    /// Raw unmodified output string captured prior to normalization.
    pub raw_output: String,
    /// Elapsed wall-clock step time in microseconds.
    pub elapsed_us: u64,
    /// Newly covered source edges/lines reported by grey-box instrumentation.
    pub new_edges: usize,
    /// Optional covered `file:line` labels captured when `capture_coverage` is enabled.
    pub covered_lines: Vec<String>,
    /// True if the worker died/panicked and was auto-respawned into `TARGET_PANIC(...)`.
    pub crashed: bool,
}

/// Uniform interface implemented by Python and Rust target probe drivers.
pub trait TargetDriver {
    /// Reset the target to a clean initial state (CoW fork on Unix, worker pool re-init on Win).
    ///
    /// # Errors
    /// Returns [`HarnessError`] if reset fails unrecoverably.
    fn reset(&mut self) -> Result<(), HarnessError>;

    /// Execute one abstract [`ActionSpec`] inside quarantine.
    ///
    /// # Errors
    /// Returns [`HarnessError`] on fatal driver failure. Target exceptions, crashes, and
    /// timeouts are returned as deterministic symbolic outcomes (`TARGET_PANIC`, `TARGET_TIMEOUT`).
    fn step(
        &mut self,
        action: &ActionSpec,
        capture_coverage: bool,
    ) -> Result<StepOutcome, HarnessError>;

    /// Return the cumulative grey-box edge coverage percentage (`0.0..=100.0`).
    fn branch_coverage_pct(&self) -> f64;

    /// Return newly discovered edge count since the last call and clear the delta counter.
    fn consume_new_edges(&mut self) -> usize;

    /// Return cumulative quarantine audit events observed across all probes.
    fn quarantine_audit(&self) -> QuarantineAudit;

    /// Gracefully shut down all child workers and release OS resources.
    fn shutdown(&mut self);
}

/// Adapter connecting any [`TargetDriver`] + [`ActionSpec`] slice to `undocy-automata`'s
/// pure [`OracleTarget`] and [`EdgeBitmapView`] traits.
pub struct DriverOracleAdapter<'a, D: TargetDriver> {
    driver: &'a mut D,
    actions: &'a [ActionSpec],
    pending_new_edges: usize,
    capture_coverage: bool,
}

impl<'a, D: TargetDriver> DriverOracleAdapter<'a, D> {
    /// Wrap a concrete driver and its action table.
    #[must_use]
    pub fn new(driver: &'a mut D, actions: &'a [ActionSpec], capture_coverage: bool) -> Self {
        Self {
            driver,
            actions,
            pending_new_edges: 0,
            capture_coverage,
        }
    }
}

impl<D: TargetDriver> OracleTarget for DriverOracleAdapter<'_, D> {
    fn reset(&mut self) -> Result<(), AutomataError> {
        self.driver.reset().map_err(|e| AutomataError::TargetError {
            reason: e.to_string(),
        })
    }

    fn step(&mut self, symbol: SymbolId) -> Result<String, AutomataError> {
        let action = self
            .actions
            .get(symbol.0 as usize)
            .ok_or(AutomataError::InvalidSymbolId {
                symbol_id: symbol.0,
                alphabet_size: self.actions.len(),
            })?;
        let outcome = self
            .driver
            .step(action, self.capture_coverage)
            .map_err(|e| AutomataError::TargetError {
                reason: e.to_string(),
            })?;
        Ok(outcome.output_label)
    }
}

impl<D: TargetDriver> EdgeBitmapView for DriverOracleAdapter<'_, D> {
    fn consume_new_edges(&mut self) -> usize {
        let count = self.pending_new_edges + self.driver.consume_new_edges();
        self.pending_new_edges = 0;
        count
    }

    fn coverage_pct(&self) -> f64 {
        self.driver.branch_coverage_pct()
    }
}
