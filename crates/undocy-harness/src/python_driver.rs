//! Hermetic Python 3.12+ target driver powered by embedded `py_probe_worker.py`
//! and [`ResetPool`].

use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{Value, json};
use tempfile::TempDir;
use undocy_automata::ActionSpec;

use crate::normalizer::OutputNormalizer;
use crate::quarantine::{QuarantineAudit, QuarantinePolicy};
use crate::snapshot_reset::{ResetBackend, ResetPool, WorkerConfig};
use crate::{HarnessError, PY_PROBE_WORKER_SRC, StepOutcome, TargetDriver};

/// Specification describing how to load and invoke a Python target inside quarantine.
#[derive(Debug, Clone)]
pub struct PythonTargetSpec {
    /// Workspace root added to `sys.path` and used for PEP 669 coverage scoping.
    pub workspace_root: PathBuf,
    /// Path to target `.py` module file.
    pub module_path: PathBuf,
    /// Optional class name instantiated on every reset.
    pub target_class: Option<String>,
    /// Optional zero-arg factory function returning a target instance.
    pub factory: Option<String>,
    /// Quarantine policy controlling FS/net/proc isolation, clock freeze, and timeouts.
    pub policy: QuarantinePolicy,
    /// Output canonicalizer masking UUIDs/timestamps/key-order jitter.
    pub normalizer: OutputNormalizer,
    /// Enable PEP 669 `sys.monitoring` edge/line feedback.
    pub enable_coverage: bool,
    /// Pre-warmed standby worker pool size (used on Windows; ignored on Unix `fork()` CoW).
    pub pool_size: usize,
    /// Optional extra environment variables passed strictly to the worker process.
    pub extra_env: Vec<(String, String)>,
}

/// Concrete [`TargetDriver`] probing Python legacy modules/classes/apps inside quarantine.
pub struct PythonDriver {
    pool: ResetPool,
    normalizer: OutputNormalizer,
    step_timeout_ms: u64,
    coverage_pct: f64,
    pending_new_edges: usize,
    // Keep tempdir alive until after worker shutdown so worker script remains readable on respawn.
    _script_dir: TempDir,
}

impl PythonDriver {
    /// Locate a Python 3.12+ interpreter preferring project-local virtualenvs (`BUG-PY-002`).
    ///
    /// # Errors
    /// Returns [`HarnessError::RuntimeNotFound`] if no interpreter can be located.
    pub fn resolve_python_exe(workspace_root: &Path) -> Result<PathBuf, HarnessError> {
        let candidates = [
            workspace_root
                .join(".venv")
                .join("Scripts")
                .join("python.exe"),
            workspace_root.join(".venv").join("bin").join("python"),
            PathBuf::from("python"),
            PathBuf::from("python3"),
        ];
        for cand in candidates {
            if cand.is_absolute() && cand.is_file() {
                return Ok(cand);
            }
            if !cand.is_absolute()
                && std::process::Command::new(&cand)
                    .arg("--version")
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            {
                return Ok(cand);
            }
        }
        Err(HarnessError::RuntimeNotFound {
            reason: "no usable python/python3 interpreter found".to_owned(),
        })
    }

    /// Initialize the Python probe driver and materialize the embedded worker shim.
    ///
    /// # Errors
    /// Returns [`HarnessError`] if interpreter lookup, temp script write, or worker init fails.
    pub fn new(spec: PythonTargetSpec) -> Result<Self, HarnessError> {
        let python_exe = Self::resolve_python_exe(&spec.workspace_root)?;
        let script_dir = tempfile::Builder::new()
            .prefix("undocy_py_shim_")
            .tempdir()?;
        let worker_script = script_dir.path().join("py_probe_worker.py");
        std::fs::write(&worker_script, PY_PROBE_WORKER_SRC)?;

        let step_timeout_ms = spec.policy.step_timeout_ms;
        let normalizer = spec.normalizer;
        let worker_cfg = WorkerConfig {
            python_exe,
            worker_script,
            workspace_root: spec.workspace_root,
            module_path: spec.module_path,
            target_class: spec.target_class,
            factory: spec.factory,
            policy: spec.policy,
            enable_coverage: spec.enable_coverage,
            extra_env: spec.extra_env,
        };
        let pool = ResetPool::new(worker_cfg, spec.pool_size.max(1))?;
        Ok(Self {
            pool,
            normalizer,
            step_timeout_ms,
            coverage_pct: 0.0,
            pending_new_edges: 0,
            _script_dir: script_dir,
        })
    }

    /// Report which fast-reset backend is active (`fork_cow` on Unix, `worker_pool_reinit` on Windows).
    #[must_use]
    pub fn reset_backend(&self) -> ResetBackend {
        self.pool.backend()
    }

    /// Report whether PEP 669 `sys.monitoring` coverage is active inside the Python worker.
    #[must_use]
    pub fn pep669_active(&self) -> bool {
        self.pool.pep669_active()
    }

    /// Report how many worker recycles occurred (useful for soak/reset verification).
    #[must_use]
    pub fn total_recycles(&self) -> u64 {
        self.pool.total_recycles()
    }
}

impl TargetDriver for PythonDriver {
    fn reset(&mut self) -> Result<(), HarnessError> {
        self.pool.reset_active()
    }

    fn step(
        &mut self,
        action: &ActionSpec,
        capture_coverage: bool,
    ) -> Result<StepOutcome, HarnessError> {
        let start = Instant::now();
        let params_json: Vec<Value> = action
            .params
            .iter()
            .map(|p| json!({ "name": p.name, "sample_value": p.sample_value }))
            .collect();
        let req = json!({
            "cmd": "step",
            "action": action.name,
            "entrypoint": action.entrypoint,
            "params": params_json,
            "capture_coverage": capture_coverage,
        });

        let timeout_ms = self.step_timeout_ms;
        let worker_res = {
            let worker = self.pool.active_mut()?;
            worker.request(&req, timeout_ms)
        };

        match worker_res {
            Ok(resp) => {
                if let Ok(worker) = self.pool.active_mut() {
                    worker.update_audit_from(&resp);
                }
                let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let raw_output = if ok {
                    resp.get("output")
                        .and_then(Value::as_str)
                        .unwrap_or("NONE")
                        .to_owned()
                } else {
                    format!(
                        "EXC:WorkerError:{}",
                        resp.get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                    )
                };
                let normalized = self.normalizer.normalize(&raw_output);
                let new_edges = resp.get("new_edges").and_then(Value::as_u64).unwrap_or(0) as usize;
                if let Some(cov) = resp.get("coverage_pct").and_then(Value::as_f64) {
                    self.coverage_pct = cov.max(self.coverage_pct);
                }
                let covered_lines: Vec<String> = resp
                    .get("covered_lines")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                self.pending_new_edges = self.pending_new_edges.saturating_add(new_edges);

                Ok(StepOutcome {
                    output_label: normalized.canonical,
                    raw_output: normalized.raw,
                    elapsed_us: start.elapsed().as_micros() as u64,
                    new_edges,
                    covered_lines,
                    crashed: false,
                })
            }
            Err(HarnessError::Timeout { .. }) => {
                // Hard kill infinite-loop worker tree and replace cleanly so probing continues!
                self.pool.recycle_active()?;
                Ok(StepOutcome {
                    output_label: "TARGET_TIMEOUT".to_owned(),
                    raw_output: format!("timed out after {timeout_ms}ms"),
                    elapsed_us: start.elapsed().as_micros() as u64,
                    new_edges: 0,
                    covered_lines: Vec::new(),
                    crashed: true,
                })
            }
            Err(HarnessError::WorkerFailure { reason }) => {
                self.pool.recycle_active()?;
                Ok(StepOutcome {
                    output_label: "TARGET_PANIC(worker_crash)".to_owned(),
                    raw_output: reason,
                    elapsed_us: start.elapsed().as_micros() as u64,
                    new_edges: 0,
                    covered_lines: Vec::new(),
                    crashed: true,
                })
            }
            Err(other) => Err(other),
        }
    }

    fn branch_coverage_pct(&self) -> f64 {
        self.coverage_pct
    }

    fn consume_new_edges(&mut self) -> usize {
        let n = self.pending_new_edges;
        self.pending_new_edges = 0;
        n
    }

    fn quarantine_audit(&self) -> QuarantineAudit {
        self.pool.cumulative_audit()
    }

    fn shutdown(&mut self) {
        self.pool.shutdown();
    }
}
