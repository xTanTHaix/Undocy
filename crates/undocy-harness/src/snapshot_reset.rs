//! Sub-millisecond fast-reset worker pool:
//! - Unix/WSL2: Pre-warmed `fork()` Copy-on-Write backend (managed inside `py_probe_worker.py`)
//!   with process-group containment (`killpg` + `PR_SET_PDEATHSIG`).
//! - Windows: Pre-warmed isolated Python worker pool (default 4 workers) with Win32 Job Object
//!   kill-on-close containment, continuous background stderr draining (`BUG-PY-048`), and
//!   automatic recycle on dirty global state or crash.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::HarnessError;
use crate::quarantine::{ProcessGuard, QuarantineAudit, QuarantineMode, QuarantinePolicy};

/// Active reset strategy backend reported by the worker pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetBackend {
    /// Linux/Unix pre-warmed `fork()` Copy-on-Write resets (`< 0.5ms` target).
    ForkCow,
    /// Windows/fallback pre-warmed isolated worker pool with snapshot re-init & recycle.
    WorkerPoolReinit,
}

impl ResetBackend {
    /// Short stable identifier reported in telemetry and benchmarks.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ForkCow => "fork_cow",
            Self::WorkerPoolReinit => "worker_pool_reinit",
        }
    }
}

/// Configuration used to launch each isolated Python probe worker.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// Path to resolved Python 3.12+ interpreter executable.
    pub python_exe: PathBuf,
    /// Path to materialized temporary `py_probe_worker.py` script.
    pub worker_script: PathBuf,
    /// Target workspace root directory.
    pub workspace_root: PathBuf,
    /// Target Python module file path.
    pub module_path: PathBuf,
    /// Optional target class name inside the module.
    pub target_class: Option<String>,
    /// Optional factory function name inside the module.
    pub factory: Option<String>,
    /// Quarantine enforcement policy.
    pub policy: QuarantinePolicy,
    /// Enable PEP 669 `sys.monitoring` edge/line coverage collection.
    pub enable_coverage: bool,
    /// Optional canary env var injected for Suite 10 quarantine tests.
    pub extra_env: Vec<(String, String)>,
}

/// Single live isolated Python worker process with non-blocking response reader thread.
pub struct WorkerHandle {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Result<String, String>>,
    guard: ProcessGuard,
    backend: ResetBackend,
    pep669_active: bool,
    last_audit: QuarantineAudit,
    queries_served: u64,
    _stderr_thread: Option<thread::JoinHandle<()>>,
    _stdout_thread: Option<thread::JoinHandle<()>>,
}

impl WorkerHandle {
    /// Spawn and initialize one isolated Python worker process.
    ///
    /// # Errors
    /// Returns [`HarnessError`] on spawn failure, init error, or timeout.
    pub fn spawn(cfg: &WorkerConfig) -> Result<Self, HarnessError> {
        let mut cmd = Command::new(&cfg.python_exe);
        cmd.arg("-u")
            .arg(&cfg.worker_script)
            .current_dir(&cfg.workspace_root)
            .env("PYTHONUTF8", "1")
            .env("PYTHONIOENCODING", "utf-8:replace")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        for (k, v) in &cfg.extra_env {
            cmd.env(k, v);
        }

        #[cfg(unix)]
        crate::quarantine::configure_unix_pre_exec(&mut cmd);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut guard = ProcessGuard::new(cfg.policy.memory_limit_mb);
        let mut child = cmd.spawn().map_err(|e| HarnessError::WorkerFailure {
            reason: format!(
                "failed to spawn python '{}' with worker '{}': {e}",
                cfg.python_exe.display(),
                cfg.worker_script.display()
            ),
        })?;
        guard.assign(&child);

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| HarnessError::WorkerFailure {
                reason: "child stdin pipe unavailable".to_owned(),
            })?;
        let stdout: ChildStdout =
            child
                .stdout
                .take()
                .ok_or_else(|| HarnessError::WorkerFailure {
                    reason: "child stdout pipe unavailable".to_owned(),
                })?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| HarnessError::WorkerFailure {
                reason: "child stderr pipe unavailable".to_owned(),
            })?;

        // Continuously drain stderr so 4 KB Windows anonymous pipe buffers never deadlock (`BUG-PY-048`).
        let stderr_thread = thread::Builder::new()
            .name("undocy-py-stderr".to_owned())
            .spawn(move || {
                let mut reader = BufReader::new(stderr);
                let mut buf = [0u8; 4096];
                while let Ok(n) = reader.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                }
            })
            .ok();

        let (tx, rx) = mpsc::sync_channel::<Result<String, String>>(64);
        let stdout_thread = thread::Builder::new()
            .name("undocy-py-stdout".to_owned())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
                            if !trimmed.is_empty() && tx.send(Ok(trimmed)).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e.to_string()));
                            break;
                        }
                    }
                }
            })
            .ok();

        let mut handle = Self {
            child,
            stdin,
            rx,
            guard,
            backend: if cfg!(unix) {
                ResetBackend::ForkCow
            } else {
                ResetBackend::WorkerPoolReinit
            },
            pep669_active: false,
            last_audit: QuarantineAudit::default(),
            queries_served: 0,
            _stderr_thread: stderr_thread,
            _stdout_thread: stdout_thread,
        };

        let init_msg = json!({
            "cmd": "init",
            "workspace_root": cfg.workspace_root.to_string_lossy(),
            "module_path": cfg.module_path.to_string_lossy(),
            "target_class": cfg.target_class,
            "factory": cfg.factory,
            "quarantine_mode": match cfg.policy.mode {
                QuarantineMode::Strict => "strict",
                QuarantineMode::AllowLoopback => "allow_loopback",
            },
            "freeze_clock": cfg.policy.freeze_clock,
            "seed": cfg.policy.deterministic_seed,
            "enable_coverage": cfg.enable_coverage,
            "use_fork_cow": cfg!(unix),
        });
        let init_timeout = cfg.policy.step_timeout_ms.max(5_000);
        let resp = handle.request(&init_msg, init_timeout)?;
        if !resp.get("ok").and_then(Value::as_bool).unwrap_or(false) {
            let err = resp
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("worker init failed");
            handle.kill_now();
            return Err(HarnessError::WorkerFailure {
                reason: err.to_owned(),
            });
        }
        if let Some(b) = resp.get("backend").and_then(Value::as_str) {
            handle.backend = if b == "fork_cow" {
                ResetBackend::ForkCow
            } else {
                ResetBackend::WorkerPoolReinit
            };
        }
        handle.pep669_active = resp
            .get("pep669_active")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        handle.update_audit_from(&resp);
        for layer in handle.guard.active_layers() {
            if !handle.last_audit.os_isolation_layers.contains(layer) {
                handle.last_audit.os_isolation_layers.push(layer.clone());
            }
        }
        Ok(handle)
    }

    /// Send one JSON-line request and wait up to `timeout_ms` for its JSON-line reply.
    ///
    /// # Errors
    /// Returns [`HarnessError::Timeout`], [`HarnessError::Protocol`], or [`HarnessError::WorkerFailure`].
    pub fn request(&mut self, payload: &Value, timeout_ms: u64) -> Result<Value, HarnessError> {
        let mut line = serde_json::to_vec(payload).map_err(|e| HarnessError::Protocol {
            reason: e.to_string(),
        })?;
        line.push(b'\n');
        self.stdin
            .write_all(&line)
            .map_err(|e| HarnessError::WorkerFailure {
                reason: format!("failed writing to worker stdin: {e}"),
            })?;
        self.stdin
            .flush()
            .map_err(|e| HarnessError::WorkerFailure {
                reason: format!("failed flushing worker stdin: {e}"),
            })?;

        match self
            .rx
            .recv_timeout(Duration::from_millis(timeout_ms.max(50)))
        {
            Ok(Ok(raw)) => {
                let parsed: Value =
                    serde_json::from_str(&raw).map_err(|e| HarnessError::Protocol {
                        reason: format!("invalid JSON from worker ({e}): {raw}"),
                    })?;
                self.queries_served = self.queries_served.saturating_add(1);
                Ok(parsed)
            }
            Ok(Err(io_err)) => Err(HarnessError::WorkerFailure {
                reason: format!("worker stdout read error: {io_err}"),
            }),
            Err(RecvTimeoutError::Timeout) => Err(HarnessError::Timeout { timeout_ms }),
            Err(RecvTimeoutError::Disconnected) => Err(HarnessError::WorkerFailure {
                reason: "worker terminated unexpectedly".to_owned(),
            }),
        }
    }

    /// Parse and merge any embedded `audit` payload from a worker response.
    pub fn update_audit_from(&mut self, resp: &Value) {
        if let Some(audit_val) = resp.get("audit")
            && let Ok(parsed) = serde_json::from_value::<QuarantineAudit>(audit_val.clone())
        {
            self.last_audit.merge(&parsed);
        }
    }

    /// Return backend reported by this worker.
    #[must_use]
    pub fn backend(&self) -> ResetBackend {
        self.backend
    }

    /// Return whether PEP 669 `sys.monitoring` coverage is active in this worker.
    #[must_use]
    pub fn pep669_active(&self) -> bool {
        self.pep669_active
    }

    /// Borrow the latest merged audit record from this worker.
    #[must_use]
    pub fn audit(&self) -> &QuarantineAudit {
        &self.last_audit
    }

    /// Number of IPC requests completed by this worker.
    #[must_use]
    pub fn queries_served(&self) -> u64 {
        self.queries_served
    }

    /// Check whether the underlying OS child process is still running.
    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Immediately kill this worker's entire process tree and reap it cleanly (`0` zombies).
    pub fn kill_now(&mut self) {
        self.guard.kill_tree();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Request graceful shutdown via IPC, escalating to hard kill if unresponsive.
    pub fn shutdown(&mut self) {
        if self.is_alive() {
            let _ = self.request(&json!({"cmd": "shutdown"}), 250);
        }
        self.kill_now();
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        self.kill_now();
    }
}

/// Pre-warmed pool of isolated Python workers ensuring fast resets without state bleed (Trap #6/#8).
pub struct ResetPool {
    config: WorkerConfig,
    active: Option<WorkerHandle>,
    standby: Vec<WorkerHandle>,
    target_standby: usize,
    recycle_after_queries: u64,
    cumulative_audit: QuarantineAudit,
    total_recycles: u64,
}

impl ResetPool {
    /// Construct and warm a worker pool. On Unix `fork()` CoW keeps `target_standby = 0`;
    /// on Windows `pool_size` pre-warms standby workers for rapid dirty-state replacement.
    ///
    /// # Errors
    /// Returns [`HarnessError`] if spawning the initial active worker fails.
    pub fn new(config: WorkerConfig, pool_size: usize) -> Result<Self, HarnessError> {
        let initial = WorkerHandle::spawn(&config)?;
        let is_fork = initial.backend() == ResetBackend::ForkCow;
        let target_standby = if is_fork {
            0
        } else {
            pool_size.saturating_sub(1).min(4)
        };
        let mut cumulative_audit = initial.audit().clone();
        let mut standby = Vec::with_capacity(target_standby);
        for _ in 0..target_standby {
            if let Ok(w) = WorkerHandle::spawn(&config) {
                cumulative_audit.merge(w.audit());
                standby.push(w);
            }
        }
        Ok(Self {
            config,
            active: Some(initial),
            standby,
            target_standby,
            recycle_after_queries: if is_fork { 50_000 } else { 250 },
            cumulative_audit,
            total_recycles: 0,
        })
    }

    /// Borrow the active worker, spawning a replacement if absent or crashed.
    ///
    /// # Errors
    /// Returns [`HarnessError`] if spawning fails.
    pub fn active_mut(&mut self) -> Result<&mut WorkerHandle, HarnessError> {
        if self.active.as_mut().is_none_or(|w| !w.is_alive()) {
            self.recycle_active()?;
        }
        self.active
            .as_mut()
            .ok_or_else(|| HarnessError::WorkerFailure {
                reason: "no active worker available".to_owned(),
            })
    }

    /// Execute a clean reset on the active worker, recycling cleanly when dirty globals are
    /// detected or on Unix `fork()` CoW error.
    ///
    /// # Errors
    /// Returns [`HarnessError`] if reset and respawn both fail.
    pub fn reset_active(&mut self) -> Result<(), HarnessError> {
        let timeout = self.config.policy.step_timeout_ms.max(1_000);
        let should_recycle = match self.active.as_mut() {
            None => true,
            Some(worker) => {
                if !worker.is_alive()
                    || (worker.backend() != ResetBackend::ForkCow
                        && worker.queries_served() >= self.recycle_after_queries)
                {
                    true
                } else {
                    match worker.request(&json!({"cmd": "reset"}), timeout) {
                        Ok(resp) => {
                            worker.update_audit_from(&resp);
                            self.cumulative_audit.merge(worker.audit());
                            let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);
                            let rec = resp
                                .get("recycle_recommended")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            !ok || rec
                        }
                        Err(_) => true,
                    }
                }
            }
        };

        if should_recycle {
            self.recycle_active()?;
        }
        Ok(())
    }

    /// Terminate the active worker and promote a pre-warmed standby (or spawn a fresh one).
    ///
    /// # Errors
    /// Returns [`HarnessError`] if replacement spawn fails.
    pub fn recycle_active(&mut self) -> Result<(), HarnessError> {
        if let Some(mut old) = self.active.take() {
            self.cumulative_audit.merge(old.audit());
            old.kill_now();
        }
        let next = if let Some(w) = self.standby.pop() {
            w
        } else {
            WorkerHandle::spawn(&self.config)?
        };
        self.cumulative_audit.merge(next.audit());
        self.active = Some(next);
        self.total_recycles = self.total_recycles.saturating_add(1);

        // Refill standby lazily to keep Windows pool hot without slowing single resets down.
        if self.standby.len() < self.target_standby
            && let Ok(extra) = WorkerHandle::spawn(&self.config)
        {
            self.standby.push(extra);
        }
        Ok(())
    }

    /// Active backend kind.
    #[must_use]
    pub fn backend(&self) -> ResetBackend {
        self.active
            .as_ref()
            .map_or(ResetBackend::WorkerPoolReinit, WorkerHandle::backend)
    }

    /// Return whether PEP 669 coverage instrumentation is active.
    #[must_use]
    pub fn pep669_active(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(WorkerHandle::pep669_active)
    }

    /// Return merged cumulative audit across all active and recycled workers.
    #[must_use]
    pub fn cumulative_audit(&self) -> QuarantineAudit {
        let mut merged = self.cumulative_audit.clone();
        if let Some(w) = &self.active {
            merged.merge(w.audit());
        }
        merged
    }

    /// Number of worker recycles performed so far.
    #[must_use]
    pub fn total_recycles(&self) -> u64 {
        self.total_recycles
    }

    /// Terminate all active and standby workers cleanly.
    pub fn shutdown(&mut self) {
        if let Some(mut w) = self.active.take() {
            self.cumulative_audit.merge(w.audit());
            w.shutdown();
        }
        for mut w in self.standby.drain(..) {
            self.cumulative_audit.merge(w.audit());
            w.shutdown();
        }
    }
}

impl Drop for ResetPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}
