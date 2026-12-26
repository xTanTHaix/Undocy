//! Rust target probe driver supporting:
//! 1. Stdio JSON-lines binary protocol
//! 2. Loopback HTTP/1.1 (`127.0.0.1` / `::1`, zero `reqwest` TLS bloat!)
//! 3. Unix Domain Socket (`#[cfg(unix)]`) / Windows Named Pipe (`#[cfg(windows)]`)
//! 4. Optional in-process `cdylib` FFI `reset_fn` hook via `libloading`
//!
//! Attaches optional 64KB [`CoverageShm`] (`UNDOCY_SHM_PATH`), enforces Win32 Job Object /
//! Unix process-group isolation, maps crashes to `TARGET_PANIC(...)`, and auto-respawns.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use undocy_automata::ActionSpec;

use crate::coverage_shm::CoverageShm;
use crate::normalizer::OutputNormalizer;
use crate::quarantine::{
    EphemeralSandbox, ProcessGuard, QuarantineAudit, QuarantinePolicy, is_loopback_host,
};
use crate::{HarnessError, StepOutcome, TargetDriver};

/// Transport mechanism used to communicate with a Rust target.
#[derive(Debug, Clone)]
pub enum RustTargetTransport {
    /// Child binary reading/writing JSON-lines on stdin/stdout (`{"cmd":"reset"|"step"|"shutdown"}`).
    StdioBinary {
        /// Executable path.
        binary_path: PathBuf,
        /// Extra CLI arguments required to start the fixture/target.
        args: Vec<String>,
    },
    /// Loopback-only HTTP/1.1 service (`POST /reset`, `POST /step/<action>`).
    LoopbackHttp {
        /// Host strictly validated via [`is_loopback_host`].
        host: String,
        /// TCP port.
        port: u16,
        /// Optional managed child process launched for the duration of the driver.
        managed_binary: Option<(PathBuf, Vec<String>)>,
    },
    /// Local IPC stream (Unix Domain Socket on Unix, Named Pipe on Windows).
    LocalIpc {
        /// Socket path (Unix) or pipe name `\\.\pipe\...` (Windows).
        endpoint: String,
    },
    /// Optional in-process `cdylib` FFI binding exposing `reset_fn` and `step_fn`.
    CdylibFfi {
        /// Path to `.dll` / `.so` / `.dylib`.
        library_path: PathBuf,
        /// Exported zero-arg C reset symbol name (e.g. `reset_fn`).
        reset_symbol: String,
        /// Exported C step symbol name taking `(*const c_char, *mut c_char, usize) -> i32`.
        step_symbol: String,
    },
}

/// Complete specification for [`RustDriver`].
#[derive(Debug, Clone)]
pub struct RustTargetSpec {
    /// Target communication transport.
    pub transport: RustTargetTransport,
    /// Quarantine policy controlling timeouts, memory caps, and loopback policy.
    pub policy: QuarantinePolicy,
    /// Output canonicalizer.
    pub normalizer: OutputNormalizer,
    /// Attach 64KB SHM edge-coverage bitmap via `UNDOCY_SHM_PATH` (falls back cleanly to black-box).
    pub enable_shm_coverage: bool,
    /// Optional extra environment variables passed strictly to the target process.
    pub extra_env: Vec<(String, String)>,
}

struct StdioProc {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Result<String, String>>,
    guard: ProcessGuard,
    _stderr_thread: Option<thread::JoinHandle<()>>,
    _stdout_thread: Option<thread::JoinHandle<()>>,
}

impl StdioProc {
    fn spawn(
        binary: &Path,
        args: &[String],
        workdir: &Path,
        shm_path: Option<&Path>,
        policy: &QuarantinePolicy,
        extra_env: &[(String, String)],
    ) -> Result<Self, HarnessError> {
        let mut cmd = Command::new(binary);
        cmd.args(args)
            .current_dir(workdir)
            .env_clear()
            .env("UNDOCY_SEED", policy.deterministic_seed.to_string())
            .env(
                "UNDOCY_FREEZE_CLOCK",
                if policy.freeze_clock { "1" } else { "0" },
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // Preserve minimal Windows system variables required to load kernel/CRT DLLs.
        #[cfg(windows)]
        {
            for key in ["SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP"] {
                if let Ok(val) = std::env::var(key) {
                    cmd.env(key, val);
                }
            }
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            for key in ["PATH", "LD_LIBRARY_PATH", "TMPDIR"] {
                if let Ok(val) = std::env::var(key) {
                    cmd.env(key, val);
                }
            }
            crate::quarantine::configure_unix_pre_exec(&mut cmd);
        }

        if let Some(p) = shm_path {
            cmd.env("UNDOCY_SHM_PATH", p);
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        let mut guard = ProcessGuard::new(policy.memory_limit_mb);
        let mut child = cmd.spawn().map_err(|e| HarnessError::WorkerFailure {
            reason: format!("failed spawning rust target '{}': {e}", binary.display()),
        })?;
        guard.assign(&child);

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| HarnessError::WorkerFailure {
                reason: "rust target stdin unavailable".to_owned(),
            })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| HarnessError::WorkerFailure {
                reason: "rust target stdout unavailable".to_owned(),
            })?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| HarnessError::WorkerFailure {
                reason: "rust target stderr unavailable".to_owned(),
            })?;

        let stderr_thread = thread::Builder::new()
            .name("undocy-rs-stderr".to_owned())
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
            .name("undocy-rs-stdout".to_owned())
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

        Ok(Self {
            child,
            stdin,
            rx,
            guard,
            _stderr_thread: stderr_thread,
            _stdout_thread: stdout_thread,
        })
    }

    fn request(&mut self, payload: &Value, timeout_ms: u64) -> Result<Value, HarnessError> {
        let mut line = serde_json::to_vec(payload).map_err(|e| HarnessError::Protocol {
            reason: e.to_string(),
        })?;
        line.push(b'\n');
        self.stdin
            .write_all(&line)
            .map_err(|e| HarnessError::WorkerFailure {
                reason: format!("rust target stdin write failed: {e}"),
            })?;
        self.stdin
            .flush()
            .map_err(|e| HarnessError::WorkerFailure {
                reason: format!("rust target stdin flush failed: {e}"),
            })?;

        match self
            .rx
            .recv_timeout(Duration::from_millis(timeout_ms.max(50)))
        {
            Ok(Ok(raw)) => serde_json::from_str(&raw).map_err(|e| HarnessError::Protocol {
                reason: format!("invalid JSON from rust target ({e}): {raw}"),
            }),
            Ok(Err(err)) => Err(HarnessError::WorkerFailure { reason: err }),
            Err(RecvTimeoutError::Timeout) => Err(HarnessError::Timeout { timeout_ms }),
            Err(RecvTimeoutError::Disconnected) => {
                let code = self.exit_code_label();
                Err(HarnessError::WorkerFailure { reason: code })
            }
        }
    }

    fn exit_code_label(&mut self) -> String {
        match self.child.try_wait() {
            Ok(Some(status)) => format!("exit={status}"),
            _ => "disconnected".to_owned(),
        }
    }

    fn kill_now(&mut self) {
        self.guard.kill_tree();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for StdioProc {
    fn drop(&mut self) {
        self.kill_now();
    }
}

struct ManagedHttpProc {
    child: Child,
    guard: ProcessGuard,
    _stderr_thread: Option<thread::JoinHandle<()>>,
}

impl ManagedHttpProc {
    fn kill_now(&mut self) {
        self.guard.kill_tree();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ManagedHttpProc {
    fn drop(&mut self) {
        self.kill_now();
    }
}

/// Optional loaded `cdylib` FFI handle.
struct FfiHandle {
    _lib: libloading::Library,
    reset_fn: Option<unsafe extern "C" fn()>,
    step_fn:
        Option<unsafe extern "C" fn(*const std::ffi::c_char, *mut std::ffi::c_char, usize) -> i32>,
}

/// Concrete [`TargetDriver`] for legacy Rust binaries, HTTP/IPC services, and `cdylib` FFI targets.
pub struct RustDriver {
    spec: RustTargetSpec,
    sandbox: EphemeralSandbox,
    shm: Option<CoverageShm>,
    stdio_proc: Option<StdioProc>,
    http_proc: Option<ManagedHttpProc>,
    http_port: u16,
    ffi: Option<FfiHandle>,
    audit: QuarantineAudit,
    pending_new_edges: usize,
}

impl RustDriver {
    /// Initialize a [`RustDriver`] for the configured transport and quarantine policy.
    ///
    /// # Errors
    /// Returns [`HarnessError`] on invalid non-loopback host, spawn failure, or FFI load failure.
    pub fn new(spec: RustTargetSpec) -> Result<Self, HarnessError> {
        let sandbox = EphemeralSandbox::new("undocy_rs_sandbox_")?;
        let shm = if spec.enable_shm_coverage {
            Some(CoverageShm::create()?)
        } else {
            None
        };
        let mut audit = QuarantineAudit::default();
        if shm.is_some() {
            audit
                .os_isolation_layers
                .push("shm_64kb_edge_bitmap".to_owned());
        }
        audit
            .os_isolation_layers
            .push("ephemeral_temp_workdir".to_owned());

        let mut driver = Self {
            http_port: match &spec.transport {
                RustTargetTransport::LoopbackHttp { port, .. } => *port,
                _ => 0,
            },
            spec,
            sandbox,
            shm,
            stdio_proc: None,
            http_proc: None,
            ffi: None,
            audit,
            pending_new_edges: 0,
        };

        match driver.spec.transport.clone() {
            RustTargetTransport::StdioBinary { .. } => {
                driver.respawn_stdio()?;
            }
            RustTargetTransport::LoopbackHttp {
                host,
                port,
                managed_binary,
            } => {
                if !is_loopback_host(&host) {
                    driver
                        .audit
                        .net_egress_blocked
                        .push(format!("rust_driver_reject:{host}:{port}"));
                    return Err(HarnessError::WorkerFailure {
                        reason: format!("non-loopback HTTP host rejected by quarantine: '{host}'"),
                    });
                }
                if let Some((bin, args)) = managed_binary {
                    driver.spawn_http_child(&bin, &args)?;
                }
            }
            RustTargetTransport::LocalIpc { .. } => {
                driver
                    .audit
                    .os_isolation_layers
                    .push("local_ipc_stream".to_owned());
            }
            RustTargetTransport::CdylibFfi {
                library_path,
                reset_symbol,
                step_symbol,
            } => {
                driver
                    .audit
                    .native_extension_warnings
                    .push(format!("cdylib_ffi:{}", library_path.display()));
                // SAFETY: Loading a caller-specified FFI target library; symbols checked by name.
                let lib = unsafe { libloading::Library::new(&library_path) }.map_err(|e| {
                    HarnessError::WorkerFailure {
                        reason: format!("failed loading cdylib '{}': {e}", library_path.display()),
                    }
                })?;
                // SAFETY: Caller specifies exact C-ABI signatures matching RustTargetTransport::CdylibFfi.
                let reset_fn = unsafe {
                    lib.get::<unsafe extern "C" fn()>(reset_symbol.as_bytes())
                        .ok()
                        .map(|s| *s)
                };
                // SAFETY: Same C-ABI contract.
                let step_fn = unsafe {
                    lib.get::<unsafe extern "C" fn(
                        *const std::ffi::c_char,
                        *mut std::ffi::c_char,
                        usize,
                    ) -> i32>(step_symbol.as_bytes())
                        .ok()
                        .map(|s| *s)
                };
                driver.ffi = Some(FfiHandle {
                    _lib: lib,
                    reset_fn,
                    step_fn,
                });
            }
        }
        Ok(driver)
    }

    fn respawn_stdio(&mut self) -> Result<(), HarnessError> {
        if let Some(mut old) = self.stdio_proc.take() {
            old.kill_now();
        }
        let RustTargetTransport::StdioBinary { binary_path, args } = &self.spec.transport else {
            return Ok(());
        };
        let shm_path = self.shm.as_ref().map(CoverageShm::path);
        let proc = StdioProc::spawn(
            binary_path,
            args,
            self.sandbox.path(),
            shm_path,
            &self.spec.policy,
            &self.spec.extra_env,
        )?;
        for layer in proc.guard.active_layers() {
            if !self.audit.os_isolation_layers.contains(layer) {
                self.audit.os_isolation_layers.push(layer.clone());
            }
        }
        self.stdio_proc = Some(proc);
        Ok(())
    }

    fn spawn_http_child(&mut self, binary: &Path, args: &[String]) -> Result<(), HarnessError> {
        let mut cmd = Command::new(binary);
        cmd.args(args)
            .current_dir(self.sandbox.path())
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            for key in ["SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP"] {
                if let Ok(val) = std::env::var(key) {
                    cmd.env(key, val);
                }
            }
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            for key in ["PATH", "LD_LIBRARY_PATH", "TMPDIR"] {
                if let Ok(val) = std::env::var(key) {
                    cmd.env(key, val);
                }
            }
            crate::quarantine::configure_unix_pre_exec(&mut cmd);
        }

        if let Some(shm) = &self.shm {
            cmd.env("UNDOCY_SHM_PATH", shm.path());
        }
        for (k, v) in &self.spec.extra_env {
            cmd.env(k, v);
        }

        let mut guard = ProcessGuard::new(self.spec.policy.memory_limit_mb);
        let mut child = cmd.spawn().map_err(|e| HarnessError::WorkerFailure {
            reason: format!(
                "failed spawning HTTP rust target '{}': {e}",
                binary.display()
            ),
        })?;
        guard.assign(&child);

        if let Some(stderr) = child.stderr.take() {
            let stderr_thread = thread::Builder::new()
                .name("undocy-rs-http-stderr".to_owned())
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
            // Read ephemeral `LISTENING 127.0.0.1:<port>` line when configured port is 0.
            if self.http_port == 0
                && let Some(stdout) = child.stdout.take()
            {
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                if reader.read_line(&mut line).is_ok()
                    && let Some(port_str) = line.trim().rsplit(':').next()
                    && let Ok(parsed) = port_str.parse::<u16>()
                {
                    self.http_port = parsed;
                }
            }
            self.http_proc = Some(ManagedHttpProc {
                child,
                guard,
                _stderr_thread: stderr_thread,
            });
        } else {
            self.http_proc = Some(ManagedHttpProc {
                child,
                guard,
                _stderr_thread: None,
            });
        }

        // Wait briefly for loopback listener readiness.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && self.http_port > 0 {
            if std::net::TcpStream::connect(("127.0.0.1", self.http_port)).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    fn http_post(&self, path: &str, body: &str) -> Result<String, HarnessError> {
        let addr = format!("127.0.0.1:{}", self.http_port);
        let timeout = Duration::from_millis(self.spec.policy.step_timeout_ms.max(100));
        let mut stream =
            std::net::TcpStream::connect(&addr).map_err(|e| HarnessError::WorkerFailure {
                reason: format!("loopback HTTP connect {addr} failed: {e}"),
            })?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|e| HarnessError::WorkerFailure {
                reason: format!("loopback HTTP write failed: {e}"),
            })?;
        let mut resp = String::new();
        stream
            .read_to_string(&mut resp)
            .map_err(|e| HarnessError::WorkerFailure {
                reason: format!("loopback HTTP read failed: {e}"),
            })?;
        let body_part = resp
            .split_once("\r\n\r\n")
            .map_or(resp.as_str(), |(_, b)| b)
            .trim()
            .to_owned();
        Ok(body_part)
    }

    fn local_ipc_request(&self, payload: &Value) -> Result<Value, HarnessError> {
        let RustTargetTransport::LocalIpc { endpoint } = &self.spec.transport else {
            return Err(HarnessError::Protocol {
                reason: "not a LocalIpc transport".to_owned(),
            });
        };
        let mut line = serde_json::to_vec(payload).map_err(|e| HarnessError::Protocol {
            reason: e.to_string(),
        })?;
        line.push(b'\n');

        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream;
            let mut stream =
                UnixStream::connect(endpoint).map_err(|e| HarnessError::WorkerFailure {
                    reason: format!("UDS connect '{endpoint}' failed: {e}"),
                })?;
            let timeout = Duration::from_millis(self.spec.policy.step_timeout_ms.max(100));
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            stream.write_all(&line)?;
            let mut reader = BufReader::new(stream);
            let mut resp = String::new();
            reader.read_line(&mut resp)?;
            serde_json::from_str(resp.trim()).map_err(|e| HarnessError::Protocol {
                reason: format!("invalid JSON from UDS: {e}"),
            })
        }
        #[cfg(windows)]
        {
            use std::fs::OpenOptions;
            let mut pipe = OpenOptions::new()
                .read(true)
                .write(true)
                .open(endpoint)
                .map_err(|e| HarnessError::WorkerFailure {
                    reason: format!("Named Pipe open '{endpoint}' failed: {e}"),
                })?;
            pipe.write_all(&line)?;
            pipe.flush()?;
            let mut reader = BufReader::new(pipe);
            let mut resp = String::new();
            reader.read_line(&mut resp)?;
            serde_json::from_str(resp.trim()).map_err(|e| HarnessError::Protocol {
                reason: format!("invalid JSON from Named Pipe: {e}"),
            })
        }
    }

    fn collect_shm_edges(&mut self) -> usize {
        if let Some(shm) = &mut self.shm {
            let n = shm.consume_new_edges();
            self.pending_new_edges = self.pending_new_edges.saturating_add(n);
            n
        } else {
            0
        }
    }
}

impl TargetDriver for RustDriver {
    fn reset(&mut self) -> Result<(), HarnessError> {
        if let Some(shm) = &mut self.shm {
            shm.clear_trace_bits();
        }
        let timeout_ms = self.spec.policy.step_timeout_ms.max(500);
        match self.spec.transport.clone() {
            RustTargetTransport::StdioBinary { .. } => {
                let res = match self.stdio_proc.as_mut() {
                    Some(p) => p.request(&json!({"cmd": "reset"}), timeout_ms),
                    None => Err(HarnessError::WorkerFailure {
                        reason: "stdio target missing".to_owned(),
                    }),
                };
                if res.is_err() {
                    self.respawn_stdio()?;
                }
                Ok(())
            }
            RustTargetTransport::LoopbackHttp { .. } => {
                let _ = self.http_post("/reset", "{}")?;
                Ok(())
            }
            RustTargetTransport::LocalIpc { .. } => {
                let _ = self.local_ipc_request(&json!({"cmd": "reset"}))?;
                Ok(())
            }
            RustTargetTransport::CdylibFfi { .. } => {
                if let Some(ffi) = &self.ffi
                    && let Some(reset) = ffi.reset_fn
                {
                    // SAFETY: Verified non-null C-ABI symbol loaded from target cdylib.
                    unsafe { reset() };
                }
                Ok(())
            }
        }
    }

    fn step(
        &mut self,
        action: &ActionSpec,
        _capture_coverage: bool,
    ) -> Result<StepOutcome, HarnessError> {
        let start = Instant::now();
        let timeout_ms = self.spec.policy.step_timeout_ms.max(100);
        let params_json: Vec<Value> = action
            .params
            .iter()
            .map(|p| json!({ "name": p.name, "sample_value": p.sample_value }))
            .collect();
        let req = json!({
            "cmd": "step",
            "action": action.name,
            "params": params_json,
        });

        let (raw_output, crashed) = match self.spec.transport.clone() {
            RustTargetTransport::StdioBinary { .. } => {
                let resp = match self.stdio_proc.as_mut() {
                    Some(p) => p.request(&req, timeout_ms),
                    None => Err(HarnessError::WorkerFailure {
                        reason: "stdio target missing".to_owned(),
                    }),
                };
                match resp {
                    Ok(v) => (
                        v.get("output")
                            .and_then(Value::as_str)
                            .unwrap_or("NONE")
                            .to_owned(),
                        false,
                    ),
                    Err(HarnessError::Timeout { .. }) => {
                        self.respawn_stdio()?;
                        ("TARGET_TIMEOUT".to_owned(), true)
                    }
                    Err(HarnessError::WorkerFailure { reason }) => {
                        self.respawn_stdio()?;
                        (format!("TARGET_PANIC({reason})"), true)
                    }
                    Err(e) => return Err(e),
                }
            }
            RustTargetTransport::LoopbackHttp { .. } => {
                let body = req.to_string();
                match self.http_post(&format!("/step/{}", action.name), &body) {
                    Ok(raw) => {
                        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                            (
                                v.get("output")
                                    .and_then(Value::as_str)
                                    .unwrap_or(raw.as_str())
                                    .to_owned(),
                                false,
                            )
                        } else {
                            (raw, false)
                        }
                    }
                    Err(HarnessError::WorkerFailure { reason }) => {
                        (format!("TARGET_PANIC({reason})"), true)
                    }
                    Err(e) => return Err(e),
                }
            }
            RustTargetTransport::LocalIpc { .. } => {
                let v = self.local_ipc_request(&req)?;
                (
                    v.get("output")
                        .and_then(Value::as_str)
                        .unwrap_or("NONE")
                        .to_owned(),
                    false,
                )
            }
            RustTargetTransport::CdylibFfi { .. } => {
                let Some(ffi) = &self.ffi else {
                    return Err(HarnessError::WorkerFailure {
                        reason: "cdylib not loaded".to_owned(),
                    });
                };
                let Some(step_fn) = ffi.step_fn else {
                    return Err(HarnessError::WorkerFailure {
                        reason: "cdylib missing step_fn symbol".to_owned(),
                    });
                };
                let c_action = std::ffi::CString::new(action.name.as_str()).map_err(|e| {
                    HarnessError::Protocol {
                        reason: e.to_string(),
                    }
                })?;
                let mut out_buf = vec![0u8; 4096];
                // SAFETY: `c_action` is NUL-terminated and `out_buf` is valid writable memory of `len`.
                let rc = unsafe {
                    step_fn(
                        c_action.as_ptr(),
                        out_buf.as_mut_ptr().cast::<std::ffi::c_char>(),
                        out_buf.len(),
                    )
                };
                if rc < 0 {
                    (format!("TARGET_PANIC(ffi_rc={rc})"), true)
                } else {
                    let nul = out_buf
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(out_buf.len());
                    (String::from_utf8_lossy(&out_buf[..nul]).to_string(), false)
                }
            }
        };

        let new_edges = self.collect_shm_edges();
        let normalized = self.spec.normalizer.normalize(&raw_output);
        Ok(StepOutcome {
            output_label: normalized.canonical,
            raw_output: normalized.raw,
            elapsed_us: start.elapsed().as_micros() as u64,
            new_edges,
            covered_lines: Vec::new(),
            crashed,
        })
    }

    fn branch_coverage_pct(&self) -> f64 {
        self.shm.as_ref().map_or(0.0, CoverageShm::coverage_pct)
    }

    fn consume_new_edges(&mut self) -> usize {
        let n = self.pending_new_edges;
        self.pending_new_edges = 0;
        n
    }

    fn quarantine_audit(&self) -> QuarantineAudit {
        self.audit.clone()
    }

    fn shutdown(&mut self) {
        if let Some(mut p) = self.stdio_proc.take() {
            let _ = p.request(&json!({"cmd": "shutdown"}), 200);
            p.kill_now();
        }
        if let Some(mut h) = self.http_proc.take() {
            h.kill_now();
        }
        self.ffi = None;
    }
}

impl Drop for RustDriver {
    fn drop(&mut self) {
        self.shutdown();
    }
}
