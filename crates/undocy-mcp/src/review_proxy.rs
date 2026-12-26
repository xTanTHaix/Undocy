//! Lazy-spawned stdio JSON-RPC proxy unifying `undocy-review-mcp` (`ur_*` tools) behind `undocy-mcp`.
//!
//! Keeps `undocy-review/` strictly `0`-external-crate (`std`-only) while letting MCP clients
//! register ONE server (`undocy`) carrying both `undocy_*` and `ur_*` tools.

use std::collections::VecDeque;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Optional environment override pointing directly to `undocy-review-mcp` executable.
const REVIEW_MCP_BIN_ENV: &str = "UNDOCY_REVIEW_MCP_BIN";
const MAX_STDERR_TAIL_BYTES: usize = 8 * 1024;
const INIT_TIMEOUT: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Structured error returned by the `undocy-review-mcp` JSON-RPC proxy preserving RPC error codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyError {
    /// JSON-RPC error code (e.g. `-32602`, `-32601`, or `-32000` for transport/spawn failures).
    pub code: i64,
    /// Human-readable error message (including sanitized stderr tail when relevant).
    pub message: String,
}

impl ProxyError {
    fn transport(message: impl Into<String>) -> Self {
        Self {
            code: -32000,
            message: message.into(),
        }
    }
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

struct ProxyClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_rx: Receiver<Result<String, String>>,
    stderr_tail: Arc<Mutex<VecDeque<u8>>>,
    next_id: u64,
    cached_tools: Vec<Value>,
}

impl Drop for ProxyClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl ProxyClient {
    fn spawn(bin: &Path) -> Result<Self, ProxyError> {
        let mut cmd = Command::new(bin);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn().map_err(|e| {
            let msg = format!("failed to spawn {}: {e}", bin.display());
            tracing::warn!(bin = %bin.display(), error = %e, "undocy-review-mcp spawn failed");
            ProxyError::transport(msg)
        })?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| ProxyError::transport("undocy-review-mcp stdin unavailable"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProxyError::transport("undocy-review-mcp stdout unavailable"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ProxyError::transport("undocy-review-mcp stderr unavailable"))?;

        let stderr_tail: Arc<Mutex<VecDeque<u8>>> =
            Arc::new(Mutex::new(VecDeque::with_capacity(MAX_STDERR_TAIL_BYTES)));
        let stderr_sink = Arc::clone(&stderr_tail);
        // Drain child stderr continuously into a bounded ring buffer so Windows pipes never fill.
        thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut buf = [0u8; 2048];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let mut guard = match stderr_sink.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                for &b in &buf[..n] {
                    if guard.len() >= MAX_STDERR_TAIL_BYTES {
                        guard.pop_front();
                    }
                    guard.push_back(b);
                }
            }
        });

        let (tx, rx) = mpsc::sync_channel::<Result<String, String>>(128);
        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.send(Err(
                            "undocy-review-mcp closed stdout unexpectedly".to_owned()
                        ));
                        break;
                    }
                    Ok(_) => {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() && tx.send(Ok(trimmed.to_owned())).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(format!("review proxy read failed: {err}")));
                        break;
                    }
                }
            }
        });

        let mut client = Self {
            child,
            stdin: Some(stdin),
            stdout_rx: rx,
            stderr_tail,
            next_id: 1,
            cached_tools: Vec::new(),
        };

        // Handshake with child MCP server under a bounded deadline.
        let _init = client.request(
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "undocy-mcp-gateway", "version": env!("CARGO_PKG_VERSION") },
            }),
            INIT_TIMEOUT,
        )?;
        client.notify("notifications/initialized", json!({}))?;
        let list_res = client.request("tools/list", json!({}), INIT_TIMEOUT)?;
        if let Some(arr) = list_res.get("tools").and_then(Value::as_array) {
            client.cached_tools = arr.clone();
        }
        Ok(client)
    }

    fn is_alive(&mut self) -> bool {
        self.stdin.is_some() && matches!(self.child.try_wait(), Ok(None))
    }

    fn read_stderr_tail(&self) -> String {
        let guard = match self.stderr_tail.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let bytes: Vec<u8> = guard.iter().copied().collect();
        let raw = String::from_utf8_lossy(&bytes);
        crate::mcp_app::sanitize_stderr_tail(&raw)
    }

    fn with_stderr_context(&self, msg: String) -> String {
        let tail = self.read_stderr_tail();
        if tail.is_empty() {
            msg
        } else {
            format!("{msg} (stderr: {tail})")
        }
    }

    fn notify(&mut self, method: &str, params: Value) -> Result<(), ProxyError> {
        let frame = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let line =
            serde_json::to_string(&frame).map_err(|e| ProxyError::transport(e.to_string()))?;
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(ProxyError::transport("review proxy stdin closed"));
        };
        stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush())
            .map_err(|e| {
                let msg = self.with_stderr_context(format!("review proxy notify failed: {e}"));
                self.shutdown();
                ProxyError::transport(msg)
            })
    }

    fn request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ProxyError> {
        let req_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let frame = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });
        let line =
            serde_json::to_string(&frame).map_err(|e| ProxyError::transport(e.to_string()))?;
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(ProxyError::transport("review proxy stdin closed"));
        };
        if let Err(e) = stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush())
        {
            let msg = self.with_stderr_context(format!("review proxy write failed: {e}"));
            self.shutdown();
            return Err(ProxyError::transport(msg));
        }

        let deadline = Instant::now() + timeout;
        for _ in 0..64 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let msg = self.with_stderr_context(format!(
                    "undocy-review-mcp request '{method}' timed out after {}s",
                    timeout.as_secs()
                ));
                self.shutdown();
                return Err(ProxyError::transport(msg));
            }
            let received = match self.stdout_rx.recv_timeout(remaining) {
                Ok(Ok(line)) => line,
                Ok(Err(err)) => {
                    let msg = self.with_stderr_context(err);
                    self.shutdown();
                    return Err(ProxyError::transport(msg));
                }
                Err(RecvTimeoutError::Timeout) => {
                    let msg = self.with_stderr_context(format!(
                        "undocy-review-mcp request '{method}' timed out after {}s",
                        timeout.as_secs()
                    ));
                    self.shutdown();
                    return Err(ProxyError::transport(msg));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let msg = self.with_stderr_context(
                        "undocy-review-mcp stdout channel disconnected".to_owned(),
                    );
                    self.shutdown();
                    return Err(ProxyError::transport(msg));
                }
            };
            let parsed: Value = serde_json::from_str(&received).map_err(|e| {
                let msg = self.with_stderr_context(format!("review proxy invalid JSON: {e}"));
                self.shutdown();
                ProxyError::transport(msg)
            })?;
            if parsed.get("id").and_then(Value::as_u64) != Some(req_id) {
                // Skip interleaved notifications from child server.
                continue;
            }
            if let Some(err) = parsed.get("error") {
                let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32000);
                let msg = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("review proxy error");
                let final_msg = if code == -32000 {
                    self.with_stderr_context(msg.to_owned())
                } else {
                    msg.to_owned()
                };
                return Err(ProxyError {
                    code,
                    message: final_msg,
                });
            }
            return Ok(parsed.get("result").cloned().unwrap_or_else(|| json!({})));
        }
        let msg = self
            .with_stderr_context("review proxy did not receive matching response id".to_owned());
        self.shutdown();
        Err(ProxyError::transport(msg))
    }

    fn shutdown(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

static PROXY_STATE: LazyLock<Mutex<Option<ProxyClient>>> = LazyLock::new(|| Mutex::new(None));

fn resolve_review_mcp_bin() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var(REVIEW_MCP_BIN_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let bin_name = if cfg!(windows) {
        "undocy-review-mcp.exe"
    } else {
        "undocy-review-mcp"
    };
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Some(sibling);
        }
        if let Some(root) = dir.parent().and_then(Path::parent) {
            for profile in ["release", "debug"] {
                let candidate = root
                    .join("undocy-review")
                    .join("target")
                    .join(profile)
                    .join(bin_name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn ensure_client(slot: &mut Option<ProxyClient>) -> Result<&mut ProxyClient, ProxyError> {
    let alive = slot.as_mut().is_some_and(ProxyClient::is_alive);
    if !alive {
        if let Some(mut old) = slot.take() {
            old.shutdown();
        }
        let bin = resolve_review_mcp_bin().ok_or_else(|| {
            let msg = format!(
                "undocy-review-mcp binary not found; build undocy-review or set {REVIEW_MCP_BIN_ENV}"
            );
            tracing::warn!(%msg);
            ProxyError::transport(msg)
        })?;
        *slot = Some(ProxyClient::spawn(&bin)?);
    }
    slot.as_mut()
        .ok_or_else(|| ProxyError::transport("review proxy unavailable"))
}

/// Return all `ur_*` tool schemas discovered from `undocy-review-mcp` (empty Vec if absent).
#[must_use]
pub fn list_review_tools() -> Vec<Value> {
    let mut guard = match PROXY_STATE.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    match ensure_client(&mut guard) {
        Ok(client) => client.cached_tools.clone(),
        Err(err) => {
            tracing::warn!(error = %err, "undocy-review-mcp proxy unavailable during tools/list");
            Vec::new()
        }
    }
}

/// Forward a `ur_*` `tools/call` request verbatim to `undocy-review-mcp`.
///
/// # Errors
/// Returns [`ProxyError`] preserving JSON-RPC error codes when the child rejects parameters
/// or fails to respond within timeout.
pub fn call_review_tool(name: &str, arguments: &Value) -> Result<Value, ProxyError> {
    let mut guard = match PROXY_STATE.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let client = ensure_client(&mut guard)?;
    client.request(
        "tools/call",
        json!({
            "name": name,
            "arguments": arguments,
        }),
        CALL_TIMEOUT,
    )
}

/// Terminate the persistent `undocy-review-mcp` child process cleanly on server exit.
pub fn shutdown() {
    let mut guard = match PROXY_STATE.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(mut client) = guard.take() {
        client.shutdown();
    }
}
