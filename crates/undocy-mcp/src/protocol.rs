//! Strict JSON-RPC 2.0 stdio transport implementing MCP Spec `2025-03-26+`.
//!
//! Enforces:
//! - Zero non-JSON bytes on stdout (Trap #1)
//! - Exact distinction between absent `id` (notification) and `"id": null` (`BUG-PY-047`)
//! - Turn-0 `initialize.instructions` + automatic `roots/list` workspace binding (`cwd_fallback`)
//! - Centralized `WorkspaceHub` storage (zero `.undocy/` clutter inside scanned repos)
//! - Live `WorkspaceWatcher` incremental re-scans + `notifications/resources/updated`
//! - `prompts/list`, `prompts/get`, `logging/setLevel`, `notifications/progress`
//! - `notifications/cancelled` primary + `$/cancelRequest` legacy alias (Q5 / Suite 15)

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use undocy_discover::{RootSource, WorkspaceHub, WorkspaceScanner, WorkspaceWatcher};

use crate::prompts::{get_prompt, list_prompts};
use crate::resources::{
    SubscriptionManager, list_resource_templates, list_resources, read_resource,
};
use crate::roots::{
    AutoRootDecision, WorkspaceBinding, classify_auto_root, cwd_fallback_binding,
    parse_roots_list_result,
};
use crate::schemas::{mcp_app_tool_catalog_json, tool_catalog_json};
use crate::session_store::SessionStore;
use crate::tools::EngineContext;

/// MCP protocol version advertised by Undocy.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Supported MCP protocol versions for `initialize` negotiation.
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[MCP_PROTOCOL_VERSION];

/// Maximum JSON-RPC request frame size (16 MiB guard against OOM).
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Allowed RFC 5424 / MCP log levels for `logging/setLevel`.
const VALID_LOG_LEVELS: &[&str] = &[
    "debug",
    "info",
    "notice",
    "warning",
    "error",
    "critical",
    "alert",
    "emergency",
];

/// Concise Turn-0 instructions returned in `initialize.instructions`.
pub const TURN0_INSTRUCTIONS: &str = "Undocy is a Pure MCP-Only full-project analyzer, wiring mapper, quality/drift/secret auditor, and behavioral verifier bound automatically to this workspace via roots/list. All caches and exported reports live inside the centralized WorkspaceHub (resolved via UNDOCY_WORKSPACE_HOME, then <install_root>/workspaces, falling back to ~/Undocy-Workspaces or temp dir) — zero files are written inside target repos. Resources `undocy://workspace/manifest`, `undocy://workspace/wiring`, `undocy://workspace/contracts`, and `undocy://workspace/health` are ready immediately. Follow: `undocy_workspace_manifest` -> `undocy_analyze_wiring` -> `undocy_impact_analysis` / `undocy_propose_alphabet` -> `undocy_learn_automaton` -> `undocy_export_report`.";

/// Stateful Pure MCP server bound to one stdio connection.
pub struct McpServer {
    ctx: EngineContext,
    client_supports_roots: bool,
    pending_roots_request_id: Option<String>,
    active_cancellations: BTreeMap<String, Arc<AtomicBool>>,
    next_server_req_id: u64,
    log_level: String,
}

impl McpServer {
    /// Initialize server using initial `cwd_fallback` binding until `roots/list` resolves.
    ///
    /// # Errors
    /// Returns an error string if the centralized hub or directory scanner cannot initialize.
    pub fn new(initial_binding: WorkspaceBinding) -> Result<Self, String> {
        let hub = WorkspaceHub::open_default().map_err(|e| e.to_string())?;
        let registry = hub.load_registry();
        let (effective_root, auto_root_skip_reason) =
            match classify_auto_root(&initial_binding.root, &registry, hub.root()) {
                AutoRootDecision::Allow(norm_root) => (norm_root, None),
                AutoRootDecision::Skip(reason) => {
                    tracing::info!(
                        root = %initial_binding.root.display(),
                        reason = reason,
                        "skipping Turn-0 auto-scan/register for non-project directory"
                    );
                    (initial_binding.root.clone(), Some(reason))
                }
            };
        let project_ws = hub
            .resolve_project_lazy(&effective_root)
            .map_err(|e| e.to_string())?;
        let mut scanner = WorkspaceScanner::new(effective_root.clone(), initial_binding.source)
            .map_err(|e| e.to_string())?;
        scanner.set_hub_identity(
            project_ws.slug.clone(),
            project_ws.project_dir.to_string_lossy().replace('\\', "/"),
            hub.is_fallback(),
        );
        let sessions = SessionStore::new_in_dir(project_ws.cache_dir.clone());
        let last_ir = sessions.load_last_ir();
        let watcher = if auto_root_skip_reason.is_some() {
            None
        } else {
            match WorkspaceWatcher::start(&effective_root) {
                Ok(w) => {
                    if !w.is_active() {
                        tracing::warn!(
                            root = %effective_root.display(),
                            "workspace watcher inactive on this filesystem; falling back to on-demand scans"
                        );
                    }
                    Some(w)
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to start workspace watcher; falling back to on-demand scans");
                    None
                }
            }
        };

        Ok(Self {
            ctx: EngineContext {
                workspace_root: effective_root,
                hub,
                project_ws,
                scanner,
                watcher,
                manifest: None,
                last_ir,
                sessions,
                subscriptions: SubscriptionManager::default(),
                auto_root_skip_reason,
            },
            client_supports_roots: false,
            pending_roots_request_id: None,
            active_cancellations: BTreeMap::new(),
            next_server_req_id: 1,
            log_level: "warning".to_owned(),
        })
    }

    /// Run the JSON-RPC 2.0 loop over stdin/stdout until EOF.
    ///
    /// # Errors
    /// Returns [`std::io::Error`] on fatal stdout write failure.
    pub fn run_stdio(&mut self) -> std::io::Result<()> {
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let mut reader = std::io::BufReader::new(stdin.lock());
        let mut writer = std::io::BufWriter::new(stdout.lock());
        let mut buf = Vec::with_capacity(4096);

        loop {
            buf.clear();
            let bytes = reader.read_until(b'\n', &mut buf)?;
            if bytes == 0 {
                break;
            }
            if buf.len() > MAX_FRAME_BYTES {
                Self::write_frame(
                    &mut writer,
                    &json_rpc_error(Value::Null, -32600, "request frame exceeds 16 MiB limit"),
                )?;
                continue;
            }
            let line = String::from_utf8_lossy(&buf);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let outbound = self.handle_raw_line(trimmed);
            for frame in outbound {
                Self::write_frame(&mut writer, &frame)?;
            }
        }
        Ok(())
    }

    /// Process one raw JSON-RPC 2.0 line and return all outbound frames (responses + notifications).
    #[must_use]
    pub fn handle_raw_line(&mut self, line: &str) -> Vec<Value> {
        let parsed: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return vec![json_rpc_error(
                    Value::Null,
                    -32700,
                    &format!("parse error: {e}"),
                )];
            }
        };
        let Some(obj) = parsed.as_object() else {
            return vec![json_rpc_error(
                Value::Null,
                -32600,
                "invalid request: expected JSON object",
            )];
        };

        // Check if this is a JSON-RPC response (`result` or `error` present, no `method`).
        // Objects with `id` and missing `method`/`result`/`error` fall through to `-32600`.
        if !obj.contains_key("method")
            && obj.contains_key("id")
            && (obj.contains_key("result") || obj.contains_key("error"))
        {
            let id_key = id_to_key(&obj["id"]);
            if self.pending_roots_request_id.as_deref() == Some(id_key.as_str()) {
                self.pending_roots_request_id = None;
                if let Some(result) = obj.get("result")
                    && let Some(binding) = parse_roots_list_result(result)
                {
                    return self.rebind_and_scan(binding);
                }
                return self.scan_current_workspace();
            }
            return Vec::new();
        }

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            let id = obj.get("id").cloned().unwrap_or(Value::Null);
            return vec![json_rpc_error(id, -32600, "invalid jsonrpc version")];
        }

        // Distinguish absent `id` (notification) vs explicit `"id": null` (`BUG-PY-047`).
        let has_id = obj.contains_key("id");
        let id_val = obj.get("id").cloned();
        if has_id && id_val == Some(Value::Null) {
            return vec![json_rpc_error(
                Value::Null,
                -32600,
                "invalid request: id cannot be null",
            )];
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            let id = id_val.unwrap_or(Value::Null);
            return vec![json_rpc_error(
                id,
                -32600,
                "invalid request: missing method",
            )];
        };
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

        // Handle cancellation notifications (MCP `notifications/cancelled` + `$/cancelRequest` alias).
        if method == "notifications/cancelled" || method == "$/cancelRequest" {
            if let Some(req_id) = params.get("requestId").or_else(|| params.get("id")) {
                let key = id_to_key(req_id);
                if let Some(flag) = self.active_cancellations.get(&key) {
                    flag.store(true, Ordering::Relaxed);
                }
            }
            return Vec::new();
        }

        if method == "notifications/initialized" {
            if self.client_supports_roots {
                let req_id = format!("undocy-roots-{}", self.next_server_req_id);
                self.next_server_req_id += 1;
                self.pending_roots_request_id = Some(id_to_key(&Value::String(req_id.clone())));
                return vec![json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "roots/list",
                    "params": {},
                })];
            }
            if self.ctx.manifest.is_some() {
                return Vec::new();
            }
            return self.scan_current_workspace();
        }

        // Other notifications without `id` return zero response frames.
        if !has_id {
            return Vec::new();
        }
        let id = id_val.unwrap_or(Value::Null);

        match method {
            "initialize" => {
                self.client_supports_roots = params.pointer("/capabilities/roots").is_some();
                let requested_version = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(MCP_PROTOCOL_VERSION);
                let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested_version) {
                    requested_version
                } else {
                    MCP_PROTOCOL_VERSION
                };
                if !self.client_supports_roots {
                    let _ = self.scan_current_workspace();
                }
                vec![json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": { "listChanged": false },
                            "resources": { "subscribe": true, "listChanged": true },
                            "prompts": { "listChanged": false },
                            "logging": {},
                        },
                        "serverInfo": {
                            "name": "undocy",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "instructions": TURN0_INSTRUCTIONS,
                    }
                })]
            }
            "ping" => vec![json_rpc_ok(id, json!({}))],
            "logging/setLevel" => {
                let Some(level) = params.get("level").and_then(Value::as_str) else {
                    return vec![json_rpc_error(id, -32602, "missing 'level' parameter")];
                };
                if !VALID_LOG_LEVELS.contains(&level) {
                    return vec![json_rpc_error(
                        id,
                        -32602,
                        &format!("invalid log level: '{level}'"),
                    )];
                }
                self.log_level = level.to_owned();
                tracing::debug!(level = %self.log_level, "updated MCP log level");
                vec![json_rpc_ok(id, json!({}))]
            }
            "prompts/list" => vec![json_rpc_ok(id, list_prompts())],
            "prompts/get" => {
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return vec![json_rpc_error(id, -32602, "missing prompt 'name'")];
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match get_prompt(name, &args) {
                    Ok(res) => vec![json_rpc_ok(id, res)],
                    Err((code, msg)) => vec![json_rpc_error(id, code, &msg)],
                }
            }
            "tools/list" => {
                let mut tools = tool_catalog_json();
                tools.extend(mcp_app_tool_catalog_json());
                tools.extend(crate::review_proxy::list_review_tools());
                vec![json_rpc_ok(id, json!({ "tools": tools }))]
            }
            "tools/call" => self.handle_tools_call(id, &params),
            "resources/list" => {
                let mut notes = self.ctx.sync_watcher();
                notes.push(json_rpc_ok(id, list_resources(&self.ctx.sessions)));
                notes
            }
            "resources/templates/list" => vec![json_rpc_ok(id, list_resource_templates())],
            "resources/read" => {
                let mut notes = self.ctx.sync_watcher();
                let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                    notes.push(json_rpc_error(id, -32602, "missing 'uri' parameter"));
                    return notes;
                };
                match read_resource(
                    uri,
                    self.ctx.manifest.as_ref(),
                    self.ctx.last_ir.as_ref(),
                    &self.ctx.sessions,
                ) {
                    Ok(res) => {
                        notes.push(json_rpc_ok(id, res));
                        notes
                    }
                    Err((code, msg)) => {
                        notes.push(json_rpc_error(id, code, &msg));
                        notes
                    }
                }
            }
            "resources/subscribe" => {
                let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                    return vec![json_rpc_error(id, -32602, "missing 'uri' parameter")];
                };
                self.ctx.subscriptions.subscribe(uri);
                vec![json_rpc_ok(id, json!({}))]
            }
            "resources/unsubscribe" => {
                let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                    return vec![json_rpc_error(id, -32602, "missing 'uri' parameter")];
                };
                self.ctx.subscriptions.unsubscribe(uri);
                vec![json_rpc_ok(id, json!({}))]
            }
            other => vec![json_rpc_error(
                id,
                -32601,
                &format!("method not found: '{other}'"),
            )],
        }
    }

    fn handle_tools_call(&mut self, id: Value, params: &Value) -> Vec<Value> {
        let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
            return vec![json_rpc_error(id, -32602, "missing tool 'name'")];
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let progress_token = params.pointer("/_meta/progressToken").cloned();

        let mut pre_notes = self.ctx.sync_watcher();
        if let Some(tok) = &progress_token
            && matches!(
                tool_name,
                "undocy_workspace_manifest" | "undocy_analyze_wiring" | "undocy_export_report"
            )
        {
            pre_notes.push(progress_notification(tok, 0, 100, "starting"));
        }

        let id_key = id_to_key(&id);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        self.active_cancellations
            .insert(id_key.clone(), Arc::clone(&cancel_flag));

        if tool_name.starts_with("ur_") {
            let proxy_res = crate::review_proxy::call_review_tool(tool_name, &args);
            self.active_cancellations.remove(&id_key);
            match proxy_res {
                Ok(result) => pre_notes.push(json_rpc_ok(id, result)),
                Err(err) if matches!(err.code, -32601 | -32602) => {
                    pre_notes.push(json_rpc_error(id, err.code, &err.message));
                }
                Err(err) => pre_notes.push(json_rpc_ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": err.message }],
                        "isError": true,
                    }),
                )),
            }
            return pre_notes;
        }

        let dispatch_res = self.ctx.dispatch_tool(tool_name, args, &cancel_flag);
        self.active_cancellations.remove(&id_key);

        match dispatch_res {
            Ok((structured, mut notes)) => {
                pre_notes.append(&mut notes);
                if let Some(tok) = &progress_token
                    && matches!(
                        tool_name,
                        "undocy_workspace_manifest"
                            | "undocy_analyze_wiring"
                            | "undocy_export_report"
                    )
                {
                    pre_notes.push(progress_notification(tok, 100, 100, "completed"));
                }
                let compact_text =
                    serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_owned());
                let resp = json_rpc_ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": compact_text }],
                        "structuredContent": structured,
                        "isError": false,
                    }),
                );
                pre_notes.push(resp);
                pre_notes
            }
            Err((-32601, msg)) => {
                pre_notes.push(json_rpc_error(id, -32601, &msg));
                pre_notes
            }
            Err((-32602, msg)) => {
                pre_notes.push(json_rpc_error(id, -32602, &msg));
                pre_notes
            }
            Err((_code, msg)) => {
                pre_notes.push(json_rpc_ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true,
                    }),
                ));
                pre_notes
            }
        }
    }

    fn rebind_and_scan(&mut self, binding: WorkspaceBinding) -> Vec<Value> {
        let (raw_root, root_source) =
            if WorkspaceScanner::new(binding.root.clone(), RootSource::RootsList).is_ok() {
                (binding.root, RootSource::RootsList)
            } else {
                let fb = cwd_fallback_binding();
                (fb.root, fb.source)
            };
        let registry = self.ctx.hub.load_registry();
        let target_root = match classify_auto_root(&raw_root, &registry, self.ctx.hub.root()) {
            AutoRootDecision::Allow(norm_root) => {
                self.ctx.auto_root_skip_reason = None;
                norm_root
            }
            AutoRootDecision::Skip(reason) => {
                tracing::info!(
                    root = %raw_root.display(),
                    reason = reason,
                    "skipping roots/list auto-scan/register for non-project directory"
                );
                self.ctx.workspace_root = raw_root;
                self.ctx.watcher = None;
                self.ctx.manifest = None;
                self.ctx.last_ir = None;
                self.ctx.auto_root_skip_reason = Some(reason);
                return Vec::new();
            }
        };
        if let Ok(project_ws) = self.ctx.hub.resolve_project_lazy(&target_root)
            && let Ok(mut scanner) = WorkspaceScanner::new(target_root.clone(), root_source)
        {
            scanner.set_hub_identity(
                project_ws.slug.clone(),
                project_ws.project_dir.to_string_lossy().replace('\\', "/"),
                self.ctx.hub.is_fallback(),
            );
            let sessions = SessionStore::new_in_dir(project_ws.cache_dir.clone());
            self.ctx.last_ir = sessions.load_last_ir();
            self.ctx.workspace_root = target_root.clone();
            self.ctx.project_ws = project_ws;
            self.ctx.scanner = scanner;
            self.ctx.watcher = match WorkspaceWatcher::start(&target_root) {
                Ok(w) => {
                    if !w.is_active() {
                        tracing::warn!(root = %target_root.display(), "workspace watcher inactive");
                    }
                    Some(w)
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to start workspace watcher on rebind");
                    None
                }
            };
            self.ctx.sessions = sessions;
            self.ctx.manifest = None;
        }
        self.scan_current_workspace()
    }

    fn scan_current_workspace(&mut self) -> Vec<Value> {
        if let Some(reason) = self.ctx.auto_root_skip_reason {
            tracing::debug!(
                root = %self.ctx.workspace_root.display(),
                reason = reason,
                "Turn-0 auto-scan suppressed"
            );
            return Vec::new();
        }
        match self.ctx.scanner.scan_full() {
            Ok(manifest) => self.ctx.record_turn0_scan_outputs(manifest),
            Err(err) => {
                tracing::warn!(error = %err, "Turn-0 workspace scan failed");
                Vec::new()
            }
        }
    }

    fn write_frame<W: Write>(writer: &mut W, frame: &Value) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(frame)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        writer.write_all(&bytes)?;
        writer.write_all(b"\n")?;
        writer.flush()
    }
}

fn progress_notification(token: &Value, progress: u64, total: u64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {
            "progressToken": token,
            "progress": progress,
            "total": total,
            "message": message,
        }
    })
}

fn json_rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn json_rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn id_to_key(id: &Value) -> String {
    match id {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        other => other.to_string(),
    }
}
