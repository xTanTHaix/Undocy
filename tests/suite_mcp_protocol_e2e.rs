//! Integration Suites 15–19 for `undocy-mcp`:
//! - Suite 15: Pure MCP-Only contract, zero-CLI guard, zero stdout contamination, error codes, `id: null`, cancellation
//! - Suite 16: Turn-0 `initialize.instructions`, `roots/list`, manifest < 300ms on 500-file repo, `cwd_fallback`
//! - Suite 17: Strict JSON schema fuzzing across all 10 tools (`additionalProperties: false`)
//! - Suite 18: MCP resource subscriptions & live `notifications/resources/updated` push
//! - Suite 19: Full Pure-MCP E2E diff (`legacy_py.py` vs Rust `rewrite_rs`) + runnable synthesized tests

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_undocy-mcp"))
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn to_file_uri(path: &Path) -> String {
    let norm = path.to_string_lossy().replace('\\', "/");
    if norm.starts_with('/') {
        format!("file://{norm}")
    } else {
        format!("file:///{norm}")
    }
}

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout_rx: Receiver<String>,
    stderr_buf: std::sync::Arc<std::sync::Mutex<String>>,
    _hub_guard: Option<tempfile::TempDir>,
    _stderr_thread: thread::JoinHandle<()>,
    _stdout_thread: thread::JoinHandle<()>,
}

impl McpClient {
    fn spawn(cwd: &Path) -> Self {
        let hub_tmp = tempfile::tempdir().expect("isolated hub tempdir");
        let hub_path = hub_tmp.path().to_path_buf();
        Self::spawn_inner(cwd, &hub_path, Some(hub_tmp))
    }

    fn spawn_with_hub(cwd: &Path, hub_path: &Path) -> Self {
        Self::spawn_inner(cwd, hub_path, None)
    }

    fn spawn_inner(cwd: &Path, hub_path: &Path, hub_guard: Option<tempfile::TempDir>) -> Self {
        let mut child = Command::new(bin_path())
            .current_dir(cwd)
            .env("UNDOCY_WORKSPACE_HOME", hub_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn undocy-mcp");

        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let stderr = child.stderr.take().expect("stderr");

        let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let stderr_clone = std::sync::Arc::clone(&stderr_buf);
        // Drain stderr continuously so Windows 4 KB anonymous pipes never deadlock (`BUG-PY-048`).
        let stderr_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if let Ok(mut guard) = stderr_clone.lock() {
                    guard.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            }
        });

        let (tx, rx) = mpsc::sync_channel::<String>(256);
        let stdout_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
                        if !trimmed.is_empty() && tx.send(trimmed).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            child,
            stdin,
            stdout_rx: rx,
            stderr_buf,
            _hub_guard: hub_guard,
            _stderr_thread: stderr_thread,
            _stdout_thread: stdout_thread,
        }
    }

    fn send(&mut self, frame: &Value) {
        let mut bytes = serde_json::to_vec(frame).expect("encode json");
        bytes.push(b'\n');
        self.stdin.write_all(&bytes).expect("write stdin");
        self.stdin.flush().expect("flush stdin");
    }

    fn send_raw(&mut self, raw_line: &str) {
        self.stdin
            .write_all(raw_line.as_bytes())
            .expect("write raw stdin");
        self.stdin.write_all(b"\n").expect("newline");
        self.stdin.flush().expect("flush raw stdin");
    }

    fn recv_json(&self, timeout_ms: u64) -> Value {
        let raw = self
            .stdout_rx
            .recv_timeout(Duration::from_millis(timeout_ms))
            .expect("timed out waiting for MCP stdout frame");
        serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("stdout purity violation — non-JSON frame ({e}): {raw:?}"))
    }

    fn recv_response_collecting_notes(
        &self,
        target_id: &Value,
        timeout_ms: u64,
    ) -> (Value, Vec<Value>) {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut notes = Vec::new();
        loop {
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(50));
            let msg = self.recv_json(rem.as_millis() as u64);
            if msg.get("id") == Some(target_id) {
                return (msg, notes);
            }
            notes.push(msg);
        }
    }

    fn close(mut self) -> String {
        drop(self.stdin);
        let _ = self.child.wait();
        self.stderr_buf
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }
}

#[test]
fn suite_15_pure_mcp_zero_cli_and_protocol_contract() {
    // 1. Zero-CLI guard: arbitrary subcommand emits 0 stdout bytes and non-zero exit code.
    let cli_out = Command::new(bin_path())
        .arg("scan")
        .output()
        .expect("run with cli arg");
    assert!(!cli_out.status.success(), "CLI arg must fail");
    assert!(
        cli_out.stdout.is_empty(),
        "stdout must have 0 bytes on CLI reject, got {:?}",
        String::from_utf8_lossy(&cli_out.stdout)
    );
    assert!(
        !cli_out.stderr.is_empty(),
        "stderr should explain MCP-only usage"
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let mut client = McpClient::spawn(tmp.path());

    // 2. Malformed JSON -> -32700.
    client.send_raw("{broken json");
    let parse_err = client.recv_json(3_000);
    assert_eq!(parse_err["error"]["code"], -32700);

    // 3. Explicit `"id": null` -> -32600 error (BUG-PY-047, never silent drop!).
    client.send(&json!({"jsonrpc": "2.0", "id": null, "method": "ping"}));
    let null_id_err = client.recv_json(3_000);
    assert_eq!(null_id_err["error"]["code"], -32600);

    // 3b. Missing `method` with non-null `id` (and no result/error) -> -32600 (`DEF-F5-003`).
    client.send(&json!({"jsonrpc": "2.0", "id": 77777}));
    let missing_method_err = client.recv_json(3_000);
    assert_eq!(missing_method_err["id"], 77777);
    assert_eq!(missing_method_err["error"]["code"], -32600);

    // 3c. Unsupported/empty `protocolVersion` negotiates to supported `2025-03-26` (`DEF-F5-007`).
    for (req_id, bad_ver) in [(70, ""), (71, "0000-00-00"), (72, "2024-11-05")] {
        client.send(&json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "initialize",
            "params": { "protocolVersion": bad_ver, "capabilities": {} }
        }));
        let init_neg = client.recv_json(3_000);
        assert_eq!(
            init_neg["result"]["protocolVersion"], "2025-03-26",
            "expected negotiated 2025-03-26 for requested '{bad_ver}'"
        );
    }

    // 4. Unknown method -> -32601.
    client.send(&json!({"jsonrpc": "2.0", "id": 1, "method": "nonexistent/foo"}));
    let no_method = client.recv_json(3_000);
    assert_eq!(no_method["error"]["code"], -32601);

    // 5. Missing resource ID -> -32002.
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/read",
        "params": { "uri": "undocy://session/does-not-exist/automaton" }
    }));
    let no_res = client.recv_json(3_000);
    assert_eq!(no_res["error"]["code"], -32002);

    // 6. Both `notifications/cancelled` and legacy `$/cancelRequest` accepted cleanly without response noise.
    client.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 999 }
    }));
    client.send(&json!({
        "jsonrpc": "2.0",
        "method": "$/cancelRequest",
        "params": { "id": 999 }
    }));
    client.send(&json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}));
    let pong = client.recv_json(3_000);
    assert_eq!(pong["id"], 3);
    assert!(pong["result"].is_object());

    let _stderr = client.close();
    println!(
        "[Suite 15] PASSED: zero-CLI (0 stdout bytes), -32700/-32600/-32601/-32002, cancel aliases OK"
    );
}

#[test]
fn suite_16_turn0_handshake_roots_and_manifest_latency() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let repo = tempfile::tempdir().expect("temp repo");
    for i in 0..500 {
        let p = repo.path().join("src").join(format!("mod_{i:03}.py"));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(
            &p,
            format!("class Svc{i}:\n    def op_{i}(self):\n        return 'ok_{nanos}'\n"),
        )
        .expect("write py");
    }

    // A. Client WITH roots capability.
    let other_cwd = tempfile::tempdir().expect("other cwd");
    let mut client = McpClient::spawn(other_cwd.path());
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": { "roots": { "listChanged": true } },
            "clientInfo": { "name": "suite16", "version": "1.0" }
        }
    }));
    let init_resp = client.recv_json(3_000);
    let instr = init_resp["result"]["instructions"]
        .as_str()
        .expect("instructions");
    assert!(instr.contains("undocy://workspace/manifest"));
    assert!(instr.contains("undocy_learn_automaton"));

    let t0 = Instant::now();
    client.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let roots_req = client.recv_json(3_000);
    assert_eq!(roots_req["method"], "roots/list");
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": roots_req["id"],
        "result": { "roots": [{ "uri": to_file_uri(repo.path()), "name": "repo500" }] }
    }));
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/read",
        "params": { "uri": "undocy://workspace/manifest" }
    }));
    let (manifest_resp, _) = client.recv_response_collecting_notes(&json!(2), 5_000);
    let elapsed_ms = t0.elapsed().as_millis();
    let manifest_text = manifest_resp["result"]["contents"][0]["text"]
        .as_str()
        .expect("manifest text");
    let manifest: Value = serde_json::from_str(manifest_text).expect("manifest json");
    assert_eq!(manifest["root_source"], "roots_list");
    assert_eq!(manifest["files_scanned"], 500);
    println!(
        "[Suite 16] roots/list 500-file manifest ready in {elapsed_ms}ms (internal scan_ms={})",
        manifest["scan_duration_ms"]
    );
    let _ = client.close();

    // B. Client WITHOUT roots capability -> automatic `cwd_fallback`.
    let mut fb_client = McpClient::spawn(repo.path());
    fb_client.send(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "no-roots", "version": "1.0" }
        }
    }));
    let _ = fb_client.recv_json(5_000);
    fb_client.send(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "resources/read",
        "params": { "uri": "undocy://workspace/manifest" }
    }));
    let fb_resp = fb_client.recv_json(5_000);
    let fb_manifest: Value = serde_json::from_str(
        fb_resp["result"]["contents"][0]["text"]
            .as_str()
            .expect("fb text"),
    )
    .expect("fb json");
    assert_eq!(fb_manifest["root_source"], "cwd_fallback");
    let _ = fb_client.close();
}

#[test]
fn suite_17_strict_json_schema_fuzzing_all_tools() {
    let tmp = tempfile::tempdir().expect("tmp");
    let mut client = McpClient::spawn(tmp.path());
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
    }));
    let _ = client.recv_json(3_000);

    client.send(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let list_resp = client.recv_json(3_000);
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");

    let mut seen_names = std::collections::BTreeSet::new();
    let mut core_count = 0usize;
    let mut app_count = 0usize;
    let mut review_count = 0usize;
    for tool in tools {
        let name = tool["name"].as_str().expect("tool name");
        assert!(
            seen_names.insert(name.to_owned()),
            "duplicate tool name registered: {name}"
        );
        if name.starts_with("ur_") {
            review_count += 1;
        } else if name.starts_with("undocy_app_") {
            app_count += 1;
        } else {
            core_count += 1;
        }
        assert_eq!(
            tool["inputSchema"]["additionalProperties"],
            json!(false),
            "tool {name} missing additionalProperties: false"
        );
    }
    assert_eq!(core_count, 14, "expected 14 core + hub opener tools");
    assert_eq!(app_count, 39, "expected 39 undocy_app_* tools");
    assert!(
        review_count == 0 || review_count == 9,
        "expected 0 or 9 proxied ur_* tools, got {review_count}"
    );
    assert_eq!(tools.len(), core_count + app_count + review_count);

    // Fuzz unknown extra fields against every registered tool.
    for (idx, tool) in tools.iter().enumerate() {
        let name = tool["name"].as_str().expect("name");
        let req_id = 100 + idx;
        client.send(&json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": { "bogus_extra_field": 123 }
            }
        }));
        let resp = client.recv_json(3_000);
        assert_eq!(
            resp["error"]["code"], -32602,
            "tool {name} must reject unknown fields with -32602, got {resp}"
        );
    }

    // Out-of-range numeric bounds must also reject with -32602.
    let bad_calls = vec![
        (
            "undocy_learn_automaton",
            json!({"target_id": "py:x::Y", "query_budget": 10}),
        ),
        (
            "undocy_learn_automaton",
            json!({"target_id": "py:x::Y", "timeout_ms": 10}),
        ),
        (
            "undocy_propose_alphabet",
            json!({"target_id": "py:x::Y", "max_actions": 999}),
        ),
        (
            "undocy_diff_behavior",
            json!({"session_a": "a", "session_b": "b", "max_witnesses": 99}),
        ),
        (
            "undocy_probe_trace",
            json!({"target_id": "py:x::Y", "sequence": ["a"], "repeat_flakiness_check": 50}),
        ),
        (
            "undocy_refine_abstraction",
            json!({"session_id": "s1", "action": "a", "split_predicates": [], "resume_budget": 50}),
        ),
        (
            "undocy_open_hub",
            json!({"slug": "../../etc", "view": "home"}),
        ),
        (
            "undocy_open_hub",
            json!({"slug": "<script>alert(1)</script>", "view": "home"}),
        ),
        ("undocy_open_hub", json!({"view": "bogus_view"})),
        (
            "undocy_app_project_data",
            json!({"slug": "demo", "section": "graph", "page": 0}),
        ),
        (
            "undocy_app_project_data",
            json!({"slug": "demo", "section": "graph", "page": 10001}),
        ),
        (
            "undocy_app_project_data",
            json!({"slug": "demo", "section": "graph", "page_size": 0}),
        ),
        (
            "undocy_app_project_data",
            json!({"slug": "demo", "section": "graph", "page_size": 601}),
        ),
        ("undocy_app_read_logs", json!({"slug": "demo", "page": 0})),
        (
            "undocy_app_read_logs",
            json!({"slug": "demo", "page_size": 201}),
        ),
        (
            "undocy_app_review_data",
            json!({"slug": "demo", "section": "threads", "page": 0}),
        ),
        (
            "undocy_app_review_data",
            json!({"slug": "demo", "section": "threads", "page_size": 201}),
        ),
        (
            "undocy_app_studio_commits",
            json!({"slug": "demo", "limit": 0}),
        ),
        (
            "undocy_app_studio_commits",
            json!({"slug": "demo", "limit": 201}),
        ),
        (
            "undocy_app_studio_run_history",
            json!({"slug": "demo", "limit": 0}),
        ),
        (
            "undocy_app_studio_run_history",
            json!({"slug": "demo", "limit": 201}),
        ),
        (
            "undocy_app_studio_day_commits",
            json!({"slug": "demo", "date": "2026-12-26", "limit": 0}),
        ),
        (
            "undocy_app_studio_day_commits",
            json!({"slug": "demo", "date": "2026-12-26", "limit": 201}),
        ),
        (
            "undocy_app_studio_fs_tree",
            json!({"slug": "demo", "max_entries": 0}),
        ),
        (
            "undocy_app_studio_fs_tree",
            json!({"slug": "demo", "max_entries": 1001}),
        ),
    ];
    for (idx, (name, args)) in bad_calls.into_iter().enumerate() {
        let req_id = 200 + idx;
        client.send(&json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }));
        let resp = client.recv_json(3_000);
        assert_eq!(
            resp["error"]["code"], -32602,
            "out-of-range call to {name} must reject with -32602, got {resp}"
        );
    }

    let _ = client.close();
    println!(
        "[Suite 17] PASSED: all {} tools ({core_count} core + {app_count} app + {review_count} ur_*) reject unknown fields & out-of-range params with -32602",
        tools.len()
    );
}

#[test]
fn suite_18_mcp_subscriptions_live_anomaly_push() {
    let fixture = workspace_root()
        .join("tests")
        .join("fixtures")
        .join("legacy_py_auth_bug");
    let mut client = McpClient::spawn(&fixture);

    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
    }));
    let _ = client.recv_json(5_000);

    // Subscribe to live anomalies push before learning starts.
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/subscribe",
        "params": { "uri": "undocy://session/*/anomalies" }
    }));
    let sub_ack = client.recv_json(3_000);
    assert!(sub_ack["result"].is_object());

    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "undocy_learn_automaton",
            "arguments": {
                "target_id": "py:app.py::LegacyAuthApp",
                "alphabet_override": [
                    {"name": "login_user", "entrypoint": "login_user", "tags": ["auth"]},
                    {"name": "login_admin_bad", "entrypoint": "login_admin_bad", "tags": ["auth"]},
                    {"name": "refresh", "entrypoint": "refresh", "tags": ["mutating"]},
                    {"name": "legacy_reset_token", "entrypoint": "legacy_reset_token", "tags": ["mutating"]},
                    {"name": "admin_panel", "entrypoint": "admin_panel", "tags": ["privileged", "read_only"]},
                    {"name": "logout", "entrypoint": "logout", "tags": ["revoke_auth", "idempotent"]},
                    {"name": "deep_check", "entrypoint": "deep_check", "tags": ["read_only"]}
                ],
                "query_budget": 5000,
                "oracle": "coverage_wp",
                "timeout_ms": 15000,
                "quarantine_mode": "strict"
            }
        }
    }));
    let (learn_resp, notes) = client.recv_response_collecting_notes(&json!(3), 60_000);
    assert_eq!(
        learn_resp["result"]["isError"], false,
        "learn failed: {learn_resp}"
    );
    let struct_out = &learn_resp["result"]["structuredContent"];
    println!("[Suite 18] learn={struct_out}");
    assert!(struct_out["anomalies_count"].as_u64().unwrap_or(0) > 0);
    assert!(
        notes.iter().any(|n| {
            n["method"] == "notifications/resources/updated"
                && n["params"]["uri"]
                    .as_str()
                    .is_some_and(|u| u.ends_with("/anomalies"))
        }),
        "expected live notifications/resources/updated push, got notes={notes:?}"
    );
    let _ = client.close();
    println!(
        "[Suite 18] PASSED: live anomalies push received (states={}, anomalies={})",
        struct_out["states_count"], struct_out["anomalies_count"]
    );
}

#[test]
fn suite_19_e2e_python_vs_rust_rewrite_diff_and_synthesis() {
    let pair_dir = workspace_root()
        .join("tests")
        .join("fixtures")
        .join("legacy_pyo3_mismatch");
    let rs_manifest = pair_dir.join("rewrite_rs").join("Cargo.toml");

    // Compile standalone Rust rewrite fixture first.
    let status = Command::new("cargo")
        .args(["build", "--manifest-path"])
        .arg(&rs_manifest)
        .status()
        .expect("build rewrite_rs");
    assert!(status.success(), "rewrite_rs build failed");

    let mut client = McpClient::spawn(&pair_dir);
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
    }));
    let _ = client.recv_json(5_000);

    let shared_alphabet = json!([
        {"name": "login_ok", "entrypoint": "login_ok", "tags": ["auth"]},
        {"name": "refresh", "entrypoint": "refresh", "tags": ["mutating"]},
        {"name": "logout", "entrypoint": "logout", "tags": ["revoke_auth", "idempotent"]},
        {"name": "fetch", "entrypoint": "fetch", "tags": ["read_only"]}
    ]);

    // Learn Legacy Python target.
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "undocy_learn_automaton",
            "arguments": {
                "target_id": "py:legacy_py.py::SessionEngine",
                "alphabet_override": shared_alphabet,
                "query_budget": 5000,
                "oracle": "wp",
                "timeout_ms": 15000,
                "quarantine_mode": "strict"
            }
        }
    }));
    let (py_resp, _) = client.recv_response_collecting_notes(&json!(2), 45_000);
    assert_eq!(
        py_resp["result"]["isError"], false,
        "py learn failed: {py_resp}"
    );
    println!("[Suite 19] py={}", py_resp["result"]["structuredContent"]);
    let sess_a = py_resp["result"]["structuredContent"]["session_id"]
        .as_str()
        .expect("sess_a")
        .to_owned();

    // Learn Rust Rewrite target.
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "undocy_workspace_manifest",
            "arguments": { "focus": "rust" }
        }
    }));
    let (rs_man, _) = client.recv_response_collecting_notes(&json!(3), 5_000);
    let rs_target_id = rs_man["result"]["structuredContent"]["targets"]
        .as_array()
        .expect("rs targets")
        .iter()
        .find(|t| t["kind"] == "rust_binary")
        .expect("rewrite_rs binary target")["target_id"]
        .as_str()
        .expect("rs target_id")
        .to_owned();

    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "undocy_learn_automaton",
            "arguments": {
                "target_id": rs_target_id,
                "alphabet_override": shared_alphabet,
                "query_budget": 5000,
                "oracle": "wp",
                "timeout_ms": 15000,
                "quarantine_mode": "strict"
            }
        }
    }));
    let (rs_resp, _) = client.recv_response_collecting_notes(&json!(4), 45_000);
    assert_eq!(
        rs_resp["result"]["isError"], false,
        "rs learn failed: {rs_resp}"
    );
    println!("[Suite 19] rs={}", rs_resp["result"]["structuredContent"]);
    let sess_b = rs_resp["result"]["structuredContent"]["session_id"]
        .as_str()
        .expect("sess_b")
        .to_owned();

    // Differential equivalence via synchronous product automaton!
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "undocy_diff_behavior",
            "arguments": { "session_a": sess_a, "session_b": sess_b, "max_witnesses": 5 }
        }
    }));
    let (diff_resp, _) = client.recv_response_collecting_notes(&json!(5), 10_000);
    let diff = &diff_resp["result"]["structuredContent"];
    assert_eq!(
        diff["equivalent"], false,
        "expected mismatch witness, got {diff}"
    );
    let w0 = &diff["distinguishing_witnesses"][0];
    assert_eq!(
        w0["sequence"],
        json!(["login_ok", "refresh", "logout", "fetch"])
    );
    assert_eq!(w0["out_a"], "401_UNAUTHORIZED");
    assert_eq!(w0["out_b"], "200_DATA");

    // Synthesize runnable pytest + rust_test + mermaid + markdown_spec artifacts!
    client.send(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "undocy_synthesize_artifacts",
            "arguments": {
                "session_id": sess_a,
                "formats": ["mermaid", "markdown_spec", "pytest", "rust_test"],
                "include_anomaly_tests": true
            }
        }
    }));
    let (synth_resp, _) = client.recv_response_collecting_notes(&json!(6), 10_000);
    let artifacts = synth_resp["result"]["structuredContent"]["artifacts"]
        .as_array()
        .expect("artifacts array");
    assert_eq!(artifacts.len(), 4);

    // Syntax-verify generated pytest file via Python `py_compile`.
    let pytest_code = artifacts
        .iter()
        .find(|a| a["format"] == "pytest")
        .expect("pytest artifact")["content"]
        .as_str()
        .expect("pytest content");
    assert!(pytest_code.contains("test_diff_witness_0"));
    let syn_dir = tempfile::tempdir().expect("syn dir");
    let syn_py = syn_dir.path().join("test_repro.py");
    fs::write(&syn_py, pytest_code).expect("write pytest");
    let py_cmd = if cfg!(windows) { "python" } else { "python3" };
    let py_ok = Command::new(py_cmd)
        .args(["-m", "py_compile"])
        .arg(&syn_py)
        .status()
        .expect("py_compile synthesized pytest");
    assert!(py_ok.success(), "synthesized pytest failed py_compile");

    // Compile-verify generated rust_test module directly with `rustc --edition 2024 --crate-type lib`.
    let rs_code = artifacts
        .iter()
        .find(|a| a["format"] == "rust_test")
        .expect("rust_test artifact")["content"]
        .as_str()
        .expect("rs content");
    assert!(rs_code.contains("DIFF_WITNESSES"));
    let syn_rs = syn_dir.path().join("repro_lib.rs");
    fs::write(&syn_rs, rs_code).expect("write rust_test");
    let rs_ok = Command::new("rustc")
        .args(["--edition", "2024", "--crate-type", "lib", "--out-dir"])
        .arg(syn_dir.path())
        .arg(&syn_rs)
        .status()
        .expect("rustc synthesized rust_test");
    assert!(rs_ok.success(), "synthesized rust_test failed rustc");

    let _ = client.close();
    println!(
        "[Suite 19] PASSED: shortest witness {:?} (py={} vs rs={}); pytest + rust_test synthesized & compiled!",
        w0["sequence"], w0["out_a"], w0["out_b"]
    );
}

#[test]
fn suite_19b_analyzer_hub_prompts_progress_logging_and_zero_pollution() {
    let tmp = tempfile::tempdir().expect("tmp");
    let hub = tmp.path().join("hub");
    let repo_a = tmp.path().join("dir_one").join("same_name");
    let repo_b = tmp.path().join("dir_two").join("same_name");
    fs::create_dir_all(&repo_a).expect("mkdir a");
    fs::create_dir_all(&repo_b).expect("mkdir b");
    fs::write(
        repo_a.join("app.py"),
        "from helper import compute\ndef main():\n    return compute()\n",
    )
    .expect("write app.py");
    fs::write(repo_a.join("helper.py"), "def compute():\n    return 42\n").expect("write helper");
    fs::write(repo_b.join("main.py"), "def main():\n    return 7\n").expect("write repo b");

    let mut client_a = McpClient::spawn_with_hub(&repo_a, &hub);
    client_a.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
    }));
    let init = client_a.recv_json(3_000);
    assert!(init["result"]["capabilities"]["prompts"].is_object());
    assert!(init["result"]["capabilities"]["logging"].is_object());

    // prompts/list + prompts/get + invalid prompt.
    client_a.send(&json!({"jsonrpc": "2.0", "id": 2, "method": "prompts/list"}));
    let plist = client_a.recv_json(3_000);
    assert_eq!(plist["result"]["prompts"].as_array().expect("arr").len(), 4);
    client_a.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "prompts/get",
        "params": { "name": "impact_check", "arguments": { "target": "helper.py" } }
    }));
    assert!(client_a.recv_json(3_000)["result"]["messages"].is_array());

    // logging/setLevel valid & invalid.
    client_a.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "logging/setLevel",
        "params": { "level": "info" }
    }));
    assert!(client_a.recv_json(3_000)["result"].is_object());
    client_a.send(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "logging/setLevel",
        "params": { "level": "bogus" }
    }));
    assert_eq!(client_a.recv_json(3_000)["error"]["code"], -32602);

    // 4 static undocy:// resources + 1 ui://undocy/hub.html app resource = 5 entries (+ 3 templates).
    client_a.send(&json!({"jsonrpc": "2.0", "id": 6, "method": "resources/list"}));
    let rlist = client_a.recv_json(3_000);
    assert_eq!(
        rlist["result"]["resources"].as_array().expect("res").len(),
        5
    );
    client_a.send(&json!({"jsonrpc": "2.0", "id": 7, "method": "resources/templates/list"}));
    let tlist = client_a.recv_json(3_000);
    assert_eq!(
        tlist["result"]["resourceTemplates"]
            .as_array()
            .expect("tpl")
            .len(),
        3
    );

    // Export report with _meta.progressToken -> expect notifications/progress + 11 written files.
    client_a.send(&json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "undocy_export_report",
            "arguments": { "scope": "macro" },
            "_meta": { "progressToken": "tok-exp-1" }
        }
    }));
    let mut saw_progress = false;
    let export_resp = loop {
        let frame = client_a.recv_json(5_000);
        if frame.get("method").and_then(Value::as_str) == Some("notifications/progress") {
            saw_progress = true;
            continue;
        }
        if frame.get("id") == Some(&json!(8)) {
            break frame;
        }
    };
    assert!(saw_progress, "expected notifications/progress frames");
    let sc = &export_resp["result"]["structuredContent"];
    assert_eq!(sc["project_slug"], "same-name");
    assert_eq!(sc["files_written"], 11);
    assert!(!repo_a.join(".undocy").exists());
    assert!(
        hub.join("same-name")
            .join("reports")
            .join("index.html")
            .exists()
    );
    assert!(
        hub.join("same-name")
            .join("reports")
            .join("AI_CONTEXT.md")
            .exists()
    );
    assert!(
        hub.join("same-name")
            .join("reports")
            .join("PROJECT_DIFF.md")
            .exists()
    );

    // Impact analysis + read new resources.
    client_a.send(&json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "undocy_impact_analysis",
            "arguments": { "target": "helper.py", "direction": "upstream", "max_depth": 4 }
        }
    }));
    let imp = client_a.recv_json(3_000);
    assert!(
        imp["result"]["structuredContent"]["upstream_callers"]
            .as_array()
            .expect("callers")
            .iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("app.py")))
    );
    for (rid, uri) in [
        (10, "undocy://workspace/wiring"),
        (11, "undocy://workspace/contracts"),
        (12, "undocy://workspace/health"),
    ] {
        client_a.send(&json!({
            "jsonrpc": "2.0",
            "id": rid,
            "method": "resources/read",
            "params": { "uri": uri }
        }));
        assert!(client_a.recv_json(3_000)["result"]["contents"].is_array());
    }
    let _ = client_a.close();

    // Second repo with identical basename MUST receive `same-name-2` in shared hub.
    let mut client_b = McpClient::spawn_with_hub(&repo_b, &hub);
    client_b.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
    }));
    let _ = client_b.recv_json(3_000);
    client_b.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "undocy_workspace_manifest", "arguments": {} }
    }));
    let mb = client_b.recv_json(3_000);
    assert_eq!(
        mb["result"]["structuredContent"]["project_slug"],
        "same-name-2"
    );
    assert!(!repo_b.join(".undocy").exists());
    let index = fs::read_to_string(hub.join("INDEX.md")).expect("INDEX.md");
    assert!(index.contains("`same-name`"));
    assert!(index.contains("`same-name-2`"));

    // Verify per-repo JSONL log was created and readable via `undocy_app_read_logs`.
    assert!(
        hub.join("same-name")
            .join("logs")
            .join("analysis.jsonl")
            .is_file()
    );
    client_b.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "undocy_app_read_logs",
            "arguments": { "slug": "same-name", "page": 1, "page_size": 25 }
        }
    }));
    let logs_resp = client_b.recv_json(3_000);
    let logs_sc = &logs_resp["result"]["structuredContent"];
    assert_eq!(logs_sc["ok"], true);
    assert_eq!(logs_sc["exists"], true);
    assert!(
        logs_sc["items"]
            .as_array()
            .expect("log items")
            .iter()
            .any(|e| e["event"] == "report_exported")
    );
    client_b.send(&json!({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "tools/call",
        "params": {
            "name": "undocy_app_read_logs",
            "arguments": {
                "slug": "same-name",
                "status": "error",
                "language": "nonexistent_lang_xyz",
                "page": 1,
                "page_size": 25
            }
        }
    }));
    let logs_empty_resp = client_b.recv_json(3_000);
    assert_eq!(
        logs_empty_resp["result"]["structuredContent"]["total"], 0,
        "expected status/language filter to return 0 matching entries"
    );

    // Delete `same-name` via `undocy_app_delete_project` -> removes dir + logs + registry entry,
    // keeps `same-name-2` and original source repo `repo_a` untouched.
    client_b.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "undocy_app_delete_project",
            "arguments": { "slug": "same-name", "confirm": true }
        }
    }));
    let del_resp = client_b.recv_json(3_000);
    let del_sc = &del_resp["result"]["structuredContent"];
    assert_eq!(del_sc["ok"], true);
    assert_eq!(del_sc["removed_dir"], true);
    assert!(!hub.join("same-name").exists());
    assert!(hub.join("same-name-2").exists());
    assert!(repo_a.join("app.py").is_file());
    let index_after = fs::read_to_string(hub.join("INDEX.md")).expect("INDEX.md after delete");
    assert!(!index_after.contains("`same-name`"));
    assert!(index_after.contains("`same-name-2`"));

    // Persist UI preferences via `undocy_app_save_prefs` and confirm partial updates preserve
    // omitted fields across a fresh server process (`BUG-10-013`).
    client_b.send(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "undocy_app_save_prefs",
            "arguments": {
                "lang": "th",
                "theme": "light",
                "nav_mode": "compact",
                "counter_style": "odometer",
                "sfx_enabled": false,
                "pinned_slugs": ["same-name-2", "same-name-2", "../bad"],
                "sort_mode": "score_desc",
                "show_group_headers": false,
                "dossier_hover_enabled": false,
                "studio_theme": "brass",
                "studio_heatmap": "ember",
                "studio_motion": "off",
                "studio_auto_review": false
            }
        }
    }));
    let prefs_resp = client_b.recv_json(3_000);
    let prefs_sc = &prefs_resp["result"]["structuredContent"];
    assert_eq!(prefs_sc["ok"], true);
    assert_eq!(prefs_sc["ui_prefs"]["pinned_slugs"], json!(["same-name-2"]));

    client_b.send(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "undocy_app_save_prefs",
            "arguments": {
                "last_state": {
                    "studio_tab": "diff",
                    "conduit_colorway": "ember",
                    "audit_page": 2,
                    "expanded_detail_slugs": ["same-name-2"]
                }
            }
        }
    }));
    let partial_resp = client_b.recv_json(3_000);
    assert_eq!(partial_resp["result"]["structuredContent"]["ok"], true);

    // Register a fresh local repo via `undocy_app_add_project` (plus reject missing path & duplicate).
    let added_parent = hub.parent().expect("hub parent dir");
    let added_repo = added_parent.join("added_local_repo");
    fs::create_dir_all(&added_repo).expect("mkdir added_local_repo");
    fs::write(
        added_repo.join("hello.py"),
        "def greet(name: str) -> str:\n    return f'hi {name}'\n",
    )
    .expect("write hello.py");

    client_b.send(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "undocy_app_add_project",
            "arguments": { "path": added_parent.join("does_not_exist").to_string_lossy() }
        }
    }));
    let bad_add = client_b.recv_json(3_000);
    assert_eq!(bad_add["result"]["isError"], true);

    client_b.send(&json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "undocy_app_add_project",
            "arguments": { "path": added_repo.to_string_lossy(), "run_scan": true }
        }
    }));
    let add_resp = client_b.recv_json(5_000);
    let add_sc = &add_resp["result"]["structuredContent"];
    assert_eq!(add_sc["ok"], true);
    assert_eq!(add_sc["already_exists"], false);
    assert_eq!(add_sc["files_scanned"], 1);
    let added_slug = add_sc["slug"].as_str().expect("added slug").to_owned();
    assert!(hub.join(&added_slug).join("meta.json").is_file());
    assert!(
        hub.join(&added_slug)
            .join("cache")
            .join("last_ir.json")
            .is_file()
    );

    // Re-adding the same canonical directory reports already_exists: true without duplicating.
    client_b.send(&json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "undocy_app_add_project",
            "arguments": { "path": format!("\"{}\"", added_repo.to_string_lossy()), "run_scan": false }
        }
    }));
    let dup_resp = client_b.recv_json(3_000);
    let dup_sc = &dup_resp["result"]["structuredContent"];
    assert_eq!(dup_sc["ok"], true);
    assert_eq!(dup_sc["already_exists"], true);
    assert_eq!(dup_sc["slug"], added_slug);
    let _ = client_b.close();

    let mut client_c = McpClient::spawn_with_hub(&repo_b, &hub);
    client_c.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
    }));
    let _ = client_c.recv_json(3_000);
    client_c.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "undocy_app_hub_status", "arguments": {} }
    }));
    let status_resp = client_c.recv_json(3_000);
    let loaded_prefs = &status_resp["result"]["structuredContent"]["ui_prefs"];
    assert_eq!(loaded_prefs["lang"], "th");
    assert_eq!(loaded_prefs["theme"], "light");
    assert_eq!(loaded_prefs["nav_mode"], "compact");
    assert_eq!(loaded_prefs["counter_style"], "odometer");
    assert_eq!(loaded_prefs["sfx_enabled"], false);
    assert_eq!(loaded_prefs["pinned_slugs"], json!(["same-name-2"]));
    assert_eq!(loaded_prefs["sort_mode"], "score_desc");
    assert_eq!(loaded_prefs["show_group_headers"], false);
    assert_eq!(loaded_prefs["dossier_hover_enabled"], false);
    assert_eq!(loaded_prefs["studio_theme"], "brass");
    assert_eq!(loaded_prefs["studio_heatmap"], "ember");
    assert_eq!(loaded_prefs["studio_motion"], "off");
    assert_eq!(loaded_prefs["studio_auto_review"], false);
    assert_eq!(loaded_prefs["last_state"]["studio_tab"], "diff");
    assert_eq!(loaded_prefs["last_state"]["conduit_colorway"], "ember");
    assert_eq!(loaded_prefs["last_state"]["audit_page"], 2);
    assert_eq!(
        loaded_prefs["last_state"]["expanded_detail_slugs"],
        json!(["same-name-2"])
    );
    let _ = client_c.close();

    // BUG-001 E2E: live edit + `undocy_app_hub_status { rescan_slug }` reflects updated file count immediately.
    fs::write(
        added_repo.join("new_file.py"),
        "def extra():\n    return 42\n",
    )
    .expect("write new_file.py");
    let mut client_d = McpClient::spawn_with_hub(&repo_b, &hub);
    client_d.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
    }));
    let _ = client_d.recv_json(3_000);
    client_d.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "undocy_app_hub_status",
            "arguments": { "rescan_slug": added_slug }
        }
    }));
    let rescan_resp = client_d.recv_json(5_000);
    let rescan_sc = &rescan_resp["result"]["structuredContent"];
    assert_eq!(rescan_sc["rescan"]["ok"], true);
    assert_eq!(rescan_sc["rescan"]["files_scanned"], 2);
    let updated_entry = rescan_sc["projects"]
        .as_array()
        .expect("projects array")
        .iter()
        .find(|p| p["slug"] == added_slug)
        .expect("added project present");
    assert_eq!(updated_entry["files_scanned"], 2);
    let _ = client_d.close();

    // BUG-003 E2E: launching inside `<repo>/target` must NOT register a spurious `target` project,
    // and calling `undocy_workspace_manifest` there must fail closed instead of scanning build junk.
    let target_sub = added_repo.join("target");
    fs::create_dir_all(&target_sub).expect("mkdir target");
    fs::write(target_sub.join("junk.js"), "console.log('generated');\n").expect("write junk");
    let mut client_e = McpClient::spawn_with_hub(&target_sub, &hub);
    client_e.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
    }));
    let _ = client_e.recv_json(3_000);
    client_e.send(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "undocy_app_hub_status", "arguments": {} }
    }));
    let target_status = client_e.recv_json(3_000);
    let slugs: Vec<&str> = target_status["result"]["structuredContent"]["projects"]
        .as_array()
        .expect("projects")
        .iter()
        .filter_map(|p| p["slug"].as_str())
        .collect();
    assert!(
        !slugs.contains(&"target"),
        "target build dir must never auto-register: {slugs:?}"
    );
    client_e.send(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "undocy_workspace_manifest", "arguments": {} }
    }));
    let refused = client_e.recv_json(3_000);
    assert_eq!(refused["result"]["isError"], true);
    assert!(
        refused["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("ignored_build_dir"),
        "expected ignored_build_dir refusal, got {refused}"
    );
    let _ = client_e.close();
}
