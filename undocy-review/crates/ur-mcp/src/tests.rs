//! Comprehensive in-process unit and framing tests for `ur-mcp`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ur_core::{JsonValue, parse_json, to_json_string};
use ur_dossier::dossier_ids;
use ur_sha256::sha256_hex;

use crate::{
    DEFAULT_PROTOCOL_VERSION, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
    ERR_PARSE, FramingMode, MAX_MESSAGE_BYTES, McpServer, SERVER_NAME, TOOL_NAMES, read_frame,
    run_stdio_loop,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Deterministic temp directory removed automatically on drop.
struct TempFixture {
    root: PathBuf,
}

impl TempFixture {
    fn new(label: &str) -> Self {
        let pid = std::process::id();
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("ur-mcp-test-{label}-{pid}-{seq}-{nanos}"));
        fs::create_dir_all(&root).expect("create temp fixture dir");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write(&self, rel: &str, contents: &str) -> PathBuf {
        let dest = self.root.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).expect("create fixture parent dir");
        }
        fs::write(&dest, contents).expect("write fixture file");
        dest
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn snapshot_dir(dir: &Path) -> BTreeMap<String, (u64, String)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).expect("read fixture dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path
                    .strip_prefix(dir)
                    .expect("strip prefix")
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = fs::read(&path).expect("read file bytes");
                out.insert(rel, (bytes.len() as u64, sha256_hex(&bytes)));
            }
        }
    }
    out
}

fn send_json(server: &mut McpServer, req: &str) -> JsonValue {
    let raw = server
        .handle_raw_message(req)
        .expect("expected JSON-RPC response");
    parse_json(&raw).expect("response must be valid JSON")
}

fn call_tool_raw(server: &mut McpServer, id: i64, name: &str, args_json: &str) -> JsonValue {
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{args_json}}}}}"#
    );
    send_json(server, &req)
}

fn unwrap_tool_payload(resp: &JsonValue) -> (JsonValue, bool) {
    let result = resp.get("result").expect("response must contain result");
    let is_error = result
        .get("isError")
        .and_then(JsonValue::as_bool)
        .expect("result must contain bool isError");
    let content = result
        .get("content")
        .and_then(JsonValue::as_array)
        .expect("result must contain content array");
    assert_eq!(content.len(), 1);
    assert_eq!(
        content[0].get("type").and_then(JsonValue::as_str),
        Some("text")
    );
    let text = content[0]
        .get("text")
        .and_then(JsonValue::as_str)
        .expect("content[0].text must be string");
    let payload = parse_json(text).expect("tool text must be valid JSON");
    (payload, is_error)
}

const CANARY_AWS: &str = "AKIA1234567890ABCDEF";
const CANARY_GH: &str = "ghp_0123456789abcdefghijklmnopqrstuv";
const CANARY_SK: &str = "sk-testCanarySecretTokenValue1234567890";
const CANARY_PEM_BODY: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC";

fn write_full_fixture(dir: &TempFixture, prefix: &str) {
    let verdict = format!(
        r#"{{
  "schema_version": "1",
  "tool_version": "0.1.0",
  "repo_name": "demo-repo-{CANARY_AWS}",
  "timestamp_rfc3339": "2026-12-24T12:00:00Z",
  "sloc": 5000,
  "files_scanned": 18,
  "raw_score": 88.25,
  "final_score": 69,
  "cap_applied": 69,
  "critical_count": 1,
  "cap_reason": "1 critical finding cap (<= 69): SEC-SQLI-001",
  "verdict": "BLOCK",
  "pillars": [
    {{"pillar":"security","weight":0.30,"lambda":0.055,"raw_penalty":20.0,"density":5.1,"score":75.5,"finding_count":1}},
    {{"pillar":"correctness","weight":0.25,"lambda":0.040,"raw_penalty":10.0,"density":2.55,"score":90.3,"finding_count":1}},
    {{"pillar":"architecture","weight":0.20,"lambda":0.035,"raw_penalty":4.0,"density":1.02,"score":96.5,"finding_count":1}},
    {{"pillar":"complexity","weight":0.15,"lambda":0.025,"raw_penalty":1.5,"density":0.38,"score":99.0,"finding_count":1}},
    {{"pillar":"hygiene","weight":0.10,"lambda":0.030,"raw_penalty":0.5,"density":0.13,"score":99.6,"finding_count":1}}
  ],
  "findings_count": 5,
  "by_severity": {{"critical":1,"high":1,"medium":1,"low":1,"info":1}},
  "hotspots_count": 12,
  "cycles_count": 2,
  "clones_count": 3,
  "layer_violations_count": 2,
  "degraded_notes": ["git log unavailable; churn defaulted to 0"]
}}"#
    );
    dir.write(&format!("{prefix}review_verdict.json"), &verdict);

    let mut hotspots = Vec::new();
    for i in 1..=12u64 {
        hotspots.push(format!(
            r#"{{"file":"src/mod_{i:02}.rs","commit_frequency":{i},"cognitive_complexity":{},"hotspot_index":{},"sloc":100,"churn_lines":{}}}"#,
            i * 3,
            i * 10,
            i * 25
        ));
    }
    dir.write(
        &format!("{prefix}review_hotspots.json"),
        &format!("[{}]", hotspots.join(",")),
    );

    let pem_escaped = format!(
        "-----BEGIN RSA PRIVATE KEY-----\\n{CANARY_PEM_BODY}\\n-----END RSA PRIVATE KEY-----"
    );
    let threads = [
        format!(
            r#"{{"fingerprint":"fp-crit-sqli","rule_id":"SEC-SQLI-001","pillar":"security","severity":"critical","title":"SQL injection {CANARY_AWS}","message":"Untrusted query with {CANARY_GH}","span":{{"file":"src/db/query.rs","start_byte":10,"end_byte":40,"start_line":42,"start_col":5,"end_line":42,"end_col":35}},"symbol":"run_query","snippet":"let key = \"{CANARY_SK}\";\n{pem_escaped}","taint_trace":{{"source":"req.query.id","sink":"db.execute","required_sanitizer":["SQL_PARAM"],"missing_sanitizer":["SQL_PARAM"],"steps":[{{"kind":"source","symbol":"id","span":{{"file":"src/db/query.rs","start_line":10}},"level":"tainted","mask":[],"note":"token={CANARY_AWS}"}},{{"kind":"sink","symbol":"db.execute","span":{{"file":"src/db/query.rs","start_line":42}},"level":"tainted","mask":[],"note":"unparameterized"}}]}},"tags":["security","taint"],"remediation":"Use bound parameters instead of {CANARY_GH}."}}"#
        ),
        r#"{"fingerprint":"fp-high-conc","rule_id":"CONC-001","pillar":"correctness","severity":"high","title":"Lock order cycle","message":"ABBA lock hazard","span":{"file":"src/core/pool.rs","start_line":88},"symbol":"acquire","snippet":"lock_a(); lock_b();","taint_trace":null,"tags":["concurrency"],"remediation":null}"#.to_owned(),
        r#"{"fingerprint":"fp-med-arch","rule_id":"ARCH-CYCLE-001","pillar":"architecture","severity":"medium","title":"Module cycle","message":"Circular import","span":{"file":"src/domain/order.rs","start_line":4},"symbol":null,"snippet":"use crate::infra::db;","taint_trace":null,"tags":["architecture"],"remediation":"Invert dependency."}"#.to_owned(),
        r#"{"fingerprint":"fp-low-comp","rule_id":"SLOP-COMPLEX-001","pillar":"complexity","severity":"low","title":"Complex fn","message":"High cognitive complexity","span":{"file":"src/util/fmt.py","start_line":12},"symbol":"render","snippet":"if a: ...","taint_trace":null,"tags":[],"remediation":null}"#.to_owned(),
        r#"{"fingerprint":"fp-info-hyg","rule_id":"PAT-RS-TODO","pillar":"hygiene","severity":"info","title":"Leftover marker","message":"Cleanup note","span":{"file":"src/util/fmt.py","start_line":30},"symbol":"render","snippet":"// placeholder","taint_trace":null,"tags":[],"remediation":null}"#.to_owned(),
    ];
    dir.write(
        &format!("{prefix}review_threads.jsonl"),
        &format!("{}\n\n", threads.join("\n")),
    );

    let graph = r#"{
  "node_count": 4,
  "edge_count": 4,
  "nodes": ["src/domain/order.rs", "src/infra/db.rs", "src/a.rs", "src/b.rs"],
  "edges": [
    ["src/domain/order.rs", "src/infra/db.rs"],
    ["src/infra/db.rs", "src/domain/order.rs"],
    ["src/a.rs", "src/b.rs"],
    ["src/b.rs", "src/a.rs"]
  ],
  "cycles": [
    {
      "scc_id": "C1",
      "nodes": ["src/domain/order.rs", "src/infra/db.rs"],
      "edges": [
        ["src/domain/order.rs", "src/infra/db.rs"],
        ["src/infra/db.rs", "src/domain/order.rs"]
      ],
      "recommended_cut": {
        "from": "src/domain/order.rs",
        "to": "src/infra/db.rs",
        "shared_cycles": 1,
        "fan_out_from": 2,
        "fan_in_to": 3,
        "cut_impact": 6.0
      }
    },
    {
      "scc_id": "C2",
      "nodes": ["src/a.rs", "src/b.rs"],
      "edges": [["src/a.rs", "src/b.rs"], ["src/b.rs", "src/a.rs"]],
      "recommended_cut": null
    }
  ],
  "layer_violations": [
    {
      "from_file": "src/domain/order.rs",
      "to_file": "src/infra/db.rs",
      "from_layer": "domain",
      "to_layer": "infra",
      "rule": "domain -> infra",
      "span": {"file": "src/domain/order.rs", "start_line": 4, "end_line": 4, "start_col": 1, "end_col": 20, "start_byte": 0, "end_byte": 19}
    },
    {
      "from_file": "src/unrelated/x.rs",
      "to_file": "src/unrelated/y.rs",
      "from_layer": "domain",
      "to_layer": "infra",
      "rule": "domain -> infra",
      "span": {"file": "src/unrelated/x.rs", "start_line": 9}
    }
  ],
  "clones": [
    {
      "cluster_id": "CL1",
      "similarity": 0.94,
      "members": [
        {"file": "src/a.rs", "function": "foo", "span": {"file": "src/a.rs", "start_line": 10}, "token_count": 48},
        {"file": "src/b.rs", "function": "bar", "span": {"file": "src/b.rs", "start_line": 22}, "token_count": 48}
      ]
    },
    {
      "cluster_id": "CL2",
      "similarity": 0.87,
      "members": [
        {"file": "src/c.rs", "function": "baz", "span": {"file": "src/c.rs", "start_line": 5}, "token_count": 32},
        {"file": "src/d.rs", "function": "qux", "span": {"file": "src/d.rs", "start_line": 7}, "token_count": 32}
      ]
    },
    {
      "cluster_id": "CL3",
      "similarity": 0.72,
      "members": [
        {"file": "src/e.rs", "function": "one", "span": {"file": "src/e.rs", "start_line": 1}, "token_count": 20},
        {"file": "src/f.rs", "function": "two", "span": {"file": "src/f.rs", "start_line": 1}, "token_count": 20}
      ]
    }
  ]
}"#;
    dir.write(&format!("{prefix}review_graph.json"), graph);
}

fn assert_no_canaries(text: &str) {
    for canary in [CANARY_AWS, CANARY_GH, CANARY_SK, CANARY_PEM_BODY] {
        assert!(
            !text.contains(canary),
            "secret canary '{canary}' leaked in MCP output: {text}"
        );
    }
}

#[test]
fn initialize_ping_notifications_and_error_codes() {
    let mut server = McpServer::new(None);
    assert!(!server.is_initialized());

    // Notifications must produce zero reply bytes.
    assert!(
        server
            .handle_raw_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none()
    );
    assert!(
        server
            .handle_raw_message(
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#
            )
            .is_none()
    );

    // Initialize echoes supported version and advertises capabilities/serverInfo.
    let init = send_json(
        &mut server,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
    );
    assert!(server.is_initialized());
    let init_res = init.get("result").expect("init result");
    assert_eq!(
        init_res.get("protocolVersion").and_then(JsonValue::as_str),
        Some("2025-03-26")
    );
    assert_eq!(
        init_res
            .get("capabilities")
            .and_then(|c| c.get("tools"))
            .and_then(|t| t.get("listChanged"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        init_res
            .get("serverInfo")
            .and_then(|s| s.get("name"))
            .and_then(JsonValue::as_str),
        Some(SERVER_NAME)
    );

    // Unsupported version falls back to DEFAULT_PROTOCOL_VERSION.
    let init_fb = send_json(
        &mut server,
        r#"{"jsonrpc":"2.0","id":"fb","method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
    );
    assert_eq!(
        init_fb
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JsonValue::as_str),
        Some(DEFAULT_PROTOCOL_VERSION)
    );

    // Ping returns empty object.
    let ping = send_json(&mut server, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
    assert_eq!(
        ping.get("result")
            .and_then(JsonValue::as_object)
            .map(BTreeMap::len),
        Some(0)
    );

    // Malformed JSON -> -32700.
    let parse_err = send_json(&mut server, "{not valid json");
    assert_eq!(
        parse_err
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_PARSE)
    );

    // Batch array -> -32600.
    let batch_err = send_json(&mut server, "[]");
    assert_eq!(
        batch_err
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_INVALID_REQUEST)
    );

    // Wrong jsonrpc version -> -32600.
    let ver_err = send_json(&mut server, r#"{"jsonrpc":"1.0","id":3,"method":"ping"}"#);
    assert_eq!(
        ver_err
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_INVALID_REQUEST)
    );

    // Unknown method -> -32601.
    let method_err = send_json(
        &mut server,
        r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#,
    );
    assert_eq!(
        method_err
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_METHOD_NOT_FOUND)
    );

    // Unknown tool -> -32602.
    let tool_err = call_tool_raw(&mut server, 5, "ur_does_not_exist", "{}");
    assert_eq!(
        tool_err
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_INVALID_PARAMS)
    );
}

#[test]
fn tools_list_declares_all_9_tools_with_strict_schemas_and_annotations() {
    let mut server = McpServer::new(None);
    let resp = send_json(
        &mut server,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#,
    );
    let tools = resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .expect("tools array");
    assert_eq!(tools.len(), 9);

    let names: Vec<&str> = tools
        .iter()
        .map(|t| {
            t.get("name")
                .and_then(JsonValue::as_str)
                .expect("tool name")
        })
        .collect();
    assert_eq!(names, TOOL_NAMES.to_vec());

    for tool in tools {
        let name = tool.get("name").and_then(JsonValue::as_str).expect("name");
        let schema = tool.get("inputSchema").expect("inputSchema");
        assert_eq!(
            schema.get("type").and_then(JsonValue::as_str),
            Some("object"),
            "{name} schema type"
        );
        assert!(
            schema
                .get("properties")
                .and_then(JsonValue::as_object)
                .is_some()
        );
        assert!(
            schema
                .get("required")
                .and_then(JsonValue::as_array)
                .is_some()
        );
        assert_eq!(
            schema
                .get("additionalProperties")
                .and_then(JsonValue::as_bool),
            Some(false),
            "{name} must set additionalProperties=false"
        );

        let ann = tool.get("annotations").expect("annotations");
        assert_eq!(
            ann.get("readOnlyHint").and_then(JsonValue::as_bool),
            Some(true),
            "{name} readOnlyHint"
        );
        assert_eq!(
            ann.get("destructiveHint").and_then(JsonValue::as_bool),
            Some(false),
            "{name} destructiveHint"
        );
        assert_eq!(
            ann.get("idempotentHint").and_then(JsonValue::as_bool),
            Some(true),
            "{name} idempotentHint"
        );
    }
}

#[test]
fn runtime_schema_validation_rejects_extra_properties_and_bad_types() {
    let mut server = McpServer::new(None);
    let cases = [
        ("ur_health_summary", r#"{"extra":true}"#),
        ("ur_query_findings", r#"{"unknown_key":1}"#),
        ("ur_query_findings", r#"{"pillar":"bogus"}"#),
        ("ur_query_findings", r#"{"severity":"extreme"}"#),
        ("ur_query_findings", r#"{"limit":"20"}"#),
        ("ur_trace_taint", r#"{}"#),
        ("ur_trace_taint", r#"{"fingerprint":"abc","extra":1}"#),
        ("ur_explain_cycle", r#"{"scc_id":"  "}"#),
        ("ur_what_if_fix", r#"{"fingerprints":"not-array"}"#),
        ("ur_prove_fix", r#"{"before_dir":"a","after_dir":"b"}"#),
        ("ur_clone_clusters", r#"{"min_similarity":1.5}"#),
        ("ur_clone_clusters", r#"{"min_similarity":-0.1}"#),
        (
            "ur_get_dossier",
            r#"{"rule_id":"SEC-SQLI-001","extra":"x"}"#,
        ),
        (
            "ur_synthesize_poc",
            r#"{"file_path":"a.py","rule_id":"R","line":-1}"#,
        ),
        (
            "ur_synthesize_poc",
            r#"{"file_path":"a.py","rule_id":"R","line":9999999999}"#,
        ),
    ];

    for (idx, (tool, args)) in cases.iter().enumerate() {
        let resp = call_tool_raw(&mut server, idx as i64 + 1, tool, args);
        assert_eq!(
            resp.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_i64),
            Some(ERR_INVALID_PARAMS),
            "expected -32602 for {tool} with args {args}: {resp:?}"
        );
    }

    // Unexpected top-level key in tools/call params also rejected.
    let bad_call = send_json(
        &mut server,
        r#"{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"ur_get_dossier","arguments":{"rule_id":"SEC-SQLI-001"},"unexpected":true}}"#,
    );
    assert_eq!(
        bad_call
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_INVALID_PARAMS)
    );
}

#[test]
fn all_tools_round_trip_redact_secrets_and_never_write_fixture() {
    let fixture = TempFixture::new("full");
    write_full_fixture(&fixture, "");
    let before_snap = snapshot_dir(fixture.path());

    let mut server = McpServer::new(None);
    let ws = to_json_string(&JsonValue::Str(fixture.path().display().to_string()));

    // 1. ur_health_summary
    let resp = call_tool_raw(
        &mut server,
        1,
        "ur_health_summary",
        &format!(r#"{{"workspace":{ws}}}"#),
    );
    let (health, is_err) = unwrap_tool_payload(&resp);
    assert!(!is_err);
    assert_no_canaries(&to_json_string(&health));
    assert_eq!(
        health.get("final_score").and_then(JsonValue::as_u64),
        Some(69)
    );
    assert_eq!(
        health.get("cap_applied").and_then(JsonValue::as_u64),
        Some(69)
    );
    assert_eq!(
        health.get("verdict").and_then(JsonValue::as_str),
        Some("BLOCK")
    );
    assert_eq!(
        health
            .get("pillars")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(5)
    );
    let hotspots = health
        .get("hotspots")
        .and_then(JsonValue::as_array)
        .expect("hotspots array");
    assert_eq!(hotspots.len(), 10);
    assert_eq!(
        hotspots[0].get("file").and_then(JsonValue::as_str),
        Some("src/mod_12.rs")
    );
    assert_eq!(
        health
            .get("hotspots_summary")
            .and_then(|s| s.get("total_recorded"))
            .and_then(JsonValue::as_u64),
        Some(12)
    );
    assert_eq!(
        health
            .get("degraded_notes")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(1)
    );

    // 2. ur_query_findings (filter + glob + limit clamp + secret redaction)
    let q_all = call_tool_raw(
        &mut server,
        2,
        "ur_query_findings",
        &format!(r#"{{"workspace":{ws},"limit":999}}"#),
    );
    let (all_payload, is_err) = unwrap_tool_payload(&q_all);
    assert!(!is_err);
    assert_no_canaries(&to_json_string(&all_payload));
    assert_eq!(
        all_payload.get("limit").and_then(JsonValue::as_u64),
        Some(200)
    );
    let findings = all_payload
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("findings array");
    assert_eq!(findings.len(), 5);
    assert_eq!(
        findings[0].get("severity").and_then(JsonValue::as_str),
        Some("critical")
    );
    assert_eq!(
        findings[4].get("severity").and_then(JsonValue::as_str),
        Some("info")
    );

    let q_filtered = call_tool_raw(
        &mut server,
        3,
        "ur_query_findings",
        &format!(r#"{{"workspace":{ws},"file_glob":"src/util/*.py","limit":0}}"#),
    );
    let (filtered_payload, is_err) = unwrap_tool_payload(&q_filtered);
    assert!(!is_err);
    assert_eq!(
        filtered_payload.get("limit").and_then(JsonValue::as_u64),
        Some(1)
    );
    assert_eq!(
        filtered_payload
            .get("total_matched")
            .and_then(JsonValue::as_u64),
        Some(2)
    );
    assert_eq!(
        filtered_payload.get("returned").and_then(JsonValue::as_u64),
        Some(1)
    );

    let q_pillar = call_tool_raw(
        &mut server,
        4,
        "ur_query_findings",
        &format!(r#"{{"workspace":{ws},"pillar":"SECURITY","severity":"CRITICAL"}}"#),
    );
    let (pillar_payload, is_err) = unwrap_tool_payload(&q_pillar);
    assert!(!is_err);
    assert_no_canaries(&to_json_string(&pillar_payload));
    assert_eq!(
        pillar_payload.get("returned").and_then(JsonValue::as_u64),
        Some(1)
    );

    // 3. ur_trace_taint (with trace, without trace, missing)
    let t_hit = call_tool_raw(
        &mut server,
        5,
        "ur_trace_taint",
        &format!(r#"{{"workspace":{ws},"fingerprint":"fp-crit-sqli"}}"#),
    );
    let (hit_payload, is_err) = unwrap_tool_payload(&t_hit);
    assert!(!is_err);
    assert_no_canaries(&to_json_string(&hit_payload));
    assert_eq!(
        hit_payload
            .get("has_taint_trace")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        hit_payload
            .get("taint_trace")
            .and_then(|t| t.get("steps"))
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(2)
    );

    let t_none = call_tool_raw(
        &mut server,
        6,
        "ur_trace_taint",
        &format!(r#"{{"workspace":{ws},"fingerprint":"fp-high-conc"}}"#),
    );
    let (none_payload, is_err) = unwrap_tool_payload(&t_none);
    assert!(!is_err);
    assert_eq!(
        none_payload.get("found").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        none_payload
            .get("has_taint_trace")
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    let t_miss = call_tool_raw(
        &mut server,
        7,
        "ur_trace_taint",
        &format!(r#"{{"workspace":{ws},"fingerprint":"no-such-fp"}}"#),
    );
    let (miss_payload, is_err) = unwrap_tool_payload(&t_miss);
    assert!(!is_err);
    assert_eq!(
        miss_payload.get("found").and_then(JsonValue::as_bool),
        Some(false)
    );

    // 4. ur_explain_cycle (case-insensitive + missing)
    let c_hit = call_tool_raw(
        &mut server,
        8,
        "ur_explain_cycle",
        &format!(r#"{{"workspace":{ws},"scc_id":"c1"}}"#),
    );
    let (c_payload, is_err) = unwrap_tool_payload(&c_hit);
    assert!(!is_err);
    assert_eq!(
        c_payload.get("scc_id").and_then(JsonValue::as_str),
        Some("C1")
    );
    assert_eq!(
        c_payload
            .get("recommended_cut")
            .and_then(|r| r.get("from"))
            .and_then(JsonValue::as_str),
        Some("src/domain/order.rs")
    );
    assert_eq!(
        c_payload
            .get("layer_violations")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(1)
    );

    let c_miss = call_tool_raw(
        &mut server,
        9,
        "ur_explain_cycle",
        &format!(r#"{{"workspace":{ws},"scc_id":"C99"}}"#),
    );
    let (c_miss_payload, is_err) = unwrap_tool_payload(&c_miss);
    assert!(is_err);
    assert_eq!(
        c_miss_payload
            .get("available_scc_ids")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(2)
    );

    // 5. ur_what_if_fix unlocks critical cap
    let w_resp = call_tool_raw(
        &mut server,
        10,
        "ur_what_if_fix",
        &format!(r#"{{"workspace":{ws},"fingerprints":["fp-crit-sqli"]}}"#),
    );
    let (w_payload, is_err) = unwrap_tool_payload(&w_resp);
    assert!(!is_err);
    assert_eq!(
        w_payload.get("original_score").and_then(JsonValue::as_u64),
        Some(69)
    );
    assert_eq!(
        w_payload.get("cap_unlocked").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        w_payload.get("resolved_count").and_then(JsonValue::as_u64),
        Some(1)
    );
    assert_eq!(
        w_payload
            .get("original_verdict")
            .and_then(JsonValue::as_str),
        Some("BLOCK")
    );
    assert_eq!(
        w_payload
            .get("projected_verdict")
            .and_then(JsonValue::as_str),
        Some("APPROVE")
    );
    assert!(
        w_payload
            .get("delta_points")
            .and_then(JsonValue::as_i64)
            .unwrap_or(0)
            > 0
    );

    // 6. ur_clone_clusters (default threshold 0.85 + custom threshold)
    let cl_def = call_tool_raw(
        &mut server,
        11,
        "ur_clone_clusters",
        &format!(r#"{{"workspace":{ws}}}"#),
    );
    let (cl_payload, is_err) = unwrap_tool_payload(&cl_def);
    assert!(!is_err);
    assert_eq!(
        cl_payload.get("returned").and_then(JsonValue::as_u64),
        Some(2)
    );
    assert_eq!(
        cl_payload.get("total_clusters").and_then(JsonValue::as_u64),
        Some(3)
    );

    let cl_low = call_tool_raw(
        &mut server,
        12,
        "ur_clone_clusters",
        &format!(r#"{{"workspace":{ws},"min_similarity":0.70,"limit":1}}"#),
    );
    let (cl_low_payload, is_err) = unwrap_tool_payload(&cl_low);
    assert!(!is_err);
    assert_eq!(
        cl_low_payload.get("returned").and_then(JsonValue::as_u64),
        Some(1)
    );

    // 7. ur_get_dossier (valid + all ids + unknown)
    let d_resp = call_tool_raw(
        &mut server,
        13,
        "ur_get_dossier",
        r#"{"rule_id":"sec-sqli-001"}"#,
    );
    let (d_payload, is_err) = unwrap_tool_payload(&d_resp);
    assert!(!is_err);
    assert_eq!(
        d_payload.get("rule_id").and_then(JsonValue::as_str),
        Some("SEC-SQLI-001")
    );
    assert_eq!(
        d_payload.get("cwe").and_then(JsonValue::as_str),
        Some("CWE-89")
    );

    for id in dossier_ids() {
        let r = call_tool_raw(
            &mut server,
            100,
            "ur_get_dossier",
            &format!(r#"{{"rule_id":"{id}"}}"#),
        );
        let (p, err) = unwrap_tool_payload(&r);
        assert!(!err, "dossier failed for {id}");
        assert_eq!(p.get("rule_id").and_then(JsonValue::as_str), Some(id));
    }

    let d_miss = call_tool_raw(
        &mut server,
        14,
        "ur_get_dossier",
        r#"{"rule_id":"NO-SUCH-RULE-999"}"#,
    );
    let (_, is_err) = unwrap_tool_payload(&d_miss);
    assert!(is_err);

    // 8. ur_synthesize_poc (redacts embedded secret canary)
    let poc_resp = call_tool_raw(
        &mut server,
        15,
        "ur_synthesize_poc",
        &format!(r#"{{"file_path":"src/{CANARY_GH}/app.py","rule_id":"SEC-SQLI-001","line":19}}"#),
    );
    let (poc_payload, is_err) = unwrap_tool_payload(&poc_resp);
    assert!(!is_err);
    assert_no_canaries(&to_json_string(&poc_payload));
    assert_eq!(
        poc_payload.get("language").and_then(JsonValue::as_str),
        Some("python")
    );
    assert_eq!(
        poc_payload
            .get("safe_to_execute")
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        poc_payload.get("line").and_then(JsonValue::as_u64),
        Some(19)
    );

    // Verify strict read-only invariant: zero bytes written or added in fixture.
    let after_snap = snapshot_dir(fixture.path());
    assert_eq!(
        before_snap, after_snap,
        "MCP server modified fixture directory"
    );
}

#[test]
fn prove_fix_covers_verified_still_present_weakened_fake_and_default_meta() {
    let before = TempFixture::new("prove-before");
    let after_ok = TempFixture::new("prove-after-ok");
    let after_weak = TempFixture::new("prove-after-weak");
    let after_fake = TempFixture::new("prove-after-fake");

    let before_threads = concat!(
        r#"{"fingerprint":"fp-fixed","rule_id":"SEC-SQLI-001","pillar":"security","severity":"critical","title":"SQLi","message":"m","span":{"file":"src/db.rs","start_line":10},"symbol":"run_q"}"#,
        "\n",
        r#"{"fingerprint":"fp-still","rule_id":"CONC-001","pillar":"correctness","severity":"high","title":"Deadlock","message":"m","span":{"file":"src/pool.rs","start_line":20},"symbol":"lock_all"}"#,
        "\n"
    );
    before.write("review_threads.jsonl", before_threads);
    before.write(
        "review_meta.json",
        r#"{"test_counts":{"tests":10,"assertions":25},"suppressions":[]}"#,
    );

    after_ok.write(
        "review_threads.jsonl",
        r#"{"fingerprint":"fp-still","rule_id":"CONC-001","pillar":"correctness","severity":"high","title":"Deadlock","message":"m","span":{"file":"src/pool.rs","start_line":20},"symbol":"lock_all"}"#,
    );
    after_ok.write(
        "review_verdict.json",
        r#"{"verdict":"REQUEST_CHANGES","test_counts":{"tests":10,"assertions":25}}"#,
    );

    after_weak.write("review_threads.jsonl", "");
    after_weak.write(
        "review_meta.json",
        r#"{"test_counts":{"tests":9,"assertions":25}}"#,
    );

    after_fake.write("review_threads.jsonl", "");
    after_fake.write(
        "review_meta.json",
        r#"{"test_counts":{"tests":10,"assertions":25},"suppressions":[{"kind":"allow","rules":["SEC-SQLI-001"],"span":{"file":"src/db.rs","start_line":10}}]}"#,
    );

    let mut server = McpServer::new(None);
    let b_str = to_json_string(&JsonValue::Str(before.path().display().to_string()));
    let a_ok = to_json_string(&JsonValue::Str(after_ok.path().display().to_string()));
    let a_weak = to_json_string(&JsonValue::Str(after_weak.path().display().to_string()));
    let a_fake = to_json_string(&JsonValue::Str(after_fake.path().display().to_string()));

    let r1 = call_tool_raw(
        &mut server,
        1,
        "ur_prove_fix",
        &format!(
            r#"{{"before_dir":{b_str},"after_dir":{a_ok},"fingerprints":["fp-fixed","fp-still","fp-missing"]}}"#
        ),
    );
    let (p1, err) = unwrap_tool_payload(&r1);
    assert!(!err);
    assert_eq!(
        p1.get("all_verified").and_then(JsonValue::as_bool),
        Some(false)
    );
    let items1 = p1
        .get("items")
        .and_then(JsonValue::as_array)
        .expect("items");
    assert_eq!(
        items1[0].get("status").and_then(JsonValue::as_str),
        Some("verified_fixed")
    );
    assert_eq!(
        items1[1].get("status").and_then(JsonValue::as_str),
        Some("still_present")
    );
    assert_eq!(
        items1[2].get("status").and_then(JsonValue::as_str),
        Some("not_found_in_before")
    );

    let r2 = call_tool_raw(
        &mut server,
        2,
        "ur_prove_fix",
        &format!(r#"{{"before_dir":{b_str},"after_dir":{a_weak},"fingerprints":["fp-fixed"]}}"#),
    );
    let (p2, _) = unwrap_tool_payload(&r2);
    assert_eq!(
        p2.get("items")
            .and_then(JsonValue::as_array)
            .expect("items")[0]
            .get("status")
            .and_then(JsonValue::as_str),
        Some("test_weakened")
    );

    let r3 = call_tool_raw(
        &mut server,
        3,
        "ur_prove_fix",
        &format!(r#"{{"before_dir":{b_str},"after_dir":{a_fake},"fingerprints":["fp-fixed"]}}"#),
    );
    let (p3, _) = unwrap_tool_payload(&r3);
    assert_eq!(
        p3.get("items")
            .and_then(JsonValue::as_array)
            .expect("items")[0]
            .get("status")
            .and_then(JsonValue::as_str),
        Some("fake_suppression")
    );

    // Graceful default 0 when neither review_meta.json nor test_counts exists.
    let no_meta_before = TempFixture::new("prove-nometa-b");
    let no_meta_after = TempFixture::new("prove-nometa-a");
    no_meta_before.write("review_threads.jsonl", before_threads);
    no_meta_after.write("review_threads.jsonl", "");
    let r4 = call_tool_raw(
        &mut server,
        4,
        "ur_prove_fix",
        &format!(
            r#"{{"before_dir":{},"after_dir":{},"fingerprints":["fp-fixed"]}}"#,
            to_json_string(&JsonValue::Str(no_meta_before.path().display().to_string())),
            to_json_string(&JsonValue::Str(no_meta_after.path().display().to_string()))
        ),
    );
    let (p4, err) = unwrap_tool_payload(&r4);
    assert!(!err);
    assert_eq!(
        p4.get("all_verified").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        p4.get("before_test_count").and_then(JsonValue::as_u64),
        Some(0)
    );
    assert_eq!(
        p4.get("after_test_count").and_then(JsonValue::as_u64),
        Some(0)
    );
}

#[test]
fn hub_layout_default_home_and_missing_workspace_errors() {
    let hub = TempFixture::new("hub");
    write_full_fixture(&hub, "review/");

    // Default UNDOCY_WORKSPACE_HOME resolves <home>/review/ first.
    let mut server = McpServer::new(Some(hub.path().to_path_buf()));
    let resp = call_tool_raw(&mut server, 1, "ur_health_summary", "{}");
    let (payload, is_err) = unwrap_tool_payload(&resp);
    assert!(!is_err);
    assert_eq!(
        payload.get("verdict").and_then(JsonValue::as_str),
        Some("BLOCK")
    );

    // Explicit Hub project root also resolves review/.
    let ws = to_json_string(&JsonValue::Str(hub.path().display().to_string()));
    let resp2 = call_tool_raw(
        &mut server,
        2,
        "ur_health_summary",
        &format!(r#"{{"workspace":{ws}}}"#),
    );
    let (_, is_err) = unwrap_tool_payload(&resp2);
    assert!(!is_err);

    // Missing workspace returns structured isError=true with -32001 and scan hint.
    let empty = TempFixture::new("empty");
    let missing_ws = to_json_string(&JsonValue::Str(empty.path().display().to_string()));
    let mut no_home = McpServer::new(None);
    let miss_resp = call_tool_raw(
        &mut no_home,
        3,
        "ur_health_summary",
        &format!(r#"{{"workspace":{missing_ws}}}"#),
    );
    let (miss_payload, is_err) = unwrap_tool_payload(&miss_resp);
    assert!(is_err);
    assert_eq!(
        miss_payload.get("code").and_then(JsonValue::as_i64),
        Some(-32001)
    );
    assert!(
        miss_payload
            .get("error")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .contains("undocy-review scan")
    );

    // Omitted workspace without UNDOCY_WORKSPACE_HOME returns clean isError=true.
    let no_home_resp = call_tool_raw(&mut no_home, 4, "ur_health_summary", "{}");
    let (_, is_err) = unwrap_tool_payload(&no_home_resp);
    assert!(is_err);
}

#[test]
fn newline_delimited_stdio_framing_and_error_recovery() {
    let input = concat!(
        "\n",
        "   \r\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        "{bad json\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        "\n"
    );
    let mut reader = Cursor::new(input.as_bytes());
    let mut output = Vec::new();
    let mut server = McpServer::new(None);

    run_stdio_loop(&mut reader, &mut output, &mut server).expect("newline stdio loop");
    let out_str = String::from_utf8(output).expect("valid utf8 stdout");
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 3, "notification must emit zero lines");

    let r1 = parse_json(lines[0]).expect("line 0");
    assert_eq!(r1.get("id").and_then(JsonValue::as_i64), Some(1));
    let r2 = parse_json(lines[1]).expect("line 1");
    assert_eq!(
        r2.get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_PARSE)
    );
    let r3 = parse_json(lines[2]).expect("line 2");
    assert_eq!(r3.get("id").and_then(JsonValue::as_i64), Some(2));
}

#[test]
fn content_length_stdio_framing_and_notification_silence() {
    fn frame(msg: &str) -> String {
        format!("Content-Length: {}\r\n\r\n{}", msg.len(), msg)
    }

    let m1 = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#;
    let m2 = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let m3 = r#"{"jsonrpc":"2.0","id":"✓","method":"ping"}"#;
    let stream = format!("\r\n{}{}{}", frame(m1), frame(m2), frame(m3));

    let mut reader = Cursor::new(stream.as_bytes());
    let mut output = Vec::new();
    let mut server = McpServer::new(None);

    run_stdio_loop(&mut reader, &mut output, &mut server).expect("content-length stdio loop");

    let mut out_reader = Cursor::new(output.as_slice());
    let mut mode: Option<FramingMode> = None;
    let (fm1, body1) = read_frame(&mut out_reader, &mut mode)
        .expect("read reply 1")
        .expect("reply 1 present");
    assert_eq!(fm1, FramingMode::ContentLength);
    let v1 = parse_json(&body1).expect("reply 1 json");
    assert_eq!(v1.get("id").and_then(JsonValue::as_i64), Some(1));

    let (fm2, body2) = read_frame(&mut out_reader, &mut mode)
        .expect("read reply 2")
        .expect("reply 2 present");
    assert_eq!(fm2, FramingMode::ContentLength);
    let v2 = parse_json(&body2).expect("reply 2 json");
    assert_eq!(v2.get("id").and_then(JsonValue::as_str), Some("✓"));

    assert!(
        read_frame(&mut out_reader, &mut mode)
            .expect("eof check")
            .is_none(),
        "only 2 replies expected"
    );
}

#[test]
fn oversized_newline_frame_stays_aligned_for_next_request() {
    let mut bytes = vec![b'x'; MAX_MESSAGE_BYTES + 128];
    bytes.push(b'\n');
    bytes.extend_from_slice(br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#);
    bytes.push(b'\n');

    let mut reader = Cursor::new(bytes);
    let mut output = Vec::new();
    let mut server = McpServer::new(None);

    run_stdio_loop(&mut reader, &mut output, &mut server).expect("oversized newline recovery");
    let out_str = String::from_utf8(output).expect("valid utf8 stdout");
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 2);

    let err_resp = parse_json(lines[0]).expect("oversize error json");
    assert_eq!(
        err_resp
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_INVALID_REQUEST)
    );
    let ping_resp = parse_json(lines[1]).expect("subsequent ping json");
    assert_eq!(ping_resp.get("id").and_then(JsonValue::as_i64), Some(7));
}

#[test]
fn framing_edge_cases_and_corrupt_artifacts_fail_cleanly() {
    // 1. Invalid UTF-8 in newline framing emits -32700 and continues cleanly.
    let mut bad_utf8 = vec![0xFFu8, 0xFE, b'\n'];
    bad_utf8.extend_from_slice(br#"{"jsonrpc":"2.0","id":8,"method":"ping"}"#);
    bad_utf8.push(b'\n');
    let mut r = Cursor::new(bad_utf8);
    let mut out = Vec::new();
    let mut server = McpServer::new(None);
    run_stdio_loop(&mut r, &mut out, &mut server).expect("invalid utf8 recovery");
    let out_str = String::from_utf8(out).expect("utf8 output");
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        parse_json(lines[0])
            .expect("line 0")
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_PARSE)
    );
    assert_eq!(
        parse_json(lines[1])
            .expect("line 1")
            .get("id")
            .and_then(JsonValue::as_i64),
        Some(8)
    );

    // 2. Content-Length with additional Content-Type header works cleanly.
    let body = r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#;
    let stream = format!(
        "Content-Length: {}\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{body}",
        body.len()
    );
    let mut r2 = Cursor::new(stream.as_bytes());
    let mut out2 = Vec::new();
    run_stdio_loop(&mut r2, &mut out2, &mut server).expect("cl with content-type");
    let mut reader2 = Cursor::new(out2.as_slice());
    let mut mode2 = None;
    let (fm, reply_body) = read_frame(&mut reader2, &mut mode2)
        .expect("read reply")
        .expect("reply present");
    assert_eq!(fm, FramingMode::ContentLength);
    assert_eq!(
        parse_json(&reply_body)
            .expect("reply json")
            .get("id")
            .and_then(JsonValue::as_i64),
        Some(9)
    );

    // 3. Malformed Content-Length header emits -32700 and terminates cleanly.
    let bad_hdr = b"Content-Length: abc\r\n\r\n{}";
    let mut r3 = Cursor::new(&bad_hdr[..]);
    let mut out3 = Vec::new();
    run_stdio_loop(&mut r3, &mut out3, &mut server).expect("malformed header exit");
    let mut reader3 = Cursor::new(out3.as_slice());
    let mut mode3 = None;
    let (_, err_body) = read_frame(&mut reader3, &mut mode3)
        .expect("read err frame")
        .expect("err frame present");
    assert_eq!(
        parse_json(&err_body)
            .expect("err json")
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_PARSE)
    );

    // 4. Error responses redact secret canaries even on invalid-params (-32602).
    let leak_resp = call_tool_raw(
        &mut server,
        10,
        "ur_query_findings",
        &format!(r#"{{"pillar":"{CANARY_AWS}"}}"#),
    );
    assert_no_canaries(&to_json_string(&leak_resp));
    assert_eq!(
        leak_resp
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_INVALID_PARAMS)
    );

    // 5. Optional review_hotspots.json absence succeeds; corrupt threads/verdict return isError.
    let no_hotspots = TempFixture::new("no-hotspots");
    no_hotspots.write(
        "review_verdict.json",
        r#"{"verdict":"APPROVE","final_score":95,"raw_score":95.0,"cap_applied":100,"pillars":[]}"#,
    );
    no_hotspots.write("review_threads.jsonl", "\u{FEFF}{bad jsonl line\n");
    let ws = to_json_string(&JsonValue::Str(no_hotspots.path().display().to_string()));
    let (h_payload, h_err) = unwrap_tool_payload(&call_tool_raw(
        &mut server,
        11,
        "ur_health_summary",
        &format!(r#"{{"workspace":{ws}}}"#),
    ));
    assert!(!h_err);
    assert_eq!(
        h_payload
            .get("hotspots")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(0)
    );

    let (q_payload, q_err) = unwrap_tool_payload(&call_tool_raw(
        &mut server,
        12,
        "ur_query_findings",
        &format!(r#"{{"workspace":{ws}}}"#),
    ));
    assert!(q_err);
    assert!(
        q_payload
            .get("error")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .contains("line 1")
    );
}

#[test]
fn explicit_null_request_id_is_rejected_with_invalid_request() {
    let mut server = McpServer::new(None);
    let resp = send_json(
        &mut server,
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
    );
    assert_eq!(
        resp.get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(ERR_INVALID_REQUEST)
    );
}

#[test]
fn synthesize_poc_rejects_traversal_absolute_drive_and_null_paths() {
    let mut server = McpServer::new(None);
    let bad_paths = [
        "../../etc/passwd",
        "a/../b.py",
        "..",
        r"foo\..\bar.rs",
        "/etc/passwd",
        r"\\server\share\file.py",
        r"C:\Windows\win.ini",
        "c:/users/secret.py",
        "file.py:stream",
        "src/bad\0.py",
    ];
    for (idx, bad) in bad_paths.iter().enumerate() {
        let path_json = to_json_string(&JsonValue::Str((*bad).to_owned()));
        let resp = call_tool_raw(
            &mut server,
            idx as i64 + 100,
            "ur_synthesize_poc",
            &format!(r#"{{"file_path":{path_json},"rule_id":"PAT-PY-EVAL","line":1}}"#),
        );
        assert_eq!(
            resp.get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_i64),
            Some(ERR_INVALID_PARAMS),
            "expected -32602 for bad file_path {bad:?}: {resp:?}"
        );
    }

    let ok_resp = call_tool_raw(
        &mut server,
        200,
        "ur_synthesize_poc",
        r#"{"file_path":"src\\app.py","rule_id":"PAT-PY-EVAL","line":12}"#,
    );
    let (payload, is_err) = unwrap_tool_payload(&ok_resp);
    assert!(!is_err);
    assert_eq!(
        payload.get("safe_to_execute").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert!(
        payload
            .get("script")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .contains("src/app.py"),
        "expected normalized relative path in script: {payload:?}"
    );
}
