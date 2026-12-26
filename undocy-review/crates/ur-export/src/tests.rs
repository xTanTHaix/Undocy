use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ur_core::json::{JsonValue, parse_json};
use ur_core::{
    CloneCluster, CloneMember, CutEdge, Finding, GraphCycle, GraphSummary, HotspotEntry,
    LayerViolation, Pillar, PillarScore, RedactionConfig, SanitizerMask, Severity, Span,
    TaintLevel, TaintStep, TaintTrace, Verdict, VerdictLabel,
};

use super::*;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ur_export_test_{}_{}_{}",
            std::process::id(),
            seq,
            label
        ));
        fs::create_dir_all(&dir).expect("create temp export dir");
        Self { path: dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn canary_akia() -> String {
    format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE")
}

fn canary_ghp() -> String {
    format!("{}{}", "ghp_", "9a8b7c6d5e4f3g2h1i0jKLMNOPQRSTUVWXYZ")
}

fn canary_pem() -> (String, String) {
    let body = "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M";
    let pem = format!("-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----");
    (body.to_owned(), pem)
}

fn sample_verdict() -> Verdict {
    let mut by_severity = BTreeMap::new();
    by_severity.insert("critical".to_owned(), 1);
    by_severity.insert("high".to_owned(), 1);
    by_severity.insert("medium".to_owned(), 1);
    by_severity.insert("low".to_owned(), 1);
    by_severity.insert("info".to_owned(), 1);

    Verdict {
        schema_version: "1.0".to_owned(),
        tool_version: "0.1.0".to_owned(),
        repo_name: "demo-repo".to_owned(),
        timestamp_rfc3339: "2026-12-24T12:00:00Z".to_owned(),
        sloc: 1200,
        files_scanned: 14,
        raw_score: 76.5,
        final_score: 69,
        cap_applied: 69,
        critical_count: 1,
        cap_reason: Some("1 unresolved critical finding caps score at 69".to_owned()),
        verdict: VerdictLabel::RequestChanges,
        pillars: vec![
            PillarScore {
                pillar: Pillar::Security,
                weight: 0.30,
                lambda: 0.055,
                raw_penalty: 30.0,
                density: 25.0,
                score: 25.3,
                finding_count: 2,
            },
            PillarScore {
                pillar: Pillar::Hygiene,
                weight: 0.10,
                lambda: 0.030,
                raw_penalty: 2.0,
                density: 1.67,
                score: 95.1,
                finding_count: 1,
            },
        ],
        findings_count: 5,
        by_severity,
        hotspots_count: 2,
        cycles_count: 1,
        clones_count: 1,
        layer_violations_count: 1,
        degraded_notes: vec![
            "git history shallow; churn estimated from last 10 commits".to_owned(),
        ],
    }
}

fn sample_findings() -> Vec<Finding> {
    vec![
        Finding {
            fingerprint: "1111222233334444".to_owned(),
            rule_id: "SEC-SQLI-001".to_owned(),
            pillar: Pillar::Security,
            severity: Severity::Critical,
            title: "SQL injection in query builder".to_owned(),
            message: "Untrusted input concatenated into SQL query.".to_owned(),
            span: Span {
                file: r"src\db\query.rs".to_owned(),
                start_byte: 100,
                end_byte: 145,
                start_line: 12,
                start_col: 5,
                end_line: 12,
                end_col: 42,
            },
            symbol: Some("run_query".to_owned()),
            snippet: "let q = format!(\"SELECT * FROM users WHERE name = '{}'\", user);".to_owned(),
            taint_trace: Some(TaintTrace {
                source: "http_param(user)".to_owned(),
                sink: "db.execute(q)".to_owned(),
                required_sanitizer: SanitizerMask::SQL_PARAM,
                missing_sanitizer: SanitizerMask::SQL_PARAM,
                steps: vec![TaintStep {
                    kind: "source".to_owned(),
                    symbol: "user".to_owned(),
                    span: Span::synthetic("src/db/query.rs", 10),
                    level: TaintLevel::Tainted,
                    mask: SanitizerMask::NONE,
                    note: "entered from request parameter".to_owned(),
                }],
            }),
            tags: vec!["taint".to_owned(), "sql".to_owned()],
            remediation: Some("Use bound query parameters.".to_owned()),
        },
        Finding {
            fingerprint: "aaaa222233334444".to_owned(),
            rule_id: "SEC-CMDI-001".to_owned(),
            pillar: Pillar::Security,
            severity: Severity::High,
            title: "Command injection".to_owned(),
            message: "Shell command includes user value.".to_owned(),
            span: Span::synthetic("src/cli.py", 20),
            symbol: Some("run_cmd".to_owned()),
            snippet: "```python\nos.system(cmd)\n```".to_owned(),
            taint_trace: None,
            tags: vec!["shell".to_owned()],
            remediation: Some("Pass explicit argv list without shell=True.".to_owned()),
        },
        Finding {
            fingerprint: "bbbb222233334444".to_owned(),
            rule_id: "PAT-RS-UNWRAP".to_owned(),
            pillar: Pillar::Hygiene,
            severity: Severity::Medium,
            title: "Bare unwrap".to_owned(),
            message: "Avoid bare .unwrap().".to_owned(),
            span: Span::synthetic("src/lib.rs", 30),
            symbol: None,
            snippet: "x.unwrap()".to_owned(),
            taint_trace: None,
            tags: vec!["hygiene".to_owned()],
            remediation: None,
        },
        Finding {
            fingerprint: "cccc222233334444".to_owned(),
            rule_id: "CUSTOM-LOW-001".to_owned(),
            pillar: Pillar::Complexity,
            severity: Severity::Low,
            title: "Minor nesting".to_owned(),
            message: "Consider flattening branch.".to_owned(),
            span: Span::synthetic("src/util.rs", 5),
            symbol: Some("helper".to_owned()),
            snippet: "if a { if b { } }".to_owned(),
            taint_trace: None,
            tags: Vec::new(),
            remediation: Some("Use early returns.".to_owned()),
        },
        Finding {
            fingerprint: "dddd222233334444".to_owned(),
            rule_id: "CUSTOM-INFO-001".to_owned(),
            pillar: Pillar::Architecture,
            severity: Severity::Info,
            title: "Informational note".to_owned(),
            message: "Module exports 10 items.".to_owned(),
            span: Span {
                file: "src/mod.rs".to_owned(),
                start_byte: 0,
                end_byte: 0,
                start_line: 0,
                start_col: 0,
                end_line: 0,
                end_col: 0,
            },
            symbol: None,
            snippet: String::new(),
            taint_trace: None,
            tags: Vec::new(),
            remediation: None,
        },
    ]
}

fn sample_graph() -> GraphSummary {
    GraphSummary {
        node_count: 3,
        edge_count: 3,
        nodes: vec![
            "src/c.rs".to_owned(),
            "src/a.rs".to_owned(),
            "src/b.rs".to_owned(),
        ],
        edges: vec![
            ("src/b.rs".to_owned(), "src/a.rs".to_owned()),
            ("src/a.rs".to_owned(), "src/b.rs".to_owned()),
            ("src/a.rs".to_owned(), "src/c.rs".to_owned()),
        ],
        cycles: vec![GraphCycle {
            scc_id: "SCC-1".to_owned(),
            nodes: vec!["src/b.rs".to_owned(), "src/a.rs".to_owned()],
            edges: vec![
                ("src/a.rs".to_owned(), "src/b.rs".to_owned()),
                ("src/b.rs".to_owned(), "src/a.rs".to_owned()),
            ],
            recommended_cut: Some(CutEdge {
                from: "src/b.rs".to_owned(),
                to: "src/a.rs".to_owned(),
                shared_cycles: 1,
                fan_out_from: 2,
                fan_in_to: 1,
                cut_impact: 0.75,
            }),
        }],
        layer_violations: vec![LayerViolation {
            from_file: "src/domain/order.rs".to_owned(),
            to_file: "src/infra/db.rs".to_owned(),
            from_layer: "domain".to_owned(),
            to_layer: "infra".to_owned(),
            rule: "domain -> infra".to_owned(),
            span: Span::synthetic("src/domain/order.rs", 3),
        }],
    }
}

fn sample_hotspots() -> Vec<HotspotEntry> {
    vec![
        HotspotEntry {
            file: "src/b.rs".to_owned(),
            commit_frequency: 12,
            cognitive_complexity: 18,
            hotspot_index: 216,
            sloc: 190,
            churn_lines: 420,
        },
        HotspotEntry {
            file: "src/a.rs".to_owned(),
            commit_frequency: 30,
            cognitive_complexity: 25,
            hotspot_index: 750,
            sloc: 310,
            churn_lines: 980,
        },
    ]
}

fn sample_clones() -> Vec<CloneCluster> {
    vec![CloneCluster {
        cluster_id: "CLONE-001".to_owned(),
        similarity: 0.92,
        members: vec![
            CloneMember {
                file: "src/b.rs".to_owned(),
                function: "dup_fn".to_owned(),
                span: Span::synthetic("src/b.rs", 40),
                token_count: 64,
            },
            CloneMember {
                file: "src/a.rs".to_owned(),
                function: "orig_fn".to_owned(),
                span: Span::synthetic("src/a.rs", 10),
                token_count: 64,
            },
        ],
    }]
}

fn extract_embedded_html_json(html: &str) -> (&str, JsonValue) {
    let open = "<script id=\"ur-data\" type=\"application/json\">";
    let start = html
        .find(open)
        .expect("HTML must contain ur-data script tag")
        + open.len();
    let end = html[start..]
        .find("</script>")
        .expect("ur-data script tag must be closed")
        + start;
    let raw_json = &html[start..end];
    let parsed = parse_json(raw_json).expect("ur-data payload must be strict valid JSON");
    (raw_json, parsed)
}

#[test]
fn escape_html_escapes_all_special_entities() {
    assert_eq!(escape_html("&<>\"'plain"), "&amp;&lt;&gt;&quot;&#39;plain");
    assert_eq!(escape_html(""), "");
}

#[test]
fn export_format_parsing_and_filtering() {
    assert_eq!(
        ExportFormat::from_str_loose("json"),
        Some(ExportFormat::Json)
    );
    assert_eq!(
        ExportFormat::from_str_loose(" JSONL "),
        Some(ExportFormat::Json)
    );
    assert_eq!(ExportFormat::from_str_loose("Md"), Some(ExportFormat::Md));
    assert_eq!(
        ExportFormat::from_str_loose("markdown"),
        Some(ExportFormat::Md)
    );
    assert_eq!(
        ExportFormat::from_str_loose("SARIF"),
        Some(ExportFormat::Sarif)
    );
    assert_eq!(
        ExportFormat::from_str_loose("html"),
        Some(ExportFormat::Html)
    );
    assert_eq!(
        ExportFormat::from_str_loose("htm"),
        Some(ExportFormat::Html)
    );
    assert_eq!(ExportFormat::from_str_loose("ALL"), Some(ExportFormat::All));
    assert_eq!(ExportFormat::from_str_loose("xml"), None);

    let verdict = sample_verdict();
    let findings = sample_findings();
    let graph = sample_graph();
    let hotspots = sample_hotspots();
    let clones = sample_clones();
    let cfg = RedactionConfig::default();
    let bundle = ExportBundle {
        verdict: &verdict,
        findings: &findings,
        graph: &graph,
        hotspots: &hotspots,
        clones: &clones,
        redact_cfg: &cfg,
        max_html_bytes: DEFAULT_MAX_HTML_BYTES,
    };

    let cases = [
        (
            "json",
            ExportFormat::Json,
            vec![
                FILE_VERDICT_JSON,
                FILE_THREADS_JSONL,
                FILE_GRAPH_JSON,
                FILE_HOTSPOTS_JSON,
            ],
        ),
        ("md", ExportFormat::Md, vec![FILE_MARKDOWN]),
        ("sarif", ExportFormat::Sarif, vec![FILE_SARIF]),
        ("html", ExportFormat::Html, vec![FILE_HTML]),
    ];

    for (label, fmt, expected_names) in cases {
        let dir = TempDirGuard::new(label);
        let paths = export_all(&dir.path, &bundle, fmt).expect("export must succeed");
        let actual_names: Vec<&str> = paths
            .iter()
            .map(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .expect("utf8 filename")
            })
            .collect();
        assert_eq!(actual_names, expected_names, "mismatch for format {label}");
        for p in &paths {
            assert!(p.is_file(), "expected file {}", p.display());
        }
        let entries = fs::read_dir(&dir.path).expect("read dir").count();
        assert_eq!(
            entries,
            expected_names.len(),
            "unexpected extra files in {label}"
        );
    }
}

#[test]
fn export_all_writes_seven_valid_artifacts() {
    let dir = TempDirGuard::new("all");
    let verdict = sample_verdict();
    let findings = sample_findings();
    let graph = sample_graph();
    let hotspots = sample_hotspots();
    let clones = sample_clones();
    let cfg = RedactionConfig::default();
    let bundle = ExportBundle {
        verdict: &verdict,
        findings: &findings,
        graph: &graph,
        hotspots: &hotspots,
        clones: &clones,
        redact_cfg: &cfg,
        max_html_bytes: DEFAULT_MAX_HTML_BYTES,
    };

    let paths = export_all(&dir.path, &bundle, ExportFormat::All).expect("export_all must succeed");
    assert_eq!(paths.len(), 7);

    // 1. review_verdict.json
    let verdict_text = fs::read_to_string(dir.path.join(FILE_VERDICT_JSON)).expect("read verdict");
    let verdict_json = parse_json(&verdict_text).expect("valid verdict JSON");
    assert_eq!(
        verdict_json
            .get("schema_version")
            .and_then(JsonValue::as_str),
        Some("1.0")
    );
    assert_eq!(
        verdict_json.get("verdict").and_then(JsonValue::as_str),
        Some("REQUEST_CHANGES")
    );
    assert_eq!(
        verdict_json.get("final_score").and_then(JsonValue::as_i64),
        Some(69)
    );
    assert_eq!(
        verdict_json.get("clones_count").and_then(JsonValue::as_i64),
        Some(1)
    );
    for key in [
        "schema_version",
        "tool_version",
        "repo_name",
        "timestamp_rfc3339",
        "sloc",
        "files_scanned",
        "raw_score",
        "final_score",
        "cap_applied",
        "critical_count",
        "cap_reason",
        "verdict",
        "pillars",
        "findings_count",
        "by_severity",
        "hotspots_count",
        "cycles_count",
        "clones_count",
        "layer_violations_count",
        "degraded_notes",
    ] {
        assert!(verdict_json.get(key).is_some(), "missing verdict key {key}");
    }

    // 2. review_threads.jsonl
    let threads_text = fs::read_to_string(dir.path.join(FILE_THREADS_JSONL)).expect("read threads");
    let lines: Vec<&str> = threads_text.lines().collect();
    assert_eq!(lines.len(), findings.len());
    let first_thread = parse_json(lines[0]).expect("valid JSONL line 0");
    assert_eq!(
        first_thread.get("severity").and_then(JsonValue::as_str),
        Some("critical")
    );
    assert!(first_thread.get("taint_trace").is_some());
    assert!(first_thread.get("tags").is_some());
    assert!(first_thread.get("remediation").is_some());
    assert!(first_thread.get("symbol").is_some());
    assert!(first_thread.get("snippet").is_some());
    assert!(first_thread.get("span").is_some());
    for line in &lines[1..] {
        parse_json(line).expect("each JSONL line must parse");
    }

    // 3. review_graph.json (includes clones)
    let graph_text = fs::read_to_string(dir.path.join(FILE_GRAPH_JSON)).expect("read graph");
    let graph_json = parse_json(&graph_text).expect("valid graph JSON");
    assert_eq!(
        graph_json.get("node_count").and_then(JsonValue::as_i64),
        Some(3)
    );
    assert_eq!(
        graph_json.get("edge_count").and_then(JsonValue::as_i64),
        Some(3)
    );
    assert_eq!(
        graph_json
            .get("cycles")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(1)
    );
    assert!(
        graph_json
            .get("cycles")
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr[0].get("recommended_cut"))
            .is_some()
    );
    assert_eq!(
        graph_json
            .get("layer_violations")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(1)
    );
    assert_eq!(
        graph_json
            .get("clones")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(1)
    );

    // 4. review_hotspots.json
    let hotspots_text =
        fs::read_to_string(dir.path.join(FILE_HOTSPOTS_JSON)).expect("read hotspots");
    let hotspots_json = parse_json(&hotspots_text).expect("valid hotspots JSON");
    let hs_arr = hotspots_json
        .get("hotspots")
        .and_then(JsonValue::as_array)
        .expect("hotspots array");
    assert_eq!(hs_arr.len(), 2);
    assert_eq!(
        hs_arr[0].get("file").and_then(JsonValue::as_str),
        Some("src/a.rs")
    );
    assert_eq!(
        hotspots_json
            .get("degraded_notes")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(1)
    );

    // 5. review.sarif (strict SARIF 2.1.0)
    let sarif_text = fs::read_to_string(dir.path.join(FILE_SARIF)).expect("read sarif");
    let sarif_json = parse_json(&sarif_text).expect("valid SARIF JSON");
    assert_eq!(
        sarif_json.get("version").and_then(JsonValue::as_str),
        Some("2.1.0")
    );
    assert!(
        sarif_json
            .get("$schema")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| s.contains("sarif-2.1.0"))
    );
    let run = &sarif_json
        .get("runs")
        .and_then(JsonValue::as_array)
        .expect("runs array")[0];
    let driver = run
        .get("tool")
        .and_then(|t| t.get("driver"))
        .expect("tool.driver");
    assert_eq!(
        driver.get("name").and_then(JsonValue::as_str),
        Some("undocy-review")
    );
    assert_eq!(
        driver.get("version").and_then(JsonValue::as_str),
        Some("0.1.0")
    );
    let rules = driver
        .get("rules")
        .and_then(JsonValue::as_array)
        .expect("rules array");
    let sqli_rule = rules
        .iter()
        .find(|r| r.get("id").and_then(JsonValue::as_str) == Some("SEC-SQLI-001"))
        .expect("SEC-SQLI-001 rule present");
    assert!(
        sqli_rule
            .get("help")
            .and_then(|h| h.get("text"))
            .and_then(JsonValue::as_str)
            .is_some_and(|t| t.contains("CWE-89") && t.contains("Safe fix:"))
    );

    let results = run
        .get("results")
        .and_then(JsonValue::as_array)
        .expect("results array");
    assert_eq!(results.len(), 5);
    assert_eq!(
        results[0].get("level").and_then(JsonValue::as_str),
        Some("error")
    );
    assert_eq!(
        results[1].get("level").and_then(JsonValue::as_str),
        Some("error")
    );
    assert_eq!(
        results[2].get("level").and_then(JsonValue::as_str),
        Some("warning")
    );
    assert_eq!(
        results[3].get("level").and_then(JsonValue::as_str),
        Some("note")
    );
    assert_eq!(
        results[4].get("level").and_then(JsonValue::as_str),
        Some("note")
    );
    // Backslash URI normalization and zero-line clamping.
    let sqli_phys = results[0]
        .get("locations")
        .and_then(JsonValue::as_array)
        .and_then(|a| a[0].get("physicalLocation"))
        .expect("physicalLocation");
    assert_eq!(
        sqli_phys
            .get("artifactLocation")
            .and_then(|a| a.get("uri"))
            .and_then(JsonValue::as_str),
        Some("src/db/query.rs")
    );
    assert!(
        results[0]
            .get("partialFingerprints")
            .and_then(|p| p.get("primaryLocationLineHash"))
            .and_then(JsonValue::as_str)
            .is_some_and(|h| !h.is_empty())
    );
    let info_region = results[4]
        .get("locations")
        .and_then(JsonValue::as_array)
        .and_then(|a| a[0].get("physicalLocation"))
        .and_then(|p| p.get("region"))
        .expect("info region");
    assert_eq!(
        info_region.get("startLine").and_then(JsonValue::as_i64),
        Some(1)
    );
    assert_eq!(
        info_region.get("startColumn").and_then(JsonValue::as_i64),
        Some(1)
    );
    assert!(results[0].get("codeFlows").is_some());

    // 6. review_report.md
    let md_text = fs::read_to_string(dir.path.join(FILE_MARKDOWN)).expect("read markdown");
    assert!(md_text.contains("# Undocy Review Report"));
    assert!(md_text.contains("## Pillar Scores"));
    assert!(md_text.contains("## Critical Cap Reason"));
    assert!(md_text.contains("## Top Hotspots"));
    assert!(md_text.contains("## Architecture"));
    assert!(md_text.contains("## Clone Clusters"));
    assert!(md_text.contains("## Degraded Notes"));
    // Snippet containing triple backticks must be wrapped in a 4-backtick fence.
    assert!(md_text.contains("````\n```python"));

    // 7. review_report.html
    let html_text = fs::read_to_string(dir.path.join(FILE_HTML)).expect("read html");
    assert!(html_text.len() <= DEFAULT_MAX_HTML_BYTES);
    let lower_html = html_text.to_ascii_lowercase();
    assert!(!lower_html.contains("http://"));
    assert!(!lower_html.contains("https://"));
    let (_, html_json) = extract_embedded_html_json(&html_text);
    assert_eq!(
        html_json.get("truncated").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        html_json.get("total_findings").and_then(JsonValue::as_i64),
        Some(5)
    );
}

#[test]
fn zero_secret_leak_across_all_seven_artifacts() {
    let akia = canary_akia();
    let ghp = canary_ghp();
    let (pem_body, pem) = canary_pem();
    let cfg = RedactionConfig::default();

    let mut verdict = sample_verdict();
    verdict.repo_name = format!("repo-{akia}");
    verdict.cap_reason = Some(format!("cap due to {ghp}"));
    verdict.degraded_notes = vec![format!("note leaked {pem}")];

    let findings = vec![Finding {
        fingerprint: format!("fp_{akia}"),
        rule_id: "SEC-SECRET-001".to_owned(),
        pillar: Pillar::Security,
        severity: Severity::Critical,
        title: format!("Secret {akia}"),
        message: format!("Token {ghp} found"),
        span: Span::synthetic(format!("src/{akia}/key.rs"), 7),
        symbol: Some(format!("sym_{ghp}")),
        snippet: format!("const K = \"{pem}\";"),
        taint_trace: Some(TaintTrace {
            source: format!("src({akia})"),
            sink: format!("sink({ghp})"),
            required_sanitizer: SanitizerMask::NONE,
            missing_sanitizer: SanitizerMask::NONE,
            steps: vec![TaintStep {
                kind: "copy".to_owned(),
                symbol: format!("tmp_{akia}"),
                span: Span::synthetic(format!("src/{ghp}.rs"), 8),
                level: TaintLevel::Tainted,
                mask: SanitizerMask::NONE,
                note: format!("carried {pem}"),
            }],
        }),
        tags: vec![format!("tag_{akia}")],
        remediation: Some(format!("Rotate {ghp} and {akia}")),
    }];

    let graph = GraphSummary {
        node_count: 2,
        edge_count: 2,
        nodes: vec![format!("src/{akia}.rs"), format!("src/{ghp}.rs")],
        edges: vec![
            (format!("src/{akia}.rs"), format!("src/{ghp}.rs")),
            (format!("src/{ghp}.rs"), format!("src/{akia}.rs")),
        ],
        cycles: vec![GraphCycle {
            scc_id: format!("SCC-{akia}"),
            nodes: vec![format!("src/{akia}.rs"), format!("src/{ghp}.rs")],
            edges: vec![(format!("src/{akia}.rs"), format!("src/{ghp}.rs"))],
            recommended_cut: Some(CutEdge {
                from: format!("src/{akia}.rs"),
                to: format!("src/{ghp}.rs"),
                shared_cycles: 1,
                fan_out_from: 1,
                fan_in_to: 1,
                cut_impact: 0.5,
            }),
        }],
        layer_violations: vec![LayerViolation {
            from_file: format!("src/{akia}.rs"),
            to_file: format!("src/{ghp}.rs"),
            from_layer: format!("layer_{akia}"),
            to_layer: format!("layer_{ghp}"),
            rule: format!("forbid_{pem}"),
            span: Span::synthetic(format!("src/{akia}.rs"), 1),
        }],
    };

    let hotspots = vec![HotspotEntry {
        file: format!("src/{akia}_{ghp}.rs"),
        commit_frequency: 10,
        cognitive_complexity: 20,
        hotspot_index: 200,
        sloc: 100,
        churn_lines: 50,
    }];

    let clones = vec![CloneCluster {
        cluster_id: format!("CLONE-{akia}"),
        similarity: 0.99,
        members: vec![CloneMember {
            file: format!("src/{ghp}.rs"),
            function: format!("fn_{akia}"),
            span: Span::synthetic(format!("src/{pem_body}.rs"), 2),
            token_count: 30,
        }],
    }];

    let bundle = ExportBundle {
        verdict: &verdict,
        findings: &findings,
        graph: &graph,
        hotspots: &hotspots,
        clones: &clones,
        redact_cfg: &cfg,
        max_html_bytes: DEFAULT_MAX_HTML_BYTES,
    };

    let dir = TempDirGuard::new("canary");
    let paths = export_all(&dir.path, &bundle, ExportFormat::All).expect("export must succeed");
    assert_eq!(paths.len(), 7);

    for path in paths {
        let text = fs::read_to_string(&path).expect("read exported artifact");
        for secret in [&akia, &ghp, &pem_body, "PRIVATE KEY"] {
            assert!(
                !text.contains(secret),
                "canary secret leaked in {}",
                path.display()
            );
        }
        assert!(
            text.contains("[REDACTED:len="),
            "expected redaction placeholder in {}",
            path.display()
        );
    }
}

#[test]
fn html_neutralizes_xss_unicode_line_separators_and_external_urls() {
    let xss = "</script><img src=x onerror=alert(1)>";
    let extra = "https://evil.example/steal http://tracker.invalid/p\u{2028}line\u{2029}end";

    let mut verdict = sample_verdict();
    verdict.repo_name = format!("repo {xss} {extra}");
    verdict.cap_reason = Some(format!("cap {xss} {extra}"));
    verdict.degraded_notes = vec![format!("note {xss} {extra}")];

    let findings = vec![Finding {
        fingerprint: "9999888877776666".to_owned(),
        rule_id: "SEC-SQLI-001".to_owned(),
        pillar: Pillar::Security,
        severity: Severity::Critical,
        title: format!("title {xss}"),
        message: format!("msg {xss} {extra}"),
        span: Span::synthetic(format!("src/{xss}.rs"), 4),
        symbol: Some(format!("sym {xss}")),
        snippet: format!("let s = \"{xss} {extra}\";"),
        taint_trace: None,
        tags: vec!["xss".to_owned()],
        remediation: Some(format!("fix {xss} {extra}")),
    }];

    let graph = GraphSummary {
        node_count: 0,
        edge_count: 0,
        nodes: Vec::new(),
        edges: Vec::new(),
        cycles: Vec::new(),
        layer_violations: Vec::new(),
    };

    let cfg = RedactionConfig::default();
    let bundle = ExportBundle {
        verdict: &verdict,
        findings: &findings,
        graph: &graph,
        hotspots: &[],
        clones: &[],
        redact_cfg: &cfg,
        max_html_bytes: DEFAULT_MAX_HTML_BYTES,
    };

    let html = render_html(&bundle);
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<img"), "unescaped <img detected");
    assert!(!lower.contains("</script><img"), "script breakout detected");
    assert!(!lower.contains("http://"), "http:// URL leaked into HTML");
    assert!(!lower.contains("https://"), "https:// URL leaked into HTML");
    assert!(
        html.contains("&lt;/script&gt;&lt;img"),
        "expected escaped XSS payload in static HTML"
    );

    let (raw_json, parsed) = extract_embedded_html_json(&html);
    assert!(!raw_json.contains('\u{2028}'));
    assert!(!raw_json.contains('\u{2029}'));
    assert!(!raw_json.contains('<'));
    assert!(!raw_json.contains('>'));
    let f0 = &parsed
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("findings array")[0];
    assert!(
        f0.get("message")
            .and_then(JsonValue::as_str)
            .is_some_and(|m| m.contains(xss))
    );
}

#[test]
fn html_enforces_hard_byte_cap_with_two_thousand_findings() {
    let mut findings = Vec::with_capacity(2000);
    for i in 0..2000usize {
        let severity = match i % 5 {
            0 => Severity::Info,
            1 => Severity::Low,
            2 => Severity::Medium,
            3 => Severity::High,
            _ => Severity::Critical,
        };
        findings.push(Finding {
            fingerprint: format!("{i:016x}"),
            rule_id: "SEC-SQLI-001".to_owned(),
            pillar: Pillar::Security,
            severity,
            title: format!("Finding #{i} potential vulnerability in handler"),
            message: format!(
                "Detailed diagnostic message for item {i} describing untrusted data flow path across module boundaries."
            ),
            span: Span::synthetic(format!("src/module_{i}/handler.rs"), (i as u32) + 1),
            symbol: Some(format!("handle_{i}")),
            snippet: format!("execute_query(format!(\"SELECT id FROM tbl_{i} WHERE k = {{}}\", input_{i}));"),
            taint_trace: None,
            tags: vec!["scale".to_owned()],
            remediation: Some("Use parameterized queries everywhere.".to_owned()),
        });
    }

    let verdict = sample_verdict();
    let graph = sample_graph();
    let hotspots = sample_hotspots();
    let clones = sample_clones();
    let cfg = RedactionConfig::default();
    let bundle = ExportBundle {
        verdict: &verdict,
        findings: &findings,
        graph: &graph,
        hotspots: &hotspots,
        clones: &clones,
        redact_cfg: &cfg,
        max_html_bytes: DEFAULT_MAX_HTML_BYTES,
    };

    let html = render_html(&bundle);
    assert!(
        html.len() <= DEFAULT_MAX_HTML_BYTES,
        "HTML exceeded cap: {} > {}",
        html.len(),
        DEFAULT_MAX_HTML_BYTES
    );
    assert!(html.contains("Truncated: showing "));

    let (_, parsed) = extract_embedded_html_json(&html);
    assert_eq!(
        parsed.get("truncated").and_then(JsonValue::as_bool),
        Some(true)
    );
    let total = parsed
        .get("total_findings")
        .and_then(JsonValue::as_i64)
        .expect("total_findings");
    let included = parsed
        .get("included_findings")
        .and_then(JsonValue::as_i64)
        .expect("included_findings");
    let omitted = parsed
        .get("omitted_findings")
        .and_then(JsonValue::as_i64)
        .expect("omitted_findings");
    assert_eq!(total, 2000);
    assert!(included > 0);
    assert!(omitted > 0);
    assert_eq!(included + omitted, total);

    // Highest severity findings must be retained first.
    let embedded = parsed
        .get("findings")
        .and_then(JsonValue::as_array)
        .expect("findings array");
    assert_eq!(
        embedded[0].get("severity").and_then(JsonValue::as_str),
        Some("critical")
    );

    // Ultra-tiny budget invariant check.
    let tiny_bundle = ExportBundle {
        max_html_bytes: 120,
        ..bundle.clone()
    };
    let tiny_html = render_html(&tiny_bundle);
    assert!(tiny_html.len() <= 120);
}

#[test]
fn deterministic_outputs_across_repeated_and_reordered_inputs() {
    let verdict_a = sample_verdict();
    let mut verdict_b = sample_verdict();
    verdict_b.pillars.reverse();

    let findings_a = sample_findings();
    let mut findings_b = sample_findings();
    findings_b.reverse();

    let graph_a = sample_graph();
    let mut graph_b = sample_graph();
    graph_b.nodes.reverse();
    graph_b.edges.reverse();
    graph_b.cycles[0].nodes.reverse();
    graph_b.cycles[0].edges.reverse();

    let hotspots_a = sample_hotspots();
    let mut hotspots_b = sample_hotspots();
    hotspots_b.reverse();

    let clones_a = sample_clones();
    let mut clones_b = sample_clones();
    clones_b[0].members.reverse();

    let cfg = RedactionConfig::default();
    let bundle_a = ExportBundle {
        verdict: &verdict_a,
        findings: &findings_a,
        graph: &graph_a,
        hotspots: &hotspots_a,
        clones: &clones_a,
        redact_cfg: &cfg,
        max_html_bytes: DEFAULT_MAX_HTML_BYTES,
    };
    let bundle_b = ExportBundle {
        verdict: &verdict_b,
        findings: &findings_b,
        graph: &graph_b,
        hotspots: &hotspots_b,
        clones: &clones_b,
        redact_cfg: &cfg,
        max_html_bytes: DEFAULT_MAX_HTML_BYTES,
    };

    // Ensure non-finite float values serialize safely as null without breaking JSON.
    let mut nan_verdict = verdict_a.clone();
    nan_verdict.raw_score = f64::NAN;
    let nan_json = render_verdict_json(&nan_verdict, &cfg);
    let parsed_nan = parse_json(&nan_json).expect("NaN verdict must produce valid JSON");
    assert_eq!(parsed_nan.get("raw_score"), Some(&JsonValue::Null));

    assert_eq!(
        render_verdict_json(&verdict_a, &cfg),
        render_verdict_json(&verdict_b, &cfg)
    );
    assert_eq!(
        render_threads_jsonl(&findings_a, &cfg),
        render_threads_jsonl(&findings_b, &cfg)
    );
    assert_eq!(
        render_graph_json(&graph_a, &clones_a, &cfg),
        render_graph_json(&graph_b, &clones_b, &cfg)
    );
    assert_eq!(
        render_hotspots_json(&hotspots_a, &verdict_a.degraded_notes, &cfg),
        render_hotspots_json(&hotspots_b, &verdict_b.degraded_notes, &cfg)
    );
    assert_eq!(
        render_sarif(&verdict_a, &findings_a, &cfg),
        render_sarif(&verdict_b, &findings_b, &cfg)
    );
    assert_eq!(render_markdown(&bundle_a), render_markdown(&bundle_b));
    assert_eq!(render_html(&bundle_a), render_html(&bundle_b));
}

#[test]
fn empty_bundle_renders_clean_artifacts() {
    let mut verdict = sample_verdict();
    verdict.findings_count = 0;
    verdict.critical_count = 0;
    verdict.cap_reason = None;
    verdict.degraded_notes.clear();
    verdict.by_severity.clear();
    verdict.pillars.clear();
    verdict.verdict = VerdictLabel::Approve;
    verdict.final_score = 100;

    let graph = GraphSummary {
        node_count: 0,
        edge_count: 0,
        nodes: Vec::new(),
        edges: Vec::new(),
        cycles: Vec::new(),
        layer_violations: Vec::new(),
    };
    let cfg = RedactionConfig::default();
    let bundle = ExportBundle {
        verdict: &verdict,
        findings: &[],
        graph: &graph,
        hotspots: &[],
        clones: &[],
        redact_cfg: &cfg,
        max_html_bytes: DEFAULT_MAX_HTML_BYTES,
    };

    assert_eq!(render_threads_jsonl(&[], &cfg), "");
    let sarif = parse_json(&render_sarif(&verdict, &[], &cfg)).expect("valid empty sarif");
    let run = &sarif
        .get("runs")
        .and_then(JsonValue::as_array)
        .expect("runs")[0];
    assert_eq!(
        run.get("results")
            .and_then(JsonValue::as_array)
            .map(<[_]>::len),
        Some(0)
    );
    let md = render_markdown(&bundle);
    assert!(md.contains("_No findings reported._"));
    let html = render_html(&bundle);
    assert!(html.contains("No findings reported."));
}
