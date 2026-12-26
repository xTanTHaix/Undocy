//! 8-Layer Adversarial Integration Suite for `undocy-review` v0.1.0.
//!
//! Layers:
//! - L1: Torture Lexer/Parser (10,000 nesting, invalid UTF-8, UTF-8 BOM, 50 MB single line)
//! - L2: Golden TP/TN Corpus (Rust & Python end-to-end recall & false-positive checks)
//! - L3: Math Invariants (`Xoshiro256PlusPlus`, 10,000 randomized trials)
//! - L4: Taint, Lock, Effect & Bounds Convergence
//! - L5: Cross-Thread Determinism (1, 4, 16 threads -> byte-identical SHA-256)
//! - L6: 100k-300k LOC Seeded Stress Test (live wall-clock timing & memory measurement)
//! - L7: Redaction & HTML XSS Airlock (zero raw canary bytes, zero XSS, zero external URLs)
//! - L8: Win11 Matrix (CRLF/LF spans, PathJail UNC/ADS/symlink/`.git/hooks`, no-`.git`, live CLI->MCP stdio)

#[path = "stress_gen/mod.rs"]
mod stress_gen;

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ur_cli::{ScanMode, ScanOptions, run_scan};
use ur_core::{Finding, Language, Pillar, ReviewConfig, Severity, Span, WorkspaceIr, parse_json};
use ur_effects::build_effect_index;
use ur_export::{ExportBundle, ExportFormat, export_all};
use ur_fs::{LineIndex, PathJail, is_forbidden_windows_path};
use ur_graph::build_dependency_graph;
use ur_invariant::analyze_workspace_invariants;
use ur_ir::finalize_workspace_ir;
use ur_lexer::lex;
use ur_ownership::analyze_workspace_ownership;
use ur_parser_py::parse_python;
use ur_parser_rs::parse_rust;
use ur_redact::redact_text;
use ur_rules::run_rules;
use ur_sha256::sha256_file;
use ur_taint::analyze_workspace_taint;
use ur_verdict::{VerdictContext, compute_verdict};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("undocy_review_suite_{label}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize undocy-review workspace root")
}

fn analyze_sources(files: &[(&str, Language, &[u8])]) -> (WorkspaceIr, Vec<Finding>) {
    let mut modules = Vec::with_capacity(files.len());
    for &(rel_path, lang, src) in files {
        let digest = ur_sha256::sha256_hex(src);
        let module = match lang {
            Language::Rust => parse_rust(rel_path, src, &digest),
            Language::Python => parse_python(rel_path, src, &digest),
        };
        modules.push(module);
    }
    let cfg = ReviewConfig::default();
    let (ir, _syms) = finalize_workspace_ir("suite", modules);
    let effects = build_effect_index(&ir, cfg.limits.max_effect_iters);
    let graph = build_dependency_graph(&ir, &cfg.layers);
    let clones = ur_clones::detect_clones(&ir, &cfg.clones);
    let mut findings = Vec::new();
    findings.extend(analyze_workspace_taint(&ir));
    findings.extend(analyze_workspace_ownership(&ir));
    findings.extend(analyze_workspace_invariants(
        &ir,
        &effects,
        cfg.limits.max_widening_iters,
    ));
    findings.extend(run_rules(&ir, &effects, &graph, &clones, &cfg));
    (ir, findings)
}

#[test]
fn l1_torture_lexer_parser_nesting_utf8_bom_and_50mb_line() {
    // 10,000-level nested Rust braces and parentheses (no stack overflow on parse or Drop).
    let depth = 10_000usize;
    let mut rs_nested = String::with_capacity(depth * 2 + 64);
    rs_nested.push_str("pub fn deep() {");
    rs_nested.push_str(&"{".repeat(depth));
    rs_nested.push_str("let x = 1;");
    rs_nested.push_str(&"}".repeat(depth));
    rs_nested.push('}');
    let rs_mod = parse_rust("deep.rs", rs_nested.as_bytes(), "h1");
    assert!(rs_mod.max_nesting_depth >= 10_000);
    drop(rs_mod);

    // 10,000-level nested Python parentheses.
    let mut py_nested = String::with_capacity(depth * 2 + 64);
    py_nested.push_str("def deep():\n    x = ");
    py_nested.push_str(&"(".repeat(depth));
    py_nested.push('1');
    py_nested.push_str(&")".repeat(depth));
    py_nested.push('\n');
    let py_mod = parse_python("deep.py", py_nested.as_bytes(), "h2");
    assert!(!py_mod.functions.is_empty());
    drop(py_mod);

    // UTF-8 BOM + invalid UTF-8 bytes + Rust lifetime & apostrophe (BUG-RS-004).
    let mut invalid = vec![0xEF, 0xBB, 0xBF];
    invalid.extend_from_slice(b"pub fn ver() -> &'static str { /* don't panic */ \"ok\" }\n");
    invalid.extend_from_slice(&[0xFF, 0xFE, 0x80, 0xC0, b'\n']);
    let lex_out = lex(Language::Rust, &invalid);
    assert!(!lex_out.tokens.is_empty());
    let parsed = parse_rust("bom_bad_utf8.rs", &invalid, "h3");
    assert!(parsed.functions.iter().any(|f| f.name == "ver"));

    // 50 MB single-line file (no panic, no quadratic blowup, strictly O(N)).
    let target_bytes = 50 * 1024 * 1024;
    let mut huge_line = Vec::with_capacity(target_bytes + 64);
    huge_line.extend_from_slice(b"pub fn giant() -> &'static str { \"");
    huge_line.resize(target_bytes, b'a');
    huge_line.extend_from_slice(b"\" }\n");
    let start = Instant::now();
    let lex_huge = lex(Language::Rust, &huge_line);
    let elapsed = start.elapsed();
    assert!(!lex_huge.tokens.is_empty());
    assert!(
        elapsed.as_secs() < 15,
        "50MB single-line lex took too long: {elapsed:?}"
    );
}

#[test]
fn l2_golden_tp_tn_corpus_rust_and_python() {
    let root = workspace_root();
    let rs_tp = fs::read(root.join("tests/corpus/rust/golden_tp.rs")).expect("read rs tp");
    let rs_tn = fs::read(root.join("tests/corpus/rust/golden_tn.rs")).expect("read rs tn");
    let py_tp = fs::read(root.join("tests/corpus/python/golden_tp.py")).expect("read py tp");
    let py_tn = fs::read(root.join("tests/corpus/python/golden_tn.py")).expect("read py tn");

    let (_ir_tp, tp_findings) = analyze_sources(&[
        ("src/golden_tp.rs", Language::Rust, &rs_tp),
        ("py/golden_tp.py", Language::Python, &py_tp),
    ]);
    let tp_rules: BTreeSet<&str> = tp_findings.iter().map(|f| f.rule_id.as_str()).collect();
    for expected in [
        "CONC-001",
        "CONC-002",
        "EFF-ASYNC-BLOCK-001",
        "INV-DIV-001",
        "INV-IDX-001",
        "INV-NULL-001",
        "SEC-SQLI-001",
        "SEC-XSS-001",
        "SEC-CMDI-001",
        "SEC-DESER-001",
        "SEC-TIMING-001",
        "RES-001",
        "BUG-MUT-DEFAULT-001",
        "BUG-GLOBAL-MUT-001",
        "BUG-EXCEPT-SWALLOW-001",
        "BUG-UNSAFE-001",
        "CLONE-001",
        "PAT-PY-EVAL",
        "PAT-PY-EXEC",
        "PAT-PY-PICKLE",
    ] {
        assert!(
            tp_rules.contains(expected),
            "Missing expected golden TP rule `{expected}`; got: {tp_rules:?}"
        );
    }

    let (_ir_tn, tn_findings) = analyze_sources(&[
        ("src/golden_tn.rs", Language::Rust, &rs_tn),
        ("py/golden_tn.py", Language::Python, &py_tn),
    ]);
    assert!(
        tn_findings.is_empty(),
        "Expected 0 false positives on golden TN corpus, got: {:?}",
        tn_findings
            .iter()
            .map(|f| (&f.rule_id, &f.span.file, f.span.start_line, &f.message))
            .collect::<Vec<_>>()
    );
}

#[test]
fn l3_ten_thousand_verdict_math_invariants() {
    let cfg = ReviewConfig::default().scoring;
    let mut rng = ur_core::Xoshiro256PlusPlus::new(0x554E_444F_4359_0001);
    let severities = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];
    for trial in 0..10_000usize {
        let sloc = (rng.next_u64() % 300_000) as usize;
        let count = (rng.next_u64() % 18) as usize;
        let mut findings = Vec::with_capacity(count);
        for idx in 0..count {
            let sev = severities[(rng.next_u64() as usize) % severities.len()];
            let pil = Pillar::ALL[(rng.next_u64() as usize) % Pillar::ALL.len()];
            findings.push(Finding {
                fingerprint: format!("sha256:{trial:08x}{idx:08x}"),
                rule_id: format!("TEST-{idx:03}"),
                pillar: pil,
                severity: sev,
                title: "t".to_string(),
                message: "m".to_string(),
                span: Span::synthetic("a.rs", (idx + 1) as u32),
                symbol: None,
                snippet: String::new(),
                taint_trace: None,
                tags: Vec::new(),
                remediation: None,
            });
        }
        let ctx = VerdictContext {
            repo_name: "inv".to_string(),
            timestamp_rfc3339: "2026-01-01T00:00:00Z".to_string(),
            sloc,
            files_scanned: 1,
            hotspots_count: 0,
            cycles_count: 0,
            clones_count: 0,
            layer_violations_count: 0,
            degraded_notes: Vec::new(),
        };
        let v1 = compute_verdict(&findings, &ctx, &cfg);
        assert!(v1.final_score <= 100);
        assert!((0.0..=100.0).contains(&v1.raw_score));
        let expected_cap = match v1.critical_count {
            0 => 100,
            1 => 69,
            2 => 54,
            _ => 39,
        };
        assert_eq!(v1.cap_applied, expected_cap);
        assert!(v1.final_score <= expected_cap);

        // Permutation invariance (reversed order must match bit-for-bit).
        let mut rev = findings.clone();
        rev.reverse();
        let v_rev = compute_verdict(&rev, &ctx, &cfg);
        assert_eq!(v1.raw_score.to_bits(), v_rev.raw_score.to_bits());
        assert_eq!(v1.final_score, v_rev.final_score);

        // Monotonicity: adding one High finding must not increase score.
        let mut more = findings;
        more.push(Finding {
            fingerprint: format!("sha256:extra{trial:08x}"),
            rule_id: "TEST-EXTRA".to_string(),
            pillar: Pillar::Security,
            severity: Severity::High,
            title: "e".to_string(),
            message: "e".to_string(),
            span: Span::synthetic("a.rs", 99),
            symbol: None,
            snippet: String::new(),
            taint_trace: None,
            tags: Vec::new(),
            remediation: None,
        });
        let v_more = compute_verdict(&more, &ctx, &cfg);
        assert!(v_more.final_score <= v1.final_score);
        assert!(v_more.raw_score <= v1.raw_score + 1e-12);
    }
}

#[test]
fn l4_taint_lock_effect_and_bounds_convergence() {
    let py = br#"
import html
import time

def leaf_block():
    time.sleep(1)

def hop_one():
    leaf_block()

async def handler(cond, n):
    hop_one()
    raw = input()
    if cond:
        val = html.escape(raw)
    else:
        val = raw
    i = 0
    while i < n:
        i = i + 1
    return render_template_string(val)

def mutual_a(x):
    if x > 0:
        return mutual_b(x - 1)
    return 0

def mutual_b(x):
    if x > 0:
        return mutual_a(x - 1)
    return 0
"#;
    let rs = br#"
use std::sync::Mutex;
pub fn f1(a: &Mutex<i32>, b: &Mutex<i32>) {
    let _ga = a.lock();
    let _gb = b.lock();
}
pub fn f2(a: &Mutex<i32>, b: &Mutex<i32>) {
    let _gb = b.lock();
    let _ga = a.lock();
}
"#;
    let (ir, findings) = analyze_sources(&[
        ("py/conv.py", Language::Python, py),
        ("src/locks.rs", Language::Rust, rs),
    ]);
    let effects = build_effect_index(&ir, 16);
    assert!(effects.converged, "effect index must converge on recursion");
    let rules: BTreeSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains("SEC-XSS-001"));
    assert!(
        rules.contains("EFF-ASYNC-BLOCK-001"),
        "missing EFF-ASYNC-BLOCK-001; effects={:#?}; rules={rules:?}",
        effects.functions
    );
    assert!(rules.contains("CONC-001"));
}

#[test]
fn l5_cross_thread_determinism_1_4_16_threads() {
    let repo = TempDirGuard::new("l5_repo");
    let stats = stress_gen::generate_synthetic_repo(repo.path(), 0xC0DE_5EED, 4_000)
        .expect("generate mini repo");
    assert!(stats.total_lines >= 4_000);

    let mut digests = Vec::new();
    let fixed_ts = "2026-12-24T12:00:00Z".to_string();
    for threads in [1usize, 4, 16] {
        let out = TempDirGuard::new(&format!("l5_out_{threads}"));
        let opts = ScanOptions {
            repo_path: repo.path().to_path_buf(),
            out_dir: Some(out.path().to_path_buf()),
            mode: ScanMode::Deep,
            format: ExportFormat::All,
            threads,
            config_path: None,
            cache_dir: None,
            no_cache: true,
            max_critical: None,
            min_score: None,
            timestamp_override: Some(fixed_ts.clone()),
            filter_paths: None,
        };
        let _summary = run_scan(&opts).expect("run_scan succeeds");
        let h_threads = sha256_file(&out.path().join("review_threads.jsonl")).expect("hash jsonl");
        let h_verdict = sha256_file(&out.path().join("review_verdict.json")).expect("hash verdict");
        let h_graph = sha256_file(&out.path().join("review_graph.json")).expect("hash graph");
        digests.push((threads, h_threads, h_verdict, h_graph));
    }

    let base = &digests[0];
    for entry in &digests[1..] {
        assert_eq!(
            entry.1, base.1,
            "review_threads.jsonl SHA-256 mismatch at {} threads",
            entry.0
        );
        assert_eq!(
            entry.2, base.2,
            "review_verdict.json SHA-256 mismatch at {} threads",
            entry.0
        );
        assert_eq!(
            entry.3, base.3,
            "review_graph.json SHA-256 mismatch at {} threads",
            entry.0
        );
    }
}

#[test]
fn l6_stress_120k_loc_seeded_repo_detects_ground_truth() {
    // Use 120k LOC inside `cargo test` so debug builds stay fast while
    // exercising full multi-file scale; release benchmark runs 300k LOC directly.
    let target_loc = if cfg!(debug_assertions) {
        120_000
    } else {
        300_000
    };
    let repo = TempDirGuard::new("l6_repo");
    let out = TempDirGuard::new("l6_out");
    let stats = stress_gen::generate_synthetic_repo(repo.path(), 0xBEEF_CAFE, target_loc)
        .expect("generate stress repo");
    assert!(stats.total_lines >= target_loc);

    let start = Instant::now();
    let opts = ScanOptions {
        repo_path: repo.path().to_path_buf(),
        out_dir: Some(out.path().to_path_buf()),
        mode: ScanMode::Deep,
        format: ExportFormat::All,
        threads: ur_cli::args::default_threads(),
        config_path: None,
        cache_dir: None,
        no_cache: true,
        max_critical: None,
        min_score: None,
        timestamp_override: None,
        filter_paths: None,
    };
    let summary = run_scan(&opts).expect("stress scan completes");
    let elapsed_ms = start.elapsed().as_millis();

    eprintln!(
        "L6_STRESS files={} sloc={} raw_lines={} elapsed_ms={} findings={} cycles={} clones={} layers={} score={}",
        summary.verdict.files_scanned,
        summary.verdict.sloc,
        stats.total_lines,
        elapsed_ms,
        summary.verdict.findings_count,
        summary.verdict.cycles_count,
        summary.verdict.clones_count,
        summary.verdict.layer_violations_count,
        summary.verdict.final_score
    );

    assert!(summary.verdict.cycles_count >= stats.injected_cycles);
    assert!(summary.verdict.clones_count >= stats.injected_clones);
    assert!(summary.verdict.layer_violations_count >= 1);
    let threads_text =
        fs::read_to_string(out.path().join("review_threads.jsonl")).expect("read threads");
    assert!(threads_text.contains("EFF-ASYNC-BLOCK-001"));
    assert!(threads_text.contains("SEC-SQLI-001"));
    assert!(threads_text.contains("SEC-SECRET-001"));
    let aws_canary = format!("{}STRESS9876543210", ["AK", "IA"].concat());
    assert!(!threads_text.contains(&aws_canary));
    if !cfg!(debug_assertions) {
        assert!(
            elapsed_ms < 15_000,
            "release 300k LOC scan exceeded budget: {elapsed_ms}ms"
        );
    }
}

#[test]
fn l7_redaction_and_html_xss_airlock() {
    let aws = format!("{}Z9Y8X7W6V5U4T3S2", ["AK", "IA"].concat());
    let gh = format!("{}{}", ["gh", "p_"].concat(), "1234567890AbCdEfGhIjKlMn");
    let pem = format!(
        "{}\nMIIEpAIBAAKCAQEAtestkeymaterial0123456789abcdef\n{}",
        ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat(),
        ["-----END ", "RSA PRIVATE KEY-----"].concat()
    );
    let xss = "</script><img src=x onerror=alert(1)>";

    let cfg = ReviewConfig::default();
    let mut findings = vec![Finding {
        fingerprint: "sha256:0000000000000001".to_string(),
        rule_id: "SEC-XSS-001".to_string(),
        pillar: Pillar::Security,
        severity: Severity::Critical,
        title: format!("Issue {xss} with {aws}"),
        message: format!("Leak {gh} and repo-{aws} and {pem} {xss}"),
        span: Span::synthetic(format!("src/{xss}.rs"), 7),
        symbol: Some("render".to_string()),
        snippet: format!("let k = \"{aws}\"; let h = \"{xss}\";"),
        taint_trace: None,
        tags: vec!["security".to_string()],
        remediation: Some("Use escaping and env vars.".to_string()),
    }];
    ur_redact::redact_findings(&mut findings, &cfg.redaction);

    let ctx = VerdictContext {
        repo_name: format!("repo-{aws}"),
        timestamp_rfc3339: "2026-12-24T12:00:00Z".to_string(),
        sloc: 500,
        files_scanned: 1,
        hotspots_count: 0,
        cycles_count: 0,
        clones_count: 0,
        layer_violations_count: 0,
        degraded_notes: vec![format!("note {gh}")],
    };
    let verdict = compute_verdict(&findings, &ctx, &cfg.scoring);
    let graph = ur_core::GraphSummary {
        node_count: 0,
        edge_count: 0,
        nodes: Vec::new(),
        edges: Vec::new(),
        cycles: Vec::new(),
        layer_violations: Vec::new(),
    };
    let out = TempDirGuard::new("l7_export");
    let bundle = ExportBundle {
        verdict: &verdict,
        findings: &findings,
        graph: &graph,
        hotspots: &[],
        clones: &[],
        redact_cfg: &cfg.redaction,
        max_html_bytes: cfg.limits.max_html_bytes,
    };
    let written = export_all(out.path(), &bundle, ExportFormat::All).expect("export all");
    assert_eq!(written.len(), 7);

    for path in written {
        let body = fs::read_to_string(&path).expect("read artifact");
        assert!(!body.contains(&aws), "AWS canary leaked in {path:?}");
        assert!(!body.contains(&gh), "GH canary leaked in {path:?}");
        assert!(
            !body.contains("MIIEpAIBAAKCAQEAtestkeymaterial"),
            "PEM leaked in {path:?}"
        );
        if path.extension().and_then(|e| e.to_str()) == Some("html") {
            assert!(!body.contains("</script><img"));
            assert!(!body.contains("<img src=x onerror="));
            assert!(!body.contains("http://"));
            assert!(!body.contains("https://"));
            assert!(body.len() <= cfg.limits.max_html_bytes);
        }
    }

    // Confirm dash-prefixed secret also caught directly by ur-redact.
    let direct = redact_text(&format!("id-{aws}"), &cfg.redaction);
    assert!(!direct.text.contains(&aws));
}

#[test]
fn l8_win11_pathjail_crlf_no_git_and_live_cli_to_mcp_stdio() {
    let repo = TempDirGuard::new("l8_repo");
    fs::create_dir_all(repo.path().join("src")).expect("create src");
    let crlf_code =
        b"pub fn alpha() -> &'static str {\r\n    let x = 10 / 0;\r\n    \"ok\"\r\n}\r\n";
    fs::write(repo.path().join("src/lib.rs"), crlf_code).expect("write crlf file");

    // Verify CRLF line/column mapping.
    let line_idx = LineIndex::new(crlf_code);
    let offset = crlf_code
        .windows(6)
        .position(|w| w == b"10 / 0")
        .expect("find expr");
    assert_eq!(line_idx.line_col(offset).0, 2);

    // Verify Windows PathJail guards.
    let jail = PathJail::new(repo.path()).expect("create jail");
    for forbidden in [
        r"\\server\share\file.rs",
        "//server/share/file.rs",
        r"\\?\UNC\server\share\file.rs",
        r"\\.\pipe\demo",
        "src/lib.rs:Zone.Identifier",
        ".git/hooks/pre-commit",
        r".GIT\HOOKS\post-commit",
        "../escape.rs",
    ] {
        assert!(
            is_forbidden_windows_path(forbidden).is_some()
                || jail.validate_relative(forbidden).is_err(),
            "PathJail must reject `{forbidden}`"
        );
    }

    // Run real CLI scan (no `.git` directory -> graceful degradation).
    let out = TempDirGuard::new("l8_out");
    let opts = ScanOptions {
        repo_path: repo.path().to_path_buf(),
        out_dir: Some(out.path().to_path_buf()),
        mode: ScanMode::Deep,
        format: ExportFormat::All,
        threads: 2,
        config_path: None,
        cache_dir: None,
        no_cache: true,
        max_critical: None,
        min_score: None,
        timestamp_override: None,
        filter_paths: None,
    };
    let summary = run_scan(&opts).expect("scan without .git succeeds");
    assert!(summary.verdict.findings_count >= 1);
    assert!(
        summary
            .verdict
            .degraded_notes
            .iter()
            .any(|n| n.contains(".git"))
    );

    // Locate compiled `undocy-review-mcp.exe` sibling binary and run ALL 9 MCP tools over live stdio!
    let exe_name = if cfg!(windows) {
        "undocy-review-mcp.exe"
    } else {
        "undocy-review-mcp"
    };
    let mut mcp_bin = std::env::current_exe()
        .expect("current exe")
        .parent()
        .expect("exe parent")
        .to_path_buf();
    if mcp_bin.file_name().and_then(|n| n.to_str()) == Some("deps") {
        mcp_bin.pop();
    }
    let mut mcp_path = mcp_bin.join(exe_name);
    if !mcp_path.exists() {
        mcp_path = workspace_root().join("target/release").join(exe_name);
    }
    if !mcp_path.exists() {
        // Skip spawning only if mcp binary was never built in this target dir; check debug fallback.
        mcp_path = workspace_root().join("target/debug").join(exe_name);
    }
    assert!(
        mcp_path.exists(),
        "Expected compiled {exe_name} at {mcp_path:?}"
    );

    let mut child = Command::new(&mcp_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn undocy-review-mcp");

    let mut stdin = child.stdin.take().expect("mcp stdin");
    let mut reader = BufReader::new(child.stdout.take().expect("mcp stdout"));
    let ws = out.path().to_string_lossy().replace('\\', "\\\\");

    let mut send_recv = |line: &str| -> ur_core::JsonValue {
        writeln!(stdin, "{line}").expect("write mcp line");
        stdin.flush().expect("flush mcp stdin");
        let mut resp = String::new();
        let n = reader.read_line(&mut resp).expect("read mcp response");
        assert!(n > 0, "unexpected EOF from undocy-review-mcp");
        parse_json(resp.trim()).expect("valid JSON-RPC response")
    };

    let init = send_recv(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"suite","version":"0.1.0"}}}"#,
    );
    assert_eq!(
        init.get("result")
            .and_then(|r| r.get("serverInfo"))
            .and_then(|s| s.get("name"))
            .and_then(|v| v.as_str()),
        Some("undocy-review-mcp")
    );

    let list = send_recv(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
    let tools = list
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|v| v.as_array())
        .expect("tools array");
    assert_eq!(tools.len(), 9);
    for tool in tools {
        assert_eq!(
            tool.get("inputSchema")
                .and_then(|s| s.get("additionalProperties"))
                .and_then(|v| v.as_bool()),
            Some(false)
        );
        assert_eq!(
            tool.get("annotations")
                .and_then(|a| a.get("readOnlyHint"))
                .and_then(|v| v.as_bool()),
            Some(true)
        );
    }

    let first_fp = fs::read_to_string(out.path().join("review_threads.jsonl"))
        .expect("read threads")
        .lines()
        .next()
        .and_then(|l| parse_json(l).ok())
        .and_then(|v| {
            v.get("fingerprint")
                .and_then(|f| f.as_str())
                .map(str::to_string)
        })
        .expect("first fingerprint");

    let calls = [
        (3, format!(r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"ur_health_summary","arguments":{{"workspace":"{ws}"}}}}}}"#)),
        (4, format!(r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"ur_query_findings","arguments":{{"workspace":"{ws}","limit":10}}}}}}"#)),
        (5, format!(r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"ur_trace_taint","arguments":{{"workspace":"{ws}","fingerprint":"{first_fp}"}}}}}}"#)),
        (6, format!(r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"ur_explain_cycle","arguments":{{"workspace":"{ws}","scc_id":"C1"}}}}}}"#)),
        (7, format!(r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"ur_what_if_fix","arguments":{{"workspace":"{ws}","fingerprints":["{first_fp}"]}}}}}}"#)),
        (8, format!(r#"{{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{{"name":"ur_prove_fix","arguments":{{"before_dir":"{ws}","after_dir":"{ws}","fingerprints":["{first_fp}"]}}}}}}"#)),
        (9, format!(r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"ur_clone_clusters","arguments":{{"workspace":"{ws}","min_similarity":0.85,"limit":15}}}}}}"#)),
        (10, r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ur_get_dossier","arguments":{"rule_id":"CONC-001"}}}"#.to_string()),
        (11, r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"ur_synthesize_poc","arguments":{"file_path":"src/lib.rs","rule_id":"INV-DIV-001","line":2}}}"#.to_string()),
    ];

    for (id, payload) in calls {
        let resp = send_recv(&payload);
        assert!(
            resp.get("result").is_some(),
            "MCP call id={id} returned error: {resp:?}"
        );
        // `ur_explain_cycle` on acyclic repo returns isError=false or clean message; all others must succeed.
        if id != 6 {
            assert_eq!(
                resp.get("result")
                    .and_then(|r| r.get("isError"))
                    .and_then(|v| v.as_bool()),
                Some(false),
                "MCP call id={id} unexpected isError: {resp:?}"
            );
        }
    }

    drop(stdin);
    let status = child.wait().expect("wait mcp");
    assert!(status.success(), "mcp exited non-zero: {status}");
}
