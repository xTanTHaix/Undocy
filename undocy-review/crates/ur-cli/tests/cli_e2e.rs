//! End-to-end integration and argument-parsing tests for `ur-cli` (`undocy-review`).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use ur_cli::args::{Command as CliCommand, ScanMode, parse_args};
use ur_cli::{
    EXIT_BLOCK, EXIT_INVALID, EXIT_OK, EXIT_REQUEST_CHANGES, FILE_DIFF_JSON, FILE_MANIFEST_JSON,
    FILE_META_JSON, ScanOptions, run_scan,
};
use ur_core::{JsonValue, parse_json};
use ur_export::{
    ExportFormat, FILE_GRAPH_JSON, FILE_HOTSPOTS_JSON, FILE_HTML, FILE_MARKDOWN, FILE_SARIF,
    FILE_THREADS_JSONL, FILE_VERDICT_JSON,
};
use ur_sha256::sha256_file;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Self-cleaning temporary directory fixture.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn create(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ur_cli_e2e_{}_{}_{}",
            std::process::id(),
            seq,
            label
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, rel: &str, contents: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, contents).expect("write fixture file");
        full
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_undocy-review")
}

fn snapshot_tree(root: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read directory") {
            let entry = entry.expect("dir entry");
            let p = entry.path();
            let rel = p
                .strip_prefix(root)
                .expect("strip root prefix")
                .to_string_lossy()
                .replace('\\', "/");
            if p.is_dir() {
                out.insert(format!("{rel}/"));
                stack.push(p);
            } else {
                out.insert(rel);
            }
        }
    }
    out
}

fn synthetic_secret_canary() -> String {
    // Assemble canary dynamically so the literal token never appears in source control.
    format!("{}{}", "ghp_", "9kLm2PqR7sTv4WxY6zAb3CdEfGhIjKlMnOpQ")
}

fn run_bin(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(bin_path())
        .args(args)
        .output()
        .expect("spawn undocy-review binary");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (code, stdout, stderr)
}

#[test]
fn cli_arg_parser_covers_all_subcommands_and_invalid_inputs() {
    // Help and version.
    assert!(matches!(
        parse_args(["--help"]).expect("parse --help"),
        CliCommand::Help(_)
    ));
    assert!(matches!(
        parse_args(["-V"]).expect("parse -V"),
        CliCommand::Version
    ));
    assert!(matches!(
        parse_args(["help", "scan"]).expect("parse help scan"),
        CliCommand::Help(_)
    ));

    // Scan with inline `=` flags.
    match parse_args([
        "scan",
        "repo",
        "--mode=pr",
        "--out",
        "out_dir",
        "--format=sarif",
        "--threads=4",
        "--config",
        "rules.toml",
        "--cache-dir",
        "cache",
        "--no-cache",
        "--max-critical=2",
        "--min-score=75",
        "--timestamp=2026-01-02T03:04:05Z",
        "--json-stdout",
    ])
    .expect("parse scan")
    {
        CliCommand::Scan(args) => {
            assert_eq!(args.mode, ScanMode::Pr);
            assert_eq!(args.format, ExportFormat::Sarif);
            assert_eq!(args.threads, 4);
            assert!(args.no_cache);
            assert_eq!(args.max_critical, Some(2));
            assert_eq!(args.min_score, Some(75));
            assert!(args.json_stdout);
            assert_eq!(args.timestamp.as_deref(), Some("2026-01-02T03:04:05Z"));
        }
        other => panic!("expected Scan command, got {other:?}"),
    }

    // Diff.
    assert!(matches!(
        parse_args([
            "diff",
            "base.json",
            "head_repo",
            "--out",
            "out",
            "--format",
            "json"
        ])
        .expect("parse diff"),
        CliCommand::Diff(_)
    ));

    // Explain.
    assert!(matches!(
        parse_args(["explain", "sha256:abcd", "--workspace", "ws", "--json"])
            .expect("parse explain"),
        CliCommand::Explain(_)
    ));

    // Hotspots.
    assert!(matches!(
        parse_args([
            "hotspots",
            "repo",
            "--out",
            "out",
            "--max-commits",
            "100",
            "--json"
        ])
        .expect("parse hotspots"),
        CliCommand::Hotspots(_)
    ));

    // Prove.
    match parse_args([
        "prove",
        "--before",
        "b",
        "--after",
        "a",
        "--targets",
        "fp1, fp2",
    ])
    .expect("parse prove")
    {
        CliCommand::Prove(args) => assert_eq!(args.targets, vec!["fp1", "fp2"]),
        other => panic!("expected Prove command, got {other:?}"),
    }

    // Check.
    assert!(matches!(
        parse_args(["check", "--workspace", "ws", "--min-score", "80"]).expect("parse check"),
        CliCommand::Check(_)
    ));

    // Invalid inputs must return exit code 3.
    let invalid_cases: &[&[&str]] = &[
        &[],
        &["unknown"],
        &["scan"],
        &["scan", "repo", "--threads", "0"],
        &["scan", "repo", "--min-score", "101"],
        &["scan", "repo", "--mode", "turbo"],
        &["scan", "repo", "--format", "xml"],
        &["scan", "repo", "--timestamp", "not-a-timestamp"],
        &["scan", "repo", "--bogus"],
        &["scan", "repo", "extra"],
        &["diff", "only_one"],
        &["explain", "fp"],
        &["hotspots", "repo", "--max-commits", "0"],
        &["prove", "--before", "b", "--after", "a"],
        &[
            "prove",
            "--before",
            "b",
            "--after",
            "a",
            "--targets",
            "fp1,",
        ],
        &["check"],
        &["check", "--workspace", "w", "--repo", "r"],
    ];
    for case in invalid_cases {
        let err = parse_args(case.iter().copied())
            .expect_err(&format!("expected error for args {case:?}"));
        assert_eq!(err.exit_code, EXIT_INVALID, "wrong exit code for {case:?}");
    }
}

#[test]
fn scan_emits_all_artifacts_redacts_secrets_and_never_touches_target_repo() {
    let repo = TempDir::create("vuln_repo");
    let out = TempDir::create("vuln_out");
    let cache = TempDir::create("vuln_cache");
    let canary = synthetic_secret_canary();

    repo.write(
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    );
    repo.write(
        "app.py",
        &format!(
            "TOKEN = \"{canary}\"\n\ndef run(user_code):\n    return eval(user_code)\n\ndef test_ok():\n    assert 1 == 1\n"
        ),
    );
    let before_tree = snapshot_tree(repo.path());

    let summary = run_scan(&ScanOptions {
        repo_path: repo.path().to_path_buf(),
        mode: ScanMode::Deep,
        out_dir: Some(out.path().to_path_buf()),
        format: ExportFormat::All,
        threads: 4,
        config_path: None,
        cache_dir: Some(cache.path().to_path_buf()),
        no_cache: false,
        max_critical: None,
        min_score: None,
        timestamp_override: Some("2026-01-02T03:04:05Z".to_owned()),
        filter_paths: None,
    })
    .expect("run_scan should succeed");

    // Target repository must remain completely untouched.
    assert_eq!(snapshot_tree(repo.path()), before_tree);

    // Critical findings (secret leak + eval) must trigger exit code 2.
    assert_eq!(summary.exit_code, EXIT_BLOCK);
    assert!(summary.verdict.critical_count >= 1);
    assert!(
        summary
            .findings
            .iter()
            .any(|f| f.rule_id == "SEC-SECRET-001")
    );
    assert!(summary.meta.test_count >= 1);
    assert!(summary.meta.assert_count >= 1);

    // All 7 review artifacts plus manifest and meta must exist and contain zero raw canary bytes.
    let expected_files = [
        FILE_VERDICT_JSON,
        FILE_THREADS_JSONL,
        FILE_GRAPH_JSON,
        FILE_HOTSPOTS_JSON,
        FILE_SARIF,
        FILE_MARKDOWN,
        FILE_HTML,
        FILE_MANIFEST_JSON,
        FILE_META_JSON,
    ];
    for name in expected_files {
        let path = out.path().join(name);
        assert!(path.is_file(), "missing artifact {name}");
        let body = fs::read_to_string(&path).expect("read artifact");
        assert!(!body.contains(&canary), "raw secret leaked into {name}");
    }

    // Isolated run log must exist outside target repo and contain zero raw canary bytes.
    assert!(summary.log_path.is_file());
    assert!(!summary.log_path.starts_with(repo.path()));
    let log_text = fs::read_to_string(&summary.log_path).expect("read run log");
    assert!(!log_text.contains(&canary));
    assert!(log_text.contains("2026-01-02T03:04:05Z"));

    // Second run hitting module cache must still catch the secret canary cleanly.
    let out_cached = TempDir::create("vuln_out_cached");
    let cached_summary = run_scan(&ScanOptions {
        repo_path: repo.path().to_path_buf(),
        mode: ScanMode::Deep,
        out_dir: Some(out_cached.path().to_path_buf()),
        format: ExportFormat::All,
        threads: 2,
        config_path: None,
        cache_dir: Some(cache.path().to_path_buf()),
        no_cache: false,
        max_critical: None,
        min_score: None,
        timestamp_override: Some("2026-01-02T03:04:05Z".to_owned()),
        filter_paths: None,
    })
    .expect("cached run_scan should succeed");
    assert_eq!(cached_summary.exit_code, EXIT_BLOCK);
    assert!(
        cached_summary
            .findings
            .iter()
            .any(|f| f.rule_id == "SEC-SECRET-001")
    );
    assert_eq!(
        sha256_file(&out.path().join(FILE_THREADS_JSONL)).expect("hash threads"),
        sha256_file(&out_cached.path().join(FILE_THREADS_JSONL)).expect("hash cached threads")
    );
}

#[test]
fn cross_thread_determinism_produces_identical_threads_jsonl_sha256() {
    let repo = TempDir::create("det_repo");
    for idx in 0..12 {
        repo.write(
            &format!("src/mod_{idx:02}.rs"),
            &format!("pub fn calc_{idx}(x: i32) -> i32 {{\n    let d = 0;\n    x / d\n}}\n"),
        );
        repo.write(
            &format!("py/mod_{idx:02}.py"),
            &format!("def helper_{idx}(items=[]):\n    items.append({idx})\n    return items\n"),
        );
    }

    let out_1 = TempDir::create("det_out_1");
    let out_4 = TempDir::create("det_out_4");

    let s1 = run_scan(&ScanOptions {
        repo_path: repo.path().to_path_buf(),
        mode: ScanMode::Deep,
        out_dir: Some(out_1.path().to_path_buf()),
        format: ExportFormat::All,
        threads: 1,
        config_path: None,
        cache_dir: None,
        no_cache: true,
        max_critical: None,
        min_score: None,
        timestamp_override: Some("2026-01-02T03:04:05Z".to_owned()),
        filter_paths: None,
    })
    .expect("1-thread scan");

    let s4 = run_scan(&ScanOptions {
        repo_path: repo.path().to_path_buf(),
        mode: ScanMode::Deep,
        out_dir: Some(out_4.path().to_path_buf()),
        format: ExportFormat::All,
        threads: 4,
        config_path: None,
        cache_dir: None,
        no_cache: true,
        max_critical: None,
        min_score: None,
        timestamp_override: Some("2026-01-02T03:04:05Z".to_owned()),
        filter_paths: None,
    })
    .expect("4-thread scan");

    assert_eq!(s1.verdict, s4.verdict);
    assert_eq!(
        sha256_file(&out_1.path().join(FILE_THREADS_JSONL)).expect("sha256 t1"),
        sha256_file(&out_4.path().join(FILE_THREADS_JSONL)).expect("sha256 t4")
    );
    assert_eq!(
        sha256_file(&out_1.path().join(FILE_VERDICT_JSON)).expect("verdict sha t1"),
        sha256_file(&out_4.path().join(FILE_VERDICT_JSON)).expect("verdict sha t4")
    );
    assert_eq!(
        sha256_file(&out_1.path().join(FILE_MANIFEST_JSON)).expect("manifest sha t1"),
        sha256_file(&out_4.path().join(FILE_MANIFEST_JSON)).expect("manifest sha t4")
    );
}

#[test]
fn binary_end_to_end_clean_repo_refuses_in_repo_out_and_supports_all_subcommands() {
    let repo = TempDir::create("clean_repo");
    let out_clean = TempDir::create("clean_out");
    repo.write(
        "src/lib.rs",
        "pub fn double(value: i32) -> i32 {\n    value * 2\n}\n",
    );

    // 1. Clean repo returns exit 0 with --json-stdout producing valid JSON.
    let (code, stdout, stderr) = run_bin(&[
        "scan",
        &repo.path().to_string_lossy(),
        "--out",
        &out_clean.path().to_string_lossy(),
        "--json-stdout",
    ]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    let summary_json = parse_json(&stdout).expect("valid scan json-stdout");
    assert_eq!(
        summary_json.get("verdict").and_then(JsonValue::as_str),
        Some("APPROVE")
    );
    assert_eq!(
        summary_json.get("final_score").and_then(JsonValue::as_u64),
        Some(100)
    );

    // 2. Output dir inside target repo must fail with exit 3.
    let nested_out = repo.path().join("review_inside");
    let (code, _, _) = run_bin(&[
        "scan",
        &repo.path().to_string_lossy(),
        "--out",
        &nested_out.to_string_lossy(),
    ]);
    assert_eq!(code, EXIT_INVALID);
    assert!(!nested_out.exists());

    // 3. Hotspots without .git degrades honestly and exits 0.
    let out_hot = TempDir::create("hot_out");
    let (code, stdout, stderr) = run_bin(&[
        "hotspots",
        &repo.path().to_string_lossy(),
        "--out",
        &out_hot.path().to_string_lossy(),
        "--json",
    ]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    let hot_json = parse_json(&stdout).expect("valid hotspots JSON");
    assert!(
        hot_json
            .get("hotspots")
            .and_then(JsonValue::as_array)
            .is_some()
    );
    assert!(
        hot_json
            .get("degraded_notes")
            .and_then(JsonValue::as_array)
            .is_some_and(|notes| !notes.is_empty())
    );

    // 4. Diff without .git detects added vulnerable file and flags exit 2.
    let base_manifest = out_clean.path().join(FILE_MANIFEST_JSON);
    repo.write(
        "bad.py",
        "def boom(code):\n    return eval(code)\n\ndef test_calc():\n    assert 2 == 2\n",
    );
    let out_diff = TempDir::create("diff_out");
    let (code, stdout, stderr) = run_bin(&[
        "diff",
        &base_manifest.to_string_lossy(),
        &repo.path().to_string_lossy(),
        "--out",
        &out_diff.path().to_string_lossy(),
        "--json-stdout",
    ]);
    assert_eq!(code, EXIT_BLOCK, "stderr: {stderr}");
    assert!(out_diff.path().join(FILE_DIFF_JSON).is_file());
    let diff_json = parse_json(&stdout).expect("valid diff json-stdout");
    assert_eq!(
        diff_json.get("added_count").and_then(JsonValue::as_u64),
        Some(1)
    );

    // 5. Explain finds the emitted fingerprint and returns dossier + PoC.
    let threads_text =
        fs::read_to_string(out_diff.path().join(FILE_THREADS_JSONL)).expect("read diff threads");
    let first_line = threads_text.lines().next().expect("at least one finding");
    let finding_json = parse_json(first_line).expect("parse finding json");
    let fp = finding_json
        .get("fingerprint")
        .and_then(JsonValue::as_str)
        .expect("finding fingerprint")
        .to_owned();

    let (code, stdout, stderr) = run_bin(&[
        "explain",
        &fp,
        "--workspace",
        &out_diff.path().to_string_lossy(),
        "--json",
    ]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    let explain_json = parse_json(&stdout).expect("valid explain json");
    assert!(explain_json.get("finding").is_some());
    assert!(explain_json.get("dossier").is_some());
    assert!(explain_json.get("poc").is_some());

    // Missing fingerprint exits 3.
    let (code, _, _) = run_bin(&[
        "explain",
        "sha256:0000000000000000",
        "--workspace",
        &out_diff.path().to_string_lossy(),
    ]);
    assert_eq!(code, EXIT_INVALID);

    // 6. Check command exit codes: 2 (critical), 1 (below min-score), 0 (pass), 3 (missing).
    let (code, _, _) = run_bin(&["check", "--workspace", &out_diff.path().to_string_lossy()]);
    assert_eq!(code, EXIT_BLOCK);

    let (code, _, _) = run_bin(&[
        "check",
        "--workspace",
        &out_clean.path().to_string_lossy(),
        "--min-score",
        "95",
    ]);
    assert_eq!(code, EXIT_OK);

    // Craft a non-critical RequestChanges verdict to confirm exit code 1.
    let ws_rc = TempDir::create("ws_rc");
    let verdict_raw = fs::read_to_string(out_clean.path().join(FILE_VERDICT_JSON))
        .expect("read clean verdict")
        .replace("\"final_score\": 100", "\"final_score\": 65")
        .replace(
            "\"verdict\": \"APPROVE\"",
            "\"verdict\": \"REQUEST_CHANGES\"",
        );
    fs::write(ws_rc.path().join(FILE_VERDICT_JSON), verdict_raw).expect("write rc verdict");
    let (code, _, _) = run_bin(&[
        "check",
        "--workspace",
        &ws_rc.path().to_string_lossy(),
        "--min-score",
        "70",
    ]);
    assert_eq!(code, EXIT_REQUEST_CHANGES);

    let (code, _, _) = run_bin(&[
        "check",
        "--workspace",
        &repo.path().join("nope").to_string_lossy(),
    ]);
    assert_eq!(code, EXIT_INVALID);

    // 7. Prove command: VerifiedFixed (0), TestWeakened (1), FakeSuppression (1).
    let out_fixed = TempDir::create("fixed_out");
    repo.write(
        "bad.py",
        "def boom(code):\n    return str(code)\n\ndef test_calc():\n    assert 2 == 2\n",
    );
    let (code, _, stderr) = run_bin(&[
        "scan",
        &repo.path().to_string_lossy(),
        "--out",
        &out_fixed.path().to_string_lossy(),
    ]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");

    let (code, stdout, stderr) = run_bin(&[
        "prove",
        "--before",
        &out_diff.path().to_string_lossy(),
        "--after",
        &out_fixed.path().to_string_lossy(),
        "--targets",
        &fp,
    ]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    let prove_ok = parse_json(&stdout).expect("parse prove ok json");
    assert_eq!(
        prove_ok.get("all_verified").and_then(JsonValue::as_bool),
        Some(true)
    );

    // TestWeakened: remove assertion in test_calc().
    let out_weak = TempDir::create("weak_out");
    repo.write(
        "bad.py",
        "def boom(code):\n    return str(code)\n\ndef test_calc():\n    pass\n",
    );
    let (code, _, _) = run_bin(&[
        "scan",
        &repo.path().to_string_lossy(),
        "--out",
        &out_weak.path().to_string_lossy(),
    ]);
    assert_eq!(code, EXIT_OK);
    let (code, stdout, _) = run_bin(&[
        "prove",
        "--before",
        &out_diff.path().to_string_lossy(),
        "--after",
        &out_weak.path().to_string_lossy(),
        "--targets",
        &fp,
    ]);
    assert_eq!(code, EXIT_REQUEST_CHANGES);
    assert!(stdout.contains("\"test_weakened\""));

    // FakeSuppression: add wildcard `# noqa` suppression while keeping test assertion intact.
    let out_sup = TempDir::create("sup_out");
    repo.write(
        "bad.py",
        "def boom(code):\n    return str(code)  # noqa\n\ndef test_calc():\n    assert 2 == 2\n",
    );
    let (code, _, _) = run_bin(&[
        "scan",
        &repo.path().to_string_lossy(),
        "--out",
        &out_sup.path().to_string_lossy(),
    ]);
    assert_eq!(code, EXIT_OK);
    let (code, stdout, _) = run_bin(&[
        "prove",
        "--before",
        &out_diff.path().to_string_lossy(),
        "--after",
        &out_sup.path().to_string_lossy(),
        "--targets",
        &fp,
    ]);
    assert_eq!(code, EXIT_REQUEST_CHANGES);
    assert!(stdout.contains("\"fake_suppression\""));
}

#[test]
fn binary_handles_missing_repo_bad_config_and_missing_out_with_exit_3() {
    let missing = std::env::temp_dir().join("ur_cli_definitely_does_not_exist_12345");
    let (code, _, _) = run_bin(&["scan", &missing.to_string_lossy(), "--out", "some_out"]);
    assert_eq!(code, EXIT_INVALID);

    let repo = TempDir::create("cfg_repo");
    repo.write("lib.rs", "pub fn ok() {}\n");
    let bad_cfg = repo.write("bad.toml", "[unknown_section]\nx = 1\n");
    let out = TempDir::create("cfg_out");

    let (code, _, _) = run_bin(&[
        "scan",
        &repo.path().to_string_lossy(),
        "--config",
        &bad_cfg.to_string_lossy(),
        "--out",
        &out.path().to_string_lossy(),
    ]);
    assert_eq!(code, EXIT_INVALID);

    // Without --out and without UNDOCY_WORKSPACE_HOME, scan must exit 3 cleanly.
    let output = Command::new(bin_path())
        .args(["scan", &repo.path().to_string_lossy()])
        .env_remove("UNDOCY_WORKSPACE_HOME")
        .output()
        .expect("spawn binary without UNDOCY_WORKSPACE_HOME");
    assert_eq!(output.status.code(), Some(EXIT_INVALID));

    // Traversal attempting to sneak --out back inside <repo> must fail with exit 3.
    let sneaking_out = repo
        .path()
        .join("..")
        .join(
            repo.path()
                .file_name()
                .expect("repo dir name")
                .to_string_lossy()
                .as_ref(),
        )
        .join("escaped_inside");
    let (code, _, _) = run_bin(&[
        "scan",
        &repo.path().to_string_lossy(),
        "--out",
        &sneaking_out.to_string_lossy(),
    ]);
    assert_eq!(code, EXIT_INVALID);
    assert!(!repo.path().join("escaped_inside").exists());

    // UNDOCY_WORKSPACE_HOME fallback writes outside <repo> and succeeds with exit 0.
    let home = TempDir::create("ws_home");
    let output = Command::new(bin_path())
        .args(["scan", &repo.path().to_string_lossy(), "--json-stdout"])
        .env("UNDOCY_WORKSPACE_HOME", home.path())
        .output()
        .expect("spawn binary with UNDOCY_WORKSPACE_HOME");
    assert_eq!(output.status.code(), Some(EXIT_OK));
    let json = parse_json(&String::from_utf8_lossy(&output.stdout)).expect("parse fallback json");
    let out_dir = json
        .get("out_dir")
        .and_then(JsonValue::as_str)
        .expect("out_dir in json");
    let strip_verbatim = |p: &Path| -> PathBuf {
        let s = p.to_string_lossy();
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        PathBuf::from(stripped)
    };
    let out_norm = strip_verbatim(Path::new(out_dir));
    let home_norm = strip_verbatim(
        &fs::canonicalize(home.path()).unwrap_or_else(|_| home.path().to_path_buf()),
    );
    let repo_norm = strip_verbatim(
        &fs::canonicalize(repo.path()).unwrap_or_else(|_| repo.path().to_path_buf()),
    );
    assert!(
        out_norm.starts_with(&home_norm) || out_norm.starts_with(home.path()),
        "expected out_dir {} under home {} (or {})",
        out_norm.display(),
        home_norm.display(),
        home.path().display()
    );
    assert!(!out_norm.starts_with(&repo_norm) && !out_norm.starts_with(repo.path()));

    // Verify `check --repo` returns exit 0 on the clean repo.
    let out_check = TempDir::create("check_repo_out");
    let (code, stdout, stderr) = run_bin(&[
        "check",
        "--repo",
        &repo.path().to_string_lossy(),
        "--out",
        &out_check.path().to_string_lossy(),
        "--min-score",
        "90",
        "--json",
    ]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    let check_json = parse_json(&stdout).expect("parse check json");
    assert_eq!(
        check_json.get("passed").and_then(JsonValue::as_bool),
        Some(true)
    );
}

#[test]
fn regression_suite_c02_h06_h07_h08_h09_h10_sqli_and_clones() {
    // 1. C-02: --out inside skipped/non-source dir (`workspaces/`, `.md/`) succeeds and is excluded;
    //    --out equal to target root itself is rejected with exit 3.
    let self_repo = TempDir::create("c02_self");
    self_repo.write("src/main.rs", "pub fn ok() -> i32 { 1 }\n");
    let ws_out = self_repo
        .path()
        .join("workspaces")
        .join("self")
        .join("review");
    fs::create_dir_all(&ws_out).expect("create ws_out");
    fs::write(ws_out.join("artifact_trap.py"), "eval(x)\n").expect("write trap file");
    let (code, stdout, stderr) = run_bin(&[
        "scan",
        &self_repo.path().to_string_lossy(),
        "--out",
        &ws_out.to_string_lossy(),
        "--json-stdout",
    ]);
    assert_eq!(code, EXIT_OK, "workspaces out failed: {stderr}");
    let ws_json = parse_json(&stdout).expect("parse ws json");
    assert_eq!(
        ws_json.get("findings_count").and_then(JsonValue::as_u64),
        Some(0),
        "artifact_trap.py inside --out must never be scanned"
    );

    let _ = fs::remove_dir_all(&ws_out);
    let md_out = self_repo.path().join(".md").join("sandbox").join("review");
    fs::create_dir_all(&md_out).expect("create md_out");
    fs::write(md_out.join("artifact_trap.py"), "eval(x)\n").expect("write md trap file");
    let (code, stdout, stderr) = run_bin(&[
        "scan",
        &self_repo.path().to_string_lossy(),
        "--out",
        &md_out.to_string_lossy(),
        "--json-stdout",
    ]);
    assert_eq!(code, EXIT_OK, ".md out failed: {stderr}");
    let md_json = parse_json(&stdout).expect("parse md json");
    assert_eq!(
        md_json.get("findings_count").and_then(JsonValue::as_u64),
        Some(0),
        "artifact_trap.py inside .md must never be scanned"
    );

    let (code, _, _) = run_bin(&[
        "scan",
        &self_repo.path().to_string_lossy(),
        "--out",
        &self_repo.path().to_string_lossy(),
    ]);
    assert_eq!(code, EXIT_INVALID, "--out equal to repo root must exit 3");

    // 2. H-08: Fake sk- secret in tests/ or #[cfg(test)] is non-blocking and tagged in-test.
    let test_only = TempDir::create("h08_test_only");
    let fake_sk = format!("{}{}", "sk-", "testFixtureKey9988776655AbCd");
    test_only.write("src/app.py", "def ok() -> int:\n    return 1\n");
    test_only.write(
        "tests/test_auth.py",
        &format!("FAKE = \"{fake_sk}\"\ndef test_ok():\n    assert FAKE\n"),
    );
    test_only.write(
        "src/lib.rs",
        &format!(
            "pub fn clean() -> i32 {{ 42 }}\n#[cfg(test)]\nmod tests {{\n    fn f() {{ let _k = \"{fake_sk}\"; }}\n}}\n"
        ),
    );
    let out_h08 = TempDir::create("h08_out");
    let (code, stdout, stderr) = run_bin(&[
        "scan",
        &test_only.path().to_string_lossy(),
        "--out",
        &out_h08.path().to_string_lossy(),
        "--json-stdout",
    ]);
    assert_eq!(
        code, EXIT_OK,
        "test-only fake secrets must not block: {stderr}"
    );
    let h08_json = parse_json(&stdout).expect("parse h08 json");
    assert_eq!(
        h08_json.get("critical_count").and_then(JsonValue::as_u64),
        Some(0)
    );
    assert_eq!(
        h08_json.get("verdict").and_then(JsonValue::as_str),
        Some("APPROVE")
    );
    let h08_threads = fs::read_to_string(out_h08.path().join(FILE_THREADS_JSONL)).expect("threads");
    assert!(h08_threads.contains("SEC-SECRET-001"));
    assert!(h08_threads.contains("in-test"));
    assert!(!h08_threads.contains(&fake_sk));

    // 3. H-09: Secret-like filename redacted identically in manifest and threads.
    let secret_fn_repo = TempDir::create("h09_secret_fn");
    let fn_canary = format!("{}{}", "sk-", "fileNameSecret9988776655AbCd");
    let rel_secret_fn = format!("src/mod_{fn_canary}.py");
    secret_fn_repo.write(&rel_secret_fn, "def run(x):\n    return eval(x)\n");
    let out_h09 = TempDir::create("h09_out");
    let (code, _, stderr) = run_bin(&[
        "scan",
        &secret_fn_repo.path().to_string_lossy(),
        "--out",
        &out_h09.path().to_string_lossy(),
    ]);
    assert_eq!(code, EXIT_BLOCK, "eval in prod must block: {stderr}");
    let manifest_txt =
        fs::read_to_string(out_h09.path().join(FILE_MANIFEST_JSON)).expect("manifest");
    let threads_txt = fs::read_to_string(out_h09.path().join(FILE_THREADS_JSONL)).expect("threads");
    assert!(
        !manifest_txt.contains(&fn_canary),
        "raw canary leaked in manifest"
    );
    assert!(
        !threads_txt.contains(&fn_canary),
        "raw canary leaked in threads"
    );
    let expected_redacted =
        ur_redact::redact_path(&rel_secret_fn, &ur_core::RedactionConfig::default());
    assert!(manifest_txt.contains(&expected_redacted));
    assert!(threads_txt.contains(&expected_redacted));

    // 4. H-06: check --max-critical > 0 is honored.
    let (code, stdout, stderr) = run_bin(&[
        "check",
        "--workspace",
        &out_h09.path().to_string_lossy(),
        "--max-critical",
        "5",
        "--min-score",
        "0",
        "--json",
    ]);
    assert_eq!(code, EXIT_OK, "check --max-critical 5 failed: {stderr}");
    let check_h06 = parse_json(&stdout).expect("parse h06 check json");
    assert_eq!(
        check_h06.get("passed").and_then(JsonValue::as_bool),
        Some(true)
    );

    // 5. H-10 + SEC-SQLI-001 + CLONE-001.
    let rules_repo = TempDir::create("h10_sqli_clone");
    rules_repo.write(
        "src/clean_arith.py",
        "def add_numbers(a: int, b: int) -> int:\n    return a + b\n\ndef multiply_numbers(a: int, b: int) -> int:\n    return a * b\n",
    );
    rules_repo.write(
        "src/proc_safe.py",
        "import subprocess\ndef run_safe():\n    return subprocess.run([\"echo\", \"hi\"], check=True)\n",
    );
    rules_repo.write(
        "src/proc_unsafe.py",
        "import subprocess\ndef run_bad(cmd: str):\n    return subprocess.run(cmd, shell=True)\n",
    );
    rules_repo.write(
        "src/db_vuln.py",
        "def query_user(cur, user_id: str):\n    cur.execute(f\"SELECT * FROM users WHERE id = {user_id}\")\n",
    );
    let out_rules = TempDir::create("h10_out");
    let (code, _, stderr) = run_bin(&[
        "scan",
        &rules_repo.path().to_string_lossy(),
        "--out",
        &out_rules.path().to_string_lossy(),
    ]);
    assert!(
        code == EXIT_OK || code == EXIT_REQUEST_CHANGES,
        "unexpected code {code}: {stderr}"
    );
    let rules_threads =
        fs::read_to_string(out_rules.path().join(FILE_THREADS_JSONL)).expect("rules threads");
    assert!(
        !rules_threads.contains("CLONE-001"),
        "trivial 2-line clone FP: {rules_threads}"
    );
    assert!(
        !rules_threads.contains("proc_safe.py"),
        "safe subprocess.run argv flagged: {rules_threads}"
    );
    assert!(
        rules_threads.contains("proc_unsafe.py") && rules_threads.contains("PAT-PY-SHELL-TRUE"),
        "shell=True subprocess.run missed: {rules_threads}"
    );
    assert!(
        rules_threads.contains("db_vuln.py") && rules_threads.contains("SEC-SQLI-001"),
        "direct SQL f-string missed: {rules_threads}"
    );

    // 6. H-07: scanning tests/corpus/rust must NOT emit CONC-001 on golden_tn.rs.
    let corpus_rust_src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("corpus")
        .join("rust");
    let corpus_repo = TempDir::create("h07_corpus_repo");
    for name in ["golden_tn.rs", "golden_tp.rs"] {
        let content = fs::read_to_string(corpus_rust_src.join(name)).expect("read corpus fixture");
        corpus_repo.write(&format!("tests/corpus/rust/{name}"), &content);
    }
    let out_corpus = TempDir::create("h07_corpus");
    let (code, _, stderr) = run_bin(&[
        "scan",
        &corpus_repo.path().to_string_lossy(),
        "--out",
        &out_corpus.path().to_string_lossy(),
    ]);
    assert_eq!(
        code, EXIT_OK,
        "corpus tests/ path is non-blocking: {stderr}"
    );
    let corpus_threads =
        fs::read_to_string(out_corpus.path().join(FILE_THREADS_JSONL)).expect("corpus threads");
    let conc_lines: Vec<&str> = corpus_threads
        .lines()
        .filter(|l| l.contains("CONC-001"))
        .collect();
    assert!(
        conc_lines.iter().all(|l| !l.contains("golden_tn.rs")),
        "CONC-001 false positive on golden_tn.rs: {conc_lines:?}"
    );
    assert!(
        conc_lines.iter().any(|l| l.contains("golden_tp.rs")),
        "CONC-001 missed golden_tp.rs: {conc_lines:?}"
    );
}
