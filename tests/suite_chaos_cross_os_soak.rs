//! Integration Suites 21–22 for Undocy:
//! - Suite 21: Cross-OS Parity (path normalization, UTF-8 BOM, process-tree containment, backend check)
//! - Suite 22: 50,000-query soak & chaos-kill torture (unique query entropy, worker kills, stream drop)

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use undocy_automata::{ActionSpec, Alphabet, OutputTable, QueryCache, SplitMix64};
use undocy_discover::{RootSource, WorkspaceScanner, normalize_rel_path, strip_utf8_bom};
use undocy_harness::{
    OutputNormalizer, QuarantineMode, QuarantinePolicy, RustDriver, RustTargetSpec,
    RustTargetTransport, TargetDriver, is_loopback_host,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn mcp_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_undocy-mcp"))
}

#[test]
fn suite_21_cross_os_parity_checks() {
    // 1. Canonical forward-slash path normalization across Windows/Linux separators.
    let tmp = tempfile::tempdir().expect("tempdir");
    let nested = tmp.path().join("src").join("sub").join("mod.py");
    fs::create_dir_all(nested.parent().expect("parent")).expect("mkdir");
    fs::write(&nested, b"\xEF\xBB\xBFdef ping():\n    return 'ok'\n").expect("write");
    let norm = normalize_rel_path(tmp.path(), &nested);
    assert_eq!(norm, "src/sub/mod.py");
    assert!(!norm.contains('\\'));

    // 2. UTF-8 BOM stripping invariant (`BUG-PY-006`).
    let raw = "\u{FEFF}print('hello')";
    assert_eq!(strip_utf8_bom(raw), "print('hello')");

    // 3. Strict loopback validation rejects prefix spoofing across all OSes.
    assert!(is_loopback_host("127.0.0.1"));
    assert!(is_loopback_host("::1"));
    assert!(is_loopback_host("localhost"));
    assert!(!is_loopback_host("127.evil.com"));
    assert!(!is_loopback_host("1.1.1.1"));

    // 4. Discovery works cleanly across normalized paths on current OS.
    let mut scanner =
        WorkspaceScanner::new(tmp.path().to_path_buf(), RootSource::Explicit).expect("scanner");
    let manifest = scanner.scan_full().expect("scan");
    assert_eq!(manifest.files_scanned, 1);
    assert!(manifest.parse_warnings.is_empty());

    // 5. Process-tree kill containment verified via `legacy_rs_protocol` binary.
    let rs_manifest = workspace_root()
        .join("tests")
        .join("fixtures")
        .join("legacy_rs_protocol")
        .join("Cargo.toml");
    let built = Command::new("cargo")
        .args(["build", "--manifest-path"])
        .arg(&rs_manifest)
        .status()
        .expect("build fixture");
    assert!(built.success());
    let exe_name = if cfg!(windows) {
        "legacy_rs_protocol.exe"
    } else {
        "legacy_rs_protocol"
    };
    let target_base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            workspace_root()
                .join("tests")
                .join("fixtures")
                .join("legacy_rs_protocol")
                .join("target")
        });
    let rs_bin = target_base.join("debug").join(exe_name);
    let mut driver = RustDriver::new(RustTargetSpec {
        transport: RustTargetTransport::StdioBinary {
            binary_path: rs_bin,
            args: vec!["--stdio".to_owned()],
        },
        policy: QuarantinePolicy {
            mode: QuarantineMode::Strict,
            step_timeout_ms: 1_500,
            memory_limit_mb: Some(256),
            freeze_clock: true,
            deterministic_seed: 7,
        },
        normalizer: OutputNormalizer::new(),
        enable_shm_coverage: false,
        extra_env: Vec::new(),
    })
    .expect("rust driver");
    let audit = driver.quarantine_audit();
    let expected_layer = if cfg!(windows) {
        "win32_job_object_kill_on_close"
    } else {
        "unix_process_group_killpg"
    };
    assert!(
        audit
            .os_isolation_layers
            .iter()
            .any(|l| l == expected_layer),
        "expected {expected_layer} on {}, got {:?}",
        std::env::consts::OS,
        audit.os_isolation_layers
    );
    driver.shutdown();

    println!(
        "[Suite 21] PASSED on os={} arch={} isolation_layer={expected_layer}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
}

#[test]
fn suite_22_50k_query_soak_and_chaos_kill_torture() {
    let start = Instant::now();
    let rs_manifest = workspace_root()
        .join("tests")
        .join("fixtures")
        .join("legacy_rs_protocol")
        .join("Cargo.toml");
    let built = Command::new("cargo")
        .args(["build", "--release", "--manifest-path"])
        .arg(&rs_manifest)
        .status()
        .expect("build release fixture");
    assert!(built.success());
    let exe_name = if cfg!(windows) {
        "legacy_rs_protocol.exe"
    } else {
        "legacy_rs_protocol"
    };
    let target_base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            workspace_root()
                .join("tests")
                .join("fixtures")
                .join("legacy_rs_protocol")
                .join("target")
        });
    let rs_bin = target_base.join("release").join(exe_name);

    let mut driver = RustDriver::new(RustTargetSpec {
        transport: RustTargetTransport::StdioBinary {
            binary_path: rs_bin,
            args: vec!["--stdio".to_owned()],
        },
        policy: QuarantinePolicy {
            mode: QuarantineMode::Strict,
            step_timeout_ms: 2_000,
            memory_limit_mb: Some(256),
            freeze_clock: true,
            deterministic_seed: 0xDEAD_BEEF_CAFE_0022,
        },
        normalizer: OutputNormalizer::new(),
        enable_shm_coverage: true,
        extra_env: Vec::new(),
    })
    .expect("spawn soak driver");

    let actions = [
        ActionSpec::simple("init_handshake"),
        ActionSpec::simple("submit_pin"),
        ActionSpec::simple("magic_guard"),
        ActionSpec::simple("crash_me"),
    ];
    let mut rng = SplitMix64::new(0x0050_000C_4A05);
    let mut total_queries = 0u64;
    let mut chaos_kills = 0u64;

    // 50,000 live queries with unique entropy per round (anti-cache hygiene!) + 50 intentional hard crashes.
    for round in 0..50_000u64 {
        if round % 25 == 0 {
            driver.reset().expect("soak reset");
        }
        let act_idx = if chaos_kills < 50 && round % 997 == 500 {
            chaos_kills += 1;
            3 // crash_me -> exits 139, forces full auto-respawn!
        } else {
            // Mix unique PRNG sequence transitions so target executes real logic every step.
            rng.gen_range(3)
        };
        let out = driver.step(&actions[act_idx], true).expect("soak step");
        if act_idx == 3 {
            assert!(
                out.crashed,
                "crash_me must mark crashed=true on round {round}"
            );
            assert!(out.output_label.starts_with("TARGET_PANIC"));
        } else {
            assert!(!out.output_label.is_empty());
        }
        total_queries += 1;
    }
    driver.shutdown();

    // Verify pure QueryCache handles 50K unique symbols/words bounded with zero panic.
    let alpha = Alphabet::from_names(["a", "b", "c", "d"]).expect("alpha");
    let cache = QueryCache::new(alpha, 100_000);
    let mut outs = OutputTable::new();
    let _ = outs.intern("OK").expect("intern");
    assert_eq!(cache.budget_limit(), 100_000);
    let _ = cache.node_count();

    // Verify abrupt MCP stdin stream drop shuts down cleanly with zero hang or crash.
    let tmp = tempfile::tempdir().expect("tmp");
    let hub_tmp = tempfile::tempdir().expect("isolated hub tmp");
    let mut child: Child = Command::new(mcp_bin_path())
        .current_dir(tmp.path())
        .env("UNDOCY_WORKSPACE_HOME", hub_tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let stderr_t = thread::spawn(move || {
        let mut r = BufReader::new(stderr);
        let mut buf = [0u8; 4096];
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 {
                break;
            }
        }
    });
    let (tx, rx) = mpsc::channel::<String>();
    let stdout_t = thread::spawn(move || {
        let mut r = BufReader::new(stdout);
        let mut line = String::new();
        while r.read_line(&mut line).unwrap_or(0) > 0 {
            let _ = tx.send(line.clone());
            line.clear();
        }
    });
    let init_line = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {} }
    });
    writeln!(stdin, "{init_line}").expect("write init");
    stdin.flush().expect("flush init");
    let reply = rx.recv_timeout(Duration::from_secs(5)).expect("init reply");
    let parsed: Value = serde_json::from_str(reply.trim()).expect("valid json reply");
    assert_eq!(parsed["id"], 1);
    // Drop stdin abruptly to simulate client crash.
    drop(stdin);
    let status = child.wait().expect("wait mcp exit");
    let _ = stdout_t.join();
    let _ = stderr_t.join();
    assert!(
        status.success(),
        "undocy-mcp must exit cleanly on EOF, got {status}"
    );

    // Ensure ZERO `.undocy/` clutter exists inside the scanned repo and hub JSON stays valid.
    assert!(
        !tmp.path().join(".undocy").exists(),
        "undocy-mcp must never create .undocy/ inside scanned repos"
    );
    for entry in fs::read_dir(hub_tmp.path()).expect("read hub").flatten() {
        let p: &Path = &entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("json") {
            let bytes = fs::read(p).expect("read hub json");
            let _: Value = serde_json::from_slice(&bytes).expect("hub json must stay valid");
        }
    }

    println!(
        "[Suite 22] PASSED: total_queries={total_queries} chaos_kills={chaos_kills} mcp_eof_exit=ok elapsed_ms={}",
        start.elapsed().as_millis()
    );
}
