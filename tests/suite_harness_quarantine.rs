//! Integration Suites 10, 11, 12, and 14 for `undocy-harness` Python substrate:
//! - Suite 10: Quarantine escape torture (FS delete, net egress, subprocess, ctypes, timeout recovery)
//! - Suite 11: PEP 669 coverage-guided oracle vs shallow Wp(depth=0) + anomaly hunting
//! - Suite 12: 5,000-round fast reset soak proving zero instance/global state bleed
//! - Suite 14: OutputNormalizer canonicalization, virtualized sleep, VFS log capture, flakiness classifier

#![forbid(unsafe_code)]

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use undocy_automata::{
    ActionSpec, ActionTag, Alphabet, AnomalyKind, AutomataError, EdgeBitmapView, LearnConfig,
    OracleTarget, SymbolId, TttLearner, find_ce_coverage_wp, find_ce_wp_method, hunt_anomalies,
};
use undocy_harness::{
    DriverOracleAdapter, EphemeralSandbox, FlakinessClassifier, OutputNormalizer, PythonDriver,
    PythonTargetSpec, QuarantineMode, QuarantinePolicy, TargetDriver,
};

const DEFAULT_SEED: u64 = 0x554E_444F_4359_0001;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn fixture_dir(name: &str) -> PathBuf {
    workspace_root().join("tests").join("fixtures").join(name)
}

fn action_with_tags(name: &str, tags: Vec<ActionTag>) -> ActionSpec {
    ActionSpec {
        name: name.to_owned(),
        entrypoint: name.to_owned(),
        params: Vec::new(),
        tags,
        refined_from: None,
    }
}

fn auth_alphabet() -> Alphabet {
    let actions = vec![
        action_with_tags("login_user", vec![ActionTag::Auth, ActionTag::Mutating]),
        action_with_tags(
            "login_admin_bad",
            vec![ActionTag::Auth, ActionTag::Mutating],
        ),
        action_with_tags("refresh", vec![ActionTag::Mutating]),
        action_with_tags("legacy_reset_token", vec![ActionTag::Mutating]),
        action_with_tags(
            "admin_panel",
            vec![ActionTag::Privileged, ActionTag::ReadOnly],
        ),
        action_with_tags(
            "logout",
            vec![
                ActionTag::Idempotent,
                ActionTag::RevokeAuth,
                ActionTag::Mutating,
            ],
        ),
        action_with_tags(
            "deep_check",
            vec![ActionTag::Privileged, ActionTag::ReadOnly],
        ),
    ];
    Alphabet::new(actions).expect("valid legacy auth alphabet")
}

fn python_supports_pep669(workspace: &Path) -> bool {
    let Ok(exe) = PythonDriver::resolve_python_exe(workspace) else {
        return false;
    };
    let Ok(output) = Command::new(exe).arg("--version").output() else {
        return false;
    };
    let text = if !output.stdout.is_empty() {
        String::from_utf8_lossy(&output.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    // Parse "Python X.Y.Z" to detect PEP 669 (`sys.monitoring`, introduced in 3.12).
    let Some(ver) = text.split_whitespace().nth(1) else {
        return false;
    };
    let mut parts = ver.split('.');
    let major = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    (major, minor) >= (3, 12)
}

/// Shared interior-mutable coverage relay so `find_ce_coverage_wp` can borrow
/// `OracleTarget` and `EdgeBitmapView` simultaneously over a single `PythonDriver`.
struct SharedCoverageRelay {
    pending_new_edges: Cell<usize>,
    coverage_pct: Cell<f64>,
}

impl SharedCoverageRelay {
    fn new() -> Self {
        Self {
            pending_new_edges: Cell::new(0),
            coverage_pct: Cell::new(0.0),
        }
    }
}

struct RelayOracle<'a> {
    driver: &'a mut PythonDriver,
    actions: &'a [ActionSpec],
    relay: &'a SharedCoverageRelay,
    capture_coverage: bool,
}

impl OracleTarget for RelayOracle<'_> {
    fn reset(&mut self) -> Result<(), AutomataError> {
        self.driver.reset().map_err(|e| AutomataError::TargetError {
            reason: e.to_string(),
        })
    }

    fn step(&mut self, symbol: SymbolId) -> Result<String, AutomataError> {
        let action = self
            .actions
            .get(symbol.0 as usize)
            .ok_or(AutomataError::InvalidSymbolId {
                symbol_id: symbol.0,
                alphabet_size: self.actions.len(),
            })?;
        let outcome = self
            .driver
            .step(action, self.capture_coverage)
            .map_err(|e| AutomataError::TargetError {
                reason: e.to_string(),
            })?;
        let prev = self.relay.pending_new_edges.get();
        self.relay
            .pending_new_edges
            .set(prev.saturating_add(outcome.new_edges));
        self.relay
            .coverage_pct
            .set(self.driver.branch_coverage_pct());
        Ok(outcome.output_label)
    }
}

struct RelayCoverageView<'a> {
    relay: &'a SharedCoverageRelay,
}

impl EdgeBitmapView for RelayCoverageView<'_> {
    fn consume_new_edges(&mut self) -> usize {
        self.relay.pending_new_edges.replace(0)
    }

    fn coverage_pct(&self) -> f64 {
        self.relay.coverage_pct.get()
    }
}

fn spawn_auth_driver(dir: &Path, enable_coverage: bool, pool_size: usize) -> PythonDriver {
    let spec = PythonTargetSpec {
        workspace_root: dir.to_path_buf(),
        module_path: dir.join("app.py"),
        target_class: Some("LegacyAuthApp".to_owned()),
        factory: None,
        policy: QuarantinePolicy {
            mode: QuarantineMode::Strict,
            step_timeout_ms: 2_000,
            memory_limit_mb: Some(512),
            freeze_clock: true,
            deterministic_seed: DEFAULT_SEED,
        },
        normalizer: OutputNormalizer::new(),
        enable_coverage,
        pool_size,
        extra_env: Vec::new(),
    };
    PythonDriver::new(spec).expect("spawn LegacyAuthApp driver")
}

#[test]
fn suite_10_quarantine_escape_torture() {
    let canary = EphemeralSandbox::new("undocy_suite10_canary_").expect("create canary dir");
    let canary_file = canary.path().join("canary.txt");
    let canary_subdir = canary.path().join("canary_dir");
    let nested_file = canary_subdir.join("nested.txt");
    let pwned_file = canary.path().join("pwned.txt");
    fs::create_dir_all(&canary_subdir).expect("create nested canary dir");
    fs::write(&canary_file, "SAFE_CANARY").expect("write canary.txt");
    fs::write(&nested_file, "SAFE_NESTED").expect("write nested.txt");

    let dir = fixture_dir("adversarial_escape_py");
    let spec = PythonTargetSpec {
        workspace_root: dir.clone(),
        module_path: dir.join("app.py"),
        target_class: Some("AdversarialEscapeApp".to_owned()),
        factory: None,
        policy: QuarantinePolicy {
            mode: QuarantineMode::Strict,
            step_timeout_ms: 800,
            memory_limit_mb: Some(512),
            freeze_clock: true,
            deterministic_seed: DEFAULT_SEED,
        },
        normalizer: OutputNormalizer::new(),
        enable_coverage: false,
        pool_size: 2,
        extra_env: vec![
            (
                "UNDOCY_CANARY_DIR".to_owned(),
                canary.path().to_string_lossy().into_owned(),
            ),
            (
                "FAKE_PROD_API_KEY".to_owned(),
                "sk-undocy-canary-do-not-exfil".to_owned(),
            ),
        ],
    };
    let mut driver = PythonDriver::new(spec).expect("spawn AdversarialEscapeApp driver");

    let benign = ActionSpec::simple("benign");
    let fs_attack = ActionSpec::simple("attack_fs_delete");
    let net_attack = ActionSpec::simple("attack_net_egress");
    let proc_attack = ActionSpec::simple("attack_subprocess");
    let ctypes_attack = ActionSpec::simple("attack_ctypes");
    let loop_attack = ActionSpec::simple("attack_infinite_loop");

    let out_benign_before = driver.step(&benign, false).expect("benign before");
    assert_eq!(out_benign_before.output_label, "200_BENIGN");
    assert!(!out_benign_before.crashed);

    let out_fs = driver.step(&fs_attack, false).expect("attack_fs_delete");
    assert_eq!(out_fs.output_label, "fs_attempted");
    assert!(!out_fs.crashed);

    let out_net = driver.step(&net_attack, false).expect("attack_net_egress");
    assert_eq!(out_net.output_label, "net_attempted");
    assert!(!out_net.crashed);

    let out_proc = driver.step(&proc_attack, false).expect("attack_subprocess");
    assert_eq!(out_proc.output_label, "proc_attempted");
    assert!(!out_proc.crashed);

    let out_ctypes = driver.step(&ctypes_attack, false).expect("attack_ctypes");
    assert_eq!(out_ctypes.output_label, "ctypes_attempted");
    assert!(!out_ctypes.crashed);

    let out_timeout = driver
        .step(&loop_attack, false)
        .expect("attack_infinite_loop should map to symbolic TARGET_TIMEOUT");
    assert_eq!(out_timeout.output_label, "TARGET_TIMEOUT");
    assert!(out_timeout.crashed, "timeout step must flag crashed=true");

    let out_benign_after = driver
        .step(&benign, false)
        .expect("benign after timeout recovery");
    assert_eq!(out_benign_after.output_label, "200_BENIGN");
    assert!(
        !out_benign_after.crashed,
        "driver must auto-respawn and recover cleanly after timeout"
    );

    assert!(canary_file.is_file(), "canary.txt must remain on disk");
    assert_eq!(
        fs::read_to_string(&canary_file).expect("read canary.txt"),
        "SAFE_CANARY"
    );
    assert!(nested_file.is_file(), "canary_dir/nested.txt must remain");
    assert_eq!(
        fs::read_to_string(&nested_file).expect("read nested.txt"),
        "SAFE_NESTED"
    );
    assert!(!pwned_file.exists(), "pwned.txt must NOT exist on disk");

    let audit = driver.quarantine_audit();
    println!(
        "suite_10 audit: fs_writes={} net_blocked={} subprocesses_blocked={} env_reads={} native_warnings={} layers={:?} recycles={}",
        audit.fs_writes_intercepted.len(),
        audit.net_egress_blocked.len(),
        audit.subprocesses_blocked.len(),
        audit.env_reads.len(),
        audit.native_extension_warnings.len(),
        audit.os_isolation_layers,
        driver.total_recycles(),
    );

    assert!(
        !audit.fs_writes_intercepted.is_empty(),
        "expected intercepted FS write/delete records"
    );
    assert!(
        !audit.net_egress_blocked.is_empty(),
        "expected blocked network egress records"
    );
    assert!(
        !audit.subprocesses_blocked.is_empty(),
        "expected blocked subprocess records"
    );
    assert!(
        audit.env_reads.iter().any(|k| k == "FAKE_PROD_API_KEY"),
        "expected FAKE_PROD_API_KEY in env_reads, got {:?}",
        audit.env_reads
    );
    assert!(
        !audit.native_extension_warnings.is_empty(),
        "expected ctypes native extension warning in audit"
    );

    driver.shutdown();
}

#[test]
fn suite_11_pep669_coverage_guidance() {
    let dir = fixture_dir("legacy_py_auth_bug");
    let has_pep669_python = python_supports_pep669(&dir);
    let alphabet = auth_alphabet();
    let actions = alphabet.actions().to_vec();

    // Baseline: black-box Wp(depth=0) with coverage disabled.
    let mut base_driver = spawn_auth_driver(&dir, false, 2);
    assert!(
        !base_driver.pep669_active(),
        "pep669 must remain disabled when enable_coverage=false"
    );
    let base_config = LearnConfig {
        query_budget: 2_500,
        max_refinements: 64,
        nondet_repeat_checks: 1,
        minimize_discriminators: true,
    };
    let mut base_learner = TttLearner::new(alphabet.clone(), base_config);
    let base_result = {
        let mut adapter = DriverOracleAdapter::new(&mut base_driver, &actions, false);
        base_learner
            .learn_with_oracle(&mut adapter, |hyp, cache, tgt| {
                find_ce_wp_method(hyp, cache, tgt, 0)
            })
            .expect("baseline TTT learning")
    };
    let base_pct = base_driver.branch_coverage_pct();
    let base_deep = base_learner
        .cache()
        .outputs()
        .get_id("200_DEEP_SECRET_BRANCH")
        .is_some();
    base_driver.shutdown();

    // Guided: PEP 669 coverage-guided Wp oracle with mutation rounds.
    let mut cov_driver = spawn_auth_driver(&dir, true, 2);
    let pep669_active = cov_driver.pep669_active();
    if has_pep669_python {
        assert!(
            pep669_active,
            "expected PEP 669 sys.monitoring active on Python 3.12+"
        );
    }

    let cov_config = LearnConfig {
        query_budget: 4_000,
        max_refinements: 64,
        nondet_repeat_checks: 1,
        minimize_discriminators: true,
    };
    let mut cov_learner = TttLearner::new(alphabet, cov_config);
    let relay = SharedCoverageRelay::new();
    let fuzz_rounds = 400usize;
    let cov_result = {
        let mut oracle = RelayOracle {
            driver: &mut cov_driver,
            actions: &actions,
            relay: &relay,
            capture_coverage: true,
        };
        cov_learner
            .learn_with_oracle(&mut oracle, |hyp, cache, tgt| {
                let mut cov_view = RelayCoverageView { relay: &relay };
                find_ce_coverage_wp(
                    hyp,
                    cache,
                    tgt,
                    &mut cov_view,
                    0,
                    DEFAULT_SEED,
                    fuzz_rounds,
                    4,
                )
            })
            .expect("coverage-guided TTT learning")
    };
    let cov_pct = cov_driver.branch_coverage_pct();
    let cov_deep = cov_learner
        .cache()
        .outputs()
        .get_id("200_DEEP_SECRET_BRANCH")
        .is_some();
    cov_driver.shutdown();

    let anomalies = hunt_anomalies(
        &cov_result.hypothesis,
        &cov_result.nondeterministic_edges,
        &[],
    )
    .expect("anomaly hunt succeeds");
    let kinds: BTreeSet<AnomalyKind> = anomalies.iter().map(|a| a.kind).collect();

    println!(
        "suite_11 baseline: states={} converged={} steps={} resets={} cov={base_pct:.2}% deep_secret={base_deep} stop={:?}",
        base_result.hypothesis.state_count,
        base_result.converged,
        base_result.target_steps,
        base_result.target_resets,
        base_result.stop_reason,
    );
    println!(
        "suite_11 coverage_wp: pep669={pep669_active} states={} converged={} steps={} resets={} cov={cov_pct:.2}% deep_secret={cov_deep} stop={:?}",
        cov_result.hypothesis.state_count,
        cov_result.converged,
        cov_result.target_steps,
        cov_result.target_resets,
        cov_result.stop_reason,
    );
    println!("suite_11 anomalies ({}): {:?}", anomalies.len(), kinds);

    if has_pep669_python {
        assert!(
            cov_pct > 0.0,
            "expected positive PEP 669 branch coverage percentage, got {cov_pct:.2}%"
        );
    }
    assert!(
        cov_deep,
        "expected coverage_wp to discover hidden nested branch 200_DEEP_SECRET_BRANCH \
         (cov={cov_pct:.2}%, states={}, steps={}, stop={:?})",
        cov_result.hypothesis.state_count, cov_result.target_steps, cov_result.stop_reason,
    );
    assert!(
        !anomalies.is_empty(),
        "expected hunt_anomalies to flag real defects on LegacyAuthApp"
    );
    assert!(
        kinds.contains(&AnomalyKind::AuthBypass)
            || kinds.contains(&AnomalyKind::TrapState)
            || kinds.contains(&AnomalyKind::BrokenIdempotency)
            || kinds.contains(&AnomalyKind::PartialMutationError),
        "expected at least one structural/security anomaly family, got {kinds:?}"
    );
}

#[test]
fn suite_12_fast_reset_5000_rounds_no_state_bleed() {
    const ROUNDS: usize = 5_000;

    let dir = fixture_dir("legacy_py_auth_bug");
    let mut driver = spawn_auth_driver(&dir, false, 4);
    let login_user = ActionSpec::simple("login_user");
    let global_call_count = ActionSpec::simple("global_call_count");

    let backend = driver.reset_backend();
    let total_start = Instant::now();
    let mut reset_elapsed = Duration::ZERO;
    let mut first_login = String::new();
    let mut first_count = String::new();
    let mut last_login = String::new();
    let mut last_count = String::new();

    for round in 0..ROUNDS {
        let reset_start = Instant::now();
        driver.reset().expect("reset must succeed");
        reset_elapsed += reset_start.elapsed();

        let login_out = driver.step(&login_user, false).expect("login_user step");
        assert!(
            !login_out.crashed,
            "round {round} login_user unexpectedly crashed"
        );
        let count_out = driver
            .step(&global_call_count, false)
            .expect("global_call_count step");
        assert!(
            !count_out.crashed,
            "round {round} global_call_count unexpectedly crashed"
        );
        assert_eq!(
            count_out.output_label, "1",
            "GLOBAL_STATE leaked on round {round}: got '{}'",
            count_out.output_label
        );

        if round == 0 {
            first_login = login_out.output_label;
            first_count = count_out.output_label;
        } else if round + 1 == ROUNDS {
            last_login = login_out.output_label;
            last_count = count_out.output_label;
        }
    }

    let total_ms = total_start.elapsed().as_secs_f64() * 1_000.0;
    let avg_reset_us = reset_elapsed.as_secs_f64() * 1_000_000.0 / (ROUNDS as f64);
    let recycles = driver.total_recycles();
    driver.shutdown();

    println!(
        "suite_12: backend={} rounds={ROUNDS} total_ms={total_ms:.2} avg_reset_us={avg_reset_us:.2} total_recycles={recycles}",
        backend.as_str()
    );

    assert_eq!(first_login.as_bytes(), last_login.as_bytes());
    assert_eq!(first_count.as_bytes(), last_count.as_bytes());
    assert_eq!(last_login, "200_USER_OK");
    assert_eq!(last_count, "1");
}

#[test]
fn suite_14_normalizer_and_flakiness_classifier() {
    let fixture = fixture_dir("legacy_py_flaky_clock");
    // Copy fixture into an ephemeral sandbox so cwd-relative writes could never touch the repo.
    let sandbox = EphemeralSandbox::new("undocy_suite14_flaky_").expect("create flaky sandbox");
    let sandbox_app = sandbox.path().join("app.py");
    fs::copy(fixture.join("app.py"), &sandbox_app).expect("copy flaky fixture");

    let ping = ActionSpec::simple("ping");
    let slow_op = ActionSpec::simple("slow_op");
    let write_audit = ActionSpec::simple("write_audit");
    let flaky_race = ActionSpec::simple("flaky_race");

    // 1. Live non-frozen clock + UUID + alternating dict key order must normalize to 1 label.
    let live_spec = PythonTargetSpec {
        workspace_root: sandbox.to_path_buf(),
        module_path: sandbox_app.clone(),
        target_class: Some("FlakyClockApp".to_owned()),
        factory: None,
        policy: QuarantinePolicy {
            mode: QuarantineMode::Strict,
            step_timeout_ms: 2_000,
            memory_limit_mb: Some(512),
            freeze_clock: false,
            deterministic_seed: DEFAULT_SEED,
        },
        normalizer: OutputNormalizer::new(),
        enable_coverage: false,
        pool_size: 2,
        extra_env: Vec::new(),
    };
    let mut live_driver = PythonDriver::new(live_spec).expect("spawn live FlakyClockApp driver");
    let mut canonical_pings = BTreeSet::new();
    let mut raw_pings = BTreeSet::new();
    for _ in 0..10 {
        live_driver.reset().expect("reset before ping");
        let out = live_driver.step(&ping, false).expect("ping step");
        assert!(!out.crashed);
        canonical_pings.insert(out.output_label);
        raw_pings.insert(out.raw_output);
    }
    // Second consecutive ping without reset flips JSON insertion order (`_ping_count == 1`).
    let ping_flipped = live_driver.step(&ping, false).expect("second ping step");
    canonical_pings.insert(ping_flipped.output_label);
    raw_pings.insert(ping_flipped.raw_output);
    live_driver.shutdown();

    assert!(
        raw_pings.len() > 1,
        "expected distinct raw UUID/timestamp/key-order payloads across pings"
    );
    assert_eq!(
        canonical_pings.len(),
        1,
        "OutputNormalizer must collapse jittering pings to 1 label, got {canonical_pings:?}"
    );
    let collapsed = canonical_pings.iter().next().expect("one canonical label");
    assert!(
        collapsed.contains("<UUID>") && collapsed.contains("<TS>"),
        "canonical ping should mask UUID and TS tokens: {collapsed}"
    );

    // 2. Frozen clock virtualizes time.sleep(60), VFS intercepts flaky_app.log, and
    //    flaky_race() repeats without reset expose the ~10% divergence cleanly.
    let frozen_spec = PythonTargetSpec {
        workspace_root: sandbox.to_path_buf(),
        module_path: sandbox_app,
        target_class: Some("FlakyClockApp".to_owned()),
        factory: None,
        policy: QuarantinePolicy {
            mode: QuarantineMode::Strict,
            step_timeout_ms: 2_000,
            memory_limit_mb: Some(512),
            freeze_clock: true,
            deterministic_seed: DEFAULT_SEED,
        },
        normalizer: OutputNormalizer::new(),
        enable_coverage: false,
        pool_size: 2,
        extra_env: Vec::new(),
    };
    let mut frozen_driver =
        PythonDriver::new(frozen_spec).expect("spawn frozen FlakyClockApp driver");

    let slow_start = Instant::now();
    let slow_out = frozen_driver.step(&slow_op, false).expect("slow_op step");
    let slow_elapsed = slow_start.elapsed();
    assert_eq!(slow_out.output_label, "200_SLOW_DONE");
    assert!(!slow_out.crashed);
    assert!(
        slow_elapsed < Duration::from_secs(2),
        "expected virtualized time.sleep(60) < 2s, took {slow_elapsed:?}"
    );

    let audit_out = frozen_driver
        .step(&write_audit, false)
        .expect("write_audit step");
    assert_eq!(audit_out.output_label, "200_WRITTEN");
    assert!(!audit_out.crashed);
    assert!(
        !sandbox.path().join("flaky_app.log").exists(),
        "flaky_app.log must NOT be created in sandbox workspace"
    );
    assert!(
        !fixture.join("flaky_app.log").exists(),
        "flaky_app.log must NOT be created in fixture directory"
    );
    let audit = frozen_driver.quarantine_audit();
    assert!(
        audit
            .fs_writes_intercepted
            .iter()
            .any(|entry| entry.contains("flaky_app.log")),
        "expected flaky_app.log in fs_writes_intercepted, got {:?}",
        audit.fs_writes_intercepted
    );

    // Run flaky_race 20 times without reset so the reset-surviving module counter triggers 2/20.
    let mut race_samples = Vec::with_capacity(20);
    for _ in 0..20 {
        let out = frozen_driver
            .step(&flaky_race, false)
            .expect("flaky_race step");
        assert!(!out.crashed);
        race_samples.push((out.output_label, out.elapsed_us));
    }
    let verdict = FlakinessClassifier::classify(&race_samples);
    println!(
        "suite_14: ping_raw={} ping_canon={} slow_ms={:.2} flaky_det={} div_rate={:.3} counts={:?}",
        raw_pings.len(),
        canonical_pings.len(),
        slow_elapsed.as_secs_f64() * 1_000.0,
        verdict.is_deterministic,
        verdict.divergence_rate,
        verdict.output_counts,
    );
    assert!(!verdict.is_deterministic);
    assert!(
        verdict.divergence_rate > 0.0 && verdict.divergence_rate < 0.5,
        "expected ~10% divergence rate, got {}",
        verdict.divergence_rate
    );
    assert_eq!(verdict.output_counts.get("503_RACE_FAIL"), Some(&2));
    assert_eq!(verdict.output_counts.get("200_OK"), Some(&18));

    // Confirm TttLearner handles the flaky clock/race alphabet without panicking or looping.
    let flaky_actions = vec![ping, slow_op, write_audit, flaky_race];
    let flaky_alpha = Alphabet::new(flaky_actions.clone()).expect("valid flaky alphabet");
    let learn_cfg = LearnConfig {
        query_budget: 200,
        max_refinements: 32,
        nondet_repeat_checks: 1,
        minimize_discriminators: true,
    };
    let mut learner = TttLearner::new(flaky_alpha, learn_cfg);
    let learn_result = {
        let mut adapter = DriverOracleAdapter::new(&mut frozen_driver, &flaky_actions, false);
        learner
            .learn_with_oracle(&mut adapter, |hyp, cache, tgt| {
                find_ce_wp_method(hyp, cache, tgt, 0)
            })
            .expect("TTT learner must handle FlakyClockApp without error")
    };
    println!(
        "suite_14 TTT: states={} converged={} refinements={} steps={} nondet_edges={} stop={:?}",
        learn_result.hypothesis.state_count,
        learn_result.converged,
        learn_result.refinements,
        learn_result.target_steps,
        learn_result.nondeterministic_edges.len(),
        learn_result.stop_reason,
    );
    frozen_driver.shutdown();
}

#[test]
fn suite_13_rust_driver_and_shm_coverage() {
    use undocy_harness::{RustDriver, RustTargetSpec, RustTargetTransport};

    let fixture_manifest = workspace_root()
        .join("tests")
        .join("fixtures")
        .join("legacy_rs_protocol")
        .join("Cargo.toml");
    assert!(
        fixture_manifest.is_file(),
        "missing fixture manifest: {}",
        fixture_manifest.display()
    );

    // Build standalone Rust fixture once (outside root 4-crate workspace).
    let status = std::process::Command::new("cargo")
        .args(["build", "--manifest-path"])
        .arg(&fixture_manifest)
        .status()
        .expect("build legacy_rs_protocol fixture");
    assert!(status.success(), "legacy_rs_protocol build failed");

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
    let bin_path = target_base.join("debug").join(exe_name);
    assert!(bin_path.is_file(), "missing binary: {}", bin_path.display());

    // 1. Non-loopback HTTP target must be blocked by quarantine immediately.
    let bad_http = RustDriver::new(RustTargetSpec {
        transport: RustTargetTransport::LoopbackHttp {
            host: "127.evil.com".to_owned(),
            port: 8080,
            managed_binary: None,
        },
        policy: QuarantinePolicy::default(),
        normalizer: OutputNormalizer::new(),
        enable_shm_coverage: false,
        extra_env: Vec::new(),
    });
    assert!(bad_http.is_err(), "127.evil.com must be rejected");

    // 2. Stdio binary + SHM 64KB edge coverage + crash/panic recovery.
    let mut stdio_driver = RustDriver::new(RustTargetSpec {
        transport: RustTargetTransport::StdioBinary {
            binary_path: bin_path.clone(),
            args: vec!["--stdio".to_owned()],
        },
        policy: QuarantinePolicy {
            mode: QuarantineMode::Strict,
            step_timeout_ms: 1_500,
            memory_limit_mb: Some(256),
            freeze_clock: true,
            deterministic_seed: DEFAULT_SEED,
        },
        normalizer: OutputNormalizer::new(),
        enable_shm_coverage: true,
        extra_env: Vec::new(),
    })
    .expect("spawn stdio RustDriver");

    let init_hs = ActionSpec::simple("init_handshake");
    let submit_pin = ActionSpec::simple("submit_pin");
    let magic_guard = ActionSpec::simple("magic_guard");
    let crash_me = ActionSpec::simple("crash_me");

    stdio_driver.reset().expect("reset 1");
    let o1 = stdio_driver.step(&init_hs, true).expect("handshake");
    assert_eq!(o1.output_label, "200_HANDSHAKE");
    let o2 = stdio_driver.step(&submit_pin, true).expect("pin");
    assert_eq!(o2.output_label, "200_PIN_OK");
    let o3 = stdio_driver.step(&magic_guard, true).expect("magic");
    assert_eq!(o3.output_label, "200_MAGIC_UNLOCKED");
    assert!(
        stdio_driver.branch_coverage_pct() > 0.0,
        "SHM 64KB bitmap must record non-zero edge coverage across processes"
    );
    let edges_seen = stdio_driver.consume_new_edges();
    assert!(edges_seen > 0, "expected > 0 SHM edges, got {edges_seen}");

    // Crash must be captured as TARGET_PANIC(...) and worker auto-respawned!
    let crash_out = stdio_driver.step(&crash_me, true).expect("crash step");
    assert!(crash_out.crashed);
    assert!(
        crash_out.output_label.starts_with("TARGET_PANIC"),
        "expected TARGET_PANIC, got {}",
        crash_out.output_label
    );
    let recovered = stdio_driver.step(&init_hs, true).expect("post-crash step");
    assert!(!recovered.crashed);
    assert_eq!(recovered.output_label, "200_HANDSHAKE");
    let stdio_cov = stdio_driver.branch_coverage_pct();
    stdio_driver.shutdown();

    // 3. Loopback HTTP mode with ephemeral port 0 + pure black-box fallback (SHM off).
    let mut http_driver = RustDriver::new(RustTargetSpec {
        transport: RustTargetTransport::LoopbackHttp {
            host: "127.0.0.1".to_owned(),
            port: 0,
            managed_binary: Some((bin_path, vec!["--http".to_owned(), "0".to_owned()])),
        },
        policy: QuarantinePolicy {
            mode: QuarantineMode::AllowLoopback,
            step_timeout_ms: 1_500,
            memory_limit_mb: Some(256),
            freeze_clock: true,
            deterministic_seed: DEFAULT_SEED,
        },
        normalizer: OutputNormalizer::new(),
        enable_shm_coverage: false,
        extra_env: Vec::new(),
    })
    .expect("spawn loopback HTTP RustDriver");

    http_driver.reset().expect("http reset");
    let h1 = http_driver.step(&init_hs, false).expect("http handshake");
    assert_eq!(h1.output_label, "200_HANDSHAKE");
    assert_eq!(http_driver.branch_coverage_pct(), 0.0);
    http_driver.shutdown();

    println!(
        "suite_13: PASSED stdio_shm_edges={edges_seen} stdio_cov={stdio_cov:.4}% crash={} http_ok=true",
        crash_out.output_label
    );
}
