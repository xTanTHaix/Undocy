//! Benchmark measuring genuine reset latency (`p50`, `p95`, `p99`, `mean` in microseconds)
//! on the active OS backend (`fork_cow` on Unix/WSL2 vs `worker_pool_reinit` on Windows).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use undocy_automata::ActionSpec;
use undocy_harness::{
    OutputNormalizer, PythonDriver, PythonTargetSpec, QuarantineMode, QuarantinePolicy,
    TargetDriver,
};

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn percentile_us(sorted: &[u64], num: usize, den: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * num) / den;
    sorted[idx]
}

fn main() {
    const ROUNDS: usize = 500;
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let fixture_dir = repo_root
        .join("tests")
        .join("fixtures")
        .join("legacy_py_auth_bug");
    let app_path = fixture_dir.join("app.py");

    let mut driver = PythonDriver::new(PythonTargetSpec {
        workspace_root: fixture_dir,
        module_path: app_path,
        target_class: Some("LegacyAuthApp".to_owned()),
        factory: None,
        policy: QuarantinePolicy {
            mode: QuarantineMode::Strict,
            step_timeout_ms: 2_000,
            memory_limit_mb: Some(512),
            freeze_clock: true,
            deterministic_seed: 0xB34C_0012_0000_0500,
        },
        normalizer: OutputNormalizer::new(),
        enable_coverage: false,
        pool_size: 4,
        extra_env: Vec::new(),
    })
    .expect("spawn PythonDriver for reset benchmark");

    let login_action = ActionSpec::simple("login_user");
    let count_action = ActionSpec::simple("global_call_count");
    let mut reset_samples_us: Vec<u64> = Vec::with_capacity(ROUNDS);

    for round in 0..ROUNDS {
        let t0 = Instant::now();
        driver.reset().expect("reset");
        let elapsed_us = t0.elapsed().as_micros() as u64;
        reset_samples_us.push(elapsed_us);

        // Mutate both instance state and module-level GLOBAL_STATE every round.
        let _ = driver.step(&login_action, false).expect("login_user");
        let count = driver
            .step(&count_action, false)
            .expect("global_call_count");
        assert_eq!(
            count.output_label, "1",
            "state bleed detected on round {round}: got {}",
            count.output_label
        );
    }

    let backend = driver.reset_backend().as_str();
    let pep669 = driver.pep669_active();
    let recycles = driver.total_recycles();
    driver.shutdown();

    reset_samples_us.sort_unstable();
    let sum: u128 = reset_samples_us.iter().map(|&v| u128::from(v)).sum();
    let mean_us = (sum as f64) / (reset_samples_us.len() as f64);
    let p50 = percentile_us(&reset_samples_us, 50, 100);
    let p95 = percentile_us(&reset_samples_us, 95, 100);
    let p99 = percentile_us(&reset_samples_us, 99, 100);
    let min_us = reset_samples_us.first().copied().unwrap_or(0);
    let max_us = reset_samples_us.last().copied().unwrap_or(0);

    println!("=== Undocy Benchmark: Fast Reset Latency ===");
    println!(
        "unix_ts={} os={} arch={} backend={} pep669_active={} rounds={} recycles={}",
        unix_secs_now(),
        std::env::consts::OS,
        std::env::consts::ARCH,
        backend,
        pep669,
        ROUNDS,
        recycles
    );
    println!(
        "min_us={min_us} p50_us={p50} p95_us={p95} p99_us={p99} max_us={max_us} mean_us={mean_us:.2}"
    );
}
