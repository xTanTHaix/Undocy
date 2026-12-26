//! Integration Suites 7–9 for `undocy-discover`:
//! - Suite 7: Python AST & legacy hotspot discovery + incremental update < 50ms
//! - Suite 8: Rust AST & PyO3 cross-language discovery + candidate alphabet synthesis
//! - Suite 9: Parameter abstraction & CEGAR splitting reducing nondeterminism to 0

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use undocy_automata::{
    Alphabet, AutomataError, Efsm, LearnConfig, OracleTarget, PredicateSpec, SymbolId, TttLearner,
    find_ce_wp_method,
};
use undocy_discover::{AbstractionLevel, RootSource, SideEffectKind, TargetKind, WorkspaceScanner};

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "undocy_discover_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp workspace");
        Self { path }
    }

    fn write(&self, rel: &str, content: &[u8]) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&full, content).expect("write fixture file");
        full
    }

    fn root(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn suite_7_python_ast_and_hotspot_discovery() {
    let ws = TempWorkspace::new("suite7");
    let py_src = concat!(
        "\u{FEFF}import os\n",
        "import shutil\n",
        "import subprocess\n",
        "import requests\n",
        "\n",
        "GLOBAL_CACHE = {}\n",
        "\n",
        "class LegacyBilling:\n",
        "    shared_rows = []\n",
        "    def __init__(self):\n",
        "        self._state = 'idle'\n",
        "    def charge(self, amount):\n",
        "        flag = os.environ.get('BILLING_SECRET_FLAG')\n",
        "        if amount == 847291:\n",
        "            return 'magic_ok'\n",
        "        with open('audit.log', 'w') as fh:\n",
        "            fh.write(str(flag))\n",
        "        shutil.rmtree('/tmp/stale')\n",
        "        subprocess.Popen(['echo', 'hi'])\n",
        "        requests.get('https://example.com')\n",
        "        return 'charged'\n",
        "    def reset(self):\n",
        "        self._state = 'idle'\n",
        "\n",
        "@app.post('/admin/export')\n",
        "def export_admin(role):\n",
        "    if role == 'admin':\n",
        "        return os.getenv('EXPORT_KEY')\n",
        "    return 'denied'\n",
    );
    let billing_path = ws.write("src/legacy_billing.py", py_src.as_bytes());
    // Noise directory must be skipped entirely.
    ws.write("target/ignored.py", b"def should_not_appear(): pass\n");
    ws.write(".venv/site_pkg.py", b"def should_not_appear(): pass\n");

    let mut scanner =
        WorkspaceScanner::new(ws.root().to_path_buf(), RootSource::Explicit).expect("scanner init");
    let manifest = scanner.scan_full().expect("full scan");

    assert!(manifest.languages.contains(&"python".to_owned()));
    assert_eq!(manifest.files_scanned, 1, "ignored dirs must be skipped");
    assert!(
        manifest.parse_warnings.is_empty(),
        "BOM-prefixed Python must parse cleanly: {:?}",
        manifest.parse_warnings
    );

    let billing = manifest
        .targets
        .iter()
        .find(|t| t.target_id.contains("LegacyBilling"))
        .expect("LegacyBilling discovered");
    assert_eq!(billing.kind, TargetKind::PythonClass);
    assert!(
        billing.undocumented_score >= 50,
        "undocumented class with side-effects should score high, got {}",
        billing.undocumented_score
    );
    assert!(
        billing.env_reads.iter().any(|k| k == "BILLING_SECRET_FLAG"),
        "env reads missing: {:?}",
        billing.env_reads
    );
    assert!(
        billing
            .side_effects
            .iter()
            .any(|s| s.kind == SideEffectKind::FilesystemWrite),
        "FS write hint missing: {:?}",
        billing.side_effects
    );
    assert!(
        billing
            .side_effects
            .iter()
            .any(|s| s.kind == SideEffectKind::SubprocessExec),
        "subprocess hint missing: {:?}",
        billing.side_effects
    );
    assert!(
        billing
            .side_effects
            .iter()
            .any(|s| s.kind == SideEffectKind::NetworkEgress),
        "network hint missing: {:?}",
        billing.side_effects
    );
    assert!(
        billing.literals.iter().any(|l| l.contains("847291")),
        "magic literal missing: {:?}",
        billing.literals
    );

    let http_target = manifest
        .targets
        .iter()
        .find(|t| t.kind == TargetKind::PythonHttpApp)
        .expect("HTTP route target discovered");
    assert!(
        http_target
            .actions
            .iter()
            .any(|a| a.entrypoint.contains("/admin/export")),
        "route entrypoint missing: {:?}",
        http_target.actions
    );

    // Incremental single-file update must complete < 50ms and change workspace digest.
    let old_digest = manifest.workspace_digest.clone();
    let updated = format!("{py_src}\n    # incremental marker\n");
    fs::write(&billing_path, updated.as_bytes()).expect("rewrite file");
    let inc = scanner
        .scan_incremental(&[billing_path])
        .expect("incremental scan");
    assert_ne!(inc.workspace_digest, old_digest);
    assert!(
        inc.scan_duration_ms < 50,
        "incremental update exceeded 50ms: {}ms",
        inc.scan_duration_ms
    );
    println!(
        "[Suite 7] PASSED: files={} targets={} score={} inc_ms={}",
        manifest.files_scanned,
        manifest.targets.len(),
        manifest.undocumented_score,
        inc.scan_duration_ms
    );
}

#[test]
fn suite_8_rust_ast_and_pyo3_bridge_discovery() {
    let ws = TempWorkspace::new("suite8");
    ws.write(
        "Cargo.toml",
        br#"[package]
name = "legacy_core"
version = "0.1.0"
edition = "2024"

[lib]
name = "legacy_core"
crate-type = ["cdylib", "rlib"]
"#,
    );
    ws.write(
        "src/lib.rs",
        br#"use pyo3::prelude::*;

pub enum OrderState {
    Draft,
    Paid,
    Cancelled,
}

impl OrderState {
    pub fn apply_code(&mut self, code: i64) -> &'static str {
        let _flag = std::env::var("ORDER_GATE_FLAG");
        if code == 991177 {
            return "secret_ok";
        }
        "normal"
    }
}

#[pyfunction]
#[pyo3(name = "compute_fee")]
pub fn compute_fee_rs(amount: i64) -> i64 {
    if amount > 1000 { amount * 2 } else { amount }
}

#[pymodule]
fn legacy_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(compute_fee_rs, m)?)?;
    Ok(())
}
"#,
    );
    ws.write(
        "src/main.rs",
        br#"fn main() {
    let _ = std::process::Command::new("echo").arg("ok");
}
"#,
    );
    ws.write(
        "python/client.py",
        br#"from legacy_core import compute_fee

def run_checkout(amount: int) -> int:
    return compute_fee(amount)
"#,
    );

    let mut scanner =
        WorkspaceScanner::new(ws.root().to_path_buf(), RootSource::Explicit).expect("scanner init");
    let manifest = scanner.scan_full().expect("full scan");

    assert!(manifest.languages.contains(&"rust".to_owned()));
    assert!(manifest.languages.contains(&"python".to_owned()));
    assert!(
        manifest.languages.contains(&"pyo3".to_owned()),
        "expected pyo3 language tag, got {:?}",
        manifest.languages
    );
    assert!(
        manifest
            .targets
            .iter()
            .any(|t| t.kind == TargetKind::RustStateMachine && t.target_id.contains("OrderState")),
        "OrderState enum missing: {:?}",
        manifest
            .targets
            .iter()
            .map(|t| &t.target_id)
            .collect::<Vec<_>>()
    );
    assert!(
        manifest
            .targets
            .iter()
            .any(|t| t.kind == TargetKind::RustBinary),
        "Rust binary target missing"
    );
    let link = manifest
        .pyo3_links
        .iter()
        .find(|l| l.python_name == "compute_fee" && l.rust_symbol == "compute_fee_rs")
        .expect("PyO3 renamed bridge missing");
    assert!(link.ffi_panic_risk);
    assert!(
        link.python_callers.iter().any(|c| c.ends_with("client.py")),
        "Python caller not linked: {:?}",
        link.python_callers
    );

    let bridge_target = manifest
        .targets
        .iter()
        .find(|t| t.kind == TargetKind::PyO3Bridge)
        .expect("PyO3 bridge target missing");
    let proposed = scanner
        .propose_alphabet(&bridge_target.target_id, 16, AbstractionLevel::Standard)
        .expect("propose alphabet");
    assert!(!proposed.alphabet.is_empty());
    assert!(proposed.alphabet.len() <= 16);
    assert!(proposed.quarantine_policy.native_extension_risk);
    println!(
        "[Suite 8] PASSED: pyo3_links={} targets={} proposed_actions={}",
        manifest.pyo3_links.len(),
        manifest.targets.len(),
        proposed.alphabet.len()
    );
}

/// Simulated threshold-guarded target where coarse `withdraw` appears nondeterministic
/// until CEGAR splits it into `withdraw__small` (`<= 1000`) and `withdraw__large` (`> 1000`).
struct ThresholdTarget {
    is_admin: bool,
    step_toggle: usize,
    refined: bool,
}

impl OracleTarget for ThresholdTarget {
    fn reset(&mut self) -> Result<(), AutomataError> {
        self.is_admin = false;
        // Intentionally preserve `step_toggle` across resets in coarse mode to model
        // unpartitioned runtime parameter values varying across repeated probes.
        Ok(())
    }

    fn step(&mut self, symbol: SymbolId) -> Result<String, AutomataError> {
        if !self.refined {
            return match symbol.0 {
                0 => {
                    // Coarse `set_role` alternates between admin and user -> apparent nondet!
                    self.step_toggle += 1;
                    let admin = self.step_toggle % 2 == 1;
                    self.is_admin = admin;
                    Ok(if admin { "role_admin" } else { "role_user" }.to_owned())
                }
                1 => {
                    self.step_toggle += 1;
                    let large = self.step_toggle % 2 == 1;
                    if large && !self.is_admin {
                        Ok("403_limit".to_owned())
                    } else {
                        Ok("200_ok".to_owned())
                    }
                }
                _ => Ok("err".to_owned()),
            };
        }
        // Refined alphabet: 0=set_role__user, 1=set_role__admin, 2=withdraw__small, 3=withdraw__large
        match symbol.0 {
            0 => {
                self.is_admin = false;
                Ok("role_user".to_owned())
            }
            1 => {
                self.is_admin = true;
                Ok("role_admin".to_owned())
            }
            2 => Ok("200_ok".to_owned()),
            3 => {
                if self.is_admin {
                    Ok("200_ok".to_owned())
                } else {
                    Ok("403_limit".to_owned())
                }
            }
            _ => Ok("err".to_owned()),
        }
    }
}

#[test]
fn suite_9_parameter_abstraction_cegar_splitting() {
    let coarse = Alphabet::from_names(["set_role", "withdraw"]).expect("coarse alpha");
    let mut learner = TttLearner::new(
        coarse.clone(),
        LearnConfig {
            query_budget: 2_000,
            max_refinements: 64,
            nondet_repeat_checks: 2,
            minimize_discriminators: true,
        },
    );
    let mut coarse_target = ThresholdTarget {
        is_admin: false,
        step_toggle: 0,
        refined: false,
    };
    let coarse_res = learner
        .learn_with_oracle(&mut coarse_target, |hyp, cache, tgt| {
            find_ce_wp_method(hyp, cache, tgt, 1)
        })
        .expect("coarse learn");
    assert!(
        !coarse_res.nondeterministic_edges.is_empty(),
        "coarse abstraction must surface apparent nondeterminism"
    );

    // Step 1: CEGAR split `set_role` into user vs admin.
    let role_plan = Efsm::plan_refinement(
        &coarse,
        "set_role",
        &[
            PredicateSpec {
                param_name: "role".to_owned(),
                class_label: "user".to_owned(),
                expression: "!= \"admin\"".to_owned(),
                sample_value: "\"guest\"".to_owned(),
            },
            PredicateSpec {
                param_name: "role".to_owned(),
                class_label: "admin".to_owned(),
                expression: "== \"admin\"".to_owned(),
                sample_value: "\"admin\"".to_owned(),
            },
        ],
    )
    .expect("role split");

    // Step 2: CEGAR split `withdraw` into small vs large.
    let withdraw_plan = Efsm::plan_refinement(
        &role_plan.refined_alphabet,
        "withdraw",
        &[
            PredicateSpec {
                param_name: "amount".to_owned(),
                class_label: "small".to_owned(),
                expression: "<= 1000".to_owned(),
                sample_value: "100".to_owned(),
            },
            PredicateSpec {
                param_name: "amount".to_owned(),
                class_label: "large".to_owned(),
                expression: "> 1000".to_owned(),
                sample_value: "5000".to_owned(),
            },
        ],
    )
    .expect("withdraw split");

    learner.apply_refinement(
        withdraw_plan.refined_alphabet.clone(),
        &[SymbolId(0), SymbolId(1)],
        2_000,
    );
    let mut refined_target = ThresholdTarget {
        is_admin: false,
        step_toggle: 0,
        refined: true,
    };
    let refined_res = learner
        .learn_with_oracle(&mut refined_target, |hyp, cache, tgt| {
            find_ce_wp_method(hyp, cache, tgt, 1)
        })
        .expect("refined learn");

    assert!(refined_res.converged);
    assert_eq!(
        refined_res.nondeterministic_edges.len(),
        0,
        "CEGAR refinement must drive nondeterminism to 0"
    );
    assert_eq!(refined_res.hypothesis.state_count, 2);
    println!(
        "[Suite 9] PASSED: coarse_nondet={} -> refined_nondet=0 states={}",
        coarse_res.nondeterministic_edges.len(),
        refined_res.hypothesis.state_count
    );
}
