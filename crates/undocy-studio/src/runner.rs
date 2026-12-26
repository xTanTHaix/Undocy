//! Allowlisted Safe Command Runner for Undocy Studio.
//!
//! Security invariants:
//! - Only hardcoded [`CommandPresetId`] executables and argv arrays may run (zero shell eval).
//! - Applies Windows `CREATE_NO_WINDOW`, `60s` wall-clock timeout, and `256 KiB` output cap.
//! - Redacts potential secret literals before persisting into the bounded 200-entry JSONL ring.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::diff_engine::redact_diff_text;
use crate::git_exec::run_process_bounded;
use crate::venv_env::resolve_pytest_python;
use crate::{StudioError, now_rfc3339};

const RUNNER_TIMEOUT_MS: u64 = 60_000;
const RUNNER_MAX_BYTES: usize = 256 * 1024;
const MAX_STORED_RUNS: usize = 200;
const RUNS_FILENAME: &str = "command_runs.jsonl";

static RUN_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Hardcoded allowlist of safe read/check/test command presets executable from Studio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandPresetId {
    /// `git status --short --branch`
    GitStatus,
    /// `git diff --stat`
    GitDiffStat,
    /// `git log --oneline -n 25`
    GitLogOneline,
    /// `cargo check`
    CargoCheck,
    /// `cargo test`
    CargoTest,
    /// `cargo clippy --all-targets`
    CargoClippy,
    /// `pytest -q`
    Pytest,
    /// `ruff check .`
    RuffCheck,
}

impl CommandPresetId {
    fn spec(self) -> (&'static str, &'static [&'static str], &'static str) {
        match self {
            Self::GitStatus => (
                "git",
                &[
                    "-c",
                    "core.quotepath=false",
                    "status",
                    "--short",
                    "--branch",
                ],
                "Git status",
            ),
            Self::GitDiffStat => (
                "git",
                &["-c", "core.quotepath=false", "diff", "--stat"],
                "Git diff --stat",
            ),
            Self::GitLogOneline => (
                "git",
                &["-c", "core.quotepath=false", "log", "--oneline", "-n", "25"],
                "Git log (25 commits)",
            ),
            Self::CargoCheck => ("cargo", &["check"], "Cargo check"),
            Self::CargoTest => ("cargo", &["test"], "Cargo test"),
            Self::CargoClippy => ("cargo", &["clippy", "--all-targets"], "Cargo clippy"),
            Self::Pytest => ("pytest", &["-q"], "Pytest"),
            Self::RuffCheck => ("ruff", &["check", "."], "Ruff check"),
        }
    }
}

/// Execution telemetry and redacted output persisted in `studio_dir/command_runs.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandRunRecord {
    /// Unique record identifier.
    pub id: String,
    /// Executed allowlisted preset.
    pub preset: CommandPresetId,
    /// Human-readable command label.
    pub label: String,
    /// Exit code (`None` when terminated by timeout/signal).
    pub exit_code: Option<i32>,
    /// True when terminated by the `60s` wall-clock timeout.
    pub timed_out: bool,
    /// True when stdout or stderr hit the `256 KiB` cap.
    pub truncated: bool,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Secret-redacted stdout text.
    pub stdout: String,
    /// Secret-redacted stderr text.
    pub stderr: String,
    /// Live UTC RFC 3339 timestamp when execution completed.
    pub ran_at: String,
}

/// Execute an allowlisted [`CommandPresetId`] inside `repo_dir` and append to the 200-entry ring.
///
/// # Errors
/// Returns [`StudioError::NotGitRepo`] if `repo_dir` does not exist, [`StudioError::GitUnavailable`]
/// or [`StudioError::CommandFailed`] if the binary cannot be spawned, or I/O errors saving history.
pub fn run_safe_command(
    repo_dir: &Path,
    studio_dir: &Path,
    preset: CommandPresetId,
) -> Result<CommandRunRecord, StudioError> {
    if !repo_dir.is_dir() {
        return Err(StudioError::NotGitRepo(
            repo_dir.to_string_lossy().replace('\\', "/"),
        ));
    }
    if matches!(
        preset,
        CommandPresetId::CargoCheck | CommandPresetId::CargoTest | CommandPresetId::CargoClippy
    ) && !repo_dir.join("Cargo.toml").is_file()
    {
        return Err(StudioError::InvalidInput(format!(
            "Cargo.toml not found in repository root '{}'; refusing to walk upward to a parent workspace",
            repo_dir.to_string_lossy().replace('\\', "/")
        )));
    }
    let (program, args, label) = preset.spec();
    let outcome = if preset == CommandPresetId::Pytest {
        if let Some(venv_py) = resolve_pytest_python(repo_dir, studio_dir) {
            let py_str = venv_py.to_string_lossy().into_owned();
            run_process_bounded(
                &py_str,
                &["-m", "pytest", "-q"],
                repo_dir,
                RUNNER_TIMEOUT_MS,
                RUNNER_MAX_BYTES,
            )?
        } else {
            run_process_bounded(program, args, repo_dir, RUNNER_TIMEOUT_MS, RUNNER_MAX_BYTES)
                .map_err(|_| {
                    StudioError::InvalidInput(
                        "pytest is not installed in a .venv or on PATH. Click 'Create .venv' inside Studio Runner to install pytest in an isolated environment.".to_owned(),
                    )
                })?
        }
    } else {
        run_process_bounded(program, args, repo_dir, RUNNER_TIMEOUT_MS, RUNNER_MAX_BYTES)?
    };

    let ran_at = now_rfc3339();
    let id_hash = blake3::hash(format!("{label}|{ran_at}|{}", outcome.duration_ms).as_bytes())
        .to_hex()
        .to_string();
    let record = CommandRunRecord {
        id: format!("run-{}", &id_hash[..10]),
        preset,
        label: label.to_owned(),
        exit_code: outcome.exit_code,
        timed_out: outcome.timed_out,
        truncated: outcome.truncated,
        duration_ms: outcome.duration_ms,
        stdout: redact_multiline(&outcome.stdout),
        stderr: redact_multiline(&outcome.stderr),
        ran_at,
    };

    append_ring_record(studio_dir, &record)?;
    Ok(record)
}

/// Read up to `limit` most recent command runs (newest first) from `studio_dir/command_runs.jsonl`.
#[must_use]
pub fn list_command_runs(studio_dir: &Path, limit: usize) -> Vec<CommandRunRecord> {
    if limit == 0 {
        return Vec::new();
    }
    let mut all = read_all_runs(studio_dir);
    all.reverse();
    all.truncate(limit.min(MAX_STORED_RUNS));
    all
}

fn redact_multiline(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(text.len());
    for (idx, line) in text.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let clean = line.trim_end_matches('\r');
        let (masked, _redacted) = redact_diff_text(clean);
        out.push_str(&masked);
    }
    out
}

fn read_all_runs(studio_dir: &Path) -> Vec<CommandRunRecord> {
    let path = studio_dir.join(RUNS_FILENAME);
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<CommandRunRecord>(l).ok())
        .collect()
}

fn append_ring_record(studio_dir: &Path, record: &CommandRunRecord) -> Result<(), StudioError> {
    fs::create_dir_all(studio_dir)?;
    let mut runs = read_all_runs(studio_dir);
    runs.push(record.clone());
    if runs.len() > MAX_STORED_RUNS {
        let drop_count = runs.len() - MAX_STORED_RUNS;
        runs.drain(..drop_count);
    }

    let target = studio_dir.join(RUNS_FILENAME);
    let seq = RUN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp = target.with_file_name(format!(".{RUNS_FILENAME}.{pid}.{seq}.tmp"));
    {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        for item in &runs {
            let line = serde_json::to_string(item)?;
            f.write_all(line.as_bytes())?;
            f.write_all(b"\n")?;
        }
        f.sync_all()?;
    }
    crate::replace_file_atomic(&tmp, &target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_exec::{init_temp_git_repo, run_git_bounded};

    #[test]
    fn executes_allowlisted_git_presets_and_rejects_arbitrary_preset_names() {
        let repo = init_temp_git_repo();
        let studio = tempfile::tempdir().unwrap();
        fs::write(repo.path().join("alpha.txt"), "hello\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "alpha.txt"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(repo.path(), &["commit", "-m", "alpha"], 5_000, 16_384).unwrap();

        let rec1 =
            run_safe_command(repo.path(), studio.path(), CommandPresetId::GitStatus).unwrap();
        assert_eq!(rec1.exit_code, Some(0));
        assert!(!rec1.timed_out);
        assert!(!rec1.truncated);

        let rec2 =
            run_safe_command(repo.path(), studio.path(), CommandPresetId::GitLogOneline).unwrap();
        assert_eq!(rec2.exit_code, Some(0));
        assert!(rec2.stdout.contains("alpha"));

        let history = list_command_runs(studio.path(), 10);
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].preset, CommandPresetId::GitLogOneline);
        assert_eq!(history[1].preset, CommandPresetId::GitStatus);

        // Serde strictly rejects any arbitrary shell string.
        assert!(serde_json::from_str::<CommandPresetId>("\"rm -rf /\"").is_err());
    }

    #[test]
    fn caps_ring_buffer_at_200_entries() {
        let studio = tempfile::tempdir().unwrap();
        for i in 0..205u64 {
            let rec = CommandRunRecord {
                id: format!("run-{i:04}"),
                preset: CommandPresetId::GitStatus,
                label: "Git status".to_owned(),
                exit_code: Some(0),
                timed_out: false,
                truncated: false,
                duration_ms: i,
                stdout: String::new(),
                stderr: String::new(),
                ran_at: now_rfc3339(),
            };
            append_ring_record(studio.path(), &rec).unwrap();
        }
        let all = list_command_runs(studio.path(), 250);
        assert_eq!(all.len(), MAX_STORED_RUNS);
        assert_eq!(all[0].id, "run-0204");
        assert_eq!(all[MAX_STORED_RUNS - 1].id, "run-0005");
    }

    #[test]
    fn cargo_presets_fail_fast_without_local_cargo_toml() {
        let parent = tempfile::tempdir().unwrap();
        fs::write(
            parent.path().join("Cargo.toml"),
            "[workspace]\nmembers = []\n",
        )
        .unwrap();
        let child = parent.path().join("not-a-rust-repo");
        fs::create_dir_all(&child).unwrap();
        let studio = tempfile::tempdir().unwrap();

        for preset in [
            CommandPresetId::CargoCheck,
            CommandPresetId::CargoTest,
            CommandPresetId::CargoClippy,
        ] {
            let err = run_safe_command(&child, studio.path(), preset).unwrap_err();
            assert!(
                matches!(err, StudioError::InvalidInput(ref msg) if msg.contains("Cargo.toml")),
                "expected fail-fast Cargo.toml error for {preset:?}, got {err:?}"
            );
        }
    }
}
