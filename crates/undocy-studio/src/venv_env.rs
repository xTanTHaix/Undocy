//! Isolated per-project Python `.venv` detection, opt-in creation (strictly `pytest`),
//! and safe removal for Undocy Studio.
//!
//! Security & isolation invariants:
//! - Keeps Undocy **zero-dependency**: never bundles Python and never runs global `pip install`.
//! - Stores managed virtual environments strictly under `<hub>/<slug>/studio/venv/` so user
//!   repositories and `.gitignore` remain untouched and deleting a Hub project wipes everything.
//! - Auto-detects an existing repository `.venv/` or `venv/` **read-only** first without modifying it.
//! - Rejects `setup_studio_venv` and `delete_studio_venv` unless `confirm == true`.
//! - Spawns every subprocess via explicit argv arrays with Windows `CREATE_NO_WINDOW`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::StudioError;
use crate::diff_engine::redact_diff_text;
use crate::git_exec::run_process_bounded;

/// Managed venv subdirectory inside `<hub>/<slug>/studio/`.
pub const STUDIO_VENV_DIR_NAME: &str = "venv";

const PROBE_TIMEOUT_MS: u64 = 5_000;
const PROBE_MAX_BYTES: usize = 8 * 1024;
const VENV_CREATE_TIMEOUT_MS: u64 = 120_000;
const VENV_CREATE_MAX_BYTES: usize = 128 * 1024;
const PIP_INSTALL_TIMEOUT_MS: u64 = 180_000;
const PIP_INSTALL_MAX_BYTES: usize = 256 * 1024;

/// High-level readiness state for Python `pytest` execution inside Studio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VenvState {
    /// No usable system Python binary (`python` / `py -3` / `python3`) was found on `PATH`.
    PythonMissing,
    /// System Python is available, but no `pytest`-ready `.venv` exists yet.
    NotCreated,
    /// An existing `.venv/` or `venv/` inside the user's repo already provides `pytest` (read-only).
    ReadyRepoVenv,
    /// Studio's isolated `<hub>/<slug>/studio/venv/` is ready with `pytest`.
    ReadyStudioVenv,
}

/// Serialized status snapshot returned to the Studio UI Runner Drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VenvStatus {
    /// Current environment readiness state.
    pub state: VenvState,
    /// True when a usable system Python interpreter was detected.
    pub python_found: bool,
    /// Human-readable command used to invoke system Python (e.g. `py -3`, `python`).
    pub python_cmd: Option<String>,
    /// Reported version string (e.g. `Python 3.12.8`).
    pub python_version: Option<String>,
    /// Normalized forward-slash path to the active or target venv directory.
    pub venv_path: String,
    /// Source of the active venv (`"none"`, `"repo"`, or `"studio"`).
    pub source: String,
    /// True when `pytest` is installed and callable inside the active venv.
    pub pytest_ready: bool,
    /// True when `<hub>/<slug>/studio/venv/` exists on disk (may be deleted safely).
    pub studio_venv_exists: bool,
    /// Exact commands that will execute when the user confirms creating the Studio `.venv`.
    pub suggested_commands: Vec<String>,
}

/// Result returned after confirming and running [`setup_studio_venv`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VenvSetupResult {
    /// Updated status snapshot after installation and verification.
    pub status: VenvStatus,
    /// Redacted stdout/stderr summary from `python -m venv`.
    pub venv_output: String,
    /// Redacted stdout/stderr summary from `pip install pytest`.
    pub pip_output: String,
    /// Total elapsed wall-clock milliseconds for creation + install + verify.
    pub duration_ms: u64,
}

/// Return the managed virtual environment directory strictly inside `studio_dir`.
#[must_use]
pub fn studio_venv_dir(studio_dir: &Path) -> PathBuf {
    studio_dir.join(STUDIO_VENV_DIR_NAME)
}

/// Return the Python interpreter path expected inside a given venv directory.
#[must_use]
pub fn venv_python_path(venv_dir: &Path) -> PathBuf {
    if cfg!(windows) {
        venv_dir.join("Scripts").join("python.exe")
    } else {
        venv_dir.join("bin").join("python")
    }
}

/// Return the `pytest` console script path expected inside a given venv directory.
#[must_use]
fn venv_pytest_script_path(venv_dir: &Path) -> PathBuf {
    if cfg!(windows) {
        venv_dir.join("Scripts").join("pytest.exe")
    } else {
        venv_dir.join("bin").join("pytest")
    }
}

fn norm_slash(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn redact_text(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(raw.len());
    for (idx, line) in raw.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let (masked, _) = redact_diff_text(line.trim_end_matches('\r'));
        out.push_str(&masked);
    }
    out
}

/// Fast filesystem-only check used by `overview` payloads to light up the left-rail `venv` pill
/// without spawning Python subprocesses on every repo click.
#[must_use]
pub fn detect_venv_quick(repo_dir: &Path, studio_dir: &Path) -> (&'static str, bool) {
    let s_venv = studio_venv_dir(studio_dir);
    if venv_python_path(&s_venv).is_file() && venv_pytest_script_path(&s_venv).is_file() {
        return ("studio", true);
    }
    for name in [".venv", "venv"] {
        let candidate = repo_dir.join(name);
        if venv_python_path(&candidate).is_file() && venv_pytest_script_path(&candidate).is_file() {
            return ("repo", true);
        }
    }
    ("none", false)
}

/// Probe the system Python interpreter without triggering Windows Store alias stubs.
#[must_use]
fn probe_system_python(cwd: &Path) -> Option<(&'static str, &'static [&'static str], String)> {
    let candidates: &[(&'static str, &'static [&'static str], &'static str)] = if cfg!(windows) {
        &[
            ("py", &["-3", "--version"], "py -3"),
            ("python", &["--version"], "python"),
            ("python3", &["--version"], "python3"),
        ]
    } else {
        &[
            ("python3", &["--version"], "python3"),
            ("python", &["--version"], "python"),
        ]
    };

    let work_dir = if cwd.is_dir() { cwd } else { Path::new(".") };
    for &(bin, args, label) in candidates {
        let Ok(out) = run_process_bounded(bin, args, work_dir, PROBE_TIMEOUT_MS, PROBE_MAX_BYTES)
        else {
            continue;
        };
        if out.exit_code != Some(0) || out.timed_out {
            continue;
        }
        let combined = format!("{}\n{}", out.stdout, out.stderr);
        if let Some(line) = combined
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("Python "))
        {
            return Some((
                bin,
                if args.len() == 2 { &["-3"] } else { &[] },
                format!("{label}::{line}"),
            ));
        }
    }
    None
}

fn split_probe_label(encoded: &str) -> (String, String) {
    let mut it = encoded.splitn(2, "::");
    let cmd = it.next().unwrap_or("python").to_owned();
    let ver = it.next().unwrap_or("").to_owned();
    (cmd, ver)
}

fn probe_venv_pytest(python_bin: &Path, cwd: &Path) -> Option<String> {
    if !python_bin.is_file() {
        return None;
    }
    let bin_str = python_bin.to_string_lossy();
    let work_dir = if cwd.is_dir() { cwd } else { Path::new(".") };
    let out = run_process_bounded(
        &bin_str,
        &["-m", "pytest", "--version"],
        work_dir,
        PROBE_TIMEOUT_MS,
        PROBE_MAX_BYTES,
    )
    .ok()?;
    if out.exit_code == Some(0) && !out.timed_out {
        let line = format!("{}\n{}", out.stdout, out.stderr)
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("pytest ready")
            .to_owned();
        Some(line)
    } else {
        None
    }
}

fn build_suggested_commands(python_label: &str, studio_venv: &Path) -> Vec<String> {
    let v_str = norm_slash(studio_venv);
    let v_py = norm_slash(&venv_python_path(studio_venv));
    vec![
        format!("{python_label} -m venv \"{v_str}\""),
        format!("\"{v_py}\" -m pip install --disable-pip-version-check pytest"),
    ]
}

/// Resolve an isolated Python interpreter ready to run `python -m pytest -q`.
/// Prefers Studio's managed venv, then falls back read-only to the repository's `.venv` / `venv`.
#[must_use]
pub(crate) fn resolve_pytest_python(repo_dir: &Path, studio_dir: &Path) -> Option<PathBuf> {
    let s_py = venv_python_path(&studio_venv_dir(studio_dir));
    if probe_venv_pytest(&s_py, repo_dir).is_some() {
        return Some(s_py);
    }
    for name in [".venv", "venv"] {
        let r_py = venv_python_path(&repo_dir.join(name));
        if probe_venv_pytest(&r_py, repo_dir).is_some() {
            return Some(r_py);
        }
    }
    None
}

/// Inspect system Python and existing Studio/repository virtual environments (read-only).
#[must_use]
pub fn inspect_venv(repo_dir: &Path, studio_dir: &Path) -> VenvStatus {
    let s_venv = studio_venv_dir(studio_dir);
    let s_py = venv_python_path(&s_venv);
    let studio_venv_exists = s_venv.is_dir();

    // 1. Check Studio's isolated managed venv first.
    if s_py.is_file() && probe_venv_pytest(&s_py, repo_dir).is_some() {
        let sys_ver = probe_system_python(repo_dir).map(|(_, _, enc)| split_probe_label(&enc));
        let (py_cmd, py_ver) = match sys_ver {
            Some((c, v)) => (Some(c), Some(v)),
            None => (Some(norm_slash(&s_py)), None),
        };
        return VenvStatus {
            state: VenvState::ReadyStudioVenv,
            python_found: true,
            python_cmd: py_cmd,
            python_version: py_ver,
            venv_path: norm_slash(&s_venv),
            source: "studio".to_owned(),
            pytest_ready: true,
            studio_venv_exists: true,
            suggested_commands: Vec::new(),
        };
    }

    // 2. Check existing repository venv read-only so users never duplicate installs.
    for name in [".venv", "venv"] {
        let r_venv = repo_dir.join(name);
        let r_py = venv_python_path(&r_venv);
        if r_py.is_file() && probe_venv_pytest(&r_py, repo_dir).is_some() {
            return VenvStatus {
                state: VenvState::ReadyRepoVenv,
                python_found: true,
                python_cmd: Some(norm_slash(&r_py)),
                python_version: None,
                venv_path: norm_slash(&r_venv),
                source: "repo".to_owned(),
                pytest_ready: true,
                studio_venv_exists,
                suggested_commands: Vec::new(),
            };
        }
    }

    // 3. Probe system Python to tell the user whether Python needs to be installed first.
    match probe_system_python(repo_dir) {
        Some((_, _, enc)) => {
            let (py_label, py_ver) = split_probe_label(&enc);
            let suggested = build_suggested_commands(&py_label, &s_venv);
            VenvStatus {
                state: VenvState::NotCreated,
                python_found: true,
                python_cmd: Some(py_label),
                python_version: Some(py_ver),
                venv_path: norm_slash(&s_venv),
                source: "none".to_owned(),
                pytest_ready: false,
                studio_venv_exists,
                suggested_commands: suggested,
            }
        }
        None => VenvStatus {
            state: VenvState::PythonMissing,
            python_found: false,
            python_cmd: None,
            python_version: None,
            venv_path: norm_slash(&s_venv),
            source: "none".to_owned(),
            pytest_ready: false,
            studio_venv_exists,
            suggested_commands: Vec::new(),
        },
    }
}

/// Create `<hub>/<slug>/studio/venv/` and install strictly `pytest` inside it.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `confirm` is `false` or Python is missing,
/// [`StudioError::CommandFailed`] if `venv`/`pip` exits non-zero, or I/O errors.
pub fn setup_studio_venv(
    repo_dir: &Path,
    studio_dir: &Path,
    confirm: bool,
) -> Result<VenvSetupResult, StudioError> {
    if !confirm {
        return Err(StudioError::InvalidInput(
            "creating .venv requires explicit confirmation (confirm: true)".to_owned(),
        ));
    }

    let Some((py_bin, py_prefix_args, _)) = probe_system_python(repo_dir) else {
        return Err(StudioError::InvalidInput(
            "Python is not installed or not available on PATH".to_owned(),
        ));
    };

    let start = Instant::now();
    fs::create_dir_all(studio_dir)?;
    let s_venv = studio_venv_dir(studio_dir);
    let s_py = venv_python_path(&s_venv);
    let work_dir = if repo_dir.is_dir() {
        repo_dir
    } else {
        studio_dir
    };

    // Guard against symlink swap attacks pointing outside studio_dir.
    if s_venv.exists()
        && fs::symlink_metadata(&s_venv)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    {
        return Err(StudioError::InvalidInput(
            "refusing to use symlinked studio venv directory".to_owned(),
        ));
    }

    let mut venv_output = String::new();
    if !s_py.is_file() {
        let s_venv_str = s_venv.to_string_lossy().into_owned();
        let mut args: Vec<&str> = Vec::with_capacity(py_prefix_args.len() + 3);
        args.extend_from_slice(py_prefix_args);
        args.push("-m");
        args.push("venv");
        args.push(&s_venv_str);
        let out = run_process_bounded(
            py_bin,
            &args,
            work_dir,
            VENV_CREATE_TIMEOUT_MS,
            VENV_CREATE_MAX_BYTES,
        )?;
        venv_output = redact_text(format!("{}\n{}", out.stdout, out.stderr).trim());
        if out.timed_out {
            return Err(StudioError::Timeout {
                cmd: "python -m venv".to_owned(),
                timeout_ms: VENV_CREATE_TIMEOUT_MS,
            });
        }
        if out.exit_code != Some(0) || !s_py.is_file() {
            return Err(StudioError::CommandFailed {
                cmd: "python -m venv".to_owned(),
                detail: if venv_output.is_empty() {
                    format!("exit code {:?}", out.exit_code)
                } else {
                    venv_output
                },
            });
        }
    }

    // Install strictly `pytest` inside the isolated Studio venv (never global pip).
    let s_py_str = s_py.to_string_lossy().into_owned();
    let pip_args = [
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "pytest",
    ];
    let pip_out = run_process_bounded(
        &s_py_str,
        &pip_args,
        work_dir,
        PIP_INSTALL_TIMEOUT_MS,
        PIP_INSTALL_MAX_BYTES,
    )?;
    let pip_output = redact_text(format!("{}\n{}", pip_out.stdout, pip_out.stderr).trim());
    if pip_out.timed_out {
        return Err(StudioError::Timeout {
            cmd: "pip install pytest".to_owned(),
            timeout_ms: PIP_INSTALL_TIMEOUT_MS,
        });
    }
    if pip_out.exit_code != Some(0) {
        return Err(StudioError::CommandFailed {
            cmd: "pip install pytest".to_owned(),
            detail: if pip_output.is_empty() {
                format!("exit code {:?}", pip_out.exit_code)
            } else {
                pip_output
            },
        });
    }

    let status = inspect_venv(repo_dir, studio_dir);
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(VenvSetupResult {
        status,
        venv_output,
        pip_output,
        duration_ms,
    })
}

/// Remove `<hub>/<slug>/studio/venv/` safely without ever touching the user's repository `.venv`.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `confirm` is `false` or path containment fails,
/// or I/O errors during removal.
pub fn delete_studio_venv(
    repo_dir: &Path,
    studio_dir: &Path,
    confirm: bool,
) -> Result<VenvStatus, StudioError> {
    if !confirm {
        return Err(StudioError::InvalidInput(
            "deleting .venv requires explicit confirmation (confirm: true)".to_owned(),
        ));
    }
    let s_venv = studio_venv_dir(studio_dir);
    if s_venv.exists() || fs::symlink_metadata(&s_venv).is_ok() {
        let meta = fs::symlink_metadata(&s_venv)?;
        if meta.file_type().is_symlink() {
            return Err(StudioError::InvalidInput(
                "refusing to delete symlinked venv path".to_owned(),
            ));
        }
        if s_venv.parent() != Some(studio_dir) {
            return Err(StudioError::InvalidInput(
                "venv path escaped studio_dir containment".to_owned(),
            ));
        }
        fs::remove_dir_all(&s_venv)?;
    }
    Ok(inspect_venv(repo_dir, studio_dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_and_delete_require_explicit_confirm_flag() {
        let repo = tempfile::tempdir().unwrap();
        let studio = tempfile::tempdir().unwrap();

        let err_setup = setup_studio_venv(repo.path(), studio.path(), false).unwrap_err();
        assert!(matches!(err_setup, StudioError::InvalidInput(_)));

        let err_del = delete_studio_venv(repo.path(), studio.path(), false).unwrap_err();
        assert!(matches!(err_del, StudioError::InvalidInput(_)));
    }

    #[test]
    fn delete_studio_venv_handles_missing_and_contained_dirs_without_touching_repo() {
        let repo = tempfile::tempdir().unwrap();
        let studio = tempfile::tempdir().unwrap();
        let repo_venv = repo.path().join(".venv");
        fs::create_dir_all(&repo_venv).unwrap();
        fs::write(repo_venv.join("keep.txt"), "user venv").unwrap();

        let managed = studio_venv_dir(studio.path());
        fs::create_dir_all(&managed).unwrap();
        fs::write(managed.join("marker.txt"), "studio venv").unwrap();

        let status = delete_studio_venv(repo.path(), studio.path(), true).unwrap();
        assert!(!managed.exists());
        assert!(!status.studio_venv_exists);
        // User repository `.venv` MUST remain completely untouched.
        assert!(repo_venv.join("keep.txt").is_file());

        // Safe no-op when called a second time on already deleted directory.
        let _ = delete_studio_venv(repo.path(), studio.path(), true).unwrap();
    }

    #[test]
    fn inspect_venv_never_panics_and_targets_studio_subdir() {
        let repo = tempfile::tempdir().unwrap();
        let studio = tempfile::tempdir().unwrap();
        let st = inspect_venv(repo.path(), studio.path());
        assert!(st.venv_path.ends_with("/venv"));
        assert!(!st.studio_venv_exists);
        assert_eq!(st.source, "none");
        let (src, ready) = detect_venv_quick(repo.path(), studio.path());
        assert_eq!(src, "none");
        assert!(!ready);
    }
}
