//! Offline local Git, diff, local PR, daily standup journal, streaming secret-history
//! scanner, and allowlisted safe command runner for **Undocy Studio**.
//!
//! Design invariants:
//! - Every target repository remains **100% untouched** in default read-only + local PR mode.
//! - All Studio state lives strictly under `<hub>/<slug>/studio/`, deleted atomically when
//!   the tracked project is removed from Undocy Hub.
//! - Every subprocess invocation uses an explicit argv array (never shell strings), applies
//!   Windows `CREATE_NO_WINDOW`, and enforces hard timeout + byte-budget limits.
//! - Never persist or log raw secret material or raw `git log -p` diff lines.

#![forbid(unsafe_code)]

pub mod cache_mgr;
pub mod commit_graph;
pub mod diff_engine;
pub mod git_exec;
pub mod git_mutate;
pub mod history_scan;
pub mod local_pr;
pub mod lru_cache;
pub mod repo_files;
pub mod repo_inspect;
pub mod runner;
pub mod standup;
pub mod venv_env;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use thiserror::Error;

pub use cache_mgr::{
    CacheClearResult, CacheItemInfo, CacheReport, clear_studio_cache, inspect_studio_cache,
};
pub use commit_graph::{
    CommitEntry, CommitLogPage, HeatmapDay, HeatmapPayload, compute_heatmap_365, read_commit_log,
    read_commits_for_date,
};
pub use diff_engine::{
    DiffHunk, DiffLine, DiffLineKind, DiffPayload, FileDiff, read_commit_diff, read_pr_diff,
    read_working_diff, redact_diff_text,
};
pub use git_exec::{GitOutput, is_git_available, run_git_bounded, run_git_streaming};
pub use git_mutate::{
    BranchActionResult, CommitResult, GitInitResult, create_branch, create_commit, init_git_repo,
    stage_paths, switch_branch, unstage_paths,
};
pub use history_scan::{
    DEFAULT_MAX_SCAN_BYTES, HistorySecretFinding, HistorySecretReport, scan_git_history_secrets,
};
pub use local_pr::{
    LocalPr, PrComment, PrState, PrStore, add_pr_comment, attach_pr_review_verdict,
    attach_review_to_branch_prs, create_local_pr, list_local_prs, resolve_pr_comment,
    transition_local_pr,
};
pub use lru_cache::{
    BoundedLru, DEFAULT_HUB_LRU_MAX_BYTES, DEFAULT_HUB_LRU_MAX_REPOS, DiskLruReport, LruStats,
    enforce_hub_disk_lru, inspect_hub_disk_cache,
};
pub use repo_files::{
    EditSnapshot, RepoFileContent, RepoFsEntry, RepoFsListing, list_edit_snapshots, list_repo_tree,
    read_repo_file, record_edit_snapshot, validate_repo_file_write, write_repo_file,
};
pub use repo_inspect::{
    BranchInfo, ChangedFile, RepoOverview, WorkingTreeSummary, inspect_repo, redact_url_credentials,
};
pub use runner::{CommandPresetId, CommandRunRecord, list_command_runs, run_safe_command};
pub use standup::{StandupEntry, get_or_generate_standup, save_manual_standup_note};
pub use venv_env::{
    STUDIO_VENV_DIR_NAME, VenvSetupResult, VenvState, VenvStatus, delete_studio_venv,
    detect_venv_quick, inspect_venv, setup_studio_venv, studio_venv_dir, venv_python_path,
};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Directory name inside `<hub>/<slug>/` storing all isolated Studio metadata.
pub const STUDIO_DIR_NAME: &str = "studio";

/// Unified error type returned by `undocy-studio` operations.
#[derive(Debug, Error)]
pub enum StudioError {
    /// `git` executable is missing or cannot be invoked.
    #[error("git executable is unavailable: {0}")]
    GitUnavailable(String),
    /// Target directory is not a Git repository (or does not exist).
    #[error("not a git repository: {0}")]
    NotGitRepo(String),
    /// Git or runner command failed with a non-zero status.
    #[error("command failed ({cmd}): {detail}")]
    CommandFailed { cmd: String, detail: String },
    /// Subprocess exceeded its hard wall-clock deadline and was terminated.
    #[error("command timed out after {timeout_ms}ms: {cmd}")]
    Timeout { cmd: String, timeout_ms: u64 },
    /// Subprocess or file input exceeded the configured memory/byte cap.
    #[error("output exceeded limit ({limit_bytes} bytes): {cmd}")]
    OutputLimitExceeded { cmd: String, limit_bytes: usize },
    /// Caller supplied an unsafe or invalid parameter (slug, ref, path, state transition).
    #[error("invalid studio input: {0}")]
    InvalidInput(String),
    /// Filesystem I/O failure.
    #[error("studio I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization/deserialization failure.
    #[error("studio JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Validate a Hub project slug against traversal, separators, and reserved names.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `slug` is unsafe.
pub fn validate_studio_slug(slug: &str) -> Result<(), StudioError> {
    if slug.is_empty()
        || slug.len() > 128
        || slug == "."
        || slug == ".."
        || slug.contains("..")
        || slug.contains('/')
        || slug.contains('\\')
        || slug.contains(':')
        || slug
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
    {
        return Err(StudioError::InvalidInput(format!("unsafe slug: {slug}")));
    }
    let stem = slug.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(StudioError::InvalidInput(format!(
            "reserved Windows device slug: {slug}"
        )));
    }
    Ok(())
}

/// Return the isolated Studio directory `<project_dir>/studio` after validating existence.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `project_dir` is empty or unsafe.
pub fn studio_dir_for_project_dir(project_dir: &Path) -> PathBuf {
    project_dir.join(STUDIO_DIR_NAME)
}

/// Return `<hub_root>/<slug>/studio` after strictly validating `slug`.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] when `slug` fails safety checks.
pub fn studio_dir(hub_root: &Path, slug: &str) -> Result<PathBuf, StudioError> {
    validate_studio_slug(slug)?;
    Ok(hub_root.join(slug).join(STUDIO_DIR_NAME))
}

/// Validate a user-supplied Git revision / branch name against option injection.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] when empty, starting with `-`, or containing
/// whitespace/control chars.
pub fn validate_git_ref(raw: &str) -> Result<String, StudioError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 200 {
        return Err(StudioError::InvalidInput(
            "git ref length out of bounds".to_owned(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(StudioError::InvalidInput(
            "git ref cannot start with '-'".to_owned(),
        ));
    }
    if trimmed.contains("..") || trimmed.contains("@{") {
        return Err(StudioError::InvalidInput(
            "git ref contains disallowed sequence".to_owned(),
        ));
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
    }) {
        return Err(StudioError::InvalidInput(
            "git ref contains invalid characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Validate a repository-relative POSIX file path for safe Git pathspec usage.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] for absolute paths, drive letters (`L:\`),
/// or traversal segments (`..`).
pub fn validate_repo_rel_path(raw: &str) -> Result<String, StudioError> {
    let normalized = raw.trim().replace('\\', "/");
    if normalized.is_empty() || normalized.len() > 512 {
        return Err(StudioError::InvalidInput(
            "repo relative path out of bounds".to_owned(),
        ));
    }
    if normalized.starts_with('/') || normalized.starts_with('-') || normalized.contains(':') {
        return Err(StudioError::InvalidInput(
            "path must be repo-relative without drive letter or leading '-'".to_owned(),
        ));
    }
    undocy_discover::validate_safe_rel_path(&normalized)
        .map_err(|e| StudioError::InvalidInput(e.to_string()))?;
    Ok(normalized)
}

/// Replace `target` with `tmp` without a delete-before-rename data-loss window.
///
/// On POSIX, `fs::rename` replaces atomically. On Windows, if direct rename fails because
/// `target` exists, `target` is staged to a sibling backup first and restored on rollback.
pub(crate) fn replace_file_atomic(tmp: &Path, target: &Path) -> Result<(), std::io::Error> {
    if fs::rename(tmp, target).is_ok() {
        return Ok(());
    }
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("studio");
    let backup = target.with_file_name(format!(".{file_name}.{pid}.{seq}.bak"));
    let had_existing = target.exists();
    if had_existing && let Err(err) = fs::rename(target, &backup) {
        let _ = fs::remove_file(tmp);
        return Err(err);
    }
    match fs::rename(tmp, target) {
        Ok(()) => {
            if had_existing {
                let _ = fs::remove_file(&backup);
            }
            Ok(())
        }
        Err(err) => {
            if had_existing {
                let _ = fs::rename(&backup, target);
            }
            let _ = fs::remove_file(tmp);
            Err(err)
        }
    }
}

/// Atomically serialize and write JSON into `target` using a sibling temporary file + rename.
///
/// # Errors
/// Returns [`StudioError::Io`] or [`StudioError::Json`] on failure.
pub fn write_json_atomic<T: Serialize>(target: &Path, value: &T) -> Result<(), StudioError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("studio.json");
    let tmp = target.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));
    {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(&bytes)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    replace_file_atomic(&tmp, target)?;
    Ok(())
}

/// Return current UTC RFC 3339 timestamp string.
#[must_use]
pub fn now_rfc3339() -> String {
    undocy_discover::rfc3339_now_utc()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_slugs_refs_and_relative_paths() {
        assert!(validate_studio_slug("tauhaulity").is_ok());
        assert!(validate_studio_slug("my-repo_01.rs").is_ok());
        assert!(validate_studio_slug("../escape").is_err());
        assert!(validate_studio_slug("CON").is_err());
        assert!(validate_studio_slug("a/b").is_err());
        assert!(validate_studio_slug("L:foo").is_err());

        assert!(validate_git_ref("main").is_ok());
        assert!(validate_git_ref("feat/studio-v1").is_ok());
        assert!(validate_git_ref("--exec=evil").is_err());
        assert!(validate_git_ref("main..HEAD").is_err());
        assert!(validate_git_ref("L:file").is_err());

        assert_eq!(validate_repo_rel_path(r"src\lib.rs").unwrap(), "src/lib.rs");
        assert!(validate_repo_rel_path(r"L:\Tool\Undocy\src\lib.rs").is_err());
        assert!(validate_repo_rel_path("../secret").is_err());
        assert!(validate_repo_rel_path("-uall").is_err());
    }
}
