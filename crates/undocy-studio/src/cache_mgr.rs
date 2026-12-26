//! Safe, confirmation-gated cache inspection and cleanup for `<hub>/<slug>/studio/`.
//!
//! Safety invariants:
//! - Only regenerable Studio cache files (`heatmap_cache.json`, `history_secrets.json`, and
//!   optionally `command_runs.jsonl`) may be removed.
//! - User-authored data (`prs.json`, `standup_notes.json`) and target repository files are
//!   **never** touched.
//! - Rejects symlinked targets and enforces strict parent containment inside `studio_dir`.
//! - Requires `confirm == true` before deleting any file.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::StudioError;
use crate::venv_env::studio_venv_dir;

const HEATMAP_CACHE_FILE: &str = "heatmap_cache.json";
const HISTORY_SECRETS_FILE: &str = "history_secrets.json";
const COMMAND_RUNS_FILE: &str = "command_runs.jsonl";
const MAX_WALK_ENTRIES: usize = 50_000;

/// Metadata for a single clearable Studio cache entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheItemInfo {
    /// Stable identifier (`"heatmap"`, `"secrets"`, `"runs"`).
    pub id: String,
    /// Relative filename inside `studio_dir`.
    pub filename: String,
    /// Normalized forward-slash absolute path.
    pub path: String,
    /// Exact byte size on disk (`0` when absent).
    pub bytes: u64,
    /// True when the file currently exists on disk.
    pub exists: bool,
}

/// Snapshot describing Studio cache locations, sizes, and preserved files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheReport {
    /// Normalized forward-slash path to `<hub>/<slug>/studio/`.
    pub studio_dir: String,
    /// Clearable cache items (`heatmap`, `secrets`, `runs`).
    pub items: Vec<CacheItemInfo>,
    /// Total bytes across all clearable cache items.
    pub total_cache_bytes: u64,
    /// Read-only disk usage of `<hub>/<slug>/studio/venv/` (managed separately via Delete `.venv`).
    pub venv_bytes: u64,
    /// Preserved filenames that Clear Cache never deletes.
    pub preserved_files: Vec<String>,
}

/// Outcome returned by [`clear_studio_cache`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheClearResult {
    /// Exact number of bytes freed from disk.
    pub freed_bytes: u64,
    /// Filenames actually deleted.
    pub removed_files: Vec<String>,
    /// Updated cache report after deletion.
    pub report: CacheReport,
}

fn norm_slash(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn file_info(studio_dir: &Path, id: &str, filename: &str) -> CacheItemInfo {
    let target = studio_dir.join(filename);
    let (exists, bytes) = match fs::symlink_metadata(&target) {
        Ok(meta) if meta.is_file() => (true, meta.len()),
        _ => (false, 0),
    };
    CacheItemInfo {
        id: id.to_owned(),
        filename: filename.to_owned(),
        path: norm_slash(&target),
        bytes,
        exists,
    }
}

/// Compute bounded directory size without following symlinks.
fn dir_size_bounded(root: &Path) -> u64 {
    if !root.is_dir() {
        return 0;
    }
    let mut stack = vec![root.to_path_buf()];
    let mut total: u64 = 0;
    let mut visited: usize = 0;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_WALK_ENTRIES {
                return total;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file()
                && let Ok(m) = entry.metadata()
            {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

/// Inspect exact cache file locations and byte sizes under `studio_dir` (read-only).
#[must_use]
pub fn inspect_studio_cache(studio_dir: &Path) -> CacheReport {
    let items = vec![
        file_info(studio_dir, "heatmap", HEATMAP_CACHE_FILE),
        file_info(studio_dir, "secrets", HISTORY_SECRETS_FILE),
        file_info(studio_dir, "runs", COMMAND_RUNS_FILE),
    ];
    let total_cache_bytes = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.bytes));
    let venv_bytes = dir_size_bounded(&studio_venv_dir(studio_dir));
    CacheReport {
        studio_dir: norm_slash(studio_dir),
        items,
        total_cache_bytes,
        venv_bytes,
        preserved_files: vec!["prs.json".to_owned(), "standup_notes.json".to_owned()],
    }
}

fn remove_cache_file(studio_dir: &Path, filename: &str) -> Result<u64, StudioError> {
    let target = studio_dir.join(filename);
    if target.parent() != Some(studio_dir) {
        return Err(StudioError::InvalidInput(format!(
            "cache file escaped studio_dir: {filename}"
        )));
    }
    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(StudioError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(StudioError::InvalidInput(format!(
            "refusing to delete non-regular cache entry: {filename}"
        )));
    }
    let bytes = meta.len();
    fs::remove_file(&target)?;
    Ok(bytes)
}

/// Delete selected regenerable Studio cache files after explicit confirmation (`confirm == true`).
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `confirm` is `false` or a target fails containment
/// / symlink checks, or [`StudioError::Io`] on filesystem errors.
pub fn clear_studio_cache(
    studio_dir: &Path,
    clear_heatmap: bool,
    clear_secrets: bool,
    clear_runs: bool,
    confirm: bool,
) -> Result<CacheClearResult, StudioError> {
    if !confirm {
        return Err(StudioError::InvalidInput(
            "clearing cache requires explicit confirmation (confirm: true)".to_owned(),
        ));
    }

    let mut freed_bytes: u64 = 0;
    let mut removed_files = Vec::new();
    let targets = [
        (clear_heatmap, HEATMAP_CACHE_FILE),
        (clear_secrets, HISTORY_SECRETS_FILE),
        (clear_runs, COMMAND_RUNS_FILE),
    ];
    for (enabled, filename) in targets {
        if !enabled {
            continue;
        }
        let freed = remove_cache_file(studio_dir, filename)?;
        if freed > 0 {
            freed_bytes = freed_bytes.saturating_add(freed);
            removed_files.push(filename.to_owned());
        }
    }

    let report = inspect_studio_cache(studio_dir);
    Ok(CacheClearResult {
        freed_bytes,
        removed_files,
        report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_and_clear_cache_requires_confirm_and_preserves_user_data() {
        let studio = tempfile::tempdir().unwrap();
        fs::write(studio.path().join(HEATMAP_CACHE_FILE), vec![b'a'; 120]).unwrap();
        fs::write(studio.path().join(HISTORY_SECRETS_FILE), vec![b'b'; 80]).unwrap();
        fs::write(studio.path().join(COMMAND_RUNS_FILE), vec![b'c'; 200]).unwrap();
        fs::write(studio.path().join("prs.json"), "{\"prs\":[]}").unwrap();
        fs::write(studio.path().join("standup_notes.json"), "{}").unwrap();

        let report = inspect_studio_cache(studio.path());
        assert_eq!(report.total_cache_bytes, 400);
        assert_eq!(report.items.len(), 3);

        // Must reject without confirm.
        assert!(clear_studio_cache(studio.path(), true, true, false, false).is_err());

        // Clear heatmap + secrets only; runs and user files remain intact.
        let cleared = clear_studio_cache(studio.path(), true, true, false, true).unwrap();
        assert_eq!(cleared.freed_bytes, 200);
        assert_eq!(cleared.removed_files.len(), 2);
        assert!(!studio.path().join(HEATMAP_CACHE_FILE).exists());
        assert!(!studio.path().join(HISTORY_SECRETS_FILE).exists());
        assert!(studio.path().join(COMMAND_RUNS_FILE).is_file());
        assert!(studio.path().join("prs.json").is_file());
        assert!(studio.path().join("standup_notes.json").is_file());
        assert_eq!(cleared.report.total_cache_bytes, 200);
    }
}
