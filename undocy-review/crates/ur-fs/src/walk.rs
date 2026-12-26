//! Deterministic iterative repository directory walker.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::FsError;
use crate::jail::{PathJail, is_forbidden_windows_path, normalize_compare_key};

/// Default maximum file size walked by [`WalkOptions::default`] (64 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Configuration controlling deterministic repository traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkOptions {
    /// Allowed file extensions (case-insensitive, without leading `.`).
    pub extensions: BTreeSet<String>,
    /// Directory names to prune during traversal (case-insensitive match).
    pub skip_dirs: BTreeSet<String>,
    /// Whether to skip files whose name begins with `.env` (case-insensitive).
    pub skip_env_files: bool,
    /// Maximum allowed file size in bytes.
    pub max_file_bytes: u64,
    /// Whether to follow symbolic links (still enforced inside [`PathJail`]).
    pub follow_symlinks: bool,
    /// Specific directories (absolute or relative paths) to prune during traversal.
    ///
    /// Used by the CLI to ensure an `--out` directory located inside a non-source
    /// folder of the target repository is never scanned as input.
    pub exclude_dirs: BTreeSet<PathBuf>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        let extensions = ["rs", "py"].into_iter().map(str::to_owned).collect();
        let skip_dirs = [
            "target",
            ".git",
            "node_modules",
            ".venv",
            "venv",
            "__pycache__",
            ".mypy_cache",
            ".pytest_cache",
            ".ruff_cache",
            "dist",
            "build",
            ".tox",
            ".cargo",
            "vendor",
            ".private_refs",
            ".tauhaulity",
            ".benchmarks",
            ".md",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        Self {
            extensions,
            skip_dirs,
            skip_env_files: true,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            follow_symlinks: false,
            exclude_dirs: BTreeSet::new(),
        }
    }
}

/// Metadata record emitted for each accepted file during [`walk_repo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkEntry {
    /// Validated canonical absolute path to the file.
    pub abs_path: PathBuf,
    /// Jail-relative POSIX path using `/` separators.
    pub rel_path: String,
    /// Observed file size in bytes.
    pub size_bytes: u64,
}

/// Deterministically walks `root` using an iterative heap stack and [`PathJail`].
///
/// Returns `(entries, warnings)` where `entries` are sorted by `rel_path` and
/// `warnings` are sorted lexicographically. Uses a `BTreeSet` of canonical
/// directory keys to guard against directory loops.
pub fn walk_repo(
    root: &Path,
    opts: &WalkOptions,
) -> Result<(Vec<WalkEntry>, Vec<String>), FsError> {
    let jail = PathJail::new(root)?;
    let root_path = jail.root().to_path_buf();

    let norm_exts: BTreeSet<String> = opts
        .extensions
        .iter()
        .map(|ext| ext.trim_start_matches('.').to_ascii_lowercase())
        .collect();
    let norm_skip_dirs: BTreeSet<String> = opts
        .skip_dirs
        .iter()
        .map(|dir| dir.to_lowercase())
        .collect();
    let norm_exclude_dirs: BTreeSet<String> = opts
        .exclude_dirs
        .iter()
        .map(|dir| normalize_exclude_key(&root_path, dir))
        .collect();

    let mut stack: Vec<PathBuf> = vec![root_path.clone()];
    let mut visited_dirs: BTreeSet<String> = BTreeSet::new();
    let _ = visited_dirs.insert(normalize_compare_key(&root_path));

    let mut entries: Vec<WalkEntry> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    while let Some(current_dir) = stack.pop() {
        let read_dir = match fs::read_dir(&current_dir) {
            Ok(rd) => rd,
            Err(err) if current_dir == root_path => {
                return Err(FsError::io(&current_dir, err));
            }
            Err(err) => {
                warnings.push(format!(
                    "skipped unreadable directory '{}': {err}",
                    current_dir.display()
                ));
                continue;
            }
        };

        let mut dir_items: Vec<(String, PathBuf, fs::Metadata)> = Vec::new();
        for item in read_dir {
            let item = match item {
                Ok(entry) => entry,
                Err(err) => {
                    warnings.push(format!(
                        "skipped unreadable entry in '{}': {err}",
                        current_dir.display()
                    ));
                    continue;
                }
            };
            let os_name = item.file_name();
            let Some(name_str) = os_name.to_str() else {
                warnings.push(format!(
                    "skipped non-UTF-8 entry name in '{}'",
                    current_dir.display()
                ));
                continue;
            };
            let item_path = item.path();
            // On Windows, DirEntry::metadata() comes straight from FindNextFileW without an extra syscall.
            let meta = match item.metadata() {
                Ok(meta) => meta,
                Err(err) => {
                    warnings.push(format!(
                        "skipped entry with unreadable metadata '{}': {err}",
                        item_path.display()
                    ));
                    continue;
                }
            };
            dir_items.push((name_str.to_owned(), item_path, meta));
        }

        // Sort deterministically before traversal.
        dir_items.sort_by(|a, b| a.0.cmp(&b.0));

        // Compute parent relative path once per canonical jailed directory so non-symlink
        // regular files avoid redundant per-file canonicalize() syscalls.
        let parent_rel = jail.relative_posix_resolved(&current_dir).ok();
        let parent_is_git = parent_rel.as_deref().is_some_and(|rel| {
            let lower = rel.to_ascii_lowercase();
            lower == ".git" || lower.ends_with("/.git")
        });

        // Iterate in reverse so popping the LIFO stack visits lexicographically.
        for (name, item_path, meta) in dir_items.into_iter().rev() {
            let ft = meta.file_type();

            if ft.is_symlink() {
                if !opts.follow_symlinks {
                    let hint = best_effort_hint(&jail, &item_path);
                    warnings.push(format!("skipped symlink: {hint}"));
                    continue;
                }
                let resolved = match jail.validate_path(&item_path) {
                    Ok(path) => path,
                    Err(err) => {
                        warnings.push(format!(
                            "skipped unsafe symlink '{}': {err}",
                            item_path.display()
                        ));
                        continue;
                    }
                };
                let target_meta = match fs::metadata(&resolved) {
                    Ok(meta) => meta,
                    Err(err) => {
                        warnings.push(format!(
                            "skipped unreadable symlink target '{}': {err}",
                            item_path.display()
                        ));
                        continue;
                    }
                };
                handle_resolved_entry(
                    &jail,
                    &name,
                    resolved,
                    target_meta.is_dir(),
                    target_meta.is_file(),
                    target_meta.len(),
                    opts,
                    &norm_exts,
                    &norm_skip_dirs,
                    &norm_exclude_dirs,
                    &mut visited_dirs,
                    &mut stack,
                    &mut entries,
                    &mut warnings,
                );
                continue;
            }

            if ft.is_dir() {
                if norm_skip_dirs.contains(&name.to_lowercase()) {
                    continue;
                }
                let resolved = match jail.validate_path(&item_path) {
                    Ok(path) => path,
                    Err(err) => {
                        warnings.push(format!(
                            "skipped forbidden directory '{}': {err}",
                            item_path.display()
                        ));
                        continue;
                    }
                };
                let key = normalize_compare_key(&resolved);
                if norm_exclude_dirs.contains(&key) {
                    continue;
                }
                if !visited_dirs.insert(key) {
                    let hint = jail
                        .relative_posix_resolved(&resolved)
                        .unwrap_or_else(|_| resolved.display().to_string());
                    warnings.push(format!("skipped directory loop: {hint}"));
                    continue;
                }
                stack.push(resolved);
                continue;
            }

            if ft.is_file() {
                let name_lower = name.to_ascii_lowercase();
                if opts.skip_env_files && name_lower.starts_with(".env") {
                    let hint = best_effort_hint(&jail, &item_path);
                    warnings.push(format!("skipped env file: {hint}"));
                    continue;
                }
                let ext_matches = Path::new(&name)
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| norm_exts.contains(&e.to_ascii_lowercase()))
                    .unwrap_or(false);
                if !ext_matches {
                    continue;
                }
                if let Some(reason) = is_forbidden_windows_path(&name) {
                    warnings.push(format!(
                        "skipped forbidden file '{}': {reason}",
                        item_path.display()
                    ));
                    continue;
                }
                let trimmed_name = name_lower.trim_end_matches(['.', ' ']);
                if parent_is_git && trimmed_name == "hooks" {
                    warnings.push(format!(
                        "skipped forbidden file '{}': .git/hooks path is forbidden",
                        item_path.display()
                    ));
                    continue;
                }
                if let Some(ref p_rel) = parent_rel {
                    let rel_path = if p_rel.is_empty() {
                        name
                    } else {
                        format!("{p_rel}/{name}")
                    };
                    let size_bytes = meta.len();
                    if size_bytes > opts.max_file_bytes {
                        warnings.push(format!(
                            "skipped oversized file ({size_bytes} > {}): {rel_path}",
                            opts.max_file_bytes
                        ));
                        continue;
                    }
                    entries.push(WalkEntry {
                        abs_path: item_path,
                        rel_path,
                        size_bytes,
                    });
                } else {
                    let resolved = match jail.validate_path(&item_path) {
                        Ok(path) => path,
                        Err(err) => {
                            warnings.push(format!(
                                "skipped forbidden file '{}': {err}",
                                item_path.display()
                            ));
                            continue;
                        }
                    };
                    handle_file_entry(
                        &jail,
                        &name,
                        resolved,
                        meta.len(),
                        opts,
                        &norm_exts,
                        &mut entries,
                        &mut warnings,
                    );
                }
            }
        }
    }

    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    warnings.sort();
    Ok((entries, warnings))
}

/// Derives a deterministic, path-traversal-safe isolated log directory under
/// `hub_or_out` for a repository identified by `repo_hash_prefix`.
#[must_use]
pub fn derive_isolated_log_dir(hub_or_out: &Path, repo_hash_prefix: &str) -> PathBuf {
    let sanitized: String = repo_hash_prefix
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
        .map(|ch| ch.to_ascii_lowercase())
        .take(64)
        .collect();
    let bucket = if sanitized.is_empty() {
        "default"
    } else {
        sanitized.as_str()
    };
    hub_or_out.join("logs").join(bucket)
}

#[allow(clippy::too_many_arguments)]
fn handle_resolved_entry(
    jail: &PathJail,
    name: &str,
    resolved: PathBuf,
    is_dir: bool,
    is_file: bool,
    size_bytes: u64,
    opts: &WalkOptions,
    norm_exts: &BTreeSet<String>,
    norm_skip_dirs: &BTreeSet<String>,
    norm_exclude_dirs: &BTreeSet<String>,
    visited_dirs: &mut BTreeSet<String>,
    stack: &mut Vec<PathBuf>,
    entries: &mut Vec<WalkEntry>,
    warnings: &mut Vec<String>,
) {
    if is_dir {
        let dir_name = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(name);
        if norm_skip_dirs.contains(&name.to_lowercase())
            || norm_skip_dirs.contains(&dir_name.to_lowercase())
        {
            return;
        }
        let key = normalize_compare_key(&resolved);
        if norm_exclude_dirs.contains(&key) {
            return;
        }
        if !visited_dirs.insert(key) {
            let hint = jail
                .relative_posix_resolved(&resolved)
                .unwrap_or_else(|_| resolved.display().to_string());
            warnings.push(format!("skipped directory loop: {hint}"));
            return;
        }
        stack.push(resolved);
    } else if is_file {
        handle_file_entry(
            jail, name, resolved, size_bytes, opts, norm_exts, entries, warnings,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_file_entry(
    jail: &PathJail,
    name: &str,
    resolved: PathBuf,
    size_bytes: u64,
    opts: &WalkOptions,
    norm_exts: &BTreeSet<String>,
    entries: &mut Vec<WalkEntry>,
    warnings: &mut Vec<String>,
) {
    let rel_path = match jail.relative_posix_resolved(&resolved) {
        Ok(rel) => rel,
        Err(err) => {
            warnings.push(format!(
                "skipped file outside jail '{}': {err}",
                resolved.display()
            ));
            return;
        }
    };

    let resolved_name_lower = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let name_lower = name.to_ascii_lowercase();
    if opts.skip_env_files
        && (name_lower.starts_with(".env") || resolved_name_lower.starts_with(".env"))
    {
        warnings.push(format!("skipped env file: {rel_path}"));
        return;
    }

    let ext_opt = resolved
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    let ext_matches = match ext_opt {
        Some(ref ext) => norm_exts.contains(ext),
        None => false,
    };
    if !ext_matches {
        return;
    }

    if size_bytes > opts.max_file_bytes {
        warnings.push(format!(
            "skipped oversized file ({size_bytes} > {}): {rel_path}",
            opts.max_file_bytes
        ));
        return;
    }

    entries.push(WalkEntry {
        abs_path: resolved,
        rel_path,
        size_bytes,
    });
}

fn best_effort_hint(jail: &PathJail, path: &Path) -> String {
    path.strip_prefix(jail.root())
        .ok()
        .and_then(|rel| rel.to_str())
        .map(|s| s.replace('\\', "/"))
        .unwrap_or_else(|| path.display().to_string())
}

fn normalize_exclude_key(root_path: &Path, dir: &Path) -> String {
    let joined = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        root_path.join(dir)
    };
    let candidate = fs::canonicalize(&joined).unwrap_or(joined);
    normalize_compare_key(&candidate)
}
