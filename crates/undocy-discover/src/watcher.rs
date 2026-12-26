//! Incremental filesystem watcher ignoring build/cache trees (Trap #16 WSL2 9P safety)
//! and feeding changed paths into [`crate::WorkspaceScanner`].

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};

use crate::manifest::DiscoverError;

/// Directories always skipped during workspace walks and watch event filtering.
pub const IGNORED_DIR_NAMES: &[&str] = &[
    ".git",
    "target",
    "target-linux",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".undocy",
    ".md",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    "out",
    "coverage",
    ".turbo",
    ".nuxt",
];

/// Return true if `file_name` is a real secret-bearing `.env*`, `.pem`, or `.key` file.
///
/// Normalizes slashes, strips NTFS alternate data stream suffixes (`:stream`), trims leading/trailing
/// whitespace and trailing dots (Win32 normalization), and checks exact template allowlist only
/// after normalization.
#[must_use]
pub fn is_forbidden_env_file(file_name: &str) -> bool {
    let norm = file_name.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    let without_ads = base.split(':').next().unwrap_or(base);
    let trimmed = without_ads.trim().trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    if lower == ".env.example" || lower == ".env.sample" || lower == ".env.template" {
        return false;
    }
    lower == ".env"
        || lower.starts_with(".env.")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
}

/// Return true if any component of `path` belongs to [`IGNORED_DIR_NAMES`].
#[must_use]
pub fn is_ignored_path(path: &Path) -> bool {
    path.components().any(|comp| {
        comp.as_os_str()
            .to_str()
            .is_some_and(|name| IGNORED_DIR_NAMES.contains(&name))
    })
}

/// Return true if `path` is a source or non-secret configuration file analyzed by Undocy.
#[must_use]
pub fn is_relevant_source(path: &Path) -> bool {
    if is_ignored_path(path) {
        return false;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if is_forbidden_env_file(file_name) {
        return false;
    }
    let lower = file_name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "cargo.toml"
            | "pyproject.toml"
            | "package.json"
            | "tsconfig.json"
            | ".env.example"
            | ".env.sample"
            | ".env.template"
            | "dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "compose.yml"
            | "compose.yaml"
    ) {
        return true;
    }
    if lower.starts_with("requirements") && lower.ends_with(".txt") {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("py" | "rs" | "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts")
    )
}

/// Thread-safe dirty-path collector backed by `notify::RecommendedWatcher`.
pub struct WorkspaceWatcher {
    _watcher: Option<RecommendedWatcher>,
    dirty_paths: Arc<Mutex<BTreeSet<PathBuf>>>,
    watch_active: bool,
}

impl WorkspaceWatcher {
    /// Start watching `root` recursively for `.py`, `.rs`, `Cargo.toml`, and `pyproject.toml`.
    ///
    /// Falls back cleanly to inactive mode (`watch_active == false`) if OS watch limits or
    /// virtual filesystems reject registration.
    pub fn start(root: &Path) -> Result<Self, DiscoverError> {
        let dirty_paths: Arc<Mutex<BTreeSet<PathBuf>>> = Arc::new(Mutex::new(BTreeSet::new()));
        let dirty_clone = Arc::clone(&dirty_paths);

        let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
            if let Ok(event) = res
                && let Ok(mut guard) = dirty_clone.lock()
            {
                for p in event.paths {
                    if is_relevant_source(&p) {
                        guard.insert(p);
                    }
                }
            }
        })
        .map_err(|e| DiscoverError::Watcher {
            reason: e.to_string(),
        })?;

        let watch_active = watcher.watch(root, RecursiveMode::Recursive).is_ok();
        Ok(Self {
            _watcher: if watch_active { Some(watcher) } else { None },
            dirty_paths,
            watch_active,
        })
    }

    /// Return true if OS-level file watching succeeded.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.watch_active
    }

    /// Drain all queued changed/removed source paths since the last call.
    #[must_use]
    pub fn drain_dirty(&self) -> Vec<PathBuf> {
        match self.dirty_paths.lock() {
            Ok(mut guard) => {
                let items: Vec<PathBuf> = guard.iter().cloned().collect();
                guard.clear();
                items
            }
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                let items: Vec<PathBuf> = guard.iter().cloned().collect();
                guard.clear();
                items
            }
        }
    }

    /// Manually queue a changed path (useful for deterministic incremental update tests).
    pub fn mark_dirty(&self, path: PathBuf) {
        if is_relevant_source(&path)
            && let Ok(mut guard) = self.dirty_paths.lock()
        {
            guard.insert(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_real_env_and_js_build_dirs_while_watching_templates() {
        assert!(!is_relevant_source(Path::new("app/.env")));
        assert!(!is_relevant_source(Path::new("app/.env.local")));
        assert!(!is_relevant_source(Path::new("app/.env.production")));
        assert!(!is_relevant_source(Path::new("app/secret.pem")));
        assert!(!is_relevant_source(Path::new("web/dist/index.js")));
        assert!(!is_relevant_source(Path::new("web/.next/app.js")));
        assert!(!is_relevant_source(Path::new(
            "web/node_modules/pkg/index.js"
        )));

        assert!(is_relevant_source(Path::new("app/.env.example")));
        assert!(is_relevant_source(Path::new("app/pyproject.toml")));
        assert!(is_relevant_source(Path::new("app/requirements-dev.txt")));
        assert!(is_relevant_source(Path::new("web/src/App.tsx")));
        assert!(is_relevant_source(Path::new("web/tsconfig.json")));
        assert!(is_relevant_source(Path::new("docker-compose.yml")));
    }

    #[test]
    fn skips_dot_md_directory_without_ignoring_markdown_files() {
        assert!(is_ignored_path(Path::new(".md/foo.py")));
        assert!(is_ignored_path(Path::new("repo/.md/qa/sandbox/app.rs")));
        assert!(!is_relevant_source(Path::new(".md/foo.py")));
        assert!(!is_ignored_path(Path::new("README.md")));
        assert!(!is_ignored_path(Path::new("docs/guide.md")));
        assert!(is_relevant_source(Path::new("src/app.py")));
    }
}
