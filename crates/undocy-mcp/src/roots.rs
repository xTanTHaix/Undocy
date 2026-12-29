//! Turn-0 workspace root binding via MCP `roots/list` with `cwd_fallback` (Trap #17),
//! Windows/POSIX `file://` URI decoding, and non-project root guard (`BUG-003`).

use std::path::{Component, Path, PathBuf};

use serde_json::Value;
use undocy_discover::{HubRegistry, IGNORED_DIR_NAMES, RootSource};

/// Decoded workspace binding state.
#[derive(Debug, Clone)]
pub struct WorkspaceBinding {
    /// Bound filesystem directory path.
    pub root: PathBuf,
    /// Origin (`RootsList` or `CwdFallback`).
    pub source: RootSource,
}

/// Decision produced by [`classify_auto_root`] before Turn-0 auto-scan / auto-register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoRootDecision {
    /// Directory is safe to auto-scan and normalize to the returned root path.
    Allow(PathBuf),
    /// Directory must NOT be auto-scanned or auto-registered on Turn-0.
    Skip(&'static str),
}

/// Context paths used by [`classify_auto_root_with_env`] (injectable for deterministic tests).
#[derive(Debug, Clone)]
pub struct AutoRootEnv {
    pub home_dir: Option<PathBuf>,
    pub temp_dir: Option<PathBuf>,
    pub config_prefixes: Vec<PathBuf>,
    pub system_prefixes: Vec<PathBuf>,
    pub hub_root: PathBuf,
}

impl AutoRootEnv {
    /// Capture real OS/environment directories for the active process,
    /// canonicalized to match [`classify_auto_root`] (prevents Windows 8.3 short-path
    /// mismatches such as `RUNNER~1` vs `runneradmin`, and POSIX symlink drift).
    #[must_use]
    pub fn from_process(hub_root: &Path) -> Self {
        let home_dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .filter(|v| !v.is_empty())
            .map(|v| canonical_clean(Path::new(&v)));
        let temp_dir = Some(canonical_clean(&std::env::temp_dir()));
        let mut config_prefixes: Vec<PathBuf> = Vec::new();
        for var in [
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
            "XDG_DATA_HOME",
        ] {
            if let Some(v) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                config_prefixes.push(canonical_clean(Path::new(&v)));
            }
        }
        if let Some(home) = &home_dir {
            for rel in [
                ".config",
                ".cache",
                ".local",
                ".gemini",
                ".claude",
                ".cursor",
                ".windsurf",
                ".codex",
                ".vscode",
                ".cargo",
                ".rustup",
                "AppData",
            ] {
                config_prefixes.push(canonical_clean(&home.join(rel)));
            }
        }
        let system_prefixes = if cfg!(windows) {
            vec![
                canonical_clean(Path::new("C:/Windows")),
                canonical_clean(Path::new("C:/Program Files")),
                canonical_clean(Path::new("C:/Program Files (x86)")),
            ]
        } else {
            vec![
                canonical_clean(Path::new("/usr")),
                canonical_clean(Path::new("/etc")),
                canonical_clean(Path::new("/bin")),
                canonical_clean(Path::new("/sbin")),
                canonical_clean(Path::new("/lib")),
                canonical_clean(Path::new("/lib64")),
                canonical_clean(Path::new("/var")),
                canonical_clean(Path::new("/proc")),
                canonical_clean(Path::new("/sys")),
                canonical_clean(Path::new("/dev")),
                canonical_clean(Path::new("/System")),
                canonical_clean(Path::new("/Library")),
            ]
        };
        Self {
            home_dir,
            temp_dir,
            config_prefixes,
            system_prefixes,
            hub_root: canonical_clean(hub_root),
        }
    }
}

/// Canonicalize when the path exists and strip Windows verbatim drive prefixes (`\\?\`).
///
/// Using this helper on *both* candidate paths and environment prefixes ensures
/// comparisons stay symmetric across Windows 8.3 short paths (`RUNNER~1`) and symlinks.
fn canonical_clean(path: &Path) -> PathBuf {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    clean_display_path(&canonical)
}

/// Normalize path separators, drop Windows verbatim prefix (`\\?\`), and trim trailing slashes.
fn norm_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    let trimmed = if stripped.len() > 1 {
        stripped.trim_end_matches('/')
    } else {
        stripped
    };
    if cfg!(windows) {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed.to_owned()
    }
}

/// Strip Windows verbatim drive prefix (`\\?\C:\...` -> `C:\...`) while preserving UNC paths.
fn clean_display_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn is_same_or_descendant(candidate_key: &str, prefix_key: &str) -> bool {
    if prefix_key.is_empty() {
        return false;
    }
    let p = if prefix_key.ends_with('/') {
        prefix_key.trim_end_matches('/')
    } else {
        prefix_key
    };
    if p.is_empty() {
        return candidate_key.starts_with('/');
    }
    candidate_key == p
        || candidate_key
            .strip_prefix(p)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_strict_descendant(candidate_key: &str, prefix_key: &str) -> bool {
    candidate_key != prefix_key && is_same_or_descendant(candidate_key, prefix_key)
}

fn is_filesystem_root(path: &Path) -> bool {
    let mut non_prefix_count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            _ => non_prefix_count += 1,
        }
    }
    non_prefix_count == 0
}

fn has_git_marker(dir: &Path) -> bool {
    dir.join(".git").exists()
}

fn looks_like_app_install_dir(dir: &Path) -> bool {
    if has_git_marker(dir) {
        return false;
    }
    dir.join("LICENSE.electron.txt").is_file()
        || dir.join(".versioned-layout-complete.json").is_file()
        || (dir.join("resources.pak").is_file() && dir.join("icudtl.dat").is_file())
}

fn looks_like_app_version_dir(dir: &Path) -> bool {
    if has_git_marker(dir) {
        return false;
    }
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some(parent_name) = dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    else {
        return false;
    };
    if !parent_name.eq_ignore_ascii_case("versions") {
        return false;
    }
    let ver = name.strip_prefix('v').unwrap_or(name);
    !ver.is_empty() && ver.contains('.') && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn has_ignored_component_after(cand_key: &str, skip_key: Option<&str>) -> bool {
    let rel = match skip_key {
        Some(sk) => cand_key
            .strip_prefix(sk)
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or(cand_key),
        None => cand_key,
    };
    rel.split('/').any(|name| {
        if cfg!(windows) {
            IGNORED_DIR_NAMES
                .iter()
                .any(|ignored| ignored.eq_ignore_ascii_case(name))
        } else {
            IGNORED_DIR_NAMES.contains(&name)
        }
    })
}

fn reject_reason(candidate: &Path, env: &AutoRootEnv) -> Option<&'static str> {
    if is_filesystem_root(candidate) {
        return Some("filesystem_root");
    }
    let cand_key = norm_key(candidate);
    let hub_clean = canonical_clean(&env.hub_root);
    let hub_key = norm_key(&hub_clean);
    if is_same_or_descendant(&cand_key, &hub_key) {
        return Some("hub_dir");
    }

    let temp_clean = env.temp_dir.as_deref().map(canonical_clean);
    let temp_key = temp_clean.as_deref().map(norm_key);
    let inside_temp = temp_key
        .as_deref()
        .is_some_and(|tk| is_strict_descendant(&cand_key, tk));
    if temp_key.as_deref() == Some(cand_key.as_str()) {
        return Some("temp_root");
    }

    if let Some(home) = &env.home_dir {
        let home_key = norm_key(&canonical_clean(home));
        if cand_key == home_key {
            return Some("user_home_directory");
        }
    }

    for sys_dir in &env.system_prefixes {
        if is_same_or_descendant(&cand_key, &norm_key(&canonical_clean(sys_dir))) {
            return Some("system_dir");
        }
    }

    // Skip only config prefixes that strictly *contain* the OS temp dir (e.g. `%LOCALAPPDATA%`
    // containing `%LOCALAPPDATA%\Temp`), so ephemeral test workspaces pass while real app dirs
    // and nested `.config` trees remain blocked.
    for cfg_dir in &env.config_prefixes {
        let cfg_key = norm_key(&canonical_clean(cfg_dir));
        if inside_temp
            && temp_key
                .as_deref()
                .is_some_and(|tk| is_strict_descendant(tk, &cfg_key))
        {
            continue;
        }
        if is_same_or_descendant(&cand_key, &cfg_key) {
            return Some("app_config_dir");
        }
    }

    let ignored_skip = if inside_temp {
        temp_key.as_deref()
    } else {
        None
    };
    if has_ignored_component_after(&cand_key, ignored_skip) {
        return Some("ignored_build_dir");
    }
    if looks_like_app_install_dir(candidate) {
        return Some("app_install_dir");
    }
    if looks_like_app_version_dir(candidate) {
        return Some("app_version_dir");
    }
    None
}

/// Validate and normalize a Turn-0 workspace root against the real process environment.
#[must_use]
pub fn classify_auto_root(
    candidate: &Path,
    registry: &HubRegistry,
    hub_root: &Path,
) -> AutoRootDecision {
    let cleaned = canonical_clean(candidate);
    let hub_clean = canonical_clean(hub_root);
    let env = AutoRootEnv::from_process(&hub_clean);
    classify_auto_root_with_env(&cleaned, registry, &env)
}

fn is_isolated_fixture_path(path: &Path) -> bool {
    let names: Vec<String> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(str::to_ascii_lowercase))
        .collect();
    names.windows(2).any(|w| {
        matches!(w[0].as_str(), "tests" | "test") && matches!(w[1].as_str(), "fixtures" | "fixture")
    }) || names.iter().any(|n| n == "testdata")
}

/// Validate and normalize a Turn-0 workspace root using explicit environment directories.
#[must_use]
pub fn classify_auto_root_with_env(
    candidate: &Path,
    registry: &HubRegistry,
    env: &AutoRootEnv,
) -> AutoRootDecision {
    let cleaned = canonical_clean(candidate);
    if let Some(reason) = reject_reason(&cleaned, env) {
        return AutoRootDecision::Skip(reason);
    }
    if is_isolated_fixture_path(&cleaned) {
        return AutoRootDecision::Allow(cleaned);
    }

    let cand_key = norm_key(&cleaned);
    let home_clean = env.home_dir.as_deref().map(canonical_clean);
    let home_key = home_clean.as_deref().map(norm_key);
    let temp_clean = env.temp_dir.as_deref().map(canonical_clean);
    let temp_key = temp_clean.as_deref().map(norm_key);

    // 1. Prefer the deepest already-registered project ancestor (e.g. `Bopix/crates` -> `Bopix`).
    let mut best_registered: Option<(usize, PathBuf)> = None;
    for entry in registry.projects.values() {
        let p = canonical_clean(Path::new(&entry.original_path));
        let p_key = norm_key(&p);
        if is_strict_descendant(&cand_key, &p_key) && p.is_dir() && reject_reason(&p, env).is_none()
        {
            let depth = p_key.len();
            if best_registered
                .as_ref()
                .is_none_or(|(best, _)| depth > *best)
            {
                best_registered = Some((depth, p));
            }
        }
    }
    if let Some((_, ancestor)) = best_registered {
        return AutoRootDecision::Allow(ancestor);
    }

    // 2. Walk up for the nearest `.git` root (stopping strictly before home, temp root, and drive root).
    let mut cur = Some(cleaned.as_path());
    while let Some(dir) = cur {
        let dir_key = norm_key(dir);
        if is_filesystem_root(dir)
            || home_key.as_deref() == Some(dir_key.as_str())
            || temp_key.as_deref() == Some(dir_key.as_str())
        {
            break;
        }
        if has_git_marker(dir) && reject_reason(dir, env).is_none() {
            return AutoRootDecision::Allow(dir.to_path_buf());
        }
        cur = dir.parent();
    }

    AutoRootDecision::Allow(cleaned)
}

/// Decode a `file://` URI into a local [`PathBuf`] across POSIX and Windows (`file:///L:/...`).
#[must_use]
pub fn decode_file_uri(uri: &str) -> Option<PathBuf> {
    let stripped = uri.strip_prefix("file://")?;
    let raw_path = stripped.strip_prefix("localhost").unwrap_or(stripped);
    let decoded = percent_decode(raw_path)?;

    // Windows drive URI format: `/L:/foo/bar` -> strip leading `/` before drive letter.
    let normalized = if cfg!(windows)
        && decoded.len() >= 3
        && decoded.as_bytes()[0] == b'/'
        && decoded.as_bytes()[1].is_ascii_alphabetic()
        && decoded.as_bytes()[2] == b':'
    {
        &decoded[1..]
    } else {
        decoded.as_str()
    };

    if normalized.is_empty() {
        return None;
    }
    Some(PathBuf::from(normalized))
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extract the first valid directory root from an MCP `roots/list` result payload.
#[must_use]
pub fn parse_roots_list_result(result: &Value) -> Option<WorkspaceBinding> {
    let roots = result.get("roots")?.as_array()?;
    for entry in roots {
        if let Some(uri) = entry.get("uri").and_then(Value::as_str)
            && let Some(path) = decode_file_uri(uri)
            && path.is_dir()
        {
            return Some(WorkspaceBinding {
                root: path,
                source: RootSource::RootsList,
            });
        }
    }
    None
}

/// Resolve fallback binding to current working directory when client lacks `roots` capability.
#[must_use]
pub fn cwd_fallback_binding() -> WorkspaceBinding {
    let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    WorkspaceBinding {
        root,
        source: RootSource::CwdFallback,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_file_uris_with_spaces_and_windows_drive() {
        let p = decode_file_uri("file:///tmp/my%20repo").expect("posix decode");
        assert!(p.to_string_lossy().contains("my repo"));

        #[cfg(windows)]
        {
            let w = decode_file_uri("file:///L:/Tool/Undocy").expect("win decode");
            assert_eq!(w, PathBuf::from("L:/Tool/Undocy"));
        }
    }

    #[test]
    fn auto_root_guard_blocks_home_config_build_electron_and_normalizes_subfolders() {
        use std::collections::BTreeMap;
        use std::fs;
        use undocy_discover::workspace_hub::RegistryEntry;

        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_home = tmp.path().join("home");
        let fake_config = fake_home.join(".config");
        let opencode_dir = fake_config.join("opencode");
        let fake_hub = tmp.path().join("hub");
        let repo_root = tmp.path().join("bopix");
        let crates_dir = repo_root.join("crates");
        let target_dir = repo_root.join("target");
        let electron_dir = tmp
            .path()
            .join("WorkbuddyAI")
            .join("versions")
            .join("5.13.4");
        let plain_ver_dir = tmp.path().join("SomeApp").join("versions").join("1.2.3");
        let git_repo = tmp.path().join("unregistered-repo");
        let git_sub = git_repo.join("src").join("nested");

        for d in [
            &fake_home,
            &opencode_dir,
            &fake_hub,
            &crates_dir,
            &target_dir,
            &electron_dir,
            &plain_ver_dir,
            &git_sub,
        ] {
            fs::create_dir_all(d).expect("mkdir");
        }
        fs::write(electron_dir.join("LICENSE.electron.txt"), "MIT").expect("electron marker");
        fs::create_dir_all(git_repo.join(".git")).expect("git marker");

        let mut projects = BTreeMap::new();
        projects.insert(
            "hash-bopix".to_owned(),
            RegistryEntry {
                slug: "bopix".to_owned(),
                original_path: repo_root.to_string_lossy().replace('\\', "/"),
                created_at: "2026-12-27T00:00:00Z".to_owned(),
                last_analyzed_at: "2026-12-27T00:00:00Z".to_owned(),
                languages: vec!["rust".to_owned()],
                health_score: 66,
                health_delta: None,
            },
        );
        let registry = HubRegistry {
            schema_version: "0.1.0b".to_owned(),
            projects,
        };
        let env = AutoRootEnv {
            home_dir: Some(fake_home.clone()),
            temp_dir: Some(std::env::temp_dir()),
            config_prefixes: vec![fake_config],
            system_prefixes: vec![tmp.path().join("sys")],
            hub_root: fake_hub.clone(),
        };

        assert_eq!(
            classify_auto_root_with_env(&fake_home, &registry, &env),
            AutoRootDecision::Skip("user_home_directory")
        );
        assert_eq!(
            classify_auto_root_with_env(&opencode_dir, &registry, &env),
            AutoRootDecision::Skip("app_config_dir")
        );
        assert_eq!(
            classify_auto_root_with_env(&fake_hub, &registry, &env),
            AutoRootDecision::Skip("hub_dir")
        );
        assert_eq!(
            classify_auto_root_with_env(&target_dir, &registry, &env),
            AutoRootDecision::Skip("ignored_build_dir")
        );
        assert_eq!(
            classify_auto_root_with_env(&electron_dir, &registry, &env),
            AutoRootDecision::Skip("app_install_dir")
        );
        assert_eq!(
            classify_auto_root_with_env(&plain_ver_dir, &registry, &env),
            AutoRootDecision::Skip("app_version_dir")
        );
        assert_eq!(
            classify_auto_root_with_env(&tmp.path().join("sys").join("bin"), &registry, &env),
            AutoRootDecision::Skip("system_dir")
        );
        let canon_repo = canonical_clean(&repo_root);
        let canon_git_repo = canonical_clean(&git_repo);
        assert_eq!(
            classify_auto_root_with_env(&crates_dir, &registry, &env),
            AutoRootDecision::Allow(canon_repo.clone())
        );
        assert_eq!(
            classify_auto_root_with_env(&git_sub, &registry, &env),
            AutoRootDecision::Allow(canon_git_repo)
        );
        assert_eq!(
            classify_auto_root_with_env(&repo_root, &registry, &env),
            AutoRootDecision::Allow(canon_repo)
        );
    }

    #[test]
    fn auto_root_guard_allows_temp_workspace_under_aliased_temp_and_config_parent() {
        use std::collections::BTreeMap;
        use std::fs;

        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_home = tmp.path().join("runneradmin_long");
        let fake_appdata = fake_home.join("AppData");
        let fake_local = fake_appdata.join("Local");
        let fake_temp = fake_local.join("Temp");
        let fake_repo = fake_temp.join("ephemeral_repo");
        let fake_nested_cfg = fake_home.join(".config").join("opencode");
        let fake_hub = fake_temp.join("hub");
        for d in [&fake_repo, &fake_nested_cfg, &fake_hub] {
            fs::create_dir_all(d).expect("mkdir");
        }

        // On Windows, resolve the 8.3 short alias when NTFS 8.3 generation is enabled
        // (mirrors GitHub Actions `C:\Users\RUNNER~1\AppData\Local\Temp`).
        let aliased_temp = {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                // Pass via env var + `raw_arg` so Rust does not CRT-escape quotes for `cmd.exe`.
                std::process::Command::new("cmd")
                    .env("UNDOCY_TEST_TEMP", &fake_temp)
                    .raw_arg("/d /c for %I in (\"%UNDOCY_TEST_TEMP%\") do @echo %~sI")
                    .output()
                    .ok()
                    .and_then(|out| {
                        if out.status.success() {
                            let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                            (!s.is_empty()).then(|| PathBuf::from(s))
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| fake_temp.clone())
            }
            #[cfg(unix)]
            {
                let link = tmp.path().join("temp_link");
                std::os::unix::fs::symlink(&fake_temp, &link).expect("symlink temp");
                link
            }
        };

        let registry = HubRegistry {
            schema_version: "0.1.0b".to_owned(),
            projects: BTreeMap::new(),
        };
        let env = AutoRootEnv {
            home_dir: Some(fake_home.clone()),
            temp_dir: Some(aliased_temp),
            config_prefixes: vec![fake_appdata, fake_local, fake_home.join(".config")],
            system_prefixes: vec![tmp.path().join("sys")],
            hub_root: fake_hub,
        };

        let canon_repo = canonical_clean(&fake_repo);
        assert_eq!(
            classify_auto_root_with_env(&canon_repo, &registry, &env),
            AutoRootDecision::Allow(canon_repo)
        );
        // Nested `.config` remains strictly blocked even when `AppData/Local/Temp` is exempted.
        assert_eq!(
            classify_auto_root_with_env(&fake_nested_cfg, &registry, &env),
            AutoRootDecision::Skip("app_config_dir")
        );
        // Real `target/` inside an ephemeral temp workspace remains blocked.
        let fake_target = fake_repo.join("target");
        fs::create_dir_all(&fake_target).expect("mkdir target");
        assert_eq!(
            classify_auto_root_with_env(&fake_target, &registry, &env),
            AutoRootDecision::Skip("ignored_build_dir")
        );
    }
}
