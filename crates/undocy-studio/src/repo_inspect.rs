//! Read-only Git repository inspection (branches, HEAD, detached state, worktree detection,
//! credential-redacted remotes, and NUL-delimited porcelain v2 status parsing).

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::git_exec::{is_git_available, run_git_bounded};

const STATUS_MAX_BYTES: usize = 512 * 1024;
const INSPECT_TIMEOUT_MS: u64 = 6_000;

/// Local branch metadata surfaced in Studio's left rail and branch switcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchInfo {
    /// Short branch name (`main`, `feat/foo`).
    pub name: String,
    /// True when this branch is currently checked out.
    pub is_current: bool,
    /// Full tip commit SHA-1/SHA-256 hex digest.
    pub sha: String,
    /// Optional upstream tracking ref (`origin/main`).
    pub upstream: Option<String>,
    /// ISO-8601 committer timestamp of the branch tip.
    pub last_commit_at: String,
}

/// Single changed working-tree entry parsed from `git status --porcelain=v2 -z`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFile {
    /// Repository-relative POSIX file path.
    pub path: String,
    /// Index status character (`.` when unchanged, `M`/`A`/`D`/`R`/`?`/etc.).
    pub index_status: String,
    /// Worktree status character (`.` when unchanged).
    pub worktree_status: String,
    /// True when staged in the index.
    pub staged: bool,
    /// True when modified/deleted in the working tree.
    pub unstaged: bool,
    /// True when untracked (`?`).
    pub untracked: bool,
    /// True when unmerged/conflicted (`u`).
    pub conflicted: bool,
}

/// Aggregated working-tree status counts plus structured file list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkingTreeSummary {
    /// Count of files with staged changes.
    pub staged: usize,
    /// Count of files with unstaged working-tree changes.
    pub unstaged: usize,
    /// Count of untracked files.
    pub untracked: usize,
    /// Count of unmerged/conflicted files.
    pub conflicted: usize,
    /// Total distinct changed entries in `files`.
    pub total: usize,
    /// Individual changed entries in deterministic order.
    pub files: Vec<ChangedFile>,
}

/// Complete read-only overview of a target directory for Undocy Studio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoOverview {
    /// True when `repo_dir` resides inside a valid Git working tree.
    pub is_git_repo: bool,
    /// True for linked worktrees or submodules (where `.git` is a file or git-dir != common-dir).
    pub is_worktree: bool,
    /// True when the local `git` executable is usable.
    pub git_available: bool,
    /// Active branch name, `HEAD@<short>`, or empty string when not a repo.
    pub branch: String,
    /// True when HEAD is detached.
    pub detached: bool,
    /// Full tip commit SHA, or empty string for an unborn 0-commit repo.
    pub head_sha: String,
    /// Number of configured Git remotes.
    pub remotes_count: usize,
    /// Unique fetch remote URLs with embedded credentials strictly redacted.
    pub remote_urls_redacted: Vec<String>,
    /// Working-tree summary and changed file entries.
    pub status: WorkingTreeSummary,
    /// Local branches (current branch first, then lexicographical).
    pub branches: Vec<BranchInfo>,
    /// Non-fatal diagnostic explanation when `is_git_repo` or `git_available` is false.
    pub error: Option<String>,
}

impl RepoOverview {
    fn unavailable(git_available: bool, msg: impl Into<String>) -> Self {
        Self {
            is_git_repo: false,
            is_worktree: false,
            git_available,
            branch: String::new(),
            detached: false,
            head_sha: String::new(),
            remotes_count: 0,
            remote_urls_redacted: Vec::new(),
            status: WorkingTreeSummary::default(),
            branches: Vec::new(),
            error: Some(msg.into()),
        }
    }
}

/// Strip embedded `user:pass@` or `token@` credentials and sensitive query params from Git URLs.
#[must_use]
pub fn redact_url_credentials(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let redacted_auth = if let Some(scheme_pos) = trimmed.find("://") {
        let prefix = &trimmed[..scheme_pos + 3];
        let after_scheme = &trimmed[scheme_pos + 3..];
        let auth_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        let suffix = &after_scheme[auth_end..];
        if let Some(at_pos) = authority.rfind('@') {
            format!("{prefix}[REDACTED]@{}{suffix}", &authority[at_pos + 1..])
        } else {
            trimmed.to_owned()
        }
    } else if let Some(at_pos) = trimmed.find('@') {
        let slash_before = trimmed[..at_pos].contains('/');
        let colon_before = trimmed[..at_pos].contains(':');
        if !slash_before && colon_before {
            format!("[REDACTED]@{}", &trimmed[at_pos + 1..])
        } else {
            trimmed.to_owned()
        }
    } else {
        trimmed.to_owned()
    };

    redact_sensitive_query(&redacted_auth)
}

fn redact_sensitive_query(url: &str) -> String {
    let Some(q_pos) = url.find('?') else {
        return url.to_owned();
    };
    let (base, rest) = url.split_at(q_pos + 1);
    let (query, frag) = match rest.find('#') {
        Some(f_pos) => (&rest[..f_pos], &rest[f_pos..]),
        None => (rest, ""),
    };
    let sensitive = [
        "token",
        "access_token",
        "auth_token",
        "password",
        "passwd",
        "secret",
        "api_key",
        "private_token",
    ];
    let parts: Vec<String> = query
        .split('&')
        .map(|pair| {
            let Some((k, _v)) = pair.split_once('=') else {
                return pair.to_owned();
            };
            let k_lower = k.to_ascii_lowercase();
            if sensitive.iter().any(|s| k_lower == *s) {
                format!("{k}=[REDACTED]")
            } else {
                pair.to_owned()
            }
        })
        .collect();
    format!("{base}{}{frag}", parts.join("&"))
}

/// Inspect `repo_dir` without mutating any repository file or index lock.
///
/// Gracefully handles missing directories, missing `git`, non-Git folders, 0-commit repos,
/// detached HEAD, and `.git`-file linked worktrees / submodules.
#[must_use]
pub fn inspect_repo(repo_dir: &Path) -> RepoOverview {
    if !is_git_available() {
        return RepoOverview::unavailable(false, "git executable is unavailable on PATH");
    }
    if !repo_dir.is_dir() {
        return RepoOverview::unavailable(true, "target directory does not exist");
    }

    let check = match run_git_bounded(
        repo_dir,
        &[
            "rev-parse",
            "--is-inside-work-tree",
            "--show-toplevel",
            "--git-dir",
            "--git-common-dir",
        ],
        INSPECT_TIMEOUT_MS,
        16 * 1024,
    ) {
        Ok(out) => out,
        Err(err) => return RepoOverview::unavailable(true, err.to_string()),
    };

    if check.status_code != 0 {
        let detail = check.stderr.trim();
        let msg = if detail.is_empty() {
            "not a git repository".to_owned()
        } else {
            detail.to_owned()
        };
        return RepoOverview::unavailable(true, msg);
    }

    let mut lines = check.stdout.lines();
    let inside = lines.next().unwrap_or("").trim();
    if inside != "true" {
        return RepoOverview::unavailable(true, "directory is not inside a git worktree");
    }
    let toplevel = lines.next().unwrap_or("").trim();
    let git_dir = lines.next().unwrap_or("").trim();
    let common_dir = lines.next().unwrap_or("").trim();

    let git_marker_is_file = !toplevel.is_empty() && Path::new(toplevel).join(".git").is_file();
    let is_worktree = git_marker_is_file || is_distinct_git_dir(repo_dir, git_dir, common_dir);

    let head_sha = run_git_bounded(
        repo_dir,
        &["rev-parse", "--verify", "HEAD"],
        INSPECT_TIMEOUT_MS,
        4096,
    )
    .ok()
    .filter(|o| o.status_code == 0)
    .map(|o| o.stdout.trim().to_owned())
    .unwrap_or_default();

    let sym_branch = run_git_bounded(
        repo_dir,
        &["symbolic-ref", "--quiet", "--short", "HEAD"],
        INSPECT_TIMEOUT_MS,
        4096,
    )
    .ok()
    .filter(|o| o.status_code == 0)
    .map(|o| o.stdout.trim().to_owned())
    .filter(|s| !s.is_empty());

    let (branch, detached) = match sym_branch {
        Some(name) => (name, false),
        None if !head_sha.is_empty() => {
            let short = &head_sha[..head_sha.len().min(7)];
            (format!("HEAD@{short}"), true)
        }
        None => ("HEAD".to_owned(), false),
    };

    let status = read_status_summary(repo_dir);
    let branches = read_branches(repo_dir);
    let (remotes_count, remote_urls_redacted) = read_remotes(repo_dir);

    RepoOverview {
        is_git_repo: true,
        is_worktree,
        git_available: true,
        branch,
        detached,
        head_sha,
        remotes_count,
        remote_urls_redacted,
        status,
        branches,
        error: None,
    }
}

fn is_distinct_git_dir(repo_dir: &Path, git_dir: &str, common_dir: &str) -> bool {
    if git_dir.is_empty() || common_dir.is_empty() {
        return false;
    }
    let resolve = |raw: &str| -> String {
        let p = Path::new(raw);
        let joined = if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_dir.join(p)
        };
        joined
            .canonicalize()
            .unwrap_or(joined)
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase()
    };
    resolve(git_dir) != resolve(common_dir)
}

fn read_status_summary(repo_dir: &Path) -> WorkingTreeSummary {
    let Ok(out) = run_git_bounded(
        repo_dir,
        &["status", "--porcelain=v2", "-z", "-uall"],
        INSPECT_TIMEOUT_MS,
        STATUS_MAX_BYTES,
    ) else {
        return WorkingTreeSummary::default();
    };
    if out.status_code != 0 {
        return WorkingTreeSummary::default();
    }
    parse_porcelain_v2_z(&out.stdout)
}

pub(crate) fn parse_porcelain_v2_z(raw: &str) -> WorkingTreeSummary {
    let mut summary = WorkingTreeSummary::default();
    let mut iter = raw.split('\0');

    while let Some(rec) = iter.next() {
        if rec.is_empty() {
            continue;
        }
        let mut parts = rec.splitn(2, ' ');
        let tag = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        match tag {
            "1" => {
                // Format: <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path>
                let fields: Vec<&str> = rest.splitn(8, ' ').collect();
                if fields.len() == 8 {
                    let xy = fields[0];
                    let (x, y) = split_xy(xy);
                    let path = fields[7].replace('\\', "/");
                    push_entry(&mut summary, path, x, y, false, false);
                }
            }
            "2" => {
                // Format: <XY> <sub> <mH> <mI> <mW> <hH> <hI> <X><score> <path>\0<origPath>\0
                let fields: Vec<&str> = rest.splitn(9, ' ').collect();
                let _orig_path = iter.next();
                if fields.len() == 9 {
                    let (x, y) = split_xy(fields[0]);
                    let path = fields[8].replace('\\', "/");
                    push_entry(&mut summary, path, x, y, false, false);
                }
            }
            "u" => {
                // Format: <XY> <sub> <m1> <m2> <m3> <mW> <h1> <h2> <h3> <path>
                let fields: Vec<&str> = rest.splitn(10, ' ').collect();
                if fields.len() == 10 {
                    let (x, y) = split_xy(fields[0]);
                    let path = fields[9].replace('\\', "/");
                    push_entry(&mut summary, path, x, y, false, true);
                }
            }
            "?" => {
                let path = rest.replace('\\', "/");
                push_entry(&mut summary, path, "?", "?", true, false);
            }
            _ => {}
        }
    }

    summary.files.sort_by(|a, b| a.path.cmp(&b.path));
    summary.total = summary.files.len();
    summary
}

fn split_xy(xy: &str) -> (&str, &str) {
    let mut chars = xy.char_indices();
    let x_end = chars.nth(1).map_or(xy.len(), |(idx, _)| idx);
    let x = &xy[..x_end];
    let y = if x_end < xy.len() { &xy[x_end..] } else { "." };
    (x, y)
}

fn push_entry(
    summary: &mut WorkingTreeSummary,
    path: String,
    index_status: &str,
    worktree_status: &str,
    untracked: bool,
    conflicted: bool,
) {
    let staged = !untracked && !conflicted && index_status != ".";
    let unstaged = !untracked && !conflicted && worktree_status != ".";
    if staged {
        summary.staged += 1;
    }
    if unstaged {
        summary.unstaged += 1;
    }
    if untracked {
        summary.untracked += 1;
    }
    if conflicted {
        summary.conflicted += 1;
    }
    summary.files.push(ChangedFile {
        path,
        index_status: index_status.to_owned(),
        worktree_status: worktree_status.to_owned(),
        staged,
        unstaged,
        untracked,
        conflicted,
    });
}

fn read_branches(repo_dir: &Path) -> Vec<BranchInfo> {
    let Ok(out) = run_git_bounded(
        repo_dir,
        &[
            "for-each-ref",
            "--format=%(HEAD)%1f%(refname:short)%1f%(objectname)%1f%(upstream:short)%1f%(committerdate:iso-strict)",
            "refs/heads",
        ],
        INSPECT_TIMEOUT_MS,
        256 * 1024,
    ) else {
        return Vec::new();
    };
    if out.status_code != 0 {
        return Vec::new();
    }

    let mut branches = Vec::new();
    for line in out.stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\x1f').collect();
        if cols.len() < 5 {
            continue;
        }
        let upstream = cols[3].trim();
        branches.push(BranchInfo {
            is_current: cols[0].trim() == "*",
            name: cols[1].trim().to_owned(),
            sha: cols[2].trim().to_owned(),
            upstream: if upstream.is_empty() {
                None
            } else {
                Some(upstream.to_owned())
            },
            last_commit_at: cols[4].trim().to_owned(),
        });
    }
    branches.sort_by(|a, b| {
        b.is_current
            .cmp(&a.is_current)
            .then_with(|| a.name.cmp(&b.name))
    });
    branches
}

fn read_remotes(repo_dir: &Path) -> (usize, Vec<String>) {
    let Ok(out) = run_git_bounded(repo_dir, &["remote", "-v"], INSPECT_TIMEOUT_MS, 64 * 1024)
    else {
        return (0, Vec::new());
    };
    if out.status_code != 0 {
        return (0, Vec::new());
    }
    let mut names = BTreeSet::new();
    let mut urls = BTreeSet::new();
    for line in out.stdout.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else {
            continue;
        };
        names.insert(name.to_owned());
        let Some(url) = fields.next() else {
            continue;
        };
        let kind = fields.next().unwrap_or("");
        if kind.is_empty() || kind == "(fetch)" {
            urls.insert(redact_url_credentials(url));
        }
    }
    (names.len(), urls.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_exec::init_temp_git_repo;
    use std::fs;

    #[test]
    fn redacts_embedded_url_credentials_and_tokens() {
        assert_eq!(
            redact_url_credentials("https://alice:s3cr3t@github.com/org/repo.git"),
            "https://[REDACTED]@github.com/org/repo.git"
        );
        assert_eq!(
            redact_url_credentials("https://tok_12345@gitlab.local/team/app.git"),
            "https://[REDACTED]@gitlab.local/team/app.git"
        );
        assert_eq!(
            redact_url_credentials("https://example.com/repo.git?token=abc&ref=main"),
            "https://example.com/repo.git?token=[REDACTED]&ref=main"
        );
        assert_eq!(
            redact_url_credentials("git@github.com:org/repo.git"),
            "git@github.com:org/repo.git"
        );
        assert_eq!(
            redact_url_credentials("alice:pass@github.com:org/repo.git"),
            "[REDACTED]@github.com:org/repo.git"
        );
    }

    #[test]
    fn handles_non_git_dir_and_unborn_repo() {
        let plain = tempfile::tempdir().unwrap();
        let info = inspect_repo(plain.path());
        assert!(info.git_available);
        assert!(!info.is_git_repo);
        assert!(info.error.is_some());

        let repo = init_temp_git_repo();
        let unborn = inspect_repo(repo.path());
        assert!(unborn.is_git_repo);
        assert!(unborn.head_sha.is_empty());
        assert!(!unborn.detached);
        assert!(!unborn.branch.is_empty());
    }

    #[test]
    fn inspects_dirty_tree_detached_head_and_redacted_remote() {
        let repo = init_temp_git_repo();
        fs::write(repo.path().join("a.txt"), "one\n").unwrap();
        fs::write(repo.path().join("b.txt"), "two\n").unwrap();
        let _ =
            run_git_bounded(repo.path(), &["add", "--", "a.txt", "b.txt"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(repo.path(), &["commit", "-m", "init"], 5_000, 16_384).unwrap();
        let fake_url = ["https://", "bot:", "P4ssw0rd!", "@example.com/o/r.git"].concat();
        let _ = run_git_bounded(
            repo.path(),
            &["remote", "add", "origin", &fake_url],
            5_000,
            16_384,
        )
        .unwrap();

        fs::write(repo.path().join("a.txt"), "one-staged\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "a.txt"], 5_000, 16_384).unwrap();
        fs::write(repo.path().join("a.txt"), "one-both\n").unwrap();
        fs::write(repo.path().join("new.txt"), "untracked\n").unwrap();

        let overview = inspect_repo(repo.path());
        assert!(overview.is_git_repo);
        assert!(!overview.is_worktree);
        assert_eq!(overview.remotes_count, 1);
        assert_eq!(
            overview.remote_urls_redacted,
            vec!["https://[REDACTED]@example.com/o/r.git"]
        );
        assert_eq!(overview.status.staged, 1);
        assert_eq!(overview.status.unstaged, 1);
        assert_eq!(overview.status.untracked, 1);
        assert_eq!(overview.status.total, 2);
        assert_eq!(overview.branches.len(), 1);
        assert!(overview.branches[0].is_current);

        // Detach HEAD and verify detection.
        let sha = overview.head_sha.clone();
        let _ =
            run_git_bounded(repo.path(), &["checkout", "--detach", &sha], 5_000, 16_384).unwrap();
        let detached = inspect_repo(repo.path());
        assert!(detached.detached);
        assert!(detached.branch.starts_with("HEAD@"));
    }

    #[test]
    fn detects_linked_worktree() {
        let repo = init_temp_git_repo();
        fs::write(repo.path().join("f.txt"), "base\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "f.txt"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(repo.path(), &["commit", "-m", "base"], 5_000, 16_384).unwrap();

        let wt_parent = tempfile::tempdir().unwrap();
        let wt_path = wt_parent.path().join("linked-wt");
        let wt_str = wt_path.to_string_lossy().into_owned();
        let out = run_git_bounded(
            repo.path(),
            &["worktree", "add", "-b", "wt-branch", &wt_str],
            10_000,
            16_384,
        )
        .unwrap();
        assert_eq!(out.status_code, 0, "worktree add failed: {}", out.stderr);

        let overview = inspect_repo(&wt_path);
        assert!(overview.is_git_repo);
        assert!(overview.is_worktree);
        assert_eq!(overview.branch, "wt-branch");
    }
}
