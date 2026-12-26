//! Safe, confirmation-gated local Git mutation helpers for Undocy Studio (Phase 5).
//!
//! Security & safety invariants:
//! - Every mutating command (`init`, `commit`, `switch_branch`) enforces `confirm == true`.
//! - Strictly **forbids** destructive verbs (`push --force`, `clean -fd`, `reset --hard`, `rebase`,
//!   `checkout -f`). Never touches remotes or network.
//! - Validates every ref via [`validate_git_ref`] and every path via [`validate_repo_rel_path`],
//!   always terminating options with `--` before user-supplied pathspecs.
//! - Scans the staged diff for secrets before committing and blocks unless `allow_secrets == true`.
//! - Never modifies any file outside `repo_dir` and never uses shell string evaluation.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::diff_engine::read_working_diff;
use crate::git_exec::run_git_bounded;
use crate::{StudioError, validate_git_ref, validate_repo_rel_path};

const MUTATE_TIMEOUT_MS: u64 = 15_000;
const MUTATE_MAX_BYTES: usize = 64 * 1024;
const MAX_COMMIT_MSG_BYTES: usize = 4 * 1024;
const MAX_STAGE_PATHS: usize = 512;

/// Outcome returned by [`init_git_repo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitInitResult {
    /// Initial branch configured on the new repository.
    pub branch: String,
    /// Normalized forward-slash path of the initialized repository.
    pub repo_dir: String,
    /// Concise status summary from `git init`.
    pub message: String,
}

/// Outcome returned by [`create_commit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitResult {
    /// True when a new commit was physically created.
    pub committed: bool,
    /// True when the commit was paused because staged diff matched secret rules.
    pub blocked_by_secrets: bool,
    /// Number of potential secret hits detected in the staged diff.
    pub secret_hits: usize,
    /// Full commit hash when `committed == true`.
    pub sha: Option<String>,
    /// Short 7-char commit hash when `committed == true`.
    pub short_sha: Option<String>,
    /// Current branch name at commit time (if attached).
    pub branch: Option<String>,
    /// Human-readable status summary.
    pub message: String,
}

/// Outcome returned by [`create_branch`] or [`switch_branch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchActionResult {
    /// Branch name created or switched to.
    pub branch: String,
    /// True when HEAD now points at `branch`.
    pub checked_out: bool,
    /// Concise status summary.
    pub message: String,
}

fn ensure_repo_dir(repo_dir: &Path) -> Result<(), StudioError> {
    if !repo_dir.is_dir() {
        return Err(StudioError::NotGitRepo(
            repo_dir.to_string_lossy().replace('\\', "/"),
        ));
    }
    Ok(())
}

fn ensure_has_git(repo_dir: &Path) -> Result<(), StudioError> {
    ensure_repo_dir(repo_dir)?;
    let dot_git = repo_dir.join(".git");
    if !dot_git.exists() {
        return Err(StudioError::NotGitRepo(
            repo_dir.to_string_lossy().replace('\\', "/"),
        ));
    }
    Ok(())
}

fn has_head_commit(repo_dir: &Path) -> bool {
    run_git_bounded(
        repo_dir,
        &["rev-parse", "--verify", "HEAD"],
        MUTATE_TIMEOUT_MS,
        1024,
    )
    .is_ok_and(|o| o.status_code == 0 && !o.stdout.trim().is_empty())
}

fn current_branch_opt(repo_dir: &Path) -> Option<String> {
    let out = run_git_bounded(
        repo_dir,
        &["symbolic-ref", "--short", "HEAD"],
        MUTATE_TIMEOUT_MS,
        1024,
    )
    .ok()?;
    if out.status_code == 0 {
        let name = out.stdout.trim();
        if !name.is_empty() {
            return Some(name.to_owned());
        }
    }
    None
}

/// Initialize a new local Git repository in `repo_dir` (`git init -b <default_branch>`).
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `confirm` is `false`, `.git` already exists,
/// or `default_branch` fails [`validate_git_ref`].
pub fn init_git_repo(
    repo_dir: &Path,
    default_branch: Option<&str>,
    confirm: bool,
) -> Result<GitInitResult, StudioError> {
    if !confirm {
        return Err(StudioError::InvalidInput(
            "creating a Git repository requires confirmation (confirm: true)".to_owned(),
        ));
    }
    ensure_repo_dir(repo_dir)?;
    if repo_dir.join(".git").exists() {
        return Err(StudioError::InvalidInput(
            "directory is already a Git repository".to_owned(),
        ));
    }
    let branch = match default_branch.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => validate_git_ref(raw)?,
        None => "main".to_owned(),
    };

    let init_out = run_git_bounded(
        repo_dir,
        &["init", "-b", &branch],
        MUTATE_TIMEOUT_MS,
        MUTATE_MAX_BYTES,
    )?;

    let message = if init_out.status_code == 0 {
        init_out.stdout.trim().to_owned()
    } else {
        // Fallback for older Git builds that do not support `-b` on `git init`.
        let legacy = run_git_bounded(repo_dir, &["init"], MUTATE_TIMEOUT_MS, MUTATE_MAX_BYTES)?;
        if legacy.status_code != 0 {
            return Err(StudioError::CommandFailed {
                cmd: "git init".to_owned(),
                detail: legacy.stderr.trim().to_owned(),
            });
        }
        let head_ref = format!("refs/heads/{branch}");
        let sym = run_git_bounded(
            repo_dir,
            &["symbolic-ref", "HEAD", &head_ref],
            MUTATE_TIMEOUT_MS,
            MUTATE_MAX_BYTES,
        )?;
        if sym.status_code != 0 {
            return Err(StudioError::CommandFailed {
                cmd: "git symbolic-ref HEAD".to_owned(),
                detail: sym.stderr.trim().to_owned(),
            });
        }
        legacy.stdout.trim().to_owned()
    };

    Ok(GitInitResult {
        branch,
        repo_dir: repo_dir.to_string_lossy().replace('\\', "/"),
        message: if message.is_empty() {
            "Initialized empty Git repository".to_owned()
        } else {
            message
        },
    })
}

/// Stage specific repo-relative paths (or all changes when `stage_all == true`).
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] for unsafe paths, empty selection, or non-git dirs.
pub fn stage_paths(
    repo_dir: &Path,
    paths: &[String],
    stage_all: bool,
) -> Result<usize, StudioError> {
    ensure_has_git(repo_dir)?;
    if stage_all {
        let out = run_git_bounded(
            repo_dir,
            &["add", "-A"],
            MUTATE_TIMEOUT_MS,
            MUTATE_MAX_BYTES,
        )?;
        if out.status_code != 0 {
            return Err(StudioError::CommandFailed {
                cmd: "git add -A".to_owned(),
                detail: out.stderr.trim().to_owned(),
            });
        }
        return Ok(paths.len());
    }
    if paths.is_empty() || paths.len() > MAX_STAGE_PATHS {
        return Err(StudioError::InvalidInput(format!(
            "provide 1..={MAX_STAGE_PATHS} paths to stage"
        )));
    }
    let mut validated: Vec<String> = Vec::with_capacity(paths.len());
    for raw in paths {
        validated.push(validate_repo_rel_path(raw)?);
    }
    let mut args: Vec<&str> = Vec::with_capacity(validated.len() + 2);
    args.push("add");
    args.push("--");
    for p in &validated {
        args.push(p.as_str());
    }
    let out = run_git_bounded(repo_dir, &args, MUTATE_TIMEOUT_MS, MUTATE_MAX_BYTES)?;
    if out.status_code != 0 {
        return Err(StudioError::CommandFailed {
            cmd: "git add".to_owned(),
            detail: out.stderr.trim().to_owned(),
        });
    }
    Ok(validated.len())
}

/// Unstage specific repo-relative paths (or all staged changes when `unstage_all == true`).
/// Safely handles unborn repositories with zero commits yet.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] for unsafe paths or empty selection.
pub fn unstage_paths(
    repo_dir: &Path,
    paths: &[String],
    unstage_all: bool,
) -> Result<usize, StudioError> {
    ensure_has_git(repo_dir)?;
    let has_head = has_head_commit(repo_dir);

    if unstage_all {
        // `-f` is required on unborn repos when a file is `AM` (staged content differs
        // from both working tree and missing HEAD); `--cached` preserves working-tree edits.
        let args: &[&str] = if has_head {
            &["reset", "-q", "HEAD", "--"]
        } else {
            &[
                "rm",
                "--cached",
                "-f",
                "-r",
                "-q",
                "--ignore-unmatch",
                "--",
                ".",
            ]
        };
        let out = run_git_bounded(repo_dir, args, MUTATE_TIMEOUT_MS, MUTATE_MAX_BYTES)?;
        if out.status_code != 0 {
            return Err(StudioError::CommandFailed {
                cmd: "git unstage all".to_owned(),
                detail: out.stderr.trim().to_owned(),
            });
        }
        return Ok(paths.len());
    }

    if paths.is_empty() || paths.len() > MAX_STAGE_PATHS {
        return Err(StudioError::InvalidInput(format!(
            "provide 1..={MAX_STAGE_PATHS} paths to unstage"
        )));
    }
    let mut validated: Vec<String> = Vec::with_capacity(paths.len());
    for raw in paths {
        validated.push(validate_repo_rel_path(raw)?);
    }

    let mut args: Vec<&str> = Vec::with_capacity(validated.len() + 7);
    if has_head {
        args.extend_from_slice(&["reset", "-q", "HEAD", "--"]);
    } else {
        args.extend_from_slice(&["rm", "--cached", "-f", "-q", "--ignore-unmatch", "--"]);
    }
    for p in &validated {
        args.push(p.as_str());
    }
    let out = run_git_bounded(repo_dir, &args, MUTATE_TIMEOUT_MS, MUTATE_MAX_BYTES)?;
    if out.status_code != 0 {
        return Err(StudioError::CommandFailed {
            cmd: "git unstage".to_owned(),
            detail: out.stderr.trim().to_owned(),
        });
    }
    Ok(validated.len())
}

/// Create a local Git commit from currently staged changes after scanning for secret hits.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `confirm` is `false`, message is empty/invalid,
/// or no staged changes exist; returns [`StudioError::CommandFailed`] if `git commit` fails.
pub fn create_commit(
    repo_dir: &Path,
    message: &str,
    confirm: bool,
    allow_secrets: bool,
) -> Result<CommitResult, StudioError> {
    if !confirm {
        return Err(StudioError::InvalidInput(
            "creating a commit requires confirmation (confirm: true)".to_owned(),
        ));
    }
    ensure_has_git(repo_dir)?;
    let clean_msg = message.trim();
    if clean_msg.is_empty() || clean_msg.len() > MAX_COMMIT_MSG_BYTES || clean_msg.contains('\0') {
        return Err(StudioError::InvalidInput(
            "commit message must be 1..=4096 bytes without NUL characters".to_owned(),
        ));
    }

    let staged = read_working_diff(repo_dir, true, None)?;
    if staged.files.is_empty() {
        return Err(StudioError::InvalidInput(
            "no staged changes to commit — stage at least one file first".to_owned(),
        ));
    }
    if staged.secret_hits > 0 && !allow_secrets {
        return Ok(CommitResult {
            committed: false,
            blocked_by_secrets: true,
            secret_hits: staged.secret_hits,
            sha: None,
            short_sha: None,
            branch: current_branch_opt(repo_dir),
            message: format!(
                "Commit paused: {} potential secret hit(s) detected in staged diff. Remove secrets or explicitly confirm override.",
                staged.secret_hits
            ),
        });
    }

    let out = run_git_bounded(
        repo_dir,
        &["commit", "-m", clean_msg],
        MUTATE_TIMEOUT_MS,
        MUTATE_MAX_BYTES,
    )?;
    if out.status_code != 0 {
        let detail = if out.stderr.trim().is_empty() {
            out.stdout.trim().to_owned()
        } else {
            out.stderr.trim().to_owned()
        };
        return Err(StudioError::CommandFailed {
            cmd: "git commit".to_owned(),
            detail,
        });
    }

    let sha = run_git_bounded(repo_dir, &["rev-parse", "HEAD"], MUTATE_TIMEOUT_MS, 1024)
        .ok()
        .filter(|o| o.status_code == 0)
        .map(|o| o.stdout.trim().to_owned())
        .filter(|s| !s.is_empty());
    let short_sha = sha
        .as_deref()
        .map(|s| s.chars().take(7).collect::<String>());
    let branch = current_branch_opt(repo_dir);

    Ok(CommitResult {
        committed: true,
        blocked_by_secrets: false,
        secret_hits: staged.secret_hits,
        sha,
        short_sha: short_sha.clone(),
        branch,
        message: format!(
            "Created commit {}",
            short_sha.as_deref().unwrap_or("(HEAD)")
        ),
    })
}

/// Create a new local branch (optionally checking it out immediately).
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] on invalid branch ref or non-git directory.
pub fn create_branch(
    repo_dir: &Path,
    name: &str,
    checkout: bool,
) -> Result<BranchActionResult, StudioError> {
    ensure_has_git(repo_dir)?;
    let clean = validate_git_ref(name)?;
    let has_head = has_head_commit(repo_dir);

    if checkout {
        let args: &[&str] = if has_head {
            &["checkout", "-b", &clean]
        } else {
            &["checkout", "--orphan", &clean]
        };
        let out = run_git_bounded(repo_dir, args, MUTATE_TIMEOUT_MS, MUTATE_MAX_BYTES)?;
        if out.status_code != 0 {
            return Err(StudioError::CommandFailed {
                cmd: "git checkout -b".to_owned(),
                detail: out.stderr.trim().to_owned(),
            });
        }
        return Ok(BranchActionResult {
            branch: clean.clone(),
            checked_out: true,
            message: format!("Created and switched to branch '{clean}'"),
        });
    }

    if !has_head {
        return Err(StudioError::InvalidInput(
            "cannot create a detached branch before the first commit (enable checkout instead)"
                .to_owned(),
        ));
    }
    let out = run_git_bounded(
        repo_dir,
        &["branch", "--", &clean],
        MUTATE_TIMEOUT_MS,
        MUTATE_MAX_BYTES,
    )?;
    if out.status_code != 0 {
        return Err(StudioError::CommandFailed {
            cmd: "git branch".to_owned(),
            detail: out.stderr.trim().to_owned(),
        });
    }
    Ok(BranchActionResult {
        branch: clean.clone(),
        checked_out: false,
        message: format!("Created branch '{clean}'"),
    })
}

/// Switch HEAD safely to an existing local branch (never forces or discards changes).
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `confirm` is `false` or branch ref is invalid.
pub fn switch_branch(
    repo_dir: &Path,
    name: &str,
    confirm: bool,
) -> Result<BranchActionResult, StudioError> {
    if !confirm {
        return Err(StudioError::InvalidInput(
            "switching branch requires confirmation (confirm: true)".to_owned(),
        ));
    }
    ensure_has_git(repo_dir)?;
    let clean = validate_git_ref(name)?;
    // Verify the target exists strictly as a local branch ref; never fall back to
    // `git checkout -- <name>`, which parses `<name>` as a pathspec and can clobber dirty files.
    let ref_name = format!("refs/heads/{clean}");
    let ref_check = run_git_bounded(
        repo_dir,
        &["show-ref", "--verify", "--quiet", &ref_name],
        MUTATE_TIMEOUT_MS,
        1024,
    )?;
    if ref_check.status_code != 0 {
        return Err(StudioError::CommandFailed {
            cmd: "git switch".to_owned(),
            detail: format!("local branch '{clean}' does not exist"),
        });
    }
    let out = run_git_bounded(
        repo_dir,
        &["switch", "--", &clean],
        MUTATE_TIMEOUT_MS,
        MUTATE_MAX_BYTES,
    )?;
    if out.status_code != 0 {
        let detail = if out.stderr.trim().is_empty() {
            out.stdout.trim().to_owned()
        } else {
            out.stderr.trim().to_owned()
        };
        return Err(StudioError::CommandFailed {
            cmd: "git switch".to_owned(),
            detail,
        });
    }
    let head_after = current_branch_opt(repo_dir);
    if head_after.as_deref() != Some(clean.as_str()) {
        return Err(StudioError::CommandFailed {
            cmd: "git switch".to_owned(),
            detail: format!(
                "HEAD did not move to branch '{clean}' (current: {})",
                head_after.as_deref().unwrap_or("detached")
            ),
        });
    }
    Ok(BranchActionResult {
        branch: clean.clone(),
        checked_out: true,
        message: format!("Switched to branch '{clean}'"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn configure_test_identity(repo: &Path) {
        let _ = run_git_bounded(repo, &["config", "user.name", "Studio Test"], 5_000, 4096);
        let _ = run_git_bounded(
            repo,
            &["config", "user.email", "studio-test@example.invalid"],
            5_000,
            4096,
        );
    }

    #[test]
    fn init_stage_unstage_commit_and_branch_flow_inside_tempfile() {
        let dir = tempfile::tempdir().unwrap();

        // Confirm gate enforced on init.
        assert!(matches!(
            init_git_repo(dir.path(), Some("main"), false),
            Err(StudioError::InvalidInput(_))
        ));

        let init = init_git_repo(dir.path(), Some("main"), true).unwrap();
        assert_eq!(init.branch, "main");
        assert!(dir.path().join(".git").exists());
        // Calling init again must refuse cleanly.
        assert!(init_git_repo(dir.path(), Some("main"), true).is_err());

        configure_test_identity(dir.path());
        fs::write(dir.path().join("hello.txt"), "hello world\n").unwrap();

        // Stage & unstage on unborn HEAD (zero commits yet) must work safely.
        assert_eq!(
            stage_paths(dir.path(), &["hello.txt".to_owned()], false).unwrap(),
            1
        );
        assert_eq!(
            unstage_paths(dir.path(), &["hello.txt".to_owned()], false).unwrap(),
            1
        );

        // Stage again and commit with confirm gate.
        let _ = stage_paths(dir.path(), &["hello.txt".to_owned()], false).unwrap();
        assert!(create_commit(dir.path(), "feat: init", false, false).is_err());

        let c = create_commit(dir.path(), "feat: initial hello", true, false).unwrap();
        assert!(c.committed);
        assert!(!c.blocked_by_secrets);
        assert!(c.sha.as_ref().is_some_and(|s| s.len() >= 7));
        assert_eq!(c.branch.as_deref(), Some("main"));

        // Create and switch branches.
        let b = create_branch(dir.path(), "feat/next", true).unwrap();
        assert!(b.checked_out);
        assert_eq!(b.branch, "feat/next");

        assert!(switch_branch(dir.path(), "main", false).is_err());
        let sw = switch_branch(dir.path(), "main", true).unwrap();
        assert_eq!(sw.branch, "main");
    }

    #[test]
    fn commit_pauses_when_staged_diff_contains_secret_and_rejects_injections() {
        let dir = tempfile::tempdir().unwrap();
        let _ = init_git_repo(dir.path(), Some("main"), true).unwrap();
        configure_test_identity(dir.path());

        // Construct synthetic token at runtime without embedding a real credential literal.
        let fake_token = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        fs::write(
            dir.path().join("cfg.py"),
            format!("token = \"{fake_token}\"\n"),
        )
        .unwrap();
        let _ = stage_paths(dir.path(), &["cfg.py".to_owned()], false).unwrap();

        let paused = create_commit(dir.path(), "add cfg", true, false).unwrap();
        assert!(!paused.committed);
        assert!(paused.blocked_by_secrets);
        assert!(paused.secret_hits > 0);

        // Explicit override allows commit after warning acknowledgement.
        let forced = create_commit(dir.path(), "add cfg test fixture", true, true).unwrap();
        assert!(forced.committed);

        // Option / traversal injection guards.
        assert!(stage_paths(dir.path(), &["--all".to_owned()], false).is_err());
        assert!(stage_paths(dir.path(), &["../outside.txt".to_owned()], false).is_err());
        assert!(create_branch(dir.path(), "--exec=evil", true).is_err());
    }

    #[test]
    fn unstage_am_file_on_unborn_repo_preserves_working_tree() {
        let dir = tempfile::tempdir().unwrap();
        let _ = init_git_repo(dir.path(), Some("main"), true).unwrap();
        configure_test_identity(dir.path());

        let file = dir.path().join("x.py");
        fs::write(&file, "v1 = 1\n").unwrap();
        let _ = stage_paths(dir.path(), &["x.py".to_owned()], false).unwrap();
        // Modify after staging so git status reports `AM x.py` on unborn HEAD.
        fs::write(&file, "v2 = 2  # unsaved edit\n").unwrap();

        assert_eq!(
            unstage_paths(dir.path(), &["x.py".to_owned()], false).unwrap(),
            1
        );
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "v2 = 2  # unsaved edit\n"
        );
        let st_single =
            run_git_bounded(dir.path(), &["status", "--porcelain"], 5_000, 4096).unwrap();
        assert!(
            st_single.stdout.contains("?? x.py"),
            "expected untracked working file after single unstage, got {:?}",
            st_single.stdout
        );

        // Repeat with `unstage_all: true`.
        let _ = stage_paths(dir.path(), &["x.py".to_owned()], false).unwrap();
        fs::write(&file, "v3 = 3  # keep me\n").unwrap();
        let _ = unstage_paths(dir.path(), &[], true).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "v3 = 3  # keep me\n");
        let st_all = run_git_bounded(dir.path(), &["status", "--porcelain"], 5_000, 4096).unwrap();
        assert!(
            st_all.stdout.contains("?? x.py"),
            "expected untracked working file after unstage_all, got {:?}",
            st_all.stdout
        );
    }

    #[test]
    fn switch_branch_never_overwrites_same_named_dirty_file_or_masks_errors() {
        let dir = tempfile::tempdir().unwrap();
        let _ = init_git_repo(dir.path(), Some("main"), true).unwrap();
        configure_test_identity(dir.path());

        let notes = dir.path().join("notes");
        fs::write(&notes, "committed-v1\n").unwrap();
        let _ = stage_paths(dir.path(), &["notes".to_owned()], false).unwrap();
        let _ = create_commit(dir.path(), "init notes", true, false).unwrap();

        // Create branch sharing the exact filename `notes` with divergent content.
        let _ = create_branch(dir.path(), "notes", true).unwrap();
        fs::write(&notes, "branch-v2\n").unwrap();
        let _ = stage_paths(dir.path(), &["notes".to_owned()], false).unwrap();
        let _ = create_commit(dir.path(), "branch notes", true, false).unwrap();

        // Return to `main` and dirty the `notes` file.
        let _ = switch_branch(dir.path(), "main", true).unwrap();
        fs::write(&notes, "UNSAVED_USER_WORK\n").unwrap();

        // Must refuse cleanly without overwriting `notes` or reporting `checked_out: true`.
        let err = switch_branch(dir.path(), "notes", true)
            .expect_err("switching onto conflicting branch must fail");
        let msg = err.to_string();
        assert!(
            !msg.contains("pathspec"),
            "error must come from git switch, not checkout pathspec fallback: {msg}"
        );
        assert_eq!(fs::read_to_string(&notes).unwrap(), "UNSAVED_USER_WORK\n");
        assert_eq!(current_branch_opt(dir.path()).as_deref(), Some("main"));

        // Nonexistent local branch must fail cleanly with explicit error.
        let missing = switch_branch(dir.path(), "does-not-exist", true)
            .expect_err("missing branch must fail");
        assert!(missing.to_string().contains("does not exist"));
    }
}
