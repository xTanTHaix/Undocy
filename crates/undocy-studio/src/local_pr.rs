//! Offline Local Pull Request state machine, inline review threads, and atomic JSON store.
//!
//! All data persists strictly inside `<hub>/<slug>/studio/prs.json`. Corrupt files are
//! quarantined to `prs.json.corrupt` instead of crashing or silently losing forensic evidence.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::diff_engine::DiffPayload;
use crate::{
    StudioError, now_rfc3339, validate_git_ref, validate_repo_rel_path, write_json_atomic,
};

const PR_STORE_SCHEMA: &str = "0.1.0-studio";
const PR_STORE_FILE: &str = "prs.json";
const PR_STORE_CORRUPT_FILE: &str = "prs.json.corrupt";
const MAX_TITLE_CHARS: usize = 200;
const MAX_DESCRIPTION_BYTES: usize = 16 * 1024;
const MAX_COMMENT_BYTES: usize = 8 * 1024;
const MAX_AUTHOR_CHARS: usize = 100;

/// Lifecycle state of an offline Local Pull Request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrState {
    /// Initial draft state before opening for review.
    Draft,
    /// Open and awaiting review.
    Open,
    /// Active review or automated `undocy-review` gate running.
    Reviewing,
    /// Approved for merge.
    Approved,
    /// Terminal merged state.
    Merged,
    /// Closed without merge (may be reopened to `Draft` or `Open`).
    Closed,
}

impl PrState {
    /// Return `true` if transitioning from `self` to `next` obeys the sealed state machine.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft, Self::Open | Self::Closed)
                | (
                    Self::Open,
                    Self::Reviewing | Self::Approved | Self::Closed | Self::Draft
                )
                | (Self::Reviewing, Self::Approved | Self::Open | Self::Closed)
                | (
                    Self::Approved,
                    Self::Merged | Self::Open | Self::Reviewing | Self::Closed
                )
                | (Self::Closed, Self::Draft | Self::Open)
        )
    }
}

/// Inline or general review comment attached to a [`LocalPr`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrComment {
    /// Stable comment identifier.
    pub id: String,
    /// Optional repo-relative POSIX file path for inline comments.
    pub file: Option<String>,
    /// Optional 1-based line number for inline comments.
    pub line: Option<u32>,
    /// Author display name.
    pub author: String,
    /// Comment markdown body.
    pub body: String,
    /// Live UTC RFC 3339 creation timestamp.
    pub created_at: String,
    /// True once marked resolved.
    pub resolved: bool,
}

/// Offline Local Pull Request record with optional redacted diff snapshot and review gate badge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPr {
    /// Stable PR identifier.
    pub id: String,
    /// Monotonically increasing human-readable PR number.
    pub number: u32,
    /// Concise PR title.
    pub title: String,
    /// Markdown description.
    pub description: String,
    /// Base branch ref.
    pub base_branch: String,
    /// Head branch ref.
    pub head_branch: String,
    /// Current lifecycle state.
    pub state: PrState,
    /// Live UTC RFC 3339 creation timestamp.
    pub created_at: String,
    /// Live UTC RFC 3339 last-updated timestamp.
    pub updated_at: String,
    /// Optional `undocy-review` verdict label (`PASS`, `WARN`, `BLOCK`, etc.).
    pub review_verdict: Option<String>,
    /// Optional numeric review score in `0..=100`.
    pub review_score: Option<u8>,
    /// Optional bounded, secret-redacted diff snapshot captured offline.
    pub diff_snapshot: Option<DiffPayload>,
    /// Ordered review comments and inline threads.
    pub comments: Vec<PrComment>,
}

/// Root document persisted inside `studio_dir/prs.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrStore {
    /// Storage schema version (`"0.1.0-studio"`).
    pub schema_version: String,
    /// Next sequential PR number to assign.
    pub next_number: u32,
    /// All Local PRs belonging to this Hub project.
    pub prs: Vec<LocalPr>,
}

impl Default for PrStore {
    fn default() -> Self {
        Self {
            schema_version: PR_STORE_SCHEMA.to_owned(),
            next_number: 1,
            prs: Vec::new(),
        }
    }
}

/// Load the project's [`PrStore`], quarantining any corrupt `prs.json` to `prs.json.corrupt`.
///
/// # Errors
/// Returns [`StudioError::Io`] on filesystem permission/move errors.
pub fn list_local_prs(studio_dir: &Path) -> Result<PrStore, StudioError> {
    let path = studio_dir.join(PR_STORE_FILE);
    if !path.exists() {
        return Ok(PrStore::default());
    }
    let raw = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
            quarantine_corrupt_store(studio_dir, &path)?;
            return Ok(PrStore::default());
        }
        Err(err) => return Err(StudioError::Io(err)),
    };
    match serde_json::from_str::<PrStore>(&raw) {
        Ok(store) => Ok(store),
        Err(_) => {
            quarantine_corrupt_store(studio_dir, &path)?;
            Ok(PrStore::default())
        }
    }
}

fn quarantine_corrupt_store(studio_dir: &Path, path: &Path) -> Result<(), StudioError> {
    let corrupt_path = studio_dir.join(PR_STORE_CORRUPT_FILE);
    crate::replace_file_atomic(path, &corrupt_path)?;
    Ok(())
}

/// Create a new [`LocalPr`] in [`PrState::Draft`] and persist atomically.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] for invalid branches, empty/oversized title, or
/// oversized description.
pub fn create_local_pr(
    studio_dir: &Path,
    title: &str,
    description: &str,
    base_branch: &str,
    head_branch: &str,
    diff_snapshot: Option<DiffPayload>,
) -> Result<LocalPr, StudioError> {
    let clean_title = title.trim();
    if clean_title.is_empty() || clean_title.chars().count() > MAX_TITLE_CHARS {
        return Err(StudioError::InvalidInput(
            "PR title must be 1..=200 characters".to_owned(),
        ));
    }
    if description.len() > MAX_DESCRIPTION_BYTES {
        return Err(StudioError::InvalidInput(
            "PR description exceeds 16 KiB limit".to_owned(),
        ));
    }
    let base = validate_git_ref(base_branch)?;
    let head = validate_git_ref(head_branch)?;

    let mut store = list_local_prs(studio_dir)?;
    let number = store.next_number.max(1);
    store.next_number = number.saturating_add(1);
    let now = now_rfc3339();
    let digest = blake3::hash(format!("{number}|{clean_title}|{now}").as_bytes())
        .to_hex()
        .to_string();
    let id = format!("pr-{number}-{}", &digest[..8]);

    let pr = LocalPr {
        id,
        number,
        title: clean_title.to_owned(),
        description: description.to_owned(),
        base_branch: base,
        head_branch: head,
        state: PrState::Draft,
        created_at: now.clone(),
        updated_at: now,
        review_verdict: None,
        review_score: None,
        diff_snapshot,
        comments: Vec::new(),
    };
    store.prs.push(pr.clone());
    write_json_atomic(&studio_dir.join(PR_STORE_FILE), &store)?;
    Ok(pr)
}

/// Transition an existing PR to `next_state`, enforcing [`PrState::can_transition_to`].
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if the PR does not exist or the transition is illegal.
pub fn transition_local_pr(
    studio_dir: &Path,
    pr_id: &str,
    next_state: PrState,
) -> Result<LocalPr, StudioError> {
    let mut store = list_local_prs(studio_dir)?;
    let pr = store
        .prs
        .iter_mut()
        .find(|p| p.id == pr_id)
        .ok_or_else(|| StudioError::InvalidInput(format!("unknown PR id: {pr_id}")))?;
    if !pr.state.can_transition_to(next_state) {
        return Err(StudioError::InvalidInput(format!(
            "illegal PR transition: {:?} -> {:?}",
            pr.state, next_state
        )));
    }
    pr.state = next_state;
    pr.updated_at = now_rfc3339();
    let updated = pr.clone();
    write_json_atomic(&studio_dir.join(PR_STORE_FILE), &store)?;
    Ok(updated)
}

/// Append a validated comment (optionally pinned to a file and line) to a [`LocalPr`].
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] for missing PR, unsafe file path, empty/oversized body,
/// or empty author.
pub fn add_pr_comment(
    studio_dir: &Path,
    pr_id: &str,
    file: Option<&str>,
    line: Option<u32>,
    author: &str,
    body: &str,
) -> Result<PrComment, StudioError> {
    let clean_author = author.trim();
    if clean_author.is_empty() || clean_author.chars().count() > MAX_AUTHOR_CHARS {
        return Err(StudioError::InvalidInput(
            "comment author must be 1..=100 characters".to_owned(),
        ));
    }
    let clean_body = body.trim();
    if clean_body.is_empty() || clean_body.len() > MAX_COMMENT_BYTES {
        return Err(StudioError::InvalidInput(
            "comment body must be non-empty and <= 8 KiB".to_owned(),
        ));
    }
    let clean_file = file.map(validate_repo_rel_path).transpose()?;

    let mut store = list_local_prs(studio_dir)?;
    let pr = store
        .prs
        .iter_mut()
        .find(|p| p.id == pr_id)
        .ok_or_else(|| StudioError::InvalidInput(format!("unknown PR id: {pr_id}")))?;

    let now = now_rfc3339();
    let seq = pr.comments.len() + 1;
    let hash = blake3::hash(format!("{pr_id}|{seq}|{clean_author}|{now}").as_bytes())
        .to_hex()
        .to_string();
    let comment = PrComment {
        id: format!("c-{seq}-{}", &hash[..8]),
        file: clean_file,
        line,
        author: clean_author.to_owned(),
        body: clean_body.to_owned(),
        created_at: now.clone(),
        resolved: false,
    };
    pr.comments.push(comment.clone());
    pr.updated_at = now;
    write_json_atomic(&studio_dir.join(PR_STORE_FILE), &store)?;
    Ok(comment)
}

/// Set the `resolved` flag on an existing PR comment and persist atomically.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if the PR or comment id does not exist.
pub fn resolve_pr_comment(
    studio_dir: &Path,
    pr_id: &str,
    comment_id: &str,
    resolved: bool,
) -> Result<PrComment, StudioError> {
    let mut store = list_local_prs(studio_dir)?;
    let pr = store
        .prs
        .iter_mut()
        .find(|p| p.id == pr_id)
        .ok_or_else(|| StudioError::InvalidInput(format!("unknown PR id: {pr_id}")))?;
    let comment = pr
        .comments
        .iter_mut()
        .find(|c| c.id == comment_id)
        .ok_or_else(|| StudioError::InvalidInput(format!("unknown comment id: {comment_id}")))?;
    comment.resolved = resolved;
    let updated = comment.clone();
    pr.updated_at = now_rfc3339();
    write_json_atomic(&studio_dir.join(PR_STORE_FILE), &store)?;
    Ok(updated)
}

/// Pin an `undocy-review` verdict badge and optional `0..=100` score onto a [`LocalPr`].
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if the PR is missing, verdict is empty, or score > 100.
pub fn attach_pr_review_verdict(
    studio_dir: &Path,
    pr_id: &str,
    verdict: &str,
    score: Option<u8>,
) -> Result<LocalPr, StudioError> {
    let clean_verdict = verdict.trim();
    if clean_verdict.is_empty() || clean_verdict.len() > 64 {
        return Err(StudioError::InvalidInput(
            "review verdict must be 1..=64 bytes".to_owned(),
        ));
    }
    if score.is_some_and(|s| s > 100) {
        return Err(StudioError::InvalidInput(
            "review score must be in 0..=100".to_owned(),
        ));
    }
    let mut store = list_local_prs(studio_dir)?;
    let pr = store
        .prs
        .iter_mut()
        .find(|p| p.id == pr_id)
        .ok_or_else(|| StudioError::InvalidInput(format!("unknown PR id: {pr_id}")))?;
    pr.review_verdict = Some(clean_verdict.to_owned());
    pr.review_score = score;
    pr.updated_at = now_rfc3339();
    let updated = pr.clone();
    write_json_atomic(&studio_dir.join(PR_STORE_FILE), &store)?;
    Ok(updated)
}

/// Attach an automated `undocy-review` verdict onto every active (non-merged, non-closed)
/// Local PR whose `head_branch` matches `branch`.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `verdict` is empty or `score > 100`.
pub fn attach_review_to_branch_prs(
    studio_dir: &Path,
    branch: &str,
    verdict: &str,
    score: Option<u8>,
) -> Result<Vec<LocalPr>, StudioError> {
    let clean_branch = branch.trim();
    if clean_branch.is_empty() {
        return Ok(Vec::new());
    }
    let clean_verdict = verdict.trim();
    if clean_verdict.is_empty() || clean_verdict.len() > 64 {
        return Err(StudioError::InvalidInput(
            "review verdict must be 1..=64 bytes".to_owned(),
        ));
    }
    if score.is_some_and(|s| s > 100) {
        return Err(StudioError::InvalidInput(
            "review score must be in 0..=100".to_owned(),
        ));
    }
    let mut store = list_local_prs(studio_dir)?;
    let now = now_rfc3339();
    let mut updated = Vec::new();
    for pr in &mut store.prs {
        if pr.head_branch == clean_branch && !matches!(pr.state, PrState::Merged | PrState::Closed)
        {
            pr.review_verdict = Some(clean_verdict.to_owned());
            pr.review_score = score;
            pr.updated_at = now.clone();
            updated.push(pr.clone());
        }
    }
    if !updated.is_empty() {
        write_json_atomic(&studio_dir.join(PR_STORE_FILE), &store)?;
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_pr_lifecycle_comments_and_verdict_attachment() {
        let studio = tempfile::tempdir().unwrap();

        let pr = create_local_pr(
            studio.path(),
            "feat: studio engine",
            "Implements Phase 1 & 2",
            "main",
            "feat/studio",
            None,
        )
        .unwrap();
        assert_eq!(pr.number, 1);
        assert_eq!(pr.state, PrState::Draft);

        // Illegal skip Draft -> Merged must fail.
        assert!(matches!(
            transition_local_pr(studio.path(), &pr.id, PrState::Merged),
            Err(StudioError::InvalidInput(_))
        ));

        let pr = transition_local_pr(studio.path(), &pr.id, PrState::Open).unwrap();
        assert_eq!(pr.state, PrState::Open);
        let pr = transition_local_pr(studio.path(), &pr.id, PrState::Reviewing).unwrap();
        let pr = attach_pr_review_verdict(studio.path(), &pr.id, "PASS", Some(96)).unwrap();
        assert_eq!(pr.review_verdict.as_deref(), Some("PASS"));
        assert_eq!(pr.review_score, Some(96));

        let c = add_pr_comment(
            studio.path(),
            &pr.id,
            Some(r"src\lib.rs"),
            Some(12),
            "Reviewer",
            "Looks crisp!",
        )
        .unwrap();
        assert_eq!(c.file.as_deref(), Some("src/lib.rs"));
        assert!(!c.resolved);

        let c_res = resolve_pr_comment(studio.path(), &pr.id, &c.id, true).unwrap();
        assert!(c_res.resolved);

        let pr = transition_local_pr(studio.path(), &pr.id, PrState::Approved).unwrap();
        let pr = transition_local_pr(studio.path(), &pr.id, PrState::Merged).unwrap();
        assert_eq!(pr.state, PrState::Merged);

        // Terminal Merged state rejects any further transition.
        assert!(matches!(
            transition_local_pr(studio.path(), &pr.id, PrState::Open),
            Err(StudioError::InvalidInput(_))
        ));

        // attach_review_to_branch_prs skips Merged PRs and updates active matching ones.
        let active = create_local_pr(
            studio.path(),
            "feat: auto review target",
            "",
            "main",
            "feat/studio",
            None,
        )
        .unwrap();
        let other = create_local_pr(
            studio.path(),
            "feat: other branch",
            "",
            "main",
            "feat/other",
            None,
        )
        .unwrap();
        let updated =
            attach_review_to_branch_prs(studio.path(), "feat/studio", "WARN", Some(74)).unwrap();
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].id, active.id);
        assert_eq!(updated[0].review_verdict.as_deref(), Some("WARN"));
        assert_eq!(updated[0].review_score, Some(74));
        let reloaded = list_local_prs(studio.path()).unwrap();
        assert!(
            reloaded
                .prs
                .iter()
                .find(|p| p.id == other.id)
                .unwrap()
                .review_verdict
                .is_none()
        );
    }

    #[test]
    fn quarantines_corrupt_pr_store_gracefully() {
        let studio = tempfile::tempdir().unwrap();
        let prs_path = studio.path().join(PR_STORE_FILE);
        fs::write(&prs_path, "{corrupt json").unwrap();

        let store = list_local_prs(studio.path()).unwrap();
        assert!(store.prs.is_empty());
        assert_eq!(store.next_number, 1);
        assert!(studio.path().join(PR_STORE_CORRUPT_FILE).exists());
    }

    #[test]
    fn does_not_quarantine_pr_store_on_io_error() {
        let studio = tempfile::tempdir().unwrap();
        let prs_path = studio.path().join(PR_STORE_FILE);
        fs::create_dir(&prs_path).unwrap();

        let res = list_local_prs(studio.path());
        assert!(matches!(res, Err(StudioError::Io(_))));
        assert!(prs_path.is_dir());
        assert!(!studio.path().join(PR_STORE_CORRUPT_FILE).exists());
    }
}
