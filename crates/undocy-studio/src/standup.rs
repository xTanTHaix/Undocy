//! Factual bilingual (Thai / English) daily standup generator and manual journal persistence.
//!
//! Safety invariant: regenerating `auto_markdown` NEVER overwrites the user's `manual_note`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::commit_graph::{days_from_civil, format_days_ymd, parse_ymd, today_utc_ymd};
use crate::git_exec::run_git_bounded;
use crate::repo_inspect::inspect_repo;
use crate::{StudioError, now_rfc3339, write_json_atomic};

const STANDUP_FILE: &str = "standup_notes.json";
const STANDUP_CORRUPT_FILE: &str = "standup_notes.json.corrupt";
const STANDUP_SCHEMA: &str = "0.1.0-studio";
const MAX_NOTE_BYTES: usize = 64 * 1024;

/// Persisted daily standup record combining auto-generated Git facts with manual notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandupEntry {
    /// Calendar date (`YYYY-MM-DD`).
    pub date: String,
    /// Language code used for `auto_markdown` (`"th"` or `"en"`).
    pub lang: String,
    /// Factual markdown generated from real local Git commits and working-tree counts.
    pub auto_markdown: String,
    /// User-authored markdown notes (strictly preserved across regenerations).
    pub manual_note: String,
    /// Live UTC RFC 3339 timestamp of the last save or regeneration.
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StandupStore {
    schema_version: String,
    entries: BTreeMap<String, StandupEntry>,
}

impl Default for StandupStore {
    fn default() -> Self {
        Self {
            schema_version: STANDUP_SCHEMA.to_owned(),
            entries: BTreeMap::new(),
        }
    }
}

fn load_store(studio_dir: &Path) -> Result<StandupStore, StudioError> {
    let path = studio_dir.join(STANDUP_FILE);
    if !path.exists() {
        return Ok(StandupStore::default());
    }
    let raw = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
            quarantine_corrupt(studio_dir, &path)?;
            return Ok(StandupStore::default());
        }
        Err(err) => return Err(StudioError::Io(err)),
    };
    match serde_json::from_str::<StandupStore>(&raw) {
        Ok(store) => Ok(store),
        Err(_) => {
            quarantine_corrupt(studio_dir, &path)?;
            Ok(StandupStore::default())
        }
    }
}

fn quarantine_corrupt(studio_dir: &Path, path: &Path) -> Result<(), StudioError> {
    let corrupt_path = studio_dir.join(STANDUP_CORRUPT_FILE);
    crate::replace_file_atomic(path, &corrupt_path)?;
    Ok(())
}

fn validate_date(date: Option<&str>) -> Result<String, StudioError> {
    match date {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if parse_ymd(trimmed).is_none() {
                return Err(StudioError::InvalidInput(format!(
                    "invalid YYYY-MM-DD standup date: {trimmed}"
                )));
            }
            Ok(trimmed.to_owned())
        }
        _ => Ok(today_utc_ymd()),
    }
}

fn normalize_lang(lang: &str) -> &'static str {
    if lang.trim().to_ascii_lowercase().starts_with("th") {
        "th"
    } else {
        "en"
    }
}

/// Generate factual daily standup markdown for `date` while preserving any existing manual note.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] for invalid calendar dates or I/O errors saving state.
pub fn get_or_generate_standup(
    repo_dir: &Path,
    studio_dir: &Path,
    date: Option<&str>,
    lang: &str,
) -> Result<StandupEntry, StudioError> {
    let target_date = validate_date(date)?;
    let norm_lang = normalize_lang(lang);
    let mut store = load_store(studio_dir)?;
    let preserved_note = store
        .entries
        .get(&target_date)
        .map(|e| e.manual_note.clone())
        .unwrap_or_default();

    let overview = inspect_repo(repo_dir);
    let auto_markdown = if !overview.git_available {
        if norm_lang == "th" {
            format!("## สรุปประจำวัน ({target_date})\n\n- ไม่พบคำสั่ง `git` บนเครื่องนี้")
        } else {
            format!(
                "## Daily Standup ({target_date})\n\n- `git` executable is unavailable on this machine."
            )
        }
    } else if !overview.is_git_repo {
        if norm_lang == "th" {
            format!("## สรุปประจำวัน ({target_date})\n\n- โฟลเดอร์นี้ไม่ใช่ Git repository")
        } else {
            format!(
                "## Daily Standup ({target_date})\n\n- Target directory is not a Git repository."
            )
        }
    } else {
        let commits = read_commits_on_date(repo_dir, &target_date);
        format_standup_markdown(
            &target_date,
            norm_lang,
            &overview.branch,
            &commits,
            &overview.status,
        )
    };

    let entry = StandupEntry {
        date: target_date.clone(),
        lang: norm_lang.to_owned(),
        auto_markdown,
        manual_note: preserved_note,
        updated_at: now_rfc3339(),
    };
    store.entries.insert(target_date, entry.clone());
    write_json_atomic(&studio_dir.join(STANDUP_FILE), &store)?;
    Ok(entry)
}

/// Save a user-authored manual markdown note for `date` without modifying `auto_markdown`.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] for invalid date or notes exceeding `64 KiB`.
pub fn save_manual_standup_note(
    studio_dir: &Path,
    date: &str,
    manual_note: &str,
) -> Result<StandupEntry, StudioError> {
    let target_date = validate_date(Some(date))?;
    if manual_note.len() > MAX_NOTE_BYTES {
        return Err(StudioError::InvalidInput(
            "manual standup note exceeds 64 KiB limit".to_owned(),
        ));
    }
    let mut store = load_store(studio_dir)?;
    let now = now_rfc3339();
    let entry = store
        .entries
        .entry(target_date.clone())
        .or_insert_with(|| StandupEntry {
            date: target_date,
            lang: "en".to_owned(),
            auto_markdown: String::new(),
            manual_note: String::new(),
            updated_at: now.clone(),
        });
    entry.manual_note = manual_note.to_owned();
    entry.updated_at = now;
    let saved = entry.clone();
    write_json_atomic(&studio_dir.join(STANDUP_FILE), &store)?;
    Ok(saved)
}

fn read_commits_on_date(repo_dir: &Path, date_ymd: &str) -> Vec<(String, String)> {
    let Some((y, m, d)) = parse_ymd(date_ymd) else {
        return Vec::new();
    };
    let day_num = days_from_civil(y, m, d);
    let after = format!("{}T00:00:00Z", format_days_ymd(day_num - 1));
    let before = format!("{}T23:59:59Z", format_days_ymd(day_num + 1));

    let Ok(out) = run_git_bounded(
        repo_dir,
        &[
            "log",
            "--after",
            &after,
            "--before",
            &before,
            "--date=short",
            "--pretty=format:%x1e%ad%x1f%h%x1f%s",
        ],
        8_000,
        256 * 1024,
    ) else {
        return Vec::new();
    };
    if out.status_code != 0 {
        return Vec::new();
    }

    let mut commits = Vec::new();
    for rec in out.stdout.split('\x1e') {
        let trimmed = rec.trim_matches(|c| c == '\r' || c == '\n');
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\x1f').collect();
        if cols.len() >= 3 && cols[0].trim() == date_ymd {
            commits.push((
                cols[1].trim().to_owned(),
                cols[2..].join(" ").trim().to_owned(),
            ));
        }
    }
    commits
}

fn format_standup_markdown(
    date: &str,
    lang: &str,
    branch: &str,
    commits: &[(String, String)],
    status: &crate::repo_inspect::WorkingTreeSummary,
) -> String {
    let mut lines = Vec::new();
    if lang == "th" {
        lines.push(format!("## สรุปประจำวัน ({date})"));
        lines.push(format!("- **Branch:** `{branch}`"));
        lines.push(format!(
            "- **Working Tree:** staged {}, unstaged {}, untracked {}, conflicted {}",
            status.staged, status.unstaged, status.untracked, status.conflicted
        ));
        lines.push(String::new());
        lines.push(format!("### คอมมิตวันนี้ ({})", commits.len()));
        if commits.is_empty() {
            lines.push("- ไม่มีคอมมิตที่บันทึกในวันนี้".to_owned());
        } else {
            for (sha, subject) in commits {
                lines.push(format!("- `{sha}` {subject}"));
            }
        }
    } else {
        lines.push(format!("## Daily Standup ({date})"));
        lines.push(format!("- **Branch:** `{branch}`"));
        lines.push(format!(
            "- **Working Tree:** staged {}, unstaged {}, untracked {}, conflicted {}",
            status.staged, status.unstaged, status.untracked, status.conflicted
        ));
        lines.push(String::new());
        lines.push(format!("### Commits Today ({})", commits.len()));
        if commits.is_empty() {
            lines.push("- No commits recorded for this date.".to_owned());
        } else {
            for (sha, subject) in commits {
                lines.push(format!("- `{sha}` {subject}"));
            }
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_exec::init_temp_git_repo;
    use std::fs;

    #[test]
    fn generates_th_en_standup_and_preserves_manual_notes() {
        let repo = init_temp_git_repo();
        let studio = tempfile::tempdir().unwrap();
        let today = today_utc_ymd();

        fs::write(repo.path().join("note.txt"), "hello\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "note.txt"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(
            repo.path(),
            &["commit", "-m", "feat: add standup module"],
            5_000,
            16_384,
        )
        .unwrap();

        let en = get_or_generate_standup(repo.path(), studio.path(), Some(&today), "en").unwrap();
        assert_eq!(en.lang, "en");
        assert!(en.auto_markdown.contains("Daily Standup"));
        assert!(en.auto_markdown.contains("feat: add standup module"));
        assert!(en.manual_note.is_empty());

        let saved =
            save_manual_standup_note(studio.path(), &today, "Tomorrow: wire Studio UI").unwrap();
        assert_eq!(saved.manual_note, "Tomorrow: wire Studio UI");
        assert_eq!(saved.auto_markdown, en.auto_markdown);

        let th = get_or_generate_standup(repo.path(), studio.path(), Some(&today), "th").unwrap();
        assert_eq!(th.lang, "th");
        assert!(th.auto_markdown.contains("สรุปประจำวัน"));
        assert!(th.auto_markdown.contains("feat: add standup module"));
        assert_eq!(th.manual_note, "Tomorrow: wire Studio UI");
    }

    #[test]
    fn handles_non_git_repo_and_rejects_bad_dates() {
        let plain = tempfile::tempdir().unwrap();
        let studio = tempfile::tempdir().unwrap();
        let entry = get_or_generate_standup(plain.path(), studio.path(), None, "en").unwrap();
        assert!(entry.auto_markdown.contains("not a Git repository"));

        assert!(matches!(
            get_or_generate_standup(plain.path(), studio.path(), Some("2025-02-29"), "en"),
            Err(StudioError::InvalidInput(_))
        ));
    }

    #[test]
    fn does_not_quarantine_standup_store_on_io_error() {
        let studio = tempfile::tempdir().unwrap();
        let store_path = studio.path().join(STANDUP_FILE);
        fs::create_dir(&store_path).unwrap();

        let res = load_store(studio.path());
        assert!(matches!(res, Err(StudioError::Io(_))));
        assert!(store_path.is_dir());
        assert!(!studio.path().join(STANDUP_CORRUPT_FILE).exists());
    }
}
