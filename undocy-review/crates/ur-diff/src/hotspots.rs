//! Git churn x cognitive complexity hotspot radar with graceful no-`.git` degradation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use ur_core::types::HotspotEntry;

use crate::path_util::{normalize_rel_path, take_quoted_token, unquote_git_path};

/// Commit touch count and total changed lines collected for one file from git history.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub struct ChurnStats {
    /// Number of distinct commits that touched this file.
    pub commit_frequency: u64,
    /// Sum of added and deleted text lines across those commits (binary rows skipped).
    pub churn_lines: u64,
}

/// Parses `git log --format=COMMIT:%H --numstat` output into deterministic per-file churn stats.
///
/// Counts each file at most once per commit for `commit_frequency`, sums `added + deleted`
/// across all rows for `churn_lines`, skips binary `-` rows, normalizes Windows separators,
/// and resolves git rename expressions (`src/{old => new}/lib.rs` and `old => new`).
#[must_use]
pub fn parse_git_numstat(output: &str) -> BTreeMap<String, ChurnStats> {
    let text = output.strip_prefix('\u{feff}').unwrap_or(output);
    let mut stats: BTreeMap<String, ChurnStats> = BTreeMap::new();
    let mut seen_in_commit: BTreeSet<String> = BTreeSet::new();

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.starts_with("COMMIT:") {
            seen_in_commit.clear();
            continue;
        }

        let mut fields = line.splitn(3, '\t');
        let (Some(added_s), Some(deleted_s), Some(raw_path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };

        // Git emits `-` for binary files; exclude them from line-churn totals.
        if added_s == "-" || deleted_s == "-" {
            continue;
        }
        let (Ok(added), Ok(deleted)) = (added_s.parse::<u64>(), deleted_s.parse::<u64>()) else {
            continue;
        };

        let resolved = resolve_numstat_rename(raw_path);
        let rel_path = normalize_rel_path(&resolved);
        if rel_path.is_empty() {
            continue;
        }

        let entry = stats.entry(rel_path.clone()).or_default();
        if seen_in_commit.insert(rel_path) {
            entry.commit_frequency = entry.commit_frequency.saturating_add(1);
        }
        entry.churn_lines = entry
            .churn_lines
            .saturating_add(added.saturating_add(deleted));
    }

    stats
}

/// Collects per-file git churn stats for `repo_root` across up to `max_commits` non-merge commits.
///
/// Executes `git` directly without a shell and places `--` before `.` so Windows drive
/// letters and paths never collide with git revision syntax. Degrades gracefully with an
/// explanatory note when `.git` is absent, `git` is unavailable, or `git log` returns a
/// non-zero exit status.
#[must_use]
pub fn collect_git_churn(
    repo_root: &Path,
    max_commits: usize,
) -> (BTreeMap<String, ChurnStats>, Option<String>) {
    if !repo_root.join(".git").exists() {
        return (
            BTreeMap::new(),
            Some(
                "no .git directory detected; churn radar degraded to complexity-only mode"
                    .to_owned(),
            ),
        );
    }

    let limit_arg = format!("-n{}", max_commits.max(1));
    let output = Command::new("git")
        .current_dir(repo_root)
        .args([
            "log",
            "--no-merges",
            limit_arg.as_str(),
            "--format=COMMIT:%H",
            "--numstat",
            "--",
            ".",
        ])
        .output();

    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            (parse_git_numstat(&stdout), None)
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            let note = if stderr.is_empty() {
                format!(
                    "git log failed ({}); churn radar degraded to complexity-only mode",
                    out.status
                )
            } else {
                format!(
                    "git log failed ({}): {stderr}; churn radar degraded to complexity-only mode",
                    out.status
                )
            };
            (BTreeMap::new(), Some(note))
        }
        Err(err) => (
            BTreeMap::new(),
            Some(format!(
                "git executable unavailable ({err}); churn radar degraded to complexity-only mode"
            )),
        ),
    }
}

/// Computes ranked churn x cognitive complexity hotspots for `file_complexity`.
///
/// `file_complexity` maps `rel_path -> (cognitive_complexity, sloc)`.
/// When git history is unavailable, `commit_frequency` and `churn_lines` remain
/// honestly `0` (no fabricated commit counts), and sorting falls back deterministically
/// to `(hotspot_index, cognitive_complexity, churn_lines)` descending with `file`
/// ascending as the final tie-breaker.
#[must_use]
pub fn compute_hotspots(
    repo_root: &Path,
    file_complexity: &BTreeMap<String, (u32, usize)>,
    max_commits: usize,
) -> (Vec<HotspotEntry>, Option<String>) {
    let (churn_map, note) = collect_git_churn(repo_root, max_commits);
    let entries = rank_hotspots(file_complexity, &churn_map);
    (entries, note)
}

pub(crate) fn rank_hotspots(
    file_complexity: &BTreeMap<String, (u32, usize)>,
    churn_map: &BTreeMap<String, ChurnStats>,
) -> Vec<HotspotEntry> {
    let mut entries = Vec::with_capacity(file_complexity.len());

    for (file, &(cognitive_complexity, sloc)) in file_complexity {
        let normalized = normalize_rel_path(file);
        let stats = churn_map
            .get(file)
            .or_else(|| churn_map.get(&normalized))
            .copied()
            .unwrap_or_default();
        let hotspot_index = stats
            .commit_frequency
            .saturating_mul(u64::from(cognitive_complexity));

        entries.push(HotspotEntry {
            file: file.clone(),
            commit_frequency: stats.commit_frequency,
            cognitive_complexity,
            hotspot_index,
            sloc,
            churn_lines: stats.churn_lines,
        });
    }

    entries.sort_by(|a, b| {
        b.hotspot_index
            .cmp(&a.hotspot_index)
            .then_with(|| b.cognitive_complexity.cmp(&a.cognitive_complexity))
            .then_with(|| b.churn_lines.cmp(&a.churn_lines))
            .then_with(|| a.file.cmp(&b.file))
    });

    entries
}

fn resolve_numstat_rename(raw: &str) -> String {
    let trimmed = raw.trim();

    // Handle git brace rename form: `prefix/{old => new}/suffix` (including empty side).
    if let Some(open) = trimmed.find('{')
        && let Some(rel_close) = trimmed[open + 1..].find('}')
    {
        let close = open + 1 + rel_close;
        let inner = &trimmed[open + 1..close];
        if let Some((_old_part, new_part)) = inner.split_once(" => ") {
            let prefix = &trimmed[..open];
            let suffix = &trimmed[close + 1..];
            let combined = format!("{prefix}{new_part}{suffix}");
            return collapse_duplicate_slashes(&unquote_git_path(&combined));
        }
    }

    // Handle full rename form: `old_path => new_path`, respecting quoted tokens.
    if let Some((_quoted_old, rest)) = take_quoted_token(trimmed) {
        if let Some(after_arrow) = rest.strip_prefix(" => ") {
            return unquote_git_path(after_arrow.trim());
        }
        return unquote_git_path(trimmed);
    }

    if let Some((_old_part, new_part)) = trimmed.split_once(" => ") {
        return unquote_git_path(new_part.trim());
    }

    unquote_git_path(trimmed)
}

fn collapse_duplicate_slashes(path: &str) -> String {
    let normalized = path.replace('\\', "/");
    let mut out = String::with_capacity(normalized.len());
    let mut prev_slash = false;
    for ch in normalized.chars() {
        if ch == '/' {
            if !prev_slash && !out.is_empty() {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}
