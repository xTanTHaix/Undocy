//! Commit history DAG lane computation and 365-day activity heatmap aggregator/cache.
//!
//! Uses ASCII record/unit separators (`%x1e` / `%x1f`) so commit subjects containing pipes,
//! tabs, or Unicode never break parsing. Always passes `-n` and its numeric value as separate
//! argv tokens (remediating `devpulse-logbook`'s `"-n 25"` bug).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::git_exec::run_git_bounded;
use crate::{StudioError, validate_git_ref, write_json_atomic};

const LOG_TIMEOUT_MS: u64 = 10_000;
const LOG_MAX_BYTES: usize = 2 * 1024 * 1024;
const HEATMAP_DAYS: usize = 365;
const HEATMAP_CACHE_FILE: &str = "heatmap_cache.json";
const MAX_SUBJECTS_PER_DAY: usize = 3;

/// Single commit node annotated with deterministic visual DAG lane assignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitEntry {
    /// Full commit hash.
    pub sha: String,
    /// Abbreviated commit hash.
    pub short_sha: String,
    /// Parent commit hashes (empty for root commits, >= 2 for merges).
    pub parents: Vec<String>,
    /// Author display name.
    pub author: String,
    /// Author timestamp in strict ISO-8601 format.
    pub date: String,
    /// Commit subject line.
    pub subject: String,
    /// Zero-based deterministic visual lane index for SVG DAG edges.
    pub lane: usize,
    /// Decorated refs pointing at this commit (`HEAD -> main`, `tag: v1.0`, etc.).
    pub refs: Vec<String>,
}

/// Paginated commit log payload returned to Studio's Commits tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitLogPage {
    /// Branch or ref queried (`HEAD` when caller omitted branch).
    pub branch: String,
    /// Ordered commits with lane metadata.
    pub commits: Vec<CommitEntry>,
    /// True when at least one additional commit exists beyond `offset + commits.len()`.
    pub has_more: bool,
    /// Peak lane count required to render the DAG cleanly.
    pub total_lanes: usize,
}

/// Single day cell inside the 365-day commit activity heatmap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeatmapDay {
    /// UTC calendar date (`YYYY-MM-DD`).
    pub date: String,
    /// Number of commits recorded on this date.
    pub count: usize,
    /// Quantized intensity bucket in `0..=4`.
    pub level: u8,
    /// Up to three representative commit subjects from this day.
    pub top_subjects: Vec<String>,
}

/// Complete 365-day activity heatmap payload with streaks and cache provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeatmapPayload {
    /// Repository HEAD SHA used as the cache invalidation key.
    pub head_sha: String,
    /// Total commits across the 365-day window.
    pub total_commits: usize,
    /// Number of days with at least one commit.
    pub active_days: usize,
    /// Peak commit count on any single day.
    pub max_per_day: usize,
    /// Longest consecutive active-day streak within the window.
    pub longest_streak: usize,
    /// Current trailing active-day streak (allowing today to be 0 if yesterday was active).
    pub current_streak: usize,
    /// Exactly 365 chronological day buckets ending on today (UTC).
    pub days: Vec<HeatmapDay>,
    /// True when served directly from `studio_dir/heatmap_cache.json`.
    pub cached: bool,
}

/// Read paginated commit history for `branch` (or `HEAD`) with deterministic DAG lane indices.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] for unsafe branch refs, [`StudioError::NotGitRepo`] for
/// missing directories, or [`StudioError::CommandFailed`] for invalid explicit refs.
pub fn read_commit_log(
    repo_dir: &Path,
    branch: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<CommitLogPage, StudioError> {
    let target_ref = match branch {
        Some(raw) => validate_git_ref(raw)?,
        None => "HEAD".to_owned(),
    };
    if limit == 0 {
        return Ok(CommitLogPage {
            branch: target_ref,
            commits: Vec::new(),
            has_more: false,
            total_lanes: 0,
        });
    }
    let clamped_limit = limit.min(500);
    let fetch_limit = clamped_limit.saturating_add(1);
    let fetch_str = fetch_limit.to_string();
    let skip_str = offset.to_string();

    let out = run_git_bounded(
        repo_dir,
        &[
            "log",
            "--topo-order",
            "-n",
            &fetch_str,
            "--skip",
            &skip_str,
            "--pretty=format:%x1e%H%x1f%h%x1f%P%x1f%an%x1f%aI%x1f%D%x1f%s",
            &target_ref,
            "--",
        ],
        LOG_TIMEOUT_MS,
        LOG_MAX_BYTES,
    )?;

    if out.status_code != 0 {
        let stderr_lower = out.stderr.to_ascii_lowercase();
        if branch.is_none()
            && (stderr_lower.contains("does not have any commits yet")
                || stderr_lower.contains("bad revision 'head'")
                || stderr_lower.contains("bad default revision")
                || stderr_lower.contains("ambiguous argument 'head'")
                || stderr_lower.contains("unknown revision"))
        {
            return Ok(CommitLogPage {
                branch: target_ref,
                commits: Vec::new(),
                has_more: false,
                total_lanes: 0,
            });
        }
        return Err(StudioError::CommandFailed {
            cmd: "git log".to_owned(),
            detail: out.stderr.trim().to_owned(),
        });
    }

    let mut parsed = parse_commit_records(&out.stdout);
    let has_more = parsed.len() > clamped_limit;
    if has_more {
        parsed.truncate(clamped_limit);
    }
    let total_lanes = assign_dag_lanes(&mut parsed);

    Ok(CommitLogPage {
        branch: target_ref,
        commits: parsed,
        has_more,
        total_lanes,
    })
}

/// Return full commit entries authored on one exact calendar day (`YYYY-MM-DD`), matching
/// the exact `%ad` bucketing used by [`compute_heatmap_365`].
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `date_ymd` is not a valid calendar date, or
/// [`StudioError::CommandFailed`] if `git log` fails unexpectedly.
pub fn read_commits_for_date(
    repo_dir: &Path,
    date_ymd: &str,
    limit: usize,
) -> Result<Vec<CommitEntry>, StudioError> {
    let clean = date_ymd.trim();
    let Some((y, m, d)) = parse_ymd(clean) else {
        return Err(StudioError::InvalidInput(format!(
            "invalid calendar date (expected YYYY-MM-DD): {clean}"
        )));
    };
    let day_idx = days_from_civil(y, m, d);
    // Pad by +/- 2 days so local timezone offsets around midnight never drop commits.
    let since_arg = format!("{}T00:00:00Z", format_days_ymd(day_idx - 2));
    let until_arg = format!("{}T23:59:59Z", format_days_ymd(day_idx + 2));
    let clamped = limit.clamp(1, 200);

    let out = run_git_bounded(
        repo_dir,
        &[
            "log",
            "--since",
            &since_arg,
            "--until",
            &until_arg,
            "--pretty=format:%x1e%H%x1f%h%x1f%P%x1f%an%x1f%aI%x1f%D%x1f%s",
        ],
        LOG_TIMEOUT_MS,
        LOG_MAX_BYTES,
    )?;

    if out.status_code != 0 {
        let stderr_lower = out.stderr.to_ascii_lowercase();
        if stderr_lower.contains("does not have any commits yet")
            || stderr_lower.contains("bad revision")
            || stderr_lower.contains("bad default revision")
            || stderr_lower.contains("ambiguous argument")
        {
            return Ok(Vec::new());
        }
        return Err(StudioError::CommandFailed {
            cmd: "git log (day)".to_owned(),
            detail: out.stderr.trim().to_owned(),
        });
    }

    let mut hits: Vec<CommitEntry> = parse_commit_records(&out.stdout)
        .into_iter()
        .filter(|c| c.date.starts_with(clean))
        .take(clamped)
        .collect();
    let _ = assign_dag_lanes(&mut hits);
    Ok(hits)
}

fn parse_commit_records(raw: &str) -> Vec<CommitEntry> {
    let mut commits = Vec::new();
    for rec in raw.split('\x1e') {
        let trimmed = rec.trim_matches(|c| c == '\r' || c == '\n');
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\x1f').collect();
        if cols.len() < 7 {
            continue;
        }
        let parents: Vec<String> = cols[2]
            .split_whitespace()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let refs: Vec<String> = cols[5]
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        commits.push(CommitEntry {
            sha: cols[0].trim().to_owned(),
            short_sha: cols[1].trim().to_owned(),
            parents,
            author: cols[3].to_owned(),
            date: cols[4].trim().to_owned(),
            subject: cols[6..].join(" ").trim().to_owned(),
            lane: 0,
            refs,
        });
    }
    commits
}

fn assign_dag_lanes(commits: &mut [CommitEntry]) -> usize {
    let mut active_lanes: Vec<Option<String>> = Vec::new();
    let mut max_lanes = 0usize;

    for commit in commits.iter_mut() {
        let existing_idx = active_lanes
            .iter()
            .position(|slot| slot.as_deref() == Some(commit.sha.as_str()));

        let lane = if let Some(idx) = existing_idx {
            // Collapse any duplicate slots converging onto this commit SHA.
            for slot in active_lanes.iter_mut().skip(idx + 1) {
                if slot.as_deref() == Some(commit.sha.as_str()) {
                    *slot = None;
                }
            }
            idx
        } else {
            allocate_slot(&mut active_lanes)
        };

        commit.lane = lane;
        max_lanes = max_lanes.max(lane + 1).max(active_lanes.len());

        if let Some(first_parent) = commit.parents.first() {
            let already_tracked = active_lanes
                .iter()
                .enumerate()
                .any(|(i, s)| i != lane && s.as_deref() == Some(first_parent.as_str()));
            if already_tracked {
                active_lanes[lane] = None;
            } else {
                active_lanes[lane] = Some(first_parent.clone());
            }
        } else {
            active_lanes[lane] = None;
        }

        for extra_parent in commit.parents.iter().skip(1) {
            let already = active_lanes
                .iter()
                .any(|s| s.as_deref() == Some(extra_parent.as_str()));
            if !already {
                let slot = allocate_slot(&mut active_lanes);
                active_lanes[slot] = Some(extra_parent.clone());
                max_lanes = max_lanes.max(active_lanes.len());
            }
        }

        while active_lanes.last().is_some_and(Option::is_none) {
            active_lanes.pop();
        }
    }

    max_lanes
}

fn allocate_slot(lanes: &mut Vec<Option<String>>) -> usize {
    if let Some(free) = lanes.iter().position(Option::is_none) {
        free
    } else {
        lanes.push(None);
        lanes.len() - 1
    }
}

/// Aggregate the past 365 UTC days of commits and cache atomically under `studio_dir`.
///
/// Cache invalidates automatically when `head_sha` or today's UTC calendar date changes.
///
/// # Errors
/// Returns [`StudioError`] on Git execution failures or cache I/O errors.
pub fn compute_heatmap_365(
    repo_dir: &Path,
    studio_dir: &Path,
    head_sha: &str,
) -> Result<HeatmapPayload, StudioError> {
    let today_days = today_utc_days();
    let today_ymd = format_days_ymd(today_days);
    let cache_path = studio_dir.join(HEATMAP_CACHE_FILE);

    if !head_sha.is_empty()
        && let Ok(raw) = fs::read_to_string(&cache_path)
        && let Ok(mut cached) = serde_json::from_str::<HeatmapPayload>(&raw)
        && cached.head_sha == head_sha
        && cached.days.len() == HEATMAP_DAYS
        && cached.days.last().is_some_and(|d| d.date == today_ymd)
    {
        cached.cached = true;
        return Ok(cached);
    }

    let start_days = today_days - (HEATMAP_DAYS as i64 - 1);
    // Buffer by 1 day before start so timezone offsets never clip commits on day 0.
    let since_arg = format!("{}T00:00:00Z", format_days_ymd(start_days - 1));
    let out = run_git_bounded(
        repo_dir,
        &[
            "log",
            "--since",
            &since_arg,
            "--date=short",
            "--pretty=format:%x1e%ad%x1f%s",
        ],
        LOG_TIMEOUT_MS,
        LOG_MAX_BYTES,
    )?;

    let mut counts: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
    if out.status_code == 0 {
        for rec in out.stdout.split('\x1e') {
            let trimmed = rec.trim_matches(|c| c == '\r' || c == '\n');
            if trimmed.is_empty() {
                continue;
            }
            let Some((date_raw, subj_raw)) = trimmed.split_once('\x1f') else {
                continue;
            };
            let date = date_raw.trim();
            let Some((y, m, d)) = parse_ymd(date) else {
                continue;
            };
            let day_idx = days_from_civil(y, m, d);
            if day_idx < start_days || day_idx > today_days {
                continue;
            }
            let entry = counts
                .entry(date.to_owned())
                .or_insert_with(|| (0, Vec::new()));
            entry.0 += 1;
            let subj = subj_raw.trim();
            if !subj.is_empty()
                && entry.1.len() < MAX_SUBJECTS_PER_DAY
                && !entry.1.iter().any(|s| s == subj)
            {
                entry.1.push(subj.to_owned());
            }
        }
    } else {
        let stderr_lower = out.stderr.to_ascii_lowercase();
        if !stderr_lower.contains("does not have any commits yet")
            && !stderr_lower.contains("bad default revision")
            && !stderr_lower.contains("bad revision")
            && !stderr_lower.contains("ambiguous argument")
        {
            return Err(StudioError::CommandFailed {
                cmd: "git log (heatmap)".to_owned(),
                detail: out.stderr.trim().to_owned(),
            });
        }
    }

    let max_per_day = counts.values().map(|(c, _)| *c).max().unwrap_or(0);
    let mut total_commits = 0usize;
    let mut active_days = 0usize;
    let mut days = Vec::with_capacity(HEATMAP_DAYS);

    for offset in 0..HEATMAP_DAYS {
        let day_date = format_days_ymd(start_days + offset as i64);
        let (count, top_subjects) = counts.remove(&day_date).unwrap_or((0, Vec::new()));
        if count > 0 {
            total_commits += count;
            active_days += 1;
        }
        let level = intensity_level(count, max_per_day);
        days.push(HeatmapDay {
            date: day_date,
            count,
            level,
            top_subjects,
        });
    }

    let (longest_streak, current_streak) = compute_streaks(&days);
    let payload = HeatmapPayload {
        head_sha: head_sha.to_owned(),
        total_commits,
        active_days,
        max_per_day,
        longest_streak,
        current_streak,
        days,
        cached: false,
    };

    if !head_sha.is_empty() {
        write_json_atomic(&cache_path, &payload)?;
    }

    Ok(payload)
}

fn intensity_level(count: usize, max_per_day: usize) -> u8 {
    if count == 0 || max_per_day == 0 {
        return 0;
    }
    let scaled = (count.saturating_mul(4)).div_ceil(max_per_day);
    u8::try_from(scaled.clamp(1, 4)).unwrap_or(4)
}

fn compute_streaks(days: &[HeatmapDay]) -> (usize, usize) {
    let mut longest = 0usize;
    let mut run = 0usize;
    for day in days {
        if day.count > 0 {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }

    // Allow trailing zero on today so morning sessions before first commit retain active streak.
    let mut end = days.len();
    if end > 0 && days[end - 1].count == 0 {
        end -= 1;
    }
    let mut current = 0usize;
    for day in days[..end].iter().rev() {
        if day.count > 0 {
            current += 1;
        } else {
            break;
        }
    }
    (longest, current)
}

/// Howard Hinnant's exact `civil_from_days` converting Unix epoch days to Gregorian `(Y, M, D)`.
pub(crate) fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y as i32, m as u32, d as u32)
}

/// Howard Hinnant's exact `days_from_civil` converting Gregorian `(Y, M, D)` to Unix epoch days.
pub(crate) fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = i64::from(y) - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(m);
    let d = u64::from(d);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Return current UTC Unix epoch day index.
pub(crate) fn today_utc_days() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    (secs / 86_400) as i64
}

/// Format a Unix epoch day index as `YYYY-MM-DD`.
pub(crate) fn format_days_ymd(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Return today's UTC calendar date as `YYYY-MM-DD`.
pub(crate) fn today_utc_ymd() -> String {
    format_days_ymd(today_utc_days())
}

/// Strictly parse and calendar-validate a `YYYY-MM-DD` date string.
pub(crate) fn parse_ymd(raw: &str) -> Option<(i32, u32, u32)> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let y: i32 = trimmed[0..4].parse().ok()?;
    let m: u32 = trimmed[5..7].parse().ok()?;
    let d: u32 = trimmed[8..10].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Round-trip rejects invalid calendar dates like 2025-02-29 or 2025-04-31.
    let (ry, rm, rd) = civil_from_days(days_from_civil(y, m, d));
    if (ry, rm, rd) == (y, m, d) {
        Some((y, m, d))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_exec::init_temp_git_repo;
    use std::fs;

    #[test]
    fn civil_date_math_handles_leap_years_and_validation() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(parse_ymd("2024-02-29"), Some((2024, 2, 29)));
        assert_eq!(parse_ymd("2025-02-29"), None);
        assert_eq!(parse_ymd("2000-02-29"), Some((2000, 2, 29)));
        assert_eq!(parse_ymd("1900-02-29"), None);
        assert_eq!(parse_ymd("2025-04-31"), None);

        for sample in [-719_468i64, -365, 0, 10_957, 19_782, 20_500] {
            let (y, m, d) = civil_from_days(sample);
            assert_eq!(days_from_civil(y, m, d), sample);
        }
    }

    #[test]
    fn reads_merge_dag_unicode_subjects_and_caches_heatmap() {
        let repo = init_temp_git_repo();
        let studio = tempfile::tempdir().unwrap();

        // Empty repo returns empty log gracefully.
        let empty = read_commit_log(repo.path(), None, 20, 0).unwrap();
        assert!(empty.commits.is_empty());
        assert!(!empty.has_more);

        fs::write(repo.path().join("base.txt"), "root\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "base.txt"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(
            repo.path(),
            &["commit", "-m", "feat: คอมมิตแรก | pipe test"],
            5_000,
            16_384,
        )
        .unwrap();

        let _ = run_git_bounded(repo.path(), &["checkout", "-b", "side"], 5_000, 16_384).unwrap();
        fs::write(repo.path().join("side.txt"), "branch\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "side.txt"], 5_000, 16_384).unwrap();
        let _ =
            run_git_bounded(repo.path(), &["commit", "-m", "side work"], 5_000, 16_384).unwrap();

        let _ = run_git_bounded(repo.path(), &["checkout", "-"], 5_000, 16_384).unwrap();
        fs::write(repo.path().join("main.txt"), "main\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "main.txt"], 5_000, 16_384).unwrap();
        let _ =
            run_git_bounded(repo.path(), &["commit", "-m", "main work"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(
            repo.path(),
            &["merge", "--no-ff", "side", "-m", "merge side"],
            5_000,
            16_384,
        )
        .unwrap();

        let page1 = read_commit_log(repo.path(), None, 2, 0).unwrap();
        assert_eq!(page1.commits.len(), 2);
        assert!(page1.has_more);
        assert_eq!(page1.commits[0].parents.len(), 2);

        let full = read_commit_log(repo.path(), None, 25, 0).unwrap();
        assert_eq!(full.commits.len(), 4);
        assert!(!full.has_more);
        assert!(full.total_lanes >= 2);
        assert!(
            full.commits
                .iter()
                .any(|c| c.subject.contains("คอมมิตแรก | pipe test"))
        );

        let head_sha = full.commits[0].sha.clone();
        let hm1 = compute_heatmap_365(repo.path(), studio.path(), &head_sha).unwrap();
        assert!(!hm1.cached);
        assert_eq!(hm1.days.len(), 365);
        assert_eq!(hm1.total_commits, 4);
        assert_eq!(hm1.active_days, 1);
        assert_eq!(hm1.current_streak, 1);
        assert_eq!(hm1.longest_streak, 1);

        let hm2 = compute_heatmap_365(repo.path(), studio.path(), &head_sha).unwrap();
        assert!(hm2.cached);
        assert_eq!(hm2.total_commits, hm1.total_commits);

        // Changing HEAD SHA invalidates cache cleanly.
        let hm3 = compute_heatmap_365(repo.path(), studio.path(), "different_sha_000").unwrap();
        assert!(!hm3.cached);

        // Reject option-injection refs.
        assert!(matches!(
            read_commit_log(repo.path(), Some("--exec=evil"), 10, 0),
            Err(StudioError::InvalidInput(_))
        ));

        // Exact day drill-down matches heatmap bucket.
        let today = format_days_ymd(today_utc_days());
        let day_hits = read_commits_for_date(repo.path(), &today, 50).unwrap();
        assert_eq!(day_hits.len(), 4);
        assert!(read_commits_for_date(repo.path(), "not-a-date", 10).is_err());
    }
}
