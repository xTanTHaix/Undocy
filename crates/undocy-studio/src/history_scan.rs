//! Streaming Git history secret scanner inspired by `devpulse-logbook/core/history_scan.py`.
//!
//! Security invariants:
//! - Streams `git log -p` in 64 KiB chunks and kills the child immediately once `max_bytes` hits.
//! - Skips lines longer than `2048` characters (minified bundles) and binary file extensions.
//! - Scans only added `+` lines (excluding `+++` headers).
//! - Persists ONLY redacted previews into `studio_dir/history_secrets.json`; raw secrets never
//!   touch disk or logs.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::diff_engine::{detect_and_redact_line, parse_hunk_header};
use crate::git_exec::run_git_streaming;
use crate::{StudioError, now_rfc3339, write_json_atomic};

/// Default streaming byte budget for history secret scanning (`16 MiB`).
pub const DEFAULT_MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;

const SCAN_TIMEOUT_MS: u64 = 30_000;
const MAX_LINE_BYTES: usize = 2048;
const MAX_PREVIEW_CHARS: usize = 120;
const REPORT_FILENAME: &str = "history_secrets.json";

const BINARY_SUFFIXES: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz", ".zip", ".tar", ".gz",
    ".7z", ".rar", ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".exe", ".dll", ".so", ".dylib",
    ".pyd", ".pyc", ".class", ".jar", ".wasm", ".mp3", ".mp4", ".wav", ".mov", ".avi", ".sqlite",
    ".db", ".bin", ".o", ".a", ".rlib",
];

/// Single redacted secret-history finding discovered in an added commit diff line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistorySecretFinding {
    /// Full commit SHA introducing the line.
    pub sha: String,
    /// Author ISO-8601 timestamp of the commit.
    pub committed_at: String,
    /// Repository-relative POSIX file path.
    pub file: String,
    /// 1-based line number in the added commit version.
    pub line: u32,
    /// Scanner rule identifier (`provider_api_key`, `github_token`, `private_key_header`, etc.).
    pub rule_id: String,
    /// Severity level (`critical`, `high`, or `medium`).
    pub severity: String,
    /// Strictly redacted single-line preview (never contains raw secret values).
    pub preview_redacted: String,
}

/// Summary report persisted to `studio_dir/history_secrets.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistorySecretReport {
    /// Total stdout bytes consumed from `git log -p`.
    pub scanned_bytes: usize,
    /// Total non-merge commits inspected.
    pub scanned_commits: usize,
    /// True when scan stopped early due to `max_bytes`.
    pub truncated: bool,
    /// Deduplicated, strictly redacted findings.
    pub findings: Vec<HistorySecretFinding>,
    /// Live UTC RFC 3339 timestamp when scan completed.
    pub scanned_at: String,
}

struct ScanState {
    scanned_bytes: usize,
    scanned_commits: usize,
    line_buf: Vec<u8>,
    skip_rest_of_line: bool,
    current_sha: String,
    current_date: String,
    current_file: String,
    skip_file: bool,
    in_hunk: bool,
    new_line: u32,
    seen: BTreeSet<(String, String, u32, String)>,
    findings: Vec<HistorySecretFinding>,
}

impl ScanState {
    fn new() -> Self {
        Self {
            scanned_bytes: 0,
            scanned_commits: 0,
            line_buf: Vec::with_capacity(512),
            skip_rest_of_line: false,
            current_sha: String::new(),
            current_date: String::new(),
            current_file: String::new(),
            skip_file: false,
            in_hunk: false,
            new_line: 0,
            seen: BTreeSet::new(),
            findings: Vec::new(),
        }
    }

    fn ingest_chunk(&mut self, chunk: &[u8]) {
        self.scanned_bytes = self.scanned_bytes.saturating_add(chunk.len());
        let mut start = 0usize;
        for (idx, &byte) in chunk.iter().enumerate() {
            if byte == b'\n' {
                if !self.skip_rest_of_line {
                    let slice = &chunk[start..idx];
                    if self.line_buf.len().saturating_add(slice.len()) <= MAX_LINE_BYTES {
                        self.line_buf.extend_from_slice(slice);
                        self.process_line();
                    }
                }
                self.line_buf.clear();
                self.skip_rest_of_line = false;
                start = idx + 1;
            }
        }
        if start < chunk.len() && !self.skip_rest_of_line {
            let tail = &chunk[start..];
            if self.line_buf.len().saturating_add(tail.len()) > MAX_LINE_BYTES {
                self.line_buf.clear();
                self.skip_rest_of_line = true;
            } else {
                self.line_buf.extend_from_slice(tail);
            }
        }
    }

    fn finish(&mut self) {
        if !self.skip_rest_of_line && !self.line_buf.is_empty() {
            self.process_line();
        }
        self.line_buf.clear();
    }

    fn process_line(&mut self) {
        let lossy = String::from_utf8_lossy(&self.line_buf);
        let line = lossy.trim_end_matches('\r');

        if let Some(meta) = line.strip_prefix("@@@") {
            let mut parts = meta.splitn(2, ' ');
            self.current_sha = parts.next().unwrap_or("").trim().to_owned();
            self.current_date = parts.next().unwrap_or("").trim().to_owned();
            self.current_file.clear();
            self.skip_file = false;
            self.in_hunk = false;
            self.new_line = 0;
            if !self.current_sha.is_empty() {
                self.scanned_commits += 1;
            }
            return;
        }

        if line.starts_with("diff --git ") {
            self.in_hunk = false;
            self.skip_file = false;
            self.current_file.clear();
            return;
        }

        if let Some(path_raw) = line.strip_prefix("+++ ") {
            let trimmed = path_raw.trim().trim_matches('"');
            if trimmed == "/dev/null" {
                self.current_file.clear();
                self.skip_file = true;
            } else {
                let rel = trimmed
                    .strip_prefix("b/")
                    .unwrap_or(trimmed)
                    .replace('\\', "/");
                self.skip_file = is_binary_suffix(&rel);
                self.current_file = rel;
            }
            self.in_hunk = false;
            return;
        }

        if line == "GIT binary patch" || line.starts_with("Binary files ") {
            self.skip_file = true;
            self.in_hunk = false;
            return;
        }

        if let Some((_old_start, new_start)) = parse_hunk_header(line) {
            self.new_line = new_start;
            self.in_hunk = true;
            return;
        }

        if !self.in_hunk || self.skip_file || self.current_file.is_empty() {
            return;
        }

        if let Some(added) = line.strip_prefix('+') {
            if let Some((rule_id, severity, redacted)) =
                detect_and_redact_line(&self.current_file, added)
            {
                let key = (
                    self.current_sha.clone(),
                    self.current_file.clone(),
                    self.new_line,
                    rule_id.clone(),
                );
                if self.seen.insert(key) {
                    self.findings.push(HistorySecretFinding {
                        sha: self.current_sha.clone(),
                        committed_at: self.current_date.clone(),
                        file: self.current_file.clone(),
                        line: self.new_line,
                        rule_id,
                        severity,
                        preview_redacted: truncate_chars(&redacted, MAX_PREVIEW_CHARS),
                    });
                }
            }
            self.new_line = self.new_line.saturating_add(1);
        } else if line.starts_with(' ') {
            self.new_line = self.new_line.saturating_add(1);
        }
    }
}

fn is_binary_suffix(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    BINARY_SUFFIXES.iter().any(|ext| lower.ends_with(ext))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

/// Stream Git commit patches in 64 KiB chunks to detect leaked secrets across history.
///
/// Writes only strictly redacted findings atomically into `studio_dir/history_secrets.json`.
///
/// # Errors
/// Returns [`StudioError`] if Git is unavailable, `repo_dir` is missing, or writing fails.
pub fn scan_git_history_secrets(
    repo_dir: &Path,
    studio_dir: &Path,
    max_bytes: usize,
) -> Result<HistorySecretReport, StudioError> {
    let budget = if max_bytes == 0 {
        DEFAULT_MAX_SCAN_BYTES
    } else {
        max_bytes
    };
    let mut state = ScanState::new();

    let (status_code, truncated) = run_git_streaming(
        repo_dir,
        &[
            "log",
            "-p",
            "--no-merges",
            "--no-color",
            "--no-ext-diff",
            "--pretty=format:@@@%H %aI",
        ],
        SCAN_TIMEOUT_MS,
        budget,
        &mut |chunk| {
            state.ingest_chunk(chunk);
            true
        },
    )?;
    state.finish();

    // Non-zero status on an empty unborn repo produces zero commits and zero bytes; tolerate cleanly.
    if status_code != 0 && !truncated && state.scanned_commits > 0 {
        return Err(StudioError::CommandFailed {
            cmd: "git log -p".to_owned(),
            detail: format!("exit status {status_code}"),
        });
    }

    let report = HistorySecretReport {
        scanned_bytes: state.scanned_bytes,
        scanned_commits: state.scanned_commits,
        truncated,
        findings: state.findings,
        scanned_at: now_rfc3339(),
    };
    write_json_atomic(&studio_dir.join(REPORT_FILENAME), &report)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_exec::{init_temp_git_repo, run_git_bounded};
    use std::fs;

    #[test]
    fn detects_deleted_secret_without_persisting_raw_value_and_respects_budget() {
        let repo = init_temp_git_repo();
        let studio = tempfile::tempdir().unwrap();

        let fake_key = ["s", "k", "-", "Z1Y2X3W4V5U6T7S8R9Q0P1O2"].concat();
        fs::write(
            repo.path().join("config.py"),
            format!("API_KEY = \"{fake_key}\"\n"),
        )
        .unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "config.py"], 5_000, 16_384).unwrap();
        let _ =
            run_git_bounded(repo.path(), &["commit", "-m", "oops secret"], 5_000, 16_384).unwrap();

        // Remove secret in a subsequent commit; history scan must STILL catch it.
        fs::write(
            repo.path().join("config.py"),
            "API_KEY = os.getenv('API_KEY')\n",
        )
        .unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "config.py"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(
            repo.path(),
            &["commit", "-m", "remove secret"],
            5_000,
            16_384,
        )
        .unwrap();

        // Add binary suffix and overlong line that must be ignored.
        fs::write(
            repo.path().join("asset.png"),
            format!("API_KEY = \"{fake_key}\"\n"),
        )
        .unwrap();
        let long_line = format!("{} \"{}\"\n", "x".repeat(2200), fake_key);
        fs::write(repo.path().join("bundle.js"), long_line).unwrap();
        let _ = run_git_bounded(
            repo.path(),
            &["add", "--", "asset.png", "bundle.js"],
            5_000,
            16_384,
        )
        .unwrap();
        let _ = run_git_bounded(
            repo.path(),
            &["commit", "-m", "binary and minified"],
            5_000,
            16_384,
        )
        .unwrap();

        let report =
            scan_git_history_secrets(repo.path(), studio.path(), DEFAULT_MAX_SCAN_BYTES).unwrap();
        assert!(!report.truncated);
        assert_eq!(report.scanned_commits, 3);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].file, "config.py");
        assert_eq!(report.findings[0].line, 1);
        assert_eq!(report.findings[0].rule_id, "provider_api_key");

        let disk_json = fs::read_to_string(studio.path().join(REPORT_FILENAME)).unwrap();
        assert!(!disk_json.contains(&fake_key));
        assert!(disk_json.contains("[REDACTED]"));

        // Verify byte budget truncation works.
        let truncated = scan_git_history_secrets(repo.path(), studio.path(), 128).unwrap();
        assert!(truncated.truncated);
        assert!(truncated.scanned_bytes <= 128);
    }

    #[test]
    fn empty_repo_scans_cleanly() {
        let repo = init_temp_git_repo();
        let studio = tempfile::tempdir().unwrap();
        let report =
            scan_git_history_secrets(repo.path(), studio.path(), DEFAULT_MAX_SCAN_BYTES).unwrap();
        assert_eq!(report.scanned_commits, 0);
        assert!(report.findings.is_empty());
        assert!(!report.truncated);
    }
}
