//! Bounded unified diff parser and secret-redaction helper.
//!
//! Security invariants:
//! - Hard byte cap (`MAX_DIFF_BYTES = 512 KiB`) prevents memory blowup on massive diffs.
//! - User-supplied refs and file filters are validated against option injection and `BUG-RS-002`.
//! - Every diff content line passes through [`redact_diff_text`] before leaving the Rust engine.

use std::path::Path;

use serde::{Deserialize, Serialize};
use undocy_discover::scan_source_for_secrets;

use crate::git_exec::run_git_bounded;
use crate::{StudioError, validate_git_ref, validate_repo_rel_path};

/// Maximum diff payload bytes read from Git before truncating (`512 KiB`).
pub const MAX_DIFF_BYTES: usize = 512 * 1024;
const DIFF_TIMEOUT_MS: u64 = 10_000;

/// High-confidence secret token prefixes checked even inside comments.
const TOKEN_PREFIXES: &[(&str, &str, usize)] = &[
    ("github_pat_", "github_token", 24),
    ("ghp_", "github_token", 24),
    ("xoxb-", "slack_token", 24),
    ("AKIA", "aws_access_key", 20),
    ("sk-", "provider_api_key", 24),
];

/// Line classification within a unified diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    /// Unchanged context line (` `).
    Context,
    /// Added line (`+`).
    Add,
    /// Deleted line (`-`).
    Del,
    /// Metadata line (e.g. `\ No newline at end of file`).
    Meta,
}

/// Single parsed diff line with optional old/new line numbers and redaction flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    /// Kind of line (`context`, `add`, `del`, `meta`).
    pub kind: DiffLineKind,
    /// 1-based line number in the old file (`None` for additions/meta).
    pub old_line: Option<u32>,
    /// 1-based line number in the new file (`None` for deletions/meta).
    pub new_line: Option<u32>,
    /// Diff line text (prefix stripped) with any detected secret strictly redacted.
    pub text: String,
    /// True when secret redaction replaced content on this line.
    pub redacted: bool,
}

/// Single unified diff hunk (`@@ -a,b +c,d @@`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    /// Full `@@ ... @@` hunk header text.
    pub header: String,
    /// Starting 1-based line number in the old file.
    pub old_start: u32,
    /// Starting 1-based line number in the new file.
    pub new_start: u32,
    /// Ordered diff lines belonging to this hunk.
    pub lines: Vec<DiffLine>,
}

/// Structured diff representation for one changed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiff {
    /// Old repository-relative path (or `/dev/null` for added files).
    pub old_path: String,
    /// New repository-relative path (or `/dev/null` for deleted files).
    pub new_path: String,
    /// File status (`added`, `deleted`, `renamed`, or `modified`).
    pub status: String,
    /// True when Git reported a binary file patch.
    pub is_binary: bool,
    /// Number of added lines in this file.
    pub additions: usize,
    /// Number of deleted lines in this file.
    pub deletions: usize,
    /// Parsed hunks (empty for binary or pure rename diffs).
    pub hunks: Vec<DiffHunk>,
}

/// Top-level structured diff payload returned to Studio's Diff viewer and PR snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffPayload {
    /// Structured per-file diffs.
    pub files: Vec<FileDiff>,
    /// Total added lines across all files.
    pub total_additions: usize,
    /// Total deleted lines across all files.
    pub total_deletions: usize,
    /// True when raw Git diff hit [`MAX_DIFF_BYTES`].
    pub truncated: bool,
    /// Total diff lines where potential secrets were redacted.
    pub secret_hits: usize,
}

/// Detect and mask potential secret literals on a single source/diff line.
///
/// Combines `undocy_discover::scan_source_for_secrets` with targeted token/PEM masking so
/// comments or accidentally committed credentials never leak raw material into UI or disk caches.
#[must_use]
pub fn redact_diff_text(line: &str) -> (String, bool) {
    if let Some((_rule_id, _severity, masked)) = detect_and_redact_line("diff_line.txt", line) {
        (masked, true)
    } else {
        (line.to_owned(), false)
    }
}

/// Shared line-level detector returning `(rule_id, severity, redacted_line)` when a secret hits.
pub(crate) fn detect_and_redact_line(file: &str, line: &str) -> Option<(String, String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Rule 1: Private key PEM header (even when prefixed by comment markers).
    if trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----") {
        return Some((
            "private_key_header".to_owned(),
            "critical".to_owned(),
            "[REDACTED private key header]".to_owned(),
        ));
    }

    // Rule 2: High-confidence provider token prefixes (even inside comments).
    if let Some((rule_id, masked)) = redact_known_token_prefixes(line) {
        return Some((rule_id.to_owned(), "high".to_owned(), masked));
    }

    // Rule 3: Reuse undocy-discover's secret scanner using a non-forbidden virtual filename so
    // history scans catch literals accidentally committed inside historical `.env` blobs too.
    let _ = file;
    let findings = scan_source_for_secrets("studio_virtual_scan.txt", line);
    let first = findings.first()?;
    let rule_id = first.rule_id.clone();
    let severity = match rule_id.as_str() {
        "private_key_header" => "critical",
        "provider_api_key" | "aws_access_key" | "github_token" | "slack_token" => "high",
        _ => "medium",
    }
    .to_owned();

    let masked = redact_assignment_literal(line).unwrap_or_else(|| "[REDACTED]".to_owned());
    Some((rule_id, severity, masked))
}

fn redact_known_token_prefixes(line: &str) -> Option<(&'static str, String)> {
    let mut hit_rule: Option<&'static str> = None;
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;

    for (start, ch) in line.char_indices() {
        if start < cursor {
            continue;
        }
        let is_tok = ch.is_ascii_alphanumeric() || ch == '_' || ch == '-';
        if !is_tok {
            out.push(ch);
            cursor = start + ch.len_utf8();
            continue;
        }
        let rest = &line[start..];
        let tok_len = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .unwrap_or(rest.len());
        let token = &rest[..tok_len];
        let mut matched: Option<&'static str> = None;
        for &(prefix, rule_id, min_len) in TOKEN_PREFIXES {
            if token.starts_with(prefix) && token.len() >= min_len && is_mixed_entropy(token) {
                matched = Some(rule_id);
                break;
            }
        }
        if let Some(rule_id) = matched {
            if hit_rule.is_none() {
                hit_rule = Some(rule_id);
            }
            out.push_str("[REDACTED]");
        } else {
            out.push_str(token);
        }
        cursor = start + tok_len;
    }

    hit_rule.map(|r| (r, out))
}

fn redact_assignment_literal(line: &str) -> Option<String> {
    let sep_idx = line.find('=').or_else(|| line.find(':'))?;
    let lhs = &line[..sep_idx + 1];
    let rhs = &line[sep_idx + 1..];
    let leading_ws_len = rhs.len() - rhs.trim_start().len();
    let rhs_trim = &rhs[leading_ws_len..];
    let quote = rhs_trim.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let after_open = &rhs_trim[1..];
    let close_rel = after_open.find(quote)?;
    let tail = &after_open[close_rel + 1..];
    Some(format!(
        "{lhs}{}{quote}[REDACTED]{quote}{tail}",
        &rhs[..leading_ws_len]
    ))
}

fn is_mixed_entropy(token: &str) -> bool {
    let has_alpha = token.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = token.chars().any(|c| c.is_ascii_digit());
    has_alpha && has_digit
}

/// Read the working-tree (`staged = false`) or index (`staged = true`) unified diff.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] on unsafe `file_filter`, [`StudioError::NotGitRepo`],
/// [`StudioError::Timeout`], or [`StudioError::CommandFailed`].
pub fn read_working_diff(
    repo_dir: &Path,
    staged: bool,
    file_filter: Option<&str>,
) -> Result<DiffPayload, StudioError> {
    let clean_filter = file_filter.map(validate_repo_rel_path).transpose()?;
    let mut args = vec!["diff", "--no-color", "--no-ext-diff", "-M"];
    if staged {
        args.push("--cached");
    }
    if let Some(ref f) = clean_filter {
        args.push("--");
        args.push(f.as_str());
    }

    let out = run_git_bounded(repo_dir, &args, DIFF_TIMEOUT_MS, MAX_DIFF_BYTES)?;
    if out.status_code != 0 && !out.truncated {
        return Err(StudioError::CommandFailed {
            cmd: "git diff".to_owned(),
            detail: out.stderr.trim().to_owned(),
        });
    }
    Ok(parse_unified_diff(&out.stdout, out.truncated))
}

/// Read the diff for a single commit (`sha_b = None`, supporting root commits) or a range
/// between `sha_a` and `sha_b`.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] for invalid refs/paths or [`StudioError::CommandFailed`]
/// if Git rejects the revision.
pub fn read_commit_diff(
    repo_dir: &Path,
    sha_a: &str,
    sha_b: Option<&str>,
    file_filter: Option<&str>,
) -> Result<DiffPayload, StudioError> {
    let clean_a = validate_git_ref(sha_a)?;
    let clean_b = sha_b.map(validate_git_ref).transpose()?;
    let clean_filter = file_filter.map(validate_repo_rel_path).transpose()?;

    let mut args: Vec<&str> = Vec::new();
    if let Some(ref b) = clean_b {
        args.extend_from_slice(&["diff", "--no-color", "--no-ext-diff", "-M", &clean_a, b]);
    } else {
        args.extend_from_slice(&[
            "show",
            "-m",
            "--first-parent",
            "--no-color",
            "--no-ext-diff",
            "-M",
            "--format=",
            "--patch",
            &clean_a,
        ]);
    }
    if let Some(ref f) = clean_filter {
        args.push("--");
        args.push(f.as_str());
    }

    let out = run_git_bounded(repo_dir, &args, DIFF_TIMEOUT_MS, MAX_DIFF_BYTES)?;
    if out.status_code != 0 && !out.truncated {
        return Err(StudioError::CommandFailed {
            cmd: if clean_b.is_some() {
                "git diff"
            } else {
                "git show"
            }
            .to_owned(),
            detail: out.stderr.trim().to_owned(),
        });
    }
    Ok(parse_unified_diff(&out.stdout, out.truncated))
}

/// Read the three-dot merge-base diff (`base_ref...head_ref`) for Local PR snapshots so unrelated
/// commits advancing `base_ref` after branching never pollute the PR diff.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] for invalid refs/paths or [`StudioError::CommandFailed`]
/// if Git rejects the range.
pub fn read_pr_diff(
    repo_dir: &Path,
    base_ref: &str,
    head_ref: &str,
    file_filter: Option<&str>,
) -> Result<DiffPayload, StudioError> {
    let clean_base = validate_git_ref(base_ref)?;
    let clean_head = validate_git_ref(head_ref)?;
    let clean_filter = file_filter.map(validate_repo_rel_path).transpose()?;
    let range_spec = format!("{clean_base}...{clean_head}");

    let mut args: Vec<&str> = vec!["diff", "--no-color", "--no-ext-diff", "-M", &range_spec];
    if let Some(ref f) = clean_filter {
        args.push("--");
        args.push(f.as_str());
    }

    let out = run_git_bounded(repo_dir, &args, DIFF_TIMEOUT_MS, MAX_DIFF_BYTES)?;
    if out.status_code != 0 && !out.truncated {
        return Err(StudioError::CommandFailed {
            cmd: "git diff".to_owned(),
            detail: out.stderr.trim().to_owned(),
        });
    }
    Ok(parse_unified_diff(&out.stdout, out.truncated))
}

/// Parse raw unified `git diff` output into structured [`DiffPayload`] with secret redaction.
pub(crate) fn parse_unified_diff(raw: &str, truncated: bool) -> DiffPayload {
    let mut files: Vec<FileDiff> = Vec::new();
    let mut current_file: Option<FileDiff> = None;
    let mut current_hunk: Option<DiffHunk> = None;
    let mut old_cursor: u32 = 0;
    let mut new_cursor: u32 = 0;
    let mut total_additions = 0usize;
    let mut total_deletions = 0usize;
    let mut secret_hits = 0usize;

    let flush_hunk = |file: &mut Option<FileDiff>, hunk: &mut Option<DiffHunk>| {
        if let (Some(f), Some(h)) = (file.as_mut(), hunk.take()) {
            f.hunks.push(h);
        }
    };
    let flush_file =
        |files: &mut Vec<FileDiff>, file: &mut Option<FileDiff>, hunk: &mut Option<DiffHunk>| {
            flush_hunk(file, hunk);
            if let Some(f) = file.take() {
                files.push(f);
            }
        };

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');

        if let Some(rest) = line.strip_prefix("diff --git ") {
            flush_file(&mut files, &mut current_file, &mut current_hunk);
            let (old_path, new_path) = parse_diff_git_header(rest);
            current_file = Some(FileDiff {
                old_path,
                new_path,
                status: "modified".to_owned(),
                is_binary: false,
                additions: 0,
                deletions: 0,
                hunks: Vec::new(),
            });
            continue;
        }

        let Some(file) = current_file.as_mut() else {
            continue;
        };

        if current_hunk.is_none() {
            if line.starts_with("new file mode ") {
                file.status = "added".to_owned();
                continue;
            }
            if line.starts_with("deleted file mode ") {
                file.status = "deleted".to_owned();
                continue;
            }
            if let Some(path) = line.strip_prefix("rename from ") {
                file.status = "renamed".to_owned();
                file.old_path = path.trim().replace('\\', "/");
                continue;
            }
            if let Some(path) = line.strip_prefix("rename to ") {
                file.status = "renamed".to_owned();
                file.new_path = path.trim().replace('\\', "/");
                continue;
            }
            if let Some(path) = line.strip_prefix("--- ") {
                let p = strip_diff_prefix(path);
                if p == "/dev/null" {
                    file.status = "added".to_owned();
                }
                file.old_path = p;
                continue;
            }
            if let Some(path) = line.strip_prefix("+++ ") {
                let p = strip_diff_prefix(path);
                if p == "/dev/null" {
                    file.status = "deleted".to_owned();
                }
                file.new_path = p;
                continue;
            }
            if line.starts_with("Binary files ") || line == "GIT binary patch" {
                file.is_binary = true;
                continue;
            }
        }

        if let Some((old_start, new_start)) = parse_hunk_header(line) {
            flush_hunk(&mut current_file, &mut current_hunk);
            old_cursor = old_start;
            new_cursor = new_start;
            current_hunk = Some(DiffHunk {
                header: line.to_owned(),
                old_start,
                new_start,
                lines: Vec::new(),
            });
            continue;
        }

        let Some(hunk) = current_hunk.as_mut() else {
            if line.starts_with("Binary files ") || line == "GIT binary patch" {
                file.is_binary = true;
            }
            continue;
        };

        if let Some(content) = line.strip_prefix('+') {
            let (text, redacted) = redact_diff_text(content);
            if redacted {
                secret_hits += 1;
            }
            hunk.lines.push(DiffLine {
                kind: DiffLineKind::Add,
                old_line: None,
                new_line: Some(new_cursor),
                text,
                redacted,
            });
            new_cursor = new_cursor.saturating_add(1);
            file.additions += 1;
            total_additions += 1;
        } else if let Some(content) = line.strip_prefix('-') {
            let (text, redacted) = redact_diff_text(content);
            if redacted {
                secret_hits += 1;
            }
            hunk.lines.push(DiffLine {
                kind: DiffLineKind::Del,
                old_line: Some(old_cursor),
                new_line: None,
                text,
                redacted,
            });
            old_cursor = old_cursor.saturating_add(1);
            file.deletions += 1;
            total_deletions += 1;
        } else if let Some(content) = line.strip_prefix(' ') {
            let (text, redacted) = redact_diff_text(content);
            if redacted {
                secret_hits += 1;
            }
            hunk.lines.push(DiffLine {
                kind: DiffLineKind::Context,
                old_line: Some(old_cursor),
                new_line: Some(new_cursor),
                text,
                redacted,
            });
            old_cursor = old_cursor.saturating_add(1);
            new_cursor = new_cursor.saturating_add(1);
        } else if line.starts_with('\\') {
            hunk.lines.push(DiffLine {
                kind: DiffLineKind::Meta,
                old_line: None,
                new_line: None,
                text: line.to_owned(),
                redacted: false,
            });
        }
    }

    flush_file(&mut files, &mut current_file, &mut current_hunk);

    DiffPayload {
        files,
        total_additions,
        total_deletions,
        truncated,
        secret_hits,
    }
}

fn parse_cquoted_token(s: &str) -> Option<(String, &str)> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = s[1..].char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            let (_, escaped) = chars.next()?;
            match escaped {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                't' => out.push('\t'),
                'n' => out.push('\n'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else if ch == '"' {
            let rest = s[1 + idx + ch.len_utf8()..].trim_start();
            return Some((out, rest));
        } else {
            out.push(ch);
        }
    }
    None
}

fn parse_diff_git_header(rest: &str) -> (String, String) {
    if rest.starts_with('"')
        && let Some((a_tok, after_a)) = parse_cquoted_token(rest)
    {
        if after_a.starts_with('"')
            && let Some((b_tok, _)) = parse_cquoted_token(after_a)
        {
            return (strip_diff_prefix(&a_tok), strip_diff_prefix(&b_tok));
        }
        return (strip_diff_prefix(&a_tok), strip_diff_prefix(after_a));
    }
    // Prefer a symmetric split when filenames themselves contain literal `" b/"`.
    let mut first_split: Option<(String, String)> = None;
    let mut search_from = 0usize;
    while let Some(rel_pos) = rest[search_from..].find(" b/") {
        let pos = search_from + rel_pos;
        let left = strip_diff_prefix(&rest[..pos]);
        let right = rest[pos + 3..].trim().replace('\\', "/");
        if left == right {
            return (left, right);
        }
        if first_split.is_none() {
            first_split = Some((left, right));
        }
        search_from = pos + 3;
    }
    if let Some(pair) = first_split {
        return pair;
    }
    let mut parts = rest.split_whitespace();
    let a = parts.next().unwrap_or("");
    let b = parts.next().unwrap_or(a);
    (strip_diff_prefix(a), strip_diff_prefix(b))
}

fn strip_diff_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed == "/dev/null" {
        return "/dev/null".to_owned();
    }
    trimmed
        .strip_prefix("a/")
        .or_else(|| trimmed.strip_prefix("b/"))
        .unwrap_or(trimmed)
        .replace('\\', "/")
}

/// Parse `@@ -old[,count] +new[,count] @@` into `(old_start, new_start)`.
pub(crate) fn parse_hunk_header(line: &str) -> Option<(u32, u32)> {
    let rest = line.strip_prefix("@@ -")?;
    let (old_part, after_old) = rest.split_once(" +")?;
    let (new_part, _tail) = after_old.split_once(" @@")?;
    let old_start = old_part.split(',').next()?.parse::<u32>().ok()?;
    let new_start = new_part.split(',').next()?.parse::<u32>().ok()?;
    Some((old_start, new_start))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_exec::init_temp_git_repo;
    use std::fs;

    #[test]
    fn redacts_tokens_assignments_and_pem_headers_without_leaking() {
        let fake_key = ["s", "k", "-", "9A8B7C6D5E4F3G2H1J0K9L8M"].concat();
        let fake_pwd = ["Sup", "erSec", "ret9988"].concat();
        let fake_pem = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();

        let (m1, r1) = redact_diff_text(&format!("// api_key = \"{fake_key}\""));
        assert!(r1);
        assert!(!m1.contains(&fake_key));
        assert!(m1.contains("[REDACTED]"));

        let (m2, r2) = redact_diff_text(&format!("db_password = \"{fake_pwd}\""));
        assert!(r2);
        assert!(!m2.contains(&fake_pwd));
        assert!(m2.contains("db_password = \"[REDACTED]\""));

        let (m3, r3) = redact_diff_text(&fake_pem);
        assert!(r3);
        assert!(m3.contains("[REDACTED"));

        let (m4, r4) = redact_diff_text("let count = 42;");
        assert!(!r4);
        assert_eq!(m4, "let count = 42;");
    }

    #[test]
    fn reads_root_commit_rename_binary_and_redacted_working_diff() {
        let repo = init_temp_git_repo();
        let fake_key = ["g", "h", "p", "_", "AbCdEfGhIjKlMnOpQrStUvWx1234"].concat();
        fs::write(repo.path().join("old.txt"), "line1\nline2\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "old.txt"], 5_000, 16_384).unwrap();
        let _ =
            run_git_bounded(repo.path(), &["commit", "-m", "root commit"], 5_000, 16_384).unwrap();
        let root_sha = run_git_bounded(repo.path(), &["rev-parse", "HEAD"], 5_000, 4096)
            .unwrap()
            .stdout
            .trim()
            .to_owned();

        // Root commit diff (sha_b = None).
        let root_diff = read_commit_diff(repo.path(), &root_sha, None, None).unwrap();
        assert_eq!(root_diff.files.len(), 1);
        assert_eq!(root_diff.files[0].status, "added");
        assert_eq!(root_diff.total_additions, 2);
        assert_eq!(root_diff.files[0].hunks[0].lines[0].new_line, Some(1));

        // Rename + binary commit.
        let _ = run_git_bounded(
            repo.path(),
            &["mv", "--", "old.txt", "renamed.txt"],
            5_000,
            16_384,
        )
        .unwrap();
        fs::write(repo.path().join("blob.bin"), [0u8, 159, 146, 150, 0, 255]).unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "blob.bin"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(
            repo.path(),
            &["commit", "-m", "rename and binary"],
            5_000,
            16_384,
        )
        .unwrap();
        let head_sha = run_git_bounded(repo.path(), &["rev-parse", "HEAD"], 5_000, 4096)
            .unwrap()
            .stdout
            .trim()
            .to_owned();

        let range = read_commit_diff(repo.path(), &root_sha, Some(&head_sha), None).unwrap();
        assert!(
            range
                .files
                .iter()
                .any(|f| f.status == "renamed" && f.new_path == "renamed.txt")
        );
        assert!(
            range
                .files
                .iter()
                .any(|f| f.new_path == "blob.bin" && f.is_binary)
        );

        // Working tree diff with secret redaction & BUG-RS-002 path guard.
        fs::write(
            repo.path().join("renamed.txt"),
            format!("line1\r\ntoken = \"{fake_key}\"\r\n"),
        )
        .unwrap();
        let wd = read_working_diff(repo.path(), false, Some("renamed.txt")).unwrap();
        assert_eq!(wd.secret_hits, 1);
        let json = serde_json::to_string(&wd).unwrap();
        assert!(!json.contains(&fake_key));

        assert!(matches!(
            read_working_diff(repo.path(), false, Some(r"L:\Tool\Undocy\foo.rs")),
            Err(StudioError::InvalidInput(_))
        ));
    }

    #[test]
    fn truncates_huge_working_diff_cleanly() {
        let repo = init_temp_git_repo();
        fs::write(repo.path().join("huge.txt"), "seed\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "huge.txt"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(repo.path(), &["commit", "-m", "seed"], 5_000, 16_384).unwrap();

        let mut big = String::with_capacity(700 * 1024);
        for i in 0..15_000 {
            big.push_str(&format!("line {i:05} padding_payload_for_diff_budget\n"));
        }
        fs::write(repo.path().join("huge.txt"), &big).unwrap();
        let wd = read_working_diff(repo.path(), false, None).unwrap();
        assert!(wd.truncated);
    }

    #[test]
    fn handles_merge_commit_three_dot_pr_diff_and_tricky_headers() {
        assert_eq!(
            parse_diff_git_header("a/dir b/file.rs b/dir b/file.rs"),
            ("dir b/file.rs".to_owned(), "dir b/file.rs".to_owned())
        );
        assert_eq!(
            parse_diff_git_header("\"a/my b/file.rs\" \"b/my b/file.rs\""),
            ("my b/file.rs".to_owned(), "my b/file.rs".to_owned())
        );

        let repo = init_temp_git_repo();
        fs::write(repo.path().join("base.txt"), "seed\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "base.txt"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(repo.path(), &["commit", "-m", "seed"], 5_000, 16_384).unwrap();
        let default_branch = run_git_bounded(
            repo.path(),
            &["rev-parse", "--abbrev-ref", "HEAD"],
            5_000,
            4096,
        )
        .unwrap()
        .stdout
        .trim()
        .to_owned();

        // Create feature branch with its own file.
        let _ =
            run_git_bounded(repo.path(), &["checkout", "-b", "feat/pr"], 5_000, 16_384).unwrap();
        fs::write(repo.path().join("feat.txt"), "feature line\n").unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "feat.txt"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(repo.path(), &["commit", "-m", "add feat"], 5_000, 16_384).unwrap();

        // Advance base branch with an unrelated commit after branching.
        let _ =
            run_git_bounded(repo.path(), &["checkout", &default_branch], 5_000, 16_384).unwrap();
        fs::write(repo.path().join("main_only.txt"), "unrelated\n").unwrap();
        let _ =
            run_git_bounded(repo.path(), &["add", "--", "main_only.txt"], 5_000, 16_384).unwrap();
        let _ =
            run_git_bounded(repo.path(), &["commit", "-m", "main move"], 5_000, 16_384).unwrap();

        // Three-dot PR diff MUST include feat.txt and exclude main_only.txt.
        let pr_diff = read_pr_diff(repo.path(), &default_branch, "feat/pr", None).unwrap();
        assert_eq!(pr_diff.files.len(), 1);
        assert_eq!(pr_diff.files[0].new_path, "feat.txt");

        // Non-fast-forward merge commit diff must show feat.txt against first parent.
        let _ = run_git_bounded(
            repo.path(),
            &["merge", "--no-ff", "feat/pr", "-m", "merge feat/pr"],
            5_000,
            16_384,
        )
        .unwrap();
        let merge_sha = run_git_bounded(repo.path(), &["rev-parse", "HEAD"], 5_000, 4096)
            .unwrap()
            .stdout
            .trim()
            .to_owned();
        let merge_diff = read_commit_diff(repo.path(), &merge_sha, None, None).unwrap();
        assert_eq!(merge_diff.files.len(), 1);
        assert_eq!(merge_diff.files[0].new_path, "feat.txt");
    }
}
