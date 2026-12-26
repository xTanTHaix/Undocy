//! Path normalization, linear-time glob matching, UTC timestamps, and snippet extraction.

use std::time::{SystemTime, UNIX_EPOCH};

/// Normalizes a relative path to forward slashes and collapses `.` / redundant `..` segments.
pub fn normalize_rel_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = parts.last() {
                    if last != ".." {
                        parts.pop();
                    } else {
                        parts.push("..");
                    }
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }

    if parts.is_empty() {
        if path.contains('.') {
            ".".to_string()
        } else {
            String::new()
        }
    } else {
        parts.join("/")
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum GlobToken {
    Lit(char),
    AnyOne,
    Star,
    StarStar,
    StarStarSlashEnter,
    StarStarSlashLoop,
}

/// Matches `text` against `pattern` using an NFA simulation (`O(|pattern| * |text|)` worst case).
///
/// Supports `*` (within a path segment), `?` (single non-separator character),
/// `**` (across path segments), and `**/` (zero or more directory segments).
/// Backslashes are treated as forward slashes for cross-platform path consistency.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let tokens = compile_glob(pattern);
    let m = tokens.len();
    let mut curr = vec![false; m + 1];
    let mut next = vec![false; m + 1];
    curr[0] = true;
    apply_glob_epsilon(&tokens, &mut curr);

    for raw_ch in text.chars() {
        let ch = if raw_ch == '\\' { '/' } else { raw_ch };
        next.fill(false);

        for (j, &tok) in tokens.iter().enumerate() {
            if !curr[j] {
                continue;
            }
            match tok {
                GlobToken::Lit(c) if ch == c => next[j + 1] = true,
                GlobToken::AnyOne if ch != '/' => next[j + 1] = true,
                GlobToken::Star if ch != '/' => next[j] = true,
                GlobToken::StarStar => next[j] = true,
                GlobToken::StarStarSlashLoop => {
                    next[j] = true;
                    if ch == '/' {
                        next[j + 1] = true;
                    }
                }
                _ => {}
            }
        }

        std::mem::swap(&mut curr, &mut next);
        apply_glob_epsilon(&tokens, &mut curr);

        if !curr.iter().any(|&active| active) {
            return false;
        }
    }

    curr[m]
}

fn compile_glob(pattern: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern
        .chars()
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < chars.len() {
        match chars[i] {
            '*' => {
                let mut star_count = 0usize;
                while i < chars.len() && chars[i] == '*' {
                    star_count += 1;
                    i += 1;
                }
                if star_count >= 2 {
                    if i < chars.len() && chars[i] == '/' {
                        i += 1;
                        // Avoid duplicating adjacent `**/` pairs.
                        if out.last() != Some(&GlobToken::StarStarSlashLoop) {
                            out.push(GlobToken::StarStarSlashEnter);
                            out.push(GlobToken::StarStarSlashLoop);
                        }
                    } else if out.last() != Some(&GlobToken::StarStar) {
                        out.push(GlobToken::StarStar);
                    }
                } else if out.last() != Some(&GlobToken::Star) {
                    out.push(GlobToken::Star);
                }
            }
            '?' => {
                out.push(GlobToken::AnyOne);
                i += 1;
            }
            c => {
                out.push(GlobToken::Lit(c));
                i += 1;
            }
        }
    }

    out
}

fn apply_glob_epsilon(tokens: &[GlobToken], state: &mut [bool]) {
    for (j, &tok) in tokens.iter().enumerate() {
        if !state[j] {
            continue;
        }
        match tok {
            GlobToken::Star | GlobToken::StarStar => {
                state[j + 1] = true;
            }
            GlobToken::StarStarSlashEnter => {
                // Enter directory loop (j + 1) OR skip zero directories (j + 2).
                state[j + 1] = true;
                if j + 2 < state.len() {
                    state[j + 2] = true;
                }
            }
            GlobToken::Lit(_) | GlobToken::AnyOne | GlobToken::StarStarSlashLoop => {}
        }
    }
}

/// Returns `true` if `path` looks like a unit or integration test source file.
pub fn is_test_path(path: &str) -> bool {
    let norm = normalize_rel_path(path);
    let segments: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return false;
    }

    for &dir in &segments[..segments.len() - 1] {
        let lower = dir.to_ascii_lowercase();
        if matches!(lower.as_str(), "tests" | "test" | "__tests__") {
            return true;
        }
    }

    let file = segments[segments.len() - 1].to_ascii_lowercase();
    if matches!(
        file.as_str(),
        "test.rs" | "tests.rs" | "conftest.py" | "test.py" | "tests.py"
    ) {
        return true;
    }
    if file.ends_with("_test.rs") || file.ends_with("_tests.rs") {
        return true;
    }
    (file.starts_with("test_") && file.ends_with(".py"))
        || file.ends_with("_test.py")
        || file.ends_with("_tests.py")
}

/// Returns the current wall-clock UTC time formatted as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn current_timestamp_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_rfc3339(secs)
}

/// Formats Unix epoch seconds into UTC RFC 3339 using Howard Hinnant's civil-date algorithm.
pub(crate) fn format_unix_secs_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day)
}

/// Extracts `line` (1-indexed) with `context_lines` lines before and after from `source`.
///
/// Returns an empty string if `line == 0` or falls past the end of `source`.
pub fn extract_snippet(source: &str, line: u32, context_lines: usize) -> String {
    if line == 0 {
        return String::new();
    }
    let lines: Vec<&str> = source.lines().collect();
    let target = (line - 1) as usize;
    if target >= lines.len() {
        return String::new();
    }
    let start = target.saturating_sub(context_lines);
    let end = target.saturating_add(context_lines).min(lines.len() - 1);
    lines[start..=end].join("\n")
}
