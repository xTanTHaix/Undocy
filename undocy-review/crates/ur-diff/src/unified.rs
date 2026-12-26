//! Pure-Rust unified diff parser producing deterministic [`DiffChange`] entries.

use std::collections::{BTreeMap, BTreeSet};

use ur_core::types::{DiffChange, DiffChangeKind};

use crate::path_util::{normalize_rel_path, take_quoted_token, unquote_git_path};

/// Accumulator for one file section while scanning a unified diff stream.
#[derive(Default)]
struct PendingFile {
    old_path: Option<String>,
    new_path: Option<String>,
    old_is_null: bool,
    new_is_null: bool,
    is_new_file: bool,
    is_deleted_file: bool,
    saw_header_pair: bool,
    saw_rename: bool,
    saw_hunk: bool,
    changed_lines: BTreeSet<u32>,
}

impl PendingFile {
    fn has_meaningful_diff(&self) -> bool {
        self.saw_header_pair
            || self.saw_hunk
            || self.is_new_file
            || self.is_deleted_file
            || self.saw_rename
    }
}

/// Merged output state for one normalized workspace-relative path.
struct MergedFile {
    kind: DiffChangeKind,
    changed_lines: BTreeSet<u32>,
}

/// Active hunk tracking counters to avoid misclassifying `+++`/`---` content lines as headers.
struct HunkState {
    old_remaining: u32,
    new_remaining: u32,
    next_new_line: u32,
}

/// Parses a unified diff (either `git diff` or plain `diff -u`) into deterministic
/// [`DiffChange`] entries sorted ascending by normalized POSIX `path`.
///
/// Handles CRLF line endings, optional UTF-8 BOM, multi-hunk files, `/dev/null`
/// additions/deletions, `a/`/`b/` prefix stripping, backslash normalization, and
/// added lines whose content itself starts with `++ ` or `-- `.
#[must_use]
pub fn parse_unified_diff(diff_text: &str) -> Vec<DiffChange> {
    let text = diff_text.strip_prefix('\u{feff}').unwrap_or(diff_text);
    let mut merged: BTreeMap<String, MergedFile> = BTreeMap::new();
    let mut current: Option<PendingFile> = None;
    let mut hunk: Option<HunkState> = None;

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        // Consume active hunk body lines before inspecting file headers so content
        // lines beginning with `+++ ` or `--- ` are never treated as new headers.
        if let Some(ref mut state) = hunk {
            if state.old_remaining > 0 || state.new_remaining > 0 {
                if let Some(first) = line.as_bytes().first().copied() {
                    match first {
                        b'+' => {
                            if let Some(ref mut file) = current
                                && state.next_new_line > 0
                            {
                                file.changed_lines.insert(state.next_new_line);
                            }
                            state.next_new_line = state.next_new_line.saturating_add(1);
                            state.new_remaining = state.new_remaining.saturating_sub(1);
                            continue;
                        }
                        b'-' => {
                            state.old_remaining = state.old_remaining.saturating_sub(1);
                            continue;
                        }
                        b' ' => {
                            state.next_new_line = state.next_new_line.saturating_add(1);
                            state.old_remaining = state.old_remaining.saturating_sub(1);
                            state.new_remaining = state.new_remaining.saturating_sub(1);
                            continue;
                        }
                        b'\\' => {
                            // `\ No newline at end of file` metadata does not consume line counts.
                            continue;
                        }
                        _ => {
                            // Unexpected line terminates malformed hunk gracefully.
                            hunk = None;
                        }
                    }
                } else {
                    // Tolerate blank lines inside hunks where a context line's leading space was stripped.
                    state.next_new_line = state.next_new_line.saturating_add(1);
                    state.old_remaining = state.old_remaining.saturating_sub(1);
                    state.new_remaining = state.new_remaining.saturating_sub(1);
                    continue;
                }
            } else {
                hunk = None;
            }
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(done) = current.take() {
                flush_pending(done, &mut merged);
            }
            let mut next = PendingFile::default();
            if let Some((old_tok, new_tok)) = split_diff_git_paths(rest) {
                next.old_path = normalize_diff_header_path(old_tok, "a/");
                next.new_path = normalize_diff_header_path(new_tok, "b/");
            }
            current = Some(next);
            continue;
        }

        if line.starts_with("new file mode ") {
            current.get_or_insert_with(PendingFile::default).is_new_file = true;
            continue;
        }

        if line.starts_with("deleted file mode ") {
            current
                .get_or_insert_with(PendingFile::default)
                .is_deleted_file = true;
            continue;
        }

        if let Some(rest) = line.strip_prefix("rename from ") {
            let file = current.get_or_insert_with(PendingFile::default);
            file.old_path = normalize_diff_header_path(rest, "a/");
            file.saw_rename = true;
            continue;
        }

        if let Some(rest) = line.strip_prefix("rename to ") {
            let file = current.get_or_insert_with(PendingFile::default);
            file.new_path = normalize_diff_header_path(rest, "b/");
            file.saw_rename = true;
            continue;
        }

        if let Some(rest) = line.strip_prefix("--- ") {
            // In plain `diff -u` streams without `diff --git`, a new `--- ` after
            // a completed header pair or hunk starts the next file entry.
            if let Some(existing) = current.as_ref()
                && (existing.saw_header_pair || existing.saw_hunk)
                && let Some(done) = current.take()
            {
                flush_pending(done, &mut merged);
            }
            let file = current.get_or_insert_with(PendingFile::default);
            let raw_path = strip_header_timestamp(rest);
            if raw_path == "/dev/null" {
                file.old_is_null = true;
                file.old_path = None;
            } else {
                file.old_is_null = false;
                file.old_path = normalize_diff_header_path(raw_path, "a/");
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("+++ ") {
            let file = current.get_or_insert_with(PendingFile::default);
            let raw_path = strip_header_timestamp(rest);
            if raw_path == "/dev/null" {
                file.new_is_null = true;
                file.new_path = None;
            } else {
                file.new_is_null = false;
                file.new_path = normalize_diff_header_path(raw_path, "b/");
            }
            file.saw_header_pair = true;
            continue;
        }

        if let Some((_old_start, old_count, new_start, new_count)) = parse_hunk_header(line) {
            let file = current.get_or_insert_with(PendingFile::default);
            file.saw_hunk = true;
            hunk = Some(HunkState {
                old_remaining: old_count,
                new_remaining: new_count,
                next_new_line: new_start,
            });
        }
    }

    if let Some(done) = current.take() {
        flush_pending(done, &mut merged);
    }

    merged
        .into_iter()
        .map(|(path, state)| {
            let changed_lines = if state.kind == DiffChangeKind::Deleted {
                Vec::new()
            } else {
                state.changed_lines.into_iter().collect()
            };
            DiffChange {
                path,
                kind: state.kind,
                changed_lines,
            }
        })
        .collect()
}

fn flush_pending(pending: PendingFile, merged: &mut BTreeMap<String, MergedFile>) {
    if !pending.has_meaningful_diff() {
        return;
    }

    let kind = if pending.new_is_null || pending.is_deleted_file {
        DiffChangeKind::Deleted
    } else if pending.old_is_null || pending.is_new_file {
        DiffChangeKind::Added
    } else {
        DiffChangeKind::Modified
    };

    let path = match kind {
        DiffChangeKind::Deleted => pending.old_path.or(pending.new_path),
        DiffChangeKind::Added | DiffChangeKind::Modified => pending.new_path.or(pending.old_path),
    };
    let Some(path) = path else {
        return;
    };
    if path.is_empty() {
        return;
    }

    let entry = merged.entry(path).or_insert_with(|| MergedFile {
        kind,
        changed_lines: BTreeSet::new(),
    });
    entry.kind = kind;
    if kind == DiffChangeKind::Deleted {
        entry.changed_lines.clear();
    } else {
        entry.changed_lines.extend(pending.changed_lines);
    }
}

fn strip_header_timestamp(raw: &str) -> &str {
    if let Some((quoted, _rest)) = take_quoted_token(raw) {
        return quoted;
    }
    raw.split('\t').next().unwrap_or(raw).trim()
}

fn normalize_diff_header_path(raw: &str, preferred_prefix: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return None;
    }
    let unquoted = unquote_git_path(trimmed);
    let slashed = unquoted.replace('\\', "/");
    let without_prefix = slashed
        .strip_prefix(preferred_prefix)
        .unwrap_or(slashed.as_str());
    let normalized = normalize_rel_path(without_prefix);
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

fn split_diff_git_paths(rest: &str) -> Option<(&str, &str)> {
    let trimmed = rest.trim();
    if trimmed.starts_with('"') {
        let (first, after_first) = take_quoted_token(trimmed)?;
        let after_ws = after_first.trim_start();
        let second = if let Some((quoted, _)) = take_quoted_token(after_ws) {
            quoted
        } else {
            after_ws
        };
        return Some((first, second));
    }

    // Prefer a split where stripped `a/` and `b/` paths match to stay exact even
    // when a file path contains spaces or literal ` b/` substrings.
    let mut fallback: Option<(&str, &str)> = None;
    for marker in [" b/", " b\\"] {
        for (idx, _) in trimmed.match_indices(marker) {
            let left = &trimmed[..idx];
            let right = &trimmed[idx + 1..];
            if fallback.is_none() {
                fallback = Some((left, right));
            }
            let left_norm = normalize_diff_header_path(left, "a/");
            let right_norm = normalize_diff_header_path(right, "b/");
            if left_norm.is_some() && left_norm == right_norm {
                return Some((left, right));
            }
        }
    }

    fallback.or_else(|| trimmed.split_once(' '))
}

fn parse_hunk_header(line: &str) -> Option<(u32, u32, u32, u32)> {
    let after_open = line.strip_prefix("@@ ")?;
    let close_idx = after_open.find(" @@")?;
    let range_spec = after_open[..close_idx].trim();
    let mut parts = range_spec.split_ascii_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let (old_start, old_count) = parse_range_pair(old_part)?;
    let (new_start, new_count) = parse_range_pair(new_part)?;
    Some((old_start, old_count, new_start, new_count))
}

fn parse_range_pair(spec: &str) -> Option<(u32, u32)> {
    if let Some((start_s, count_s)) = spec.split_once(',') {
        Some((start_s.parse().ok()?, count_s.parse().ok()?))
    } else {
        Some((spec.parse().ok()?, 1))
    }
}
