//! Verifiable static SVG badge & redacted report bundle generator for `undocy-review`.
//!
//! Produces a self-contained, zero-server folder (default `docs/undocy-report/`)
//! suitable for committing straight into a target repository and linking from
//! its `README.md`:
//! - `badge.svg`: deterministic inline SVG with optional Undocy paw icon, tool
//!   version, score, verdict color, and optional 8-char bundle SHA-256 tag.
//! - `REPORT.md`: redacted Markdown summary + 5-pillar table + integrity
//!   verification commands + original redacted `review_report.md` body.
//! - `review.html`: optional scrubbed copy of the offline single-file HTML book.
//! - `review_verdict.json`: scrubbed machine-readable verdict payload.
//! - `manifest.json`: FIPS 180-4 SHA-256 checksums for every exported file plus
//!   optional read-only `git_commit` / `git_dirty` metadata.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use undocy_discover::{AnalysisLogEntry, WorkspaceHub, rfc3339_now_utc};

#[allow(dead_code, clippy::chunks_exact_to_as_chunks)]
#[path = "../../../undocy-review/crates/ur-sha256/src/lib.rs"]
mod ur_sha256;
use ur_sha256::sha256_hex;

use crate::mcp_app::{
    REVIEW_RUN_META_FILE, contained_project_dir, is_safe_app_slug, read_json_value,
    read_project_ir, strip_windows_verbatim,
};

/// Default folder inside the target repository when `output_dir` is omitted.
pub const DEFAULT_BADGE_REL_DIR: &str = "docs/undocy-report";

/// Maximum accepted length for a user-supplied output directory path.
const MAX_OUTPUT_DIR_CHARS: usize = 512;

/// Maximum bytes read from `review_report.md` / `review_report.html` before refusing.
const MAX_EXPORT_SOURCE_BYTES: u64 = 16 * 1024 * 1024;

/// Badge visual layout variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeStyle {
    /// Split seal with version, score block, and optional `#digest` cell (default).
    Seal,
    /// Classic two-part Shields.io-style flat badge.
    Flat,
    /// Rounded Studio pill with inline progress bar.
    Pill,
}

impl BadgeStyle {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Seal => "seal",
            Self::Flat => "flat",
            Self::Pill => "pill",
        }
    }
}

/// Which score drives the badge headline number and color tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeScoreSource {
    /// Deep Review (`review_verdict.json -> final_score`). Matches report evidence 1:1.
    Review,
    /// Combined 50/50 score (`ceil((analyzer + review) / 2)`). Requires Analyzer IR/meta.
    Combined,
}

impl BadgeScoreSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Combined => "combined",
        }
    }
}

/// Options accepted by [`generate_badge_bundle`].
#[derive(Debug, Clone)]
pub struct BadgeOptions {
    pub slug: String,
    pub style: BadgeStyle,
    pub score_source: BadgeScoreSource,
    pub include_paw: bool,
    pub show_digest: bool,
    pub include_html: bool,
    pub output_dir: Option<String>,
    pub dry_run: bool,
}

/// Palette & short label derived from the badge score / verdict label.
#[derive(Debug, Clone, Copy)]
struct BadgeTone {
    short_label: &'static str,
    fill_hex: &'static str,
    accent_hex: &'static str,
}

fn badge_tone(score: u8, verdict_label: &str) -> BadgeTone {
    let upper = verdict_label.to_ascii_uppercase();
    if upper.contains("BLOCK") || score < 65 {
        BadgeTone {
            short_label: "BLOCK",
            fill_hex: "#b91c1c",
            accent_hex: "#ef4444",
        }
    } else if upper.contains("NOTE") || upper.contains("REQUEST") || score < 80 {
        BadgeTone {
            short_label: "NOTES",
            fill_hex: "#b45309",
            accent_hex: "#f59e0b",
        }
    } else {
        BadgeTone {
            short_label: "PASS",
            fill_hex: "#15803d",
            accent_hex: "#22c55e",
        }
    }
}

/// Escape text for safe embedding inside XML attributes and SVG `<text>` nodes.
fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Approximate advance width (in px) for 12px sans/mono SVG text so segments never collide.
fn estimate_text_px(text: &str, mono: bool) -> u32 {
    let per_char: f32 = if mono { 7.6 } else { 7.2 };
    let wide_extra: f32 = if mono { 0.0 } else { 1.4 };
    let mut width = 0.0_f32;
    for ch in text.chars() {
        if matches!(
            ch,
            'W' | 'M' | 'O' | 'Q' | 'G' | 'D' | 'U' | 'N' | 'H' | 'C'
        ) {
            width += per_char + wide_extra;
        } else if matches!(ch, 'i' | 'l' | '1' | '.' | ':' | '#' | ' ') {
            width += if mono { per_char } else { 4.2 };
        } else {
            width += per_char;
        }
    }
    width.ceil() as u32
}

/// Inline vector paw icon matching `assets/icons/dog-paw.svg` (zero external URLs).
fn paw_svg_group(x: u32, y: u32, scale: f32, fill_hex: &str) -> String {
    format!(
        r##"<g transform="translate({x} {y}) scale({scale:.3})" fill="{fill_hex}" aria-hidden="true"><ellipse cx="6" cy="9.6" rx="2.1" ry="2.7" transform="rotate(-20 6 9.6)"/><ellipse cx="9.6" cy="5.8" rx="2.0" ry="2.7" transform="rotate(-8 9.6 5.8)"/><ellipse cx="14.4" cy="5.8" rx="2.0" ry="2.7" transform="rotate(8 14.4 5.8)"/><ellipse cx="18" cy="9.6" rx="2.1" ry="2.7" transform="rotate(20 18 9.6)"/><path d="M12 10.6c-2.6 0-5.4 2.7-5.4 5.3 0 1.8 1.5 3.1 3.1 3.1 1 0 1.6-.6 2.3-.6s1.3.6 2.3.6c1.6 0 3.1-1.3 3.1-3.1 0-2.6-2.8-5.3-5.4-5.3z"/></g>"##
    )
}

/// Render a self-contained static SVG badge for the given score, version, and digest.
#[must_use]
pub fn render_badge_svg(
    style: BadgeStyle,
    tool_version: &str,
    score: u8,
    verdict_label: &str,
    short_digest: Option<&str>,
    include_paw: bool,
) -> String {
    let clamped_score = score.min(100);
    let clean_ver = {
        let trimmed = tool_version.trim().trim_start_matches('v');
        if trimmed.is_empty() {
            env!("CARGO_PKG_VERSION")
        } else {
            trimmed
        }
    };
    let ver_tag = format!("v{clean_ver}");
    let score_text = format!("{clamped_score}/100");
    let tone = badge_tone(clamped_score, verdict_label);
    let digest_text = short_digest
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("#{s}"));

    let aria = match &digest_text {
        Some(d) => format!("undocy {ver_tag} {score_text} {} {d}", tone.short_label),
        None => format!("undocy {ver_tag} {score_text} {}", tone.short_label),
    };
    let aria_esc = escape_xml(&aria);
    let ver_esc = escape_xml(&ver_tag);
    let score_esc = escape_xml(&score_text);
    let label_esc = escape_xml(tone.short_label);

    match style {
        BadgeStyle::Flat => {
            let paw_w = if include_paw { 20 } else { 0 };
            let left_label = format!("undocy {ver_tag}");
            let right_label = match &digest_text {
                Some(d) => format!("{score_text} · {} · {d}", tone.short_label),
                None => format!("{score_text} · {}", tone.short_label),
            };
            let left_w = 18 + paw_w + estimate_text_px(&left_label, true);
            let right_w = 18 + estimate_text_px(&right_label, true);
            let total_w = left_w + right_w;
            let paw_node = if include_paw {
                paw_svg_group(8, 4, 0.667, tone.accent_hex)
            } else {
                String::new()
            };
            let left_cx = paw_w + (left_w - paw_w) / 2;
            let right_cx = left_w + right_w / 2;
            let left_esc = escape_xml(&left_label);
            let right_esc = escape_xml(&right_label);
            format!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="24" viewBox="0 0 {total_w} 24" role="img" aria-label="{aria_esc}"><title>{aria_esc}</title><rect width="{total_w}" height="24" rx="4" fill="#27272a"/><rect x="{left_w}" width="{right_w}" height="24" rx="4" fill="{fill}"/><rect x="{left_w}" width="8" height="24" fill="{fill}"/>{paw_node}<text x="{left_cx}" y="16" text-anchor="middle" fill="#f4f4f5" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12" font-weight="600">{left_esc}</text><text x="{right_cx}" y="16" text-anchor="middle" fill="#ffffff" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12" font-weight="700">{right_esc}</text></svg>"##,
                fill = tone.fill_hex
            )
        }
        BadgeStyle::Pill => {
            let paw_x = 9;
            let title_x = if include_paw { 30 } else { 12 };
            let title_w = estimate_text_px("UNDOCY", false) + 4;
            let ver_x = title_x + title_w + 6;
            let ver_w = estimate_text_px(&ver_tag, true) + 14;
            let bar_x = ver_x + ver_w + 10;
            let bar_total = 60;
            let bar_w = ((u32::from(clamped_score) * bar_total) + 50) / 100;
            let score_x = bar_x + bar_total + 9;
            let score_w = estimate_text_px(&score_text, true);
            let digest_part = digest_text
                .as_deref()
                .map(|d| (d, estimate_text_px(d, true) + 10))
                .unwrap_or(("", 0));
            let dot_x = score_x + score_w + digest_part.1 + 12;
            let total_w = dot_x + 12;
            let paw_node = if include_paw {
                paw_svg_group(paw_x, 8, 0.667, tone.accent_hex)
            } else {
                String::new()
            };
            let ver_cx = ver_x + ver_w / 2;
            let digest_node = if !digest_part.0.is_empty() {
                let dx = score_x + score_w + 8;
                let desc = escape_xml(digest_part.0);
                format!(
                    r##"<text x="{dx}" y="20" fill="#a1a1aa" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="11">{desc}</text>"##
                )
            } else {
                String::new()
            };
            format!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="32" viewBox="0 0 {total_w} 32" role="img" aria-label="{aria_esc}"><title>{aria_esc}</title><rect x="0.5" y="0.5" width="{bw}" height="31" rx="8" fill="#111113" stroke="#3f3f46"/>{paw_node}<text x="{title_x}" y="20" fill="#fafafa" font-family="ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif" font-size="12" font-weight="700">UNDOCY</text><rect x="{ver_x}" y="7" width="{ver_w}" height="18" rx="4" fill="#27272a"/><text x="{ver_cx}" y="20" text-anchor="middle" fill="#d4d4d8" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12">{ver_esc}</text><rect x="{bar_x}" y="13" width="{bar_total}" height="6" rx="3" fill="#27272a"/><rect x="{bar_x}" y="13" width="{bar_w}" height="6" rx="3" fill="{accent}"/><text x="{score_x}" y="20" fill="{accent}" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12" font-weight="700">{score_esc}</text>{digest_node}<circle cx="{dot_x}" cy="16" r="4" fill="{accent}"/></svg>"##,
                bw = total_w - 1,
                accent = tone.accent_hex
            )
        }
        BadgeStyle::Seal => {
            // Default Style B: Split Seal with Paw + Brand + Version | Score + Verdict | #digest
            let mark_x = if include_paw { 9 } else { 10 };
            let name_x = if include_paw { 30 } else { 22 };
            let name_w = estimate_text_px("undocy", false) + 2;
            let ver_x = name_x + name_w + 6;
            let ver_w = estimate_text_px(&ver_tag, true);
            let left_w = ver_x + ver_w + 10;

            let mid_text = format!("{score_text} · {label_esc}");
            let mid_w =
                estimate_text_px(&format!("{score_text} · {}", tone.short_label), true) + 18;
            let mid_x = left_w;
            let mid_cx = mid_x + mid_w / 2;

            let right_w = digest_text
                .as_deref()
                .map(|d| estimate_text_px(d, true) + 18)
                .unwrap_or(0);
            let total_w = left_w + mid_w + right_w;

            let mark_node = if include_paw {
                paw_svg_group(mark_x, 6, 0.667, tone.accent_hex)
            } else {
                format!(
                    r##"<circle cx="{cx}" cy="14" r="4" fill="{accent}"/>"##,
                    cx = mark_x + 3,
                    accent = tone.accent_hex
                )
            };

            let right_node = if let Some(d) = &digest_text {
                let d_esc = escape_xml(d);
                let div_x = left_w + mid_w;
                let d_cx = div_x + right_w / 2;
                format!(
                    r##"<line x1="{div_x}" y1="1" x2="{div_x}" y2="27" stroke="#3f3f46"/><text x="{d_cx}" y="18" text-anchor="middle" fill="#d4d4d8" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12">{d_esc}</text>"##
                )
            } else {
                String::new()
            };

            let mid_rx = if right_w == 0 { r##" rx="5""## } else { "" };
            let mid_cap = if right_w == 0 {
                format!(
                    r##"<rect x="{mid_x}" y="1" width="6" height="26" fill="{fill}"/>"##,
                    fill = tone.fill_hex
                )
            } else {
                String::new()
            };

            format!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="28" viewBox="0 0 {total_w} 28" role="img" aria-label="{aria_esc}"><title>{aria_esc}</title><rect x="0.5" y="0.5" width="{bw}" height="27" rx="6" fill="#18181b" stroke="#3f3f46"/><rect x="1" y="1" width="{lw}" height="26" rx="5" fill="#27272a"/><rect x="{lcap}" y="1" width="6" height="26" fill="#27272a"/>{mark_node}<text x="{name_x}" y="18" fill="#f4f4f5" font-family="ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif" font-size="12" font-weight="700">undocy</text><text x="{ver_x}" y="18" fill="#a1a1aa" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12">{ver_esc}</text><rect x="{mid_x}" y="1" width="{mid_w}" height="26"{mid_rx} fill="{fill}"/>{mid_cap}<text x="{mid_cx}" y="18" text-anchor="middle" fill="#ffffff" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12" font-weight="700">{mid_text}</text>{right_node}</svg>"##,
                bw = total_w - 1,
                lw = left_w - 1,
                lcap = left_w.saturating_sub(6),
                fill = tone.fill_hex
            )
        }
    }
}

/// Remove local machine repository path prefixes (slash, backslash, case-insensitive drive).
fn scrub_local_paths(text: &str, original_path: &str) -> String {
    let trimmed = original_path.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return text.to_owned();
    }
    let slash_form = trimmed.replace('\\', "/");
    let backslash_form = trimmed.replace('/', "\\");
    let mut variants: Vec<String> = vec![slash_form.clone(), backslash_form.clone()];
    if slash_form.len() >= 2 && slash_form.as_bytes()[1] == b':' {
        let mut lower_slash = slash_form.clone();
        lower_slash.replace_range(0..1, &slash_form[0..1].to_ascii_lowercase());
        let mut upper_slash = slash_form.clone();
        upper_slash.replace_range(0..1, &slash_form[0..1].to_ascii_uppercase());
        let mut lower_bs = backslash_form.clone();
        lower_bs.replace_range(0..1, &backslash_form[0..1].to_ascii_lowercase());
        let mut upper_bs = backslash_form.clone();
        upper_bs.replace_range(0..1, &backslash_form[0..1].to_ascii_uppercase());
        for v in [lower_slash, upper_slash, lower_bs, upper_bs] {
            if !variants.contains(&v) {
                variants.push(v);
            }
        }
    }
    let mut out = text.to_owned();
    for v in &variants {
        if !v.is_empty() && out.contains(v.as_str()) {
            out = out.replace(v.as_str(), "<repo>");
        }
    }
    out
}

/// Recursively scrub local repo paths and redact secret strings inside JSON values.
fn scrub_json_value(value: &mut Value, original_path: &str) {
    match value {
        Value::String(s) => {
            let p = scrub_local_paths(s, original_path);
            let (r, _) = undocy_studio::redact_diff_text(&p);
            *s = r;
        }
        Value::Array(arr) => {
            for item in arr {
                scrub_json_value(item, original_path);
            }
        }
        Value::Object(map) => {
            // Never leak absolute local repo paths into a public badge verdict JSON.
            map.remove("repo_path");
            map.remove("original_path");
            map.remove("review_dir");
            for val in map.values_mut() {
                scrub_json_value(val, original_path);
            }
        }
        _ => {}
    }
}

/// Scrub markdown line-by-line (local path + secret redaction) and drop duplicate H1 title.
fn scrub_report_markdown(raw: &str, original_path: &str) -> String {
    let mut skipped_leading_h1 = false;
    let mut out: Vec<String> = Vec::new();
    for line in raw.replace("\r\n", "\n").lines() {
        if !skipped_leading_h1 && out.is_empty() {
            if line.trim().is_empty() {
                continue;
            }
            if line.starts_with("# ") {
                skipped_leading_h1 = true;
                continue;
            }
            skipped_leading_h1 = true;
        }
        let no_path = scrub_local_paths(line, original_path);
        let (redacted, _) = undocy_studio::redact_diff_text(&no_path);
        out.push(redacted);
    }
    out.join("\n").trim().to_owned()
}

/// Read git short HEAD SHA and dirty flag without modifying the repository.
fn read_git_provenance(repo_dir: &Path) -> (Option<String>, Option<bool>) {
    let mut head_cmd = Command::new("git");
    head_cmd.args([
        "-C",
        &repo_dir.to_string_lossy(),
        "rev-parse",
        "--short=12",
        "HEAD",
    ]);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        head_cmd.creation_flags(0x0800_0000);
    }
    let commit = head_cmd
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty() && s.len() <= 40 && s.chars().all(|c| c.is_ascii_hexdigit()));
    if commit.is_none() {
        return (None, None);
    }

    let mut st_cmd = Command::new("git");
    st_cmd.args(["-C", &repo_dir.to_string_lossy(), "status", "--porcelain"]);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        st_cmd.creation_flags(0x0800_0000);
    }
    let dirty = st_cmd
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| !o.stdout.is_empty());
    (commit, dirty)
}

/// Validate and resolve output directory plus optional repo-relative POSIX link prefix.
fn resolve_output_dir(
    repo_dir: &Path,
    raw_opt: Option<&str>,
) -> Result<(PathBuf, Option<String>), String> {
    let trimmed = raw_opt
        .unwrap_or(DEFAULT_BADGE_REL_DIR)
        .trim()
        .trim_matches('"')
        .trim();
    if trimmed.is_empty() {
        let out = repo_dir.join(DEFAULT_BADGE_REL_DIR);
        return Ok((out, Some(DEFAULT_BADGE_REL_DIR.to_owned())));
    }
    if trimmed.len() > MAX_OUTPUT_DIR_CHARS || trimmed.contains('\0') {
        return Err("invalid output directory path".to_owned());
    }
    let candidate = PathBuf::from(trimmed);
    let resolved = if candidate.is_absolute() {
        strip_windows_verbatim(&candidate)
    } else {
        // Strictly reject traversal outside the target repo when given a relative path.
        for comp in candidate.components() {
            match comp {
                Component::Normal(_) | Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(format!(
                        "relative output path must stay inside repository (got '{trimmed}')"
                    ));
                }
            }
        }
        strip_windows_verbatim(&repo_dir.join(&candidate))
    };

    let rel_link = compute_repo_relative_posix(repo_dir, &resolved);
    Ok((resolved, rel_link))
}

/// Compute forward-slash relative path if `target` sits strictly under `repo_dir`.
fn compute_repo_relative_posix(repo_dir: &Path, target: &Path) -> Option<String> {
    let norm_repo = strip_windows_verbatim(repo_dir)
        .to_string_lossy()
        .replace('\\', "/");
    let norm_target = strip_windows_verbatim(target)
        .to_string_lossy()
        .replace('\\', "/");
    let repo_trim = norm_repo.trim_end_matches('/');
    let target_trim = norm_target.trim_end_matches('/');

    #[cfg(target_os = "windows")]
    let matches_prefix = target_trim
        .to_ascii_lowercase()
        .starts_with(&format!("{}/", repo_trim.to_ascii_lowercase()));
    #[cfg(not(target_os = "windows"))]
    let matches_prefix = target_trim.starts_with(&format!("{repo_trim}/"));

    if !matches_prefix {
        return None;
    }
    let rel = &target_trim[repo_trim.len() + 1..];
    if rel.is_empty() || rel.split('/').any(|seg| seg == "..") {
        return None;
    }
    Some(rel.to_owned())
}

/// Atomically write bytes to `path` via sibling temporary file + rename.
fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent dir for {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed creating dir {}: {e}", parent.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    {
        let mut f = File::create(&tmp)
            .map_err(|e| format!("failed creating temp file {}: {e}", tmp.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("failed writing temp file {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("failed syncing temp file {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed committing {}: {e}", path.display())
    })
}

/// Read an optional review artifact file with a strict byte cap.
fn read_bounded_utf8(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_EXPORT_SOURCE_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()
}

/// Resolve original repository path from Hub registry or `meta.json`.
fn resolve_repo_path(hub: &WorkspaceHub, slug: &str, project_dir: &Path) -> String {
    let registry = hub.load_registry();
    let mut original_path = registry
        .projects
        .values()
        .find(|e| e.slug == slug)
        .map(|e| e.original_path.clone())
        .unwrap_or_default();
    if original_path.is_empty()
        && let Some(meta) = read_json_value(&project_dir.join("meta.json"))
        && let Some(op) = meta.get("original_path").and_then(Value::as_str)
    {
        original_path = op.to_owned();
    }
    original_path
}

/// Resolve optional Analyzer `health_score` (0..100) from IR or `meta.json`.
fn resolve_analyzer_score(project_dir: &Path) -> Option<u8> {
    if let Some(ir) = read_project_ir(project_dir)
        && let Some(ov) = ir
            .get("health")
            .and_then(|h| h.get("overall_score"))
            .and_then(Value::as_u64)
    {
        return u8::try_from(ov.min(100)).ok();
    }
    read_json_value(&project_dir.join("meta.json"))
        .and_then(|m| m.get("health_score").and_then(Value::as_u64))
        .and_then(|n| u8::try_from(n.min(100)).ok())
}

/// Generate a tamper-evident Undocy Deep Review badge & report bundle.
///
/// When `opts.dry_run` is `true`, computes the exact `badge.svg`, `REPORT.md`,
/// `bundle_digest`, `short_digest`, and `readme_markdown` in memory without
/// touching the filesystem.
///
/// # Errors
/// Returns a concise error string if the project slug is invalid, no Deep Review
/// verdict exists yet, the output path escapes a relative root, or file I/O fails.
pub fn generate_badge_bundle(hub: &WorkspaceHub, opts: &BadgeOptions) -> Result<Value, String> {
    if !is_safe_app_slug(&opts.slug) {
        return Err(format!("unsafe project slug: '{}'", opts.slug));
    }
    let project_dir = contained_project_dir(hub, &opts.slug)?;
    let review_dir = strip_windows_verbatim(&project_dir.join("review"));
    let verdict_path = review_dir.join("review_verdict.json");
    let mut verdict = read_json_value(&verdict_path)
        .ok_or_else(|| "no Deep Review verdict found yet; run Deep Review first".to_owned())?;

    let original_path = resolve_repo_path(hub, &opts.slug, &project_dir);
    let repo_dir = strip_windows_verbatim(&PathBuf::from(&original_path));
    if original_path.is_empty() || !repo_dir.is_dir() {
        return Err(format!(
            "original repository folder unavailable for '{}': '{original_path}'",
            opts.slug
        ));
    }
    let scrub_paths = {
        let mut list = vec![original_path.clone()];
        if let Ok(canon) = fs::canonicalize(&repo_dir) {
            let c_str = strip_windows_verbatim(&canon)
                .to_string_lossy()
                .into_owned();
            if !c_str.is_empty() && !list.contains(&c_str) {
                list.push(c_str);
            }
        }
        list
    };

    let (target_dir, rel_link) = resolve_output_dir(&repo_dir, opts.output_dir.as_deref())?;
    let generated_at = rfc3339_now_utc();
    let run_meta = read_json_value(&review_dir.join(REVIEW_RUN_META_FILE));
    let mode = run_meta
        .as_ref()
        .and_then(|m| m.get("mode"))
        .and_then(Value::as_str)
        .or_else(|| verdict.get("mode").and_then(Value::as_str))
        .unwrap_or("deep")
        .to_owned();

    // Scrub local paths and redact any secret fragments before hashing or exporting.
    for sp in &scrub_paths {
        scrub_json_value(&mut verdict, sp);
    }

    let tool_version = verdict
        .get("tool_version")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_owned();
    let repo_name = verdict
        .get("repo_name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&opts.slug)
        .to_owned();
    let scan_ts = verdict
        .get("timestamp_rfc3339")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let review_score = verdict
        .get("final_score")
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n.min(100)).ok())
        .unwrap_or(0);
    let raw_score = verdict
        .get("raw_score")
        .and_then(Value::as_f64)
        .unwrap_or(f64::from(review_score));
    let cap_applied = verdict
        .get("cap_applied")
        .and_then(Value::as_u64)
        .unwrap_or(100);
    let critical_count = verdict
        .get("critical_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let files_scanned = verdict
        .get("files_scanned")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let sloc = verdict.get("sloc").and_then(Value::as_u64).unwrap_or(0);
    let findings_count = verdict
        .get("findings_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let verdict_label = verdict
        .get("verdict")
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN")
        .to_owned();

    let analyzer_score = resolve_analyzer_score(&project_dir);
    let (display_score, effective_source) = match opts.score_source {
        BadgeScoreSource::Combined => {
            if let Some(az) = analyzer_score {
                let comb = u8::try_from((u16::from(az) + u16::from(review_score)).div_ceil(2))
                    .unwrap_or(review_score);
                (comb, BadgeScoreSource::Combined)
            } else {
                (review_score, BadgeScoreSource::Review)
            }
        }
        BadgeScoreSource::Review => (review_score, BadgeScoreSource::Review),
    };

    let (git_commit, git_dirty) = read_git_provenance(&repo_dir);

    let verdict_bytes = serde_json::to_vec_pretty(&verdict)
        .map_err(|e| format!("failed serializing verdict JSON: {e}"))?;

    let html_bytes = if opts.include_html {
        read_bounded_utf8(&review_dir.join("review_report.html")).map(|raw| {
            let mut scrubbed = raw;
            for sp in &scrub_paths {
                scrubbed = scrub_local_paths(&scrubbed, sp);
            }
            scrubbed.into_bytes()
        })
    } else {
        None
    };

    let raw_report_md = read_bounded_utf8(&review_dir.join("review_report.md")).unwrap_or_default();
    let mut scrubbed_body = scrub_report_markdown(&raw_report_md, &scrub_paths[0]);
    for sp in &scrub_paths[1..] {
        scrubbed_body = scrub_local_paths(&scrubbed_body, sp);
    }

    // Deterministic content hash binds verdict + optional HTML + scrubbed report body.
    // Built BEFORE embedding the short digest inside REPORT.md and badge.svg so there
    // is zero self-referential circular hash dependency.
    let mut core_entries: BTreeMap<String, String> = BTreeMap::new();
    core_entries.insert("review_verdict.json".to_owned(), sha256_hex(&verdict_bytes));
    core_entries.insert(
        "report_body.md".to_owned(),
        sha256_hex(scrubbed_body.as_bytes()),
    );
    if let Some(ref hb) = html_bytes {
        core_entries.insert("review.html".to_owned(), sha256_hex(hb));
    }
    let mut digest_material = String::new();
    for (k, h) in &core_entries {
        digest_material.push_str(k);
        digest_material.push(':');
        digest_material.push_str(h);
        digest_material.push('\n');
    }
    let bundle_digest = sha256_hex(digest_material.as_bytes());
    let short_digest = bundle_digest[..8].to_owned();

    let badge_svg = render_badge_svg(
        opts.style,
        &tool_version,
        display_score,
        &verdict_label,
        if opts.show_digest {
            Some(&short_digest)
        } else {
            None
        },
        opts.include_paw,
    );
    let badge_bytes = badge_svg.as_bytes();

    let report_md = build_report_markdown(
        &repo_name,
        &tool_version,
        &mode,
        effective_source,
        display_score,
        review_score,
        analyzer_score,
        raw_score,
        cap_applied,
        critical_count,
        &verdict_label,
        files_scanned,
        sloc,
        findings_count,
        &scan_ts,
        &generated_at,
        git_commit.as_deref(),
        git_dirty,
        &short_digest,
        &bundle_digest,
        &verdict,
        html_bytes.is_some(),
        &scrubbed_body,
    );
    let report_bytes = report_md.as_bytes();

    let mut files_manifest: BTreeMap<String, Value> = BTreeMap::new();
    files_manifest.insert(
        "badge.svg".to_owned(),
        json!({ "sha256": sha256_hex(badge_bytes), "bytes": badge_bytes.len() }),
    );
    files_manifest.insert(
        "REPORT.md".to_owned(),
        json!({ "sha256": sha256_hex(report_bytes), "bytes": report_bytes.len() }),
    );
    files_manifest.insert(
        "review_verdict.json".to_owned(),
        json!({ "sha256": sha256_hex(&verdict_bytes), "bytes": verdict_bytes.len() }),
    );
    if let Some(ref hb) = html_bytes {
        files_manifest.insert(
            "review.html".to_owned(),
            json!({ "sha256": sha256_hex(hb), "bytes": hb.len() }),
        );
    }

    let manifest = json!({
        "schema_version": "1.0",
        "tool": "undocy",
        "tool_version": tool_version,
        "repo_name": repo_name,
        "mode": mode,
        "score_source": effective_source.as_str(),
        "display_score": display_score,
        "review_score": review_score,
        "analyzer_score": analyzer_score,
        "verdict": verdict_label,
        "cap_applied": cap_applied,
        "critical_count": critical_count,
        "scan_timestamp": scan_ts,
        "generated_at": generated_at,
        "git_commit": git_commit,
        "git_dirty": git_dirty,
        "badge_style": opts.style.as_str(),
        "include_paw": opts.include_paw,
        "show_digest": opts.show_digest,
        "bundle_digest": bundle_digest,
        "short_digest": short_digest,
        "core_hashes": core_entries,
        "files": files_manifest,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| format!("failed serializing manifest JSON: {e}"))?;

    let link_prefix = rel_link.as_deref().unwrap_or(DEFAULT_BADGE_REL_DIR);
    let readme_markdown = format!(
        "[![Undocy v{ver}]({prefix}/badge.svg)]({prefix}/REPORT.md)",
        ver = tool_version.trim_start_matches('v'),
        prefix = link_prefix
    );

    let mut written_files: Vec<String> = Vec::new();
    if !opts.dry_run {
        fs::create_dir_all(&target_dir)
            .map_err(|e| format!("failed creating output dir {}: {e}", target_dir.display()))?;
        write_bytes_atomic(&target_dir.join("badge.svg"), badge_bytes)?;
        written_files.push("badge.svg".to_owned());
        write_bytes_atomic(&target_dir.join("REPORT.md"), report_bytes)?;
        written_files.push("REPORT.md".to_owned());
        write_bytes_atomic(&target_dir.join("review_verdict.json"), &verdict_bytes)?;
        written_files.push("review_verdict.json".to_owned());
        if let Some(ref hb) = html_bytes {
            write_bytes_atomic(&target_dir.join("review.html"), hb)?;
            written_files.push("review.html".to_owned());
        }
        write_bytes_atomic(&target_dir.join("manifest.json"), &manifest_bytes)?;
        written_files.push("manifest.json".to_owned());

        let entry = AnalysisLogEntry {
            ts: generated_at.clone(),
            event: "badge_exported".to_owned(),
            tool: "undocy_app_generate_badge".to_owned(),
            status: "ok".to_owned(),
            duration_ms: 0,
            files_scanned: usize::try_from(files_scanned).unwrap_or(0),
            languages: Vec::new(),
            health_score: display_score,
            health_delta: None,
            nodes: 0,
            edges: 0,
            secrets_count: 0,
            reports_written: written_files.len(),
            message: format!(
                "style={} score={display_score}/100 ({}) digest=#{short_digest} files={} out={}",
                opts.style.as_str(),
                effective_source.as_str(),
                written_files.len(),
                link_prefix
            ),
        };
        if let Ok(ws) = hub.resolve_project_lazy(&repo_dir)
            && ws.slug == opts.slug
            && let Err(err) = hub.append_log(&ws, &entry)
        {
            tracing::warn!(slug = %opts.slug, error = %err, "failed appending badge export log");
        }
    }

    Ok(json!({
        "ok": true,
        "slug": opts.slug,
        "dry_run": opts.dry_run,
        "output_dir": target_dir.to_string_lossy().replace('\\', "/"),
        "rel_dir": rel_link,
        "inside_repo": rel_link.is_some(),
        "tool_version": tool_version,
        "score_source": effective_source.as_str(),
        "display_score": display_score,
        "review_score": review_score,
        "analyzer_score": analyzer_score,
        "verdict": verdict_label,
        "badge_style": opts.style.as_str(),
        "include_paw": opts.include_paw,
        "show_digest": opts.show_digest,
        "include_html": html_bytes.is_some(),
        "html_available": review_dir.join("review_report.html").is_file(),
        "git_commit": git_commit,
        "git_dirty": git_dirty,
        "bundle_digest": bundle_digest,
        "short_digest": short_digest,
        "badge_svg": badge_svg,
        "readme_markdown": readme_markdown,
        "files_written": written_files,
        "manifest": manifest,
    }))
}

#[allow(clippy::too_many_arguments)]
fn build_report_markdown(
    repo_name: &str,
    tool_version: &str,
    mode: &str,
    score_source: BadgeScoreSource,
    display_score: u8,
    review_score: u8,
    analyzer_score: Option<u8>,
    raw_score: f64,
    cap_applied: u64,
    critical_count: u64,
    verdict_label: &str,
    files_scanned: u64,
    sloc: u64,
    findings_count: u64,
    scan_ts: &str,
    generated_at: &str,
    git_commit: Option<&str>,
    git_dirty: Option<bool>,
    short_digest: &str,
    bundle_digest: &str,
    verdict: &Value,
    has_html: bool,
    scrubbed_body: &str,
) -> String {
    let ver = tool_version.trim_start_matches('v');
    let mut out = String::with_capacity(2048 + scrubbed_body.len());
    out.push_str(&format!("# Undocy Verification Report — {repo_name}\n\n"));
    out.push_str(&format!("![Undocy v{ver}](./badge.svg)\n\n"));
    out.push_str("> Generated offline by **undocy-review** with zero-leak secret redaction (`ur-redact`).\n\n");

    out.push_str("## Verification Summary\n\n");
    out.push_str("| Field | Value |\n");
    out.push_str("| --- | --- |\n");
    out.push_str(&format!("| Tool Version | `undocy v{ver}` |\n"));
    out.push_str(&format!("| Scan Mode | `{mode}` |\n"));
    out.push_str(&format!("| Verdict | **{verdict_label}** |\n"));
    out.push_str(&format!(
        "| Badge Score | **{display_score} / 100** (`{}`) |\n",
        score_source.as_str()
    ));
    out.push_str(&format!(
        "| Deep Review Score | `{review_score} / 100` (raw `{raw_score:.2}`) |\n"
    ));
    if let Some(az) = analyzer_score {
        out.push_str(&format!("| Analyzer Score | `{az} / 100` |\n"));
    }
    out.push_str(&format!("| Critical Cap Applied | `{cap_applied}` |\n"));
    out.push_str(&format!("| Critical Findings | `{critical_count}` |\n"));
    out.push_str(&format!("| Total Findings | `{findings_count}` |\n"));
    out.push_str(&format!("| Files Scanned | `{files_scanned}` |\n"));
    out.push_str(&format!("| SLOC | `{sloc}` |\n"));
    if let Some(sha) = git_commit {
        let state = match git_dirty {
            Some(true) => " (dirty working tree)",
            Some(false) => " (clean working tree)",
            None => "",
        };
        out.push_str(&format!("| Git Commit | `{sha}`{state} |\n"));
    }
    if !scan_ts.is_empty() {
        out.push_str(&format!("| Scanned At | `{scan_ts}` |\n"));
    }
    out.push_str(&format!("| Bundle Generated At | `{generated_at}` |\n"));
    out.push_str(&format!(
        "| Bundle Digest (SHA-256) | `#{short_digest}` (`{bundle_digest}`) |\n\n"
    ));

    if let Some(pillars) = verdict.get("pillars").and_then(Value::as_array)
        && !pillars.is_empty()
    {
        out.push_str("## Five-Pillar Score Breakdown\n\n");
        out.push_str("| Pillar | Score | Weight | Findings | Density |\n");
        out.push_str("| --- | ---: | ---: | ---: | ---: |\n");
        for p in pillars {
            let name = p.get("pillar").and_then(Value::as_str).unwrap_or("-");
            let score = p.get("score").and_then(Value::as_f64).unwrap_or(0.0);
            let weight = p.get("weight").and_then(Value::as_f64).unwrap_or(0.0);
            let count = p.get("finding_count").and_then(Value::as_u64).unwrap_or(0);
            let density = p.get("density").and_then(Value::as_f64).unwrap_or(0.0);
            out.push_str(&format!(
                "| `{name}` | {score:.1} | {weight:.2} | {count} | {density:.3} |\n"
            ));
        }
        out.push('\n');
    }

    out.push_str("## Attached Evidence Files\n\n");
    out.push_str("- [`badge.svg`](./badge.svg) — Static SVG badge linked from README\n");
    out.push_str(
        "- [`review_verdict.json`](./review_verdict.json) — Machine-readable redacted verdict\n",
    );
    if has_html {
        out.push_str("- [`review.html`](./review.html) — Interactive offline single-file HTML report (download and open locally)\n");
    }
    out.push_str(
        "- [`manifest.json`](./manifest.json) — SHA-256 checksums for every exported file\n\n",
    );

    out.push_str("## How to Verify Integrity\n\n");
    out.push_str("Compare local file checksums against [`manifest.json`](./manifest.json):\n\n");
    out.push_str("```bash\n# Linux / macOS\nsha256sum badge.svg REPORT.md review_verdict.json");
    if has_html {
        out.push_str(" review.html");
    }
    out.push_str("\n```\n\n");
    out.push_str("```powershell\n# Windows PowerShell\nGet-FileHash -Algorithm SHA256 badge.svg,REPORT.md,review_verdict.json");
    if has_html {
        out.push_str(",review.html");
    }
    out.push_str("\n```\n\n");
    out.push_str("> **Honesty note:** Self-hosted local badges are *tamper-evident*, not externally signed. Anyone can clone the repository and re-run `undocy-review` (deterministic scoring) to confirm the numbers match.\n");

    if !scrubbed_body.is_empty() {
        out.push_str("\n---\n\n");
        out.push_str(scrubbed_body);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn badge_svg_includes_paw_version_score_and_escapes_xml() {
        let svg = render_badge_svg(
            BadgeStyle::Seal,
            "0.1.0",
            88,
            "APPROVE",
            Some("a1b2c3d4"),
            true,
        );
        assert!(svg.starts_with("<svg "));
        assert!(svg.contains("v0.1.0"));
        assert!(svg.contains("88/100"));
        assert!(svg.contains("PASS"));
        assert!(svg.contains("#a1b2c3d4"));
        assert!(svg.contains("<ellipse"));
        assert!(!svg.contains("http://") || svg.contains("http://www.w3.org/2000/svg"));
        assert!(!svg.contains("<script"));

        let escaped = render_badge_svg(BadgeStyle::Flat, "0.1.0<x>", 54, "BLOCK", None, false);
        assert!(!escaped.contains("<x>"));
        assert!(escaped.contains("&lt;x&gt;"));
        assert!(escaped.contains("BLOCK"));
        assert!(!escaped.contains("<ellipse"));

        let pill = render_badge_svg(
            BadgeStyle::Pill,
            "0.1.0",
            74,
            "APPROVE_WITH_NOTES",
            Some("deadbeef"),
            true,
        );
        assert!(pill.contains("UNDOCY"));
        assert!(pill.contains("74/100"));
        assert!(pill.contains("#deadbeef"));
    }

    #[test]
    fn relative_output_rejects_parent_traversal() {
        let tmp = TempDir::new().expect("tempdir");
        let err = resolve_output_dir(tmp.path(), Some("../outside")).expect_err("must reject");
        assert!(err.contains("inside repository"));
    }

    #[test]
    fn scrub_local_paths_strips_mixed_slashes_and_case() {
        let cleaned = scrub_local_paths(
            "Found in L:\\Tool\\MyRepo\\src\\main.rs and l:/Tool/MyRepo/README.md",
            "L:\\Tool\\MyRepo",
        );
        assert!(!cleaned.contains("MyRepo"));
        assert!(cleaned.contains("<repo>\\src\\main.rs"));
        assert!(cleaned.contains("<repo>/README.md"));
    }

    #[test]
    fn dry_run_and_write_bundle_match_digest_and_manifest() {
        let hub_tmp = TempDir::new().expect("hub");
        let repo_tmp = TempDir::new().expect("repo");
        fs::write(repo_tmp.path().join("lib.py"), "def ok():\n    return 1\n").expect("write");

        let hub = WorkspaceHub::open_at(hub_tmp.path().to_path_buf()).expect("open hub");
        let ws = hub.resolve_project(repo_tmp.path()).expect("register");
        let review_dir = ws.project_dir.join("review");
        fs::create_dir_all(&review_dir).expect("mkdir review");
        let verdict = json!({
            "schema_version": "1.0",
            "tool_version": "0.1.0",
            "repo_name": "sample-repo",
            "repo_path": repo_tmp.path().to_string_lossy(),
            "timestamp_rfc3339": "2026-12-26T08:00:00Z",
            "sloc": 42,
            "files_scanned": 3,
            "raw_score": 86.4,
            "final_score": 86,
            "cap_applied": 100,
            "critical_count": 0,
            "verdict": "APPROVE",
            "findings_count": 1,
            "pillars": [
                { "pillar": "security", "score": 95.0, "weight": 0.3, "finding_count": 0, "density": 0.0 }
            ]
        });
        fs::write(
            review_dir.join("review_verdict.json"),
            serde_json::to_vec_pretty(&verdict).expect("json"),
        )
        .expect("write verdict");
        fs::write(
            review_dir.join("review_report.md"),
            format!("# Old Title\n\nPath: {}/lib.py\n", ws.meta.original_path),
        )
        .expect("write md");
        fs::write(
            review_dir.join("review_report.html"),
            "<!doctype html><html><body>ok</body></html>",
        )
        .expect("write html");

        let opts = BadgeOptions {
            slug: ws.slug.clone(),
            style: BadgeStyle::Seal,
            score_source: BadgeScoreSource::Review,
            include_paw: true,
            show_digest: true,
            include_html: true,
            output_dir: None,
            dry_run: true,
        };
        let preview = generate_badge_bundle(&hub, &opts).expect("dry run");
        assert_eq!(preview["dry_run"], json!(true));
        assert!(!repo_tmp.path().join("docs/undocy-report").exists());

        let mut real_opts = opts;
        real_opts.dry_run = false;
        let written = generate_badge_bundle(&hub, &real_opts).expect("write bundle");
        assert_eq!(written["short_digest"], preview["short_digest"]);
        assert_eq!(written["bundle_digest"], preview["bundle_digest"]);
        assert_eq!(
            written["readme_markdown"],
            json!("[![Undocy v0.1.0](docs/undocy-report/badge.svg)](docs/undocy-report/REPORT.md)")
        );

        let out_dir = repo_tmp.path().join("docs/undocy-report");
        for f in [
            "badge.svg",
            "REPORT.md",
            "review_verdict.json",
            "review.html",
            "manifest.json",
        ] {
            assert!(out_dir.join(f).is_file(), "missing {f}");
        }
        let report_text = fs::read_to_string(out_dir.join("REPORT.md")).expect("read report");
        assert!(!report_text.contains(&ws.meta.original_path));
        assert!(report_text.contains("undocy v0.1.0"));
        assert!(!report_text.contains("# Old Title"));
        let verdict_text =
            fs::read_to_string(out_dir.join("review_verdict.json")).expect("read verdict");
        assert!(!verdict_text.contains("repo_path"));

        // Verify manifest SHA-256 matches actual bytes on disk.
        let manifest: Value = serde_json::from_slice(
            &fs::read(out_dir.join("manifest.json")).expect("read manifest"),
        )
        .expect("parse manifest");
        let svg_bytes = fs::read(out_dir.join("badge.svg")).expect("read svg");
        assert_eq!(
            manifest["files"]["badge.svg"]["sha256"],
            json!(sha256_hex(&svg_bytes))
        );
    }

    #[test]
    fn generate_badge_fails_cleanly_without_review_verdict() {
        let hub_tmp = TempDir::new().expect("hub");
        let repo_tmp = TempDir::new().expect("repo");
        let hub = WorkspaceHub::open_at(hub_tmp.path().to_path_buf()).expect("open hub");
        let ws = hub.resolve_project(repo_tmp.path()).expect("register");
        let err = generate_badge_bundle(
            &hub,
            &BadgeOptions {
                slug: ws.slug,
                style: BadgeStyle::Seal,
                score_source: BadgeScoreSource::Review,
                include_paw: true,
                show_digest: true,
                include_html: false,
                output_dir: None,
                dry_run: true,
            },
        )
        .expect_err("must fail without verdict");
        assert!(err.contains("Deep Review"));
    }

    #[test]
    fn badge_scrubs_secrets_and_supports_combined_score() {
        let hub_tmp = TempDir::new().expect("hub");
        let repo_tmp = TempDir::new().expect("repo");
        let hub = WorkspaceHub::open_at(hub_tmp.path().to_path_buf()).expect("open hub");
        let mut ws = hub.resolve_project(repo_tmp.path()).expect("register");
        hub.record_analysis(&mut ws, vec!["python".to_owned()], 60, None, 1)
            .expect("record analyzer");
        let review_dir = ws.project_dir.join("review");
        fs::create_dir_all(&review_dir).expect("mkdir review");
        let fake_tok = ["ghp", "_1234567890abcdefghijklmnopqrstuvwx"].concat();
        let verdict = json!({
            "schema_version": "1.0",
            "tool_version": "0.1.0",
            "repo_name": "comb-repo",
            "timestamp_rfc3339": "2026-12-26T08:00:00Z",
            "sloc": 10,
            "files_scanned": 1,
            "raw_score": 80.0,
            "final_score": 80,
            "cap_applied": 100,
            "critical_count": 0,
            "verdict": "APPROVE",
            "findings_count": 0
        });
        fs::write(
            review_dir.join("review_verdict.json"),
            serde_json::to_vec_pretty(&verdict).expect("json"),
        )
        .expect("write verdict");
        fs::write(
            review_dir.join("review_report.md"),
            format!("# Title\n\nLeaked token={fake_tok}\n"),
        )
        .expect("write md");

        let res = generate_badge_bundle(
            &hub,
            &BadgeOptions {
                slug: ws.slug,
                style: BadgeStyle::Pill,
                score_source: BadgeScoreSource::Combined,
                include_paw: true,
                show_digest: true,
                include_html: false,
                output_dir: Some("custom/badge".to_owned()),
                dry_run: false,
            },
        )
        .expect("combined badge");
        assert_eq!(res["score_source"], json!("combined"));
        assert_eq!(res["display_score"], json!(70));
        let md = fs::read_to_string(repo_tmp.path().join("custom/badge/REPORT.md")).expect("md");
        assert!(!md.contains(&fake_tok));
        assert!(md.contains("70 / 100"));
    }
}
