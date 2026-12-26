//! Fail-closed secret redaction airlock and hardcoded-secret scanner for `undocy-review`.
//!
//! All text and diagnostic artifacts pass through this crate before leaving the
//! analysis pipeline. Matched secrets are replaced deterministically with
//! `[REDACTED:len=N:fp=XXXXXXXX]` placeholders carrying the byte length and the
//! lowercase 8-hex-character SHA-256 prefix of the secret value, never raw bytes.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use ur_core::{Finding, Pillar, RedactionConfig, Severity, Span, normalize_rel_path};

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Rule identifier emitted by [`scan_for_secret_findings`].
const SECRET_RULE_ID: &str = "SEC-SECRET-001";

/// PEM header prefix matched unconditionally by the block redactor.
const PEM_BEGIN_PREFIX: &str = "-----BEGIN";

/// Opening delimiter for a PEM private-key header line.
const PEM_BEGIN_OPEN: &str = "-----BEGIN ";

/// Opening delimiter for a PEM footer line.
const PEM_END_OPEN: &str = "-----END ";

/// Closing five-dash fence of a PEM header or footer marker.
const PEM_FENCE: &str = "-----";

/// Maximum byte length allowed inside a PEM label between `-----BEGIN ` and `-----`.
const MAX_PEM_LABEL_LEN: usize = 80;

/// Maximum byte span allowed for a single PEM private-key block (covers 8192-bit RSA keys).
const MAX_PEM_BLOCK_BYTES: usize = 16 * 1024;

/// Maximum length of a valid `[REDACTED:len=N:fp=XXXXXXXX]` placeholder token.
///
/// Accounts for `usize::MAX` on 64-bit platforms (20 decimal digits) plus fixed framing.
const MAX_PLACEHOLDER_LEN: usize = 48;

/// Maximum snippet width (in bytes, snapped to UTF-8 boundaries) emitted for a secret finding.
const MAX_SNIPPET_BYTES: usize = 512;

/// Outcome of redacting a text payload with [`redact_text`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RedactionResult {
    /// Redacted text with zero raw bytes of any detected secret remaining.
    pub text: String,
    /// Number of distinct secret spans replaced in this pass.
    pub redaction_count: usize,
    /// Sorted, deduplicated list of configured prefixes that triggered redaction.
    pub matched_prefixes: Vec<String>,
}

/// Internal description of a detected secret span inside the source text.
#[derive(Clone, Debug, Eq, PartialEq)]
struct SecretMatch {
    start: usize,
    end: usize,
    matched_prefix: Option<String>,
    is_pem: bool,
}

/// Computes the exact base-2 Shannon entropy (`-sum p_i * log2(p_i)`) over characters of `s`.
///
/// Returns `0.0` for empty strings and strings consisting of a single repeated character.
#[must_use]
pub fn shannon_entropy(s: &str) -> f64 {
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    let mut total: usize = 0;

    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }

    if total == 0 || counts.len() <= 1 {
        return 0.0;
    }

    let total_f = total as f64;
    let mut sum = 0.0;
    for count in counts.into_values() {
        let p = (count as f64) / total_f;
        sum += p * p.log2();
    }

    if sum == 0.0 { 0.0 } else { -sum }
}

/// Formats the deterministic placeholder replacing `secret`.
///
/// Returns `[REDACTED:len=N:fp=XXXXXXXX]`, where `N` is `secret.len()` in bytes
/// and `XXXXXXXX` is the first 8 lowercase hex characters of `SHA-256(secret)`.
#[must_use]
pub fn redaction_placeholder(secret: &str) -> String {
    format!(
        "[REDACTED:len={}:fp={}]",
        secret.len(),
        ur_sha256::sha256_prefix(secret.as_bytes(), 8)
    )
}

/// Returns `true` if `input` contains any secret detected under `cfg`.
#[must_use]
pub fn contains_secret(input: &str, cfg: &RedactionConfig) -> bool {
    !find_secret_matches(input, cfg, true).is_empty()
}

/// Redacts PEM private-key blocks, prefix-matched secrets, and high-entropy tokens in `input`.
///
/// Existing `[REDACTED:len=N:fp=XXXXXXXX]` placeholders are left untouched so
/// applying this function repeatedly is strictly idempotent.
#[must_use]
pub fn redact_text(input: &str, cfg: &RedactionConfig) -> RedactionResult {
    let matches = find_secret_matches(input, cfg, false);
    if matches.is_empty() {
        return RedactionResult {
            text: input.to_string(),
            redaction_count: 0,
            matched_prefixes: Vec::new(),
        };
    }

    let mut out = String::with_capacity(input.len());
    let mut prefix_set: BTreeSet<String> = BTreeSet::new();
    let mut cursor = 0usize;

    for m in &matches {
        if m.start > cursor {
            out.push_str(&input[cursor..m.start]);
        }
        out.push_str(&redaction_placeholder(&input[m.start..m.end]));
        if let Some(prefix) = &m.matched_prefix {
            prefix_set.insert(prefix.clone());
        }
        cursor = m.end;
    }

    if cursor < input.len() {
        out.push_str(&input[cursor..]);
    }

    RedactionResult {
        text: out,
        redaction_count: matches.len(),
        matched_prefixes: prefix_set.into_iter().collect(),
    }
}

/// Redacts sensitive text fields and file paths of a single [`Finding`] in place.
///
/// Returns the total number of secret replacements performed across all fields.
pub fn redact_finding(finding: &mut Finding, cfg: &RedactionConfig) -> usize {
    let mut count = 0usize;
    count += redact_in_place(&mut finding.title, cfg);
    count += redact_in_place(&mut finding.message, cfg);
    count += redact_in_place(&mut finding.snippet, cfg);
    count += redact_path_in_place(&mut finding.span.file, cfg);

    if let Some(symbol) = finding.symbol.as_mut() {
        count += redact_in_place(symbol, cfg);
    }
    if let Some(remediation) = finding.remediation.as_mut() {
        count += redact_in_place(remediation, cfg);
    }
    if let Some(trace) = finding.taint_trace.as_mut() {
        count += redact_in_place(&mut trace.source, cfg);
        count += redact_in_place(&mut trace.sink, cfg);
        for step in &mut trace.steps {
            count += redact_in_place(&mut step.symbol, cfg);
            count += redact_in_place(&mut step.note, cfg);
            count += redact_path_in_place(&mut step.span.file, cfg);
        }
    }

    count
}

/// Redacts a relative or POSIX file path segment-by-segment while preserving safe
/// directory structure and short file extensions (e.g. `.py`, `.rs`).
///
/// Segment-wise redaction guarantees a long safe path containing digits or slashes
/// is never collapsed into an opaque `[REDACTED:...]` blob, while secret-bearing
/// filenames (including `_`- or `-`-prefixed tokens such as `mod_sk-...py`) produce
/// identical deterministic placeholders across `review_manifest.json`,
/// `review_threads.jsonl`, and direct `ur_redact::redact_finding` callers.
#[must_use]
pub fn redact_path(path: &str, cfg: &RedactionConfig) -> String {
    if path.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(path.len());
    let mut seg_start = 0usize;
    let total_len = path.len();

    for (idx, ch) in path.char_indices() {
        if ch == '/' || ch == '\\' {
            if idx > seg_start {
                out.push_str(&redact_path_segment(&path[seg_start..idx], false, cfg));
            }
            out.push(ch);
            seg_start = idx + ch.len_utf8();
        }
    }

    if seg_start < total_len {
        out.push_str(&redact_path_segment(&path[seg_start..], true, cfg));
    }

    out
}

fn redact_path_segment(seg: &str, is_final: bool, cfg: &RedactionConfig) -> String {
    if seg.is_empty() || seg == "." || seg == ".." {
        return seg.to_string();
    }
    if is_final && let Some(dot) = seg.rfind('.') {
        let stem = &seg[..dot];
        let ext = &seg[dot + 1..];
        if !stem.is_empty()
            && !ext.is_empty()
            && ext.len() <= 8
            && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            let safe_stem = redact_segment_value(stem, cfg);
            return format!("{safe_stem}.{ext}");
        }
    }
    redact_segment_value(seg, cfg)
}

fn redact_segment_value(seg: &str, cfg: &RedactionConfig) -> String {
    let first = redact_text(seg, cfg).text;
    redact_hyphen_prefixed_segment(&first, cfg)
}

fn redact_hyphen_prefixed_segment(input: &str, cfg: &RedactionConfig) -> String {
    if !input.contains('-') || cfg.prefixes.is_empty() {
        return input.to_owned();
    }
    let prefixes: Vec<&str> = cfg
        .prefixes
        .iter()
        .map(String::as_str)
        .filter(|p| !p.is_empty() && !p.starts_with('-'))
        .collect();
    if prefixes.is_empty() || !prefixes.iter().any(|p| input.contains(p)) {
        return input.to_owned();
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while cursor < input.len() {
        let Some(rel_dash) = input[cursor..].find('-') else {
            out.push_str(&input[cursor..]);
            break;
        };
        let suffix_start = cursor + rel_dash + 1;
        out.push_str(&input[cursor..suffix_start]);
        cursor = suffix_start;
        if suffix_start >= input.len() {
            break;
        }
        let tail = &input[suffix_start..];
        if !prefixes.iter().any(|p| tail.starts_with(p)) {
            continue;
        }
        let res = redact_text(tail, cfg);
        if res.redaction_count > 0 {
            out.push_str(&res.text);
            return out;
        }
    }
    out
}

fn redact_path_in_place(path: &mut String, cfg: &RedactionConfig) -> usize {
    let safe = redact_path(path, cfg);
    if safe != *path {
        let delta = safe.matches("[REDACTED:len=").count();
        *path = safe;
        delta.max(1)
    } else {
        0
    }
}

/// Redacts every [`Finding`] in `findings` in place and returns the total replacement count.
pub fn redact_findings(findings: &mut [Finding], cfg: &RedactionConfig) -> usize {
    let mut total = 0usize;
    for finding in findings {
        total += redact_finding(finding, cfg);
    }
    total
}

/// Redacts sensitive fields of a [`ur_core::PocWitness`] in place.
///
/// Returns the total number of secret replacements performed across `title`,
/// `rationale`, `script`, and `expected_signal`.
pub fn redact_poc(poc: &mut ur_core::PocWitness, cfg: &RedactionConfig) -> usize {
    let mut count = 0usize;
    count += redact_in_place(&mut poc.title, cfg);
    count += redact_in_place(&mut poc.rationale, cfg);
    count += redact_in_place(&mut poc.script, cfg);
    count += redact_in_place(&mut poc.expected_signal, cfg);
    count
}

/// Scans `src_text` for hardcoded secrets and emits Critical `SEC-SECRET-001` findings.
///
/// Every emitted finding stores only redacted snippets, fingerprints, and metadata;
/// no raw secret bytes are ever copied into any field of the returned [`Finding`] values.
#[must_use]
pub fn scan_for_secret_findings(
    rel_path: &str,
    src_text: &str,
    cfg: &RedactionConfig,
) -> Vec<Finding> {
    let matches = find_secret_matches(src_text, cfg, false);
    if matches.is_empty() {
        return Vec::new();
    }

    let norm_path = normalize_rel_path(rel_path);
    let line_starts = compute_line_starts(src_text);
    let mut findings = Vec::with_capacity(matches.len());

    for m in matches {
        let secret = &src_text[m.start..m.end];
        // Suppress non-prefix/non-PEM findings for tiny or low-entropy strings (e.g. dummy URL passwords).
        if !m.is_pem
            && m.matched_prefix.is_none()
            && (secret.len() < 8 || shannon_entropy(secret) < 3.0)
        {
            continue;
        }
        let secret_fp = ur_sha256::sha256_prefix(secret.as_bytes(), 8);
        let (start_line, start_col, line_idx) =
            byte_pos_to_line_col(src_text, &line_starts, m.start);
        let (end_line, end_col, _) = byte_pos_to_line_col(src_text, &line_starts, m.end);

        let fp_material =
            format!("{SECRET_RULE_ID}|{norm_path}|{start_line}|{start_col}|{secret_fp}");
        let fingerprint = ur_sha256::sha256_prefix(fp_material.as_bytes(), 16);

        let (title, message, kind_tag) = build_finding_copy(&m, secret, &secret_fp, cfg);
        let snippet = build_redacted_snippet(src_text, &line_starts, line_idx, &m, cfg);

        findings.push(Finding {
            fingerprint,
            rule_id: SECRET_RULE_ID.to_string(),
            pillar: Pillar::Security,
            severity: Severity::Critical,
            title,
            message,
            span: Span {
                file: norm_path.clone(),
                start_byte: m.start,
                end_byte: m.end,
                start_line,
                start_col,
                end_line,
                end_col,
            },
            symbol: None,
            snippet,
            taint_trace: None,
            tags: vec![
                "secret".to_string(),
                "redacted".to_string(),
                kind_tag.to_string(),
            ],
            remediation: Some(
                "Remove the secret from source control, rotate the exposed credential, and load it from an environment variable or secrets manager.".to_string(),
            ),
        });
    }

    findings
}

fn redact_in_place(field: &mut String, cfg: &RedactionConfig) -> usize {
    let result = redact_text(field, cfg);
    if result.redaction_count > 0 {
        *field = result.text;
    }
    result.redaction_count
}

fn build_finding_copy(
    m: &SecretMatch,
    secret: &str,
    secret_fp: &str,
    cfg: &RedactionConfig,
) -> (String, String, &'static str) {
    if m.is_pem {
        let title = "Hardcoded PEM private key block detected".to_string();
        let message = format!(
            "Potential private key material (len={}, fp={secret_fp}) detected in source; remove and rotate immediately.",
            secret.len()
        );
        return (title, message, "pem-key");
    }

    if let Some(prefix) = &m.matched_prefix {
        // Avoid embedding a prefix that would itself re-trigger redaction during idempotency checks.
        let safe_label = if prefix == PEM_BEGIN_PREFIX || contains_secret(prefix, cfg) {
            "configured marker".to_string()
        } else {
            format!("prefix '{prefix}'")
        };
        let title = format!("Hardcoded secret detected ({safe_label})");
        let message = format!(
            "Potential hardcoded credential matching {safe_label} (len={}, fp={secret_fp}) detected in source; move to a secrets manager or environment variable and rotate.",
            secret.len()
        );
        return (title, message, "prefix");
    }

    let entropy = shannon_entropy(secret);
    let title = "High-entropy hardcoded token detected".to_string();
    let message = format!(
        "Potential hardcoded secret with high Shannon entropy (len={}, entropy={entropy:.2}, fp={secret_fp}) detected in source; verify and externalize if sensitive.",
        secret.len()
    );
    (title, message, "high-entropy")
}

fn build_redacted_snippet(
    src_text: &str,
    line_starts: &[usize],
    start_line_idx: usize,
    m: &SecretMatch,
    cfg: &RedactionConfig,
) -> String {
    let line_start = line_starts[start_line_idx];
    let raw_line_end = line_starts
        .get(start_line_idx + 1)
        .map(|&next| next.saturating_sub(1))
        .unwrap_or(src_text.len());
    let line_end = src_text[line_start..raw_line_end]
        .trim_end_matches('\r')
        .len()
        + line_start;

    let placeholder = redaction_placeholder(&src_text[m.start..m.end]);

    // For multi-line PEM blocks, stop after the placeholder so interior/footer lines never appear.
    let raw_snippet = if m.is_pem {
        let prefix_part = redact_text(&src_text[line_start..m.start], cfg).text;
        let suffix_part = if m.end <= line_end {
            redact_text(&src_text[m.end..line_end], cfg).text
        } else {
            String::new()
        };
        format!("{prefix_part}{placeholder}{suffix_part}")
    } else {
        redact_text(&src_text[line_start..line_end], cfg).text
    };

    bound_snippet_preserving_placeholder(&raw_snippet, &placeholder)
}

/// Bounds extremely long (e.g. minified) redacted lines without splitting `placeholder`.
fn bound_snippet_preserving_placeholder(snippet: &str, placeholder: &str) -> String {
    if snippet.len() <= MAX_SNIPPET_BYTES {
        return snippet.to_string();
    }

    let Some(ph_start) = snippet.find(placeholder) else {
        let end = floor_char_boundary(snippet, MAX_SNIPPET_BYTES);
        return snippet[..end].to_string();
    };
    let ph_end = ph_start + placeholder.len();
    if placeholder.len() >= MAX_SNIPPET_BYTES {
        return placeholder.to_string();
    }

    let remaining = MAX_SNIPPET_BYTES - placeholder.len();
    let context_before = remaining / 2;
    let context_after = remaining - context_before;
    let win_start = floor_char_boundary(snippet, ph_start.saturating_sub(context_before));
    let win_end = ceil_char_boundary(
        snippet,
        ph_end.saturating_add(context_after).min(snippet.len()),
    );
    snippet[win_start..win_end].to_string()
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn byte_pos_to_line_col(text: &str, line_starts: &[usize], byte_pos: usize) -> (u32, u32, usize) {
    let clamped = byte_pos.min(text.len());
    let line_idx = line_starts
        .partition_point(|&start| start <= clamped)
        .saturating_sub(1);
    let line_start = line_starts[line_idx];
    let col = text[line_start..clamped].chars().count().saturating_add(1);
    let line = line_idx.saturating_add(1);
    (
        line.min(u32::MAX as usize) as u32,
        col.min(u32::MAX as usize) as u32,
        line_idx,
    )
}

/// Finds all secret spans in `input` in non-overlapping ascending byte order.
fn find_secret_matches(
    input: &str,
    cfg: &RedactionConfig,
    stop_at_first: bool,
) -> Vec<SecretMatch> {
    let mut matches = Vec::new();
    let pem_blocks = find_pem_private_key_blocks(input, stop_at_first);

    let mut cursor = 0usize;
    for (pem_start, pem_end) in pem_blocks {
        if pem_start > cursor {
            scan_gap_matches(input, cursor, pem_start, cfg, stop_at_first, &mut matches);
            if stop_at_first && !matches.is_empty() {
                return matches;
            }
        }
        matches.push(SecretMatch {
            start: pem_start,
            end: pem_end,
            matched_prefix: Some(PEM_BEGIN_PREFIX.to_string()),
            is_pem: true,
        });
        if stop_at_first {
            return matches;
        }
        cursor = pem_end;
    }

    if cursor < input.len() {
        scan_gap_matches(input, cursor, input.len(), cfg, stop_at_first, &mut matches);
    }

    matches
}

/// Locates full or truncated PEM private-key blocks (header starting with `PEM_BEGIN_OPEN`,
/// containing `PRIVATE KEY`, and closing with `PEM_FENCE`).
///
/// If a private-key header has no matching `-----END ... PRIVATE KEY...-----`
/// before the next `-----BEGIN ` marker or EOF, it fails closed by consuming
/// through that boundary (trimming only trailing `\r`/`\n`).
fn find_pem_private_key_blocks(input: &str, stop_at_first: bool) -> Vec<(usize, usize)> {
    let mut blocks = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_begin) = input[cursor..].find(PEM_BEGIN_OPEN) {
        let begin_start = cursor + rel_begin;
        let after_begin_idx = begin_start + PEM_BEGIN_OPEN.len();
        let after_begin = &input[after_begin_idx..];

        let line_end_rel = after_begin.find(['\n', '\r']).unwrap_or(after_begin.len());
        let header_line = &after_begin[..line_end_rel];

        let (body_start, is_private_key) = match header_line.find(PEM_FENCE) {
            Some(close_rel) if close_rel <= MAX_PEM_LABEL_LEN => {
                let label = &header_line[..close_rel];
                (
                    after_begin_idx + close_rel + PEM_FENCE.len(),
                    contains_ascii_icase(label, "PRIVATE KEY"),
                )
            }
            _ => {
                // Handle truncated single-line headers missing their closing fence.
                let esc_nl = header_line
                    .find("\\n")
                    .or_else(|| header_line.find("\\r"))
                    .unwrap_or(header_line.len());
                let truncated_label = &header_line[..esc_nl];
                if contains_ascii_icase(truncated_label, "PRIVATE KEY") {
                    let block_end = find_truncated_pem_end(input, after_begin_idx);
                    blocks.push((begin_start, block_end));
                    if stop_at_first {
                        return blocks;
                    }
                    cursor = block_end.max(after_begin_idx);
                    continue;
                }
                (after_begin_idx, false)
            }
        };

        if !is_private_key {
            cursor = after_begin_idx;
            continue;
        }

        let block_end = match find_matching_pem_end(input, body_start) {
            Some(end) => end,
            None => find_truncated_pem_end(input, body_start),
        };
        blocks.push((begin_start, block_end));
        if stop_at_first {
            return blocks;
        }
        cursor = block_end.max(body_start);
    }

    blocks
}

fn find_matching_pem_end(input: &str, body_start: usize) -> Option<usize> {
    let window_end = ceil_char_boundary(
        input,
        body_start
            .saturating_add(MAX_PEM_BLOCK_BYTES)
            .min(input.len()),
    );
    let next_begin = input[body_start..window_end]
        .find(PEM_BEGIN_OPEN)
        .map(|rel| body_start + rel);
    let mut search = body_start;

    while let Some(rel_end) = input[search..window_end].find(PEM_END_OPEN) {
        let end_marker = search + rel_end;
        if let Some(nb) = next_begin
            && end_marker >= nb
        {
            return None;
        }

        let label_start = end_marker + PEM_END_OPEN.len();
        let after_end = &input[label_start..];
        let line_end_rel = after_end.find(['\n', '\r']).unwrap_or(after_end.len());
        let footer_line = &after_end[..line_end_rel];

        if let Some(close_rel) = footer_line.find(PEM_FENCE)
            && close_rel <= MAX_PEM_LABEL_LEN
        {
            let label = &footer_line[..close_rel];
            if contains_ascii_icase(label, "PRIVATE KEY") {
                let interior = &input[body_start..end_marker];
                if is_plausible_pem_body(interior) {
                    return Some(label_start + close_rel + PEM_FENCE.len());
                }
                return None;
            }
        }

        search = label_start;
    }

    None
}

fn find_truncated_pem_end(input: &str, body_start: usize) -> usize {
    let window_end = ceil_char_boundary(
        input,
        body_start
            .saturating_add(MAX_PEM_BLOCK_BYTES)
            .min(input.len()),
    );
    let slice = &input[body_start..window_end];

    // Advance past the opening header line; handle single-line escaped PEM literals (`\\n`/`\\r`).
    let cursor = if let Some(nl_rel) = slice.find(['\n', '\r']) {
        let after_header = &slice[..nl_rel];
        if after_header.contains("\\n") || after_header.contains("\\r") {
            return body_start + scan_escaped_pem_end(after_header);
        }
        let nl_len = if slice[nl_rel..].starts_with("\r\n") {
            2
        } else {
            1
        };
        nl_rel + nl_len
    } else if slice.contains("\\n") || slice.contains("\\r") {
        return body_start + scan_escaped_pem_end(slice);
    } else {
        return body_start;
    };

    // Consume only consecutive PEM header/base64 lines so doc comments never swallow code.
    let mut pos = cursor;
    let mut last_valid_end = 0usize;
    let mut blank_budget = 1usize;

    while pos < slice.len() {
        let rest = &slice[pos..];
        if rest.starts_with(PEM_BEGIN_OPEN) {
            break;
        }
        let line_len = rest.find(['\n', '\r']).unwrap_or(rest.len());
        let line = &rest[..line_len];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if blank_budget == 0 {
                break;
            }
            blank_budget -= 1;
        } else if is_pem_body_line(trimmed) {
            last_valid_end = pos + line_len;
        } else {
            break;
        }

        if pos + line_len >= slice.len() {
            break;
        }
        let nl_len = if slice[pos + line_len..].starts_with("\r\n") {
            2
        } else {
            1
        };
        pos += line_len + nl_len;
    }

    body_start + last_valid_end
}

fn scan_escaped_pem_end(same_line: &str) -> usize {
    let mut end_rel = 0usize;
    for chunk_span in split_escaped_lines(same_line) {
        let chunk = &same_line[chunk_span.0..chunk_span.1];
        if chunk_span.0 == 0 && chunk.trim().is_empty() {
            end_rel = chunk_span.1;
            continue;
        }
        if is_pem_body_line(chunk) {
            end_rel = chunk_span.1;
        } else {
            break;
        }
    }
    end_rel
}

fn split_escaped_lines(s: &str) -> Vec<(usize, usize)> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' && matches!(bytes[i + 1], b'n' | b'r') {
            parts.push((start, i));
            i += 2;
            start = i;
            continue;
        }
        i += 1;
    }
    if start <= s.len() {
        parts.push((start, s.len()));
    }
    parts
}

fn is_plausible_pem_body(interior: &str) -> bool {
    if interior.contains("\\n") || interior.contains("\\r") {
        let chunks = split_escaped_lines(interior);
        let mut saw_b64 = false;
        for (a, b) in chunks {
            let trimmed = interior[a..b].trim();
            if trimmed.is_empty() {
                continue;
            }
            if !is_pem_body_line(trimmed) {
                return false;
            }
            if is_pem_base64_line(trimmed) {
                saw_b64 = true;
            }
        }
        return saw_b64;
    }

    let mut saw_b64 = false;
    for raw_line in interior.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !is_pem_body_line(trimmed) {
            return false;
        }
        if is_pem_base64_line(trimmed) {
            saw_b64 = true;
        }
    }
    saw_b64
}

fn is_pem_body_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    if t.starts_with("Proc-Type:") || t.starts_with("DEK-Info:") {
        return true;
    }
    is_pem_base64_line(t)
}

fn is_pem_base64_line(t: &str) -> bool {
    if t.len() < 4 {
        return false;
    }
    t.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn contains_ascii_icase(haystack: &str, needle_upper: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_upper.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|window| {
        window
            .iter()
            .zip(n)
            .all(|(a, b)| a.to_ascii_uppercase() == *b)
    })
}

/// Query/fragment parameter names (lowercase, with trailing `=`) that indicate a secret-bearing URL.
const SECRET_QUERY_PARAMS: &[&str] = &[
    "token=",
    "key=",
    "secret=",
    "password=",
    "passwd=",
    "sig=",
    "signature=",
    "api_key=",
    "apikey=",
    "access_token=",
    "auth=",
];

/// Scans a non-PEM slice `[gap_start..gap_end]` for secret tokens and pushes matches.
fn scan_gap_matches(
    input: &str,
    gap_start: usize,
    gap_end: usize,
    cfg: &RedactionConfig,
    stop_at_first: bool,
    out: &mut Vec<SecretMatch>,
) {
    let gap = &input[gap_start..gap_end];
    let has_soft_delim_prefix = cfg
        .prefixes
        .iter()
        .any(|p| p.chars().any(is_soft_delimiter));
    let mut skip_entropy_until = 0usize;
    let mut pending_userinfo_pass: Option<(usize, usize)> = None;

    let mut pos = 0usize;
    while pos < gap.len() {
        // Skip literal escape sequences (\n, \r, \t, \", \') so embedded secrets stay delimited.
        if is_escaped_boundary(gap, pos) {
            pos += 2;
            continue;
        }

        let Some(ch) = gap[pos..].chars().next() else {
            break;
        };
        // Preserve already-redacted placeholders atomically before delimiter skipping
        // (because '[' itself is a hard delimiter) for strict idempotency under any config.
        if ch == '['
            && let Some(ph_end) = redacted_placeholder_end(gap, pos)
        {
            pos = ph_end;
            continue;
        }
        if is_hard_delimiter(ch) || is_soft_delimiter(ch) {
            pos += ch.len_utf8();
            continue;
        }

        if let Some((_, pass_end)) = pending_userinfo_pass
            && pos >= pass_end
        {
            pending_userinfo_pass = None;
        }

        // Redact RFC 3986 URL userinfo passwords (`http(s)://user:pass@host`) regardless of
        // entropy length while preserving configured-prefix attribution when present.
        if let Some((pass_start, pass_end)) = pending_userinfo_pass
            && pos == pass_start
        {
            pending_userinfo_pass = None;
            if redacted_placeholder_end(gap, pass_start) != Some(pass_end) {
                let pass = &gap[pass_start..pass_end];
                let matched_prefix =
                    match_configured_prefix_in_context(pass, &gap[pass_start..], cfg)
                        .map(str::to_string)
                        .or_else(|| {
                            let mut probe = Vec::new();
                            push_subsegment_prefix_matches(
                                gap_start + pass_start,
                                pass,
                                &gap[pass_start..],
                                cfg,
                                true,
                                &mut probe,
                            );
                            probe.into_iter().next().and_then(|m| m.matched_prefix)
                        });
                out.push(SecretMatch {
                    start: gap_start + pass_start,
                    end: gap_start + pass_end,
                    matched_prefix,
                    is_pem: false,
                });
                if stop_at_first {
                    return;
                }
                pos = pass_end;
                continue;
            }
        }

        // Classify `http://` and `https://` bodies: suppress entropy-only hits solely on
        // public doc URLs without userinfo (`@`) or secret-bearing query/fragment params.
        // Prefix rules always remain active inside URLs.
        if gap[pos..].starts_with("//") && is_preceded_by_http_scheme(gap, pos) {
            let url_end = find_url_end(gap, pos);
            let url_body = &gap[pos..url_end];
            if !url_body.contains('@') && !has_secret_query_param(url_body) {
                skip_entropy_until = skip_entropy_until.max(url_end);
            } else if let Some(pass_span) = extract_url_userinfo_pass(pos, url_body) {
                pending_userinfo_pass = Some(pass_span);
            }
        }

        // Check prefixes containing soft delimiters (e.g. `tok:`) before splitting on them.
        if has_soft_delim_prefix {
            let mut hard_end = pos;
            while hard_end < gap.len() && !is_escaped_boundary(gap, hard_end) {
                let Some(c) = gap[hard_end..].chars().next() else {
                    break;
                };
                if is_hard_delimiter(c) {
                    break;
                }
                hard_end += c.len_utf8();
            }
            let raw_tok = &gap[pos..hard_end];
            if let Some(prefix) = match_configured_prefix_in_context(raw_tok, &gap[pos..], cfg)
                && prefix.chars().any(is_soft_delimiter)
            {
                out.push(SecretMatch {
                    start: gap_start + pos,
                    end: gap_start + hard_end,
                    matched_prefix: Some(prefix.to_string()),
                    is_pem: false,
                });
                if stop_at_first {
                    return;
                }
                pos = hard_end;
                continue;
            }
        }

        let tok_start = pos;
        let mut tok_end = pos;
        while tok_end < gap.len() && !is_escaped_boundary(gap, tok_end) {
            let Some(c) = gap[tok_end..].chars().next() else {
                break;
            };
            if is_hard_delimiter(c) || is_soft_delimiter(c) {
                break;
            }
            tok_end += c.len_utf8();
        }
        if tok_end == tok_start {
            pos += ch.len_utf8();
            continue;
        }

        let tok = &gap[tok_start..tok_end];
        let tok_tail = &gap[tok_start..];
        if let Some(prefix) = match_configured_prefix_in_context(tok, tok_tail, cfg) {
            out.push(SecretMatch {
                start: gap_start + tok_start,
                end: gap_start + tok_end,
                matched_prefix: Some(prefix.to_string()),
                is_pem: false,
            });
            if stop_at_first {
                return;
            }
            pos = tok_end;
            continue;
        }

        if push_subsegment_prefix_matches(
            gap_start + tok_start,
            tok,
            tok_tail,
            cfg,
            stop_at_first,
            out,
        ) {
            if stop_at_first {
                return;
            }
            pos = tok_end;
            continue;
        }

        if tok_start >= skip_entropy_until && matches_entropy(tok, cfg) {
            let final_end = extend_base64_padding(gap, tok_start, tok_end);
            out.push(SecretMatch {
                start: gap_start + tok_start,
                end: gap_start + final_end,
                matched_prefix: None,
                is_pem: false,
            });
            if stop_at_first {
                return;
            }
            pos = final_end;
            continue;
        }

        pos = tok_end;
    }
}

/// Checks `.`-, `/`-, `_`-, and `-`-delimited suffix boundaries for prefix matches
/// (e.g. `obj.AKIA...`, `sym_AKIA...`, or `repo-AKIA...`).
///
/// Only prefix rules run on sub-segments so full JWTs, `github_pat_...`, `sk-...`, and
/// base64 secrets containing `.`, `/`, `_`, or `-` stay intact for whole-token checks.
fn push_subsegment_prefix_matches(
    base_offset: usize,
    tok: &str,
    tok_tail: &str,
    cfg: &RedactionConfig,
    stop_at_first: bool,
    out: &mut Vec<SecretMatch>,
) -> bool {
    if !tok.contains(['.', '/', '_', '-']) {
        return false;
    }

    let mut matched_any = false;
    let mut seg_start = 0usize;
    for (idx, ch) in tok.char_indices() {
        if matches!(ch, '.' | '/') {
            if idx > seg_start
                && push_segment_or_underscore_prefix(
                    base_offset + seg_start,
                    &tok[seg_start..idx],
                    &tok_tail[seg_start..],
                    cfg,
                    out,
                )
            {
                matched_any = true;
                if stop_at_first {
                    return true;
                }
            }
            seg_start = idx + ch.len_utf8();
        }
    }

    if seg_start < tok.len()
        && push_segment_or_underscore_prefix(
            base_offset + seg_start,
            &tok[seg_start..],
            &tok_tail[seg_start..],
            cfg,
            out,
        )
    {
        matched_any = true;
    }

    matched_any
}

fn push_segment_or_underscore_prefix(
    seg_offset: usize,
    seg: &str,
    seg_tail: &str,
    cfg: &RedactionConfig,
    out: &mut Vec<SecretMatch>,
) -> bool {
    if let Some(prefix) = match_configured_prefix_in_context(seg, seg_tail, cfg) {
        out.push(SecretMatch {
            start: seg_offset,
            end: seg_offset + seg.len(),
            matched_prefix: Some(prefix.to_string()),
            is_pem: false,
        });
        return true;
    }

    // Check suffixes starting right after `_` or `-` without splitting prefixes like `github_pat_` or `sk-`.
    for (idx, ch) in seg.char_indices() {
        if matches!(ch, '_' | '-') {
            let suffix_start = idx + 1;
            if suffix_start < seg.len() {
                let suffix = &seg[suffix_start..];
                if let Some(prefix) =
                    match_configured_prefix_in_context(suffix, &seg_tail[suffix_start..], cfg)
                {
                    out.push(SecretMatch {
                        start: seg_offset + suffix_start,
                        end: seg_offset + seg.len(),
                        matched_prefix: Some(prefix.to_string()),
                        is_pem: false,
                    });
                    return true;
                }
            }
        }
    }

    false
}

/// Returns `true` when `gap[..pos]` ends with `http:` or `https:` (ASCII case-insensitive)
/// at a non-identifier boundary.
fn is_preceded_by_http_scheme(gap: &str, pos: usize) -> bool {
    let prefix = &gap.as_bytes()[..pos];
    for scheme in [b"https:".as_slice(), b"http:".as_slice()] {
        if prefix.len() < scheme.len() {
            continue;
        }
        let start = prefix.len() - scheme.len();
        if !prefix[start..]
            .iter()
            .zip(scheme)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            continue;
        }
        let boundary_ok = start == 0 || {
            let prev = prefix[start - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        if boundary_ok {
            return true;
        }
    }
    false
}

/// Finds the end offset of a URL body starting at `start`, retaining `=`, `?`, `&`, `#`, `:`,
/// and `@` so query parameter and userinfo inspection sees the complete URL.
fn find_url_end(gap: &str, start: usize) -> usize {
    let mut end = start;
    while end < gap.len() && !is_escaped_boundary(gap, end) {
        let Some(ch) = gap[end..].chars().next() else {
            break;
        };
        if ch.is_whitespace()
            || matches!(
                ch,
                '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
            )
        {
            break;
        }
        end += ch.len_utf8();
    }
    end
}

/// Returns `true` when `url_body` carries any secret-bearing query or fragment parameter.
fn has_secret_query_param(url_body: &str) -> bool {
    let Some(q_start) = url_body.find(['?', '#']) else {
        return false;
    };
    let lower = url_body[q_start + 1..].to_ascii_lowercase();
    for part in lower.split(['?', '&', '#']) {
        let Some((key, _)) = part.split_once('=') else {
            continue;
        };
        if SECRET_QUERY_PARAMS.iter().any(|p| {
            let name = &p[..p.len() - 1];
            key.strip_suffix(name)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with(['_', '-']))
        }) {
            return true;
        }
    }
    false
}

/// Extracts `(pass_start, pass_end)` in `gap` offsets for `//user:pass@host` authority forms.
fn extract_url_userinfo_pass(url_start: usize, url_body: &str) -> Option<(usize, usize)> {
    let rest = url_body.strip_prefix("//")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let at_rel = authority.rfind('@')?;
    let host = &authority[at_rel + 1..];
    if host.is_empty() {
        return None;
    }
    let userinfo = &authority[..at_rel];
    let (user, pass) = userinfo.split_once(':')?;
    if user.is_empty() || pass.is_empty() {
        return None;
    }
    let pass_start = url_start + 2 + user.len() + 1;
    let pass_end = url_start + 2 + at_rel;
    Some((pass_start, pass_end))
}

/// Includes 1 or 2 trailing `=` base64 padding bytes when immediately followed by a hard boundary.
fn extend_base64_padding(gap: &str, tok_start: usize, tok_end: usize) -> usize {
    let tok = &gap[tok_start..tok_end];
    if !tok
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_'))
    {
        return tok_end;
    }

    let tail = &gap[tok_end..];
    let eq_count = tail.bytes().take_while(|&b| b == b'=').count();
    if !(1..=2).contains(&eq_count) {
        return tok_end;
    }

    let after_eq = tok_end + eq_count;
    let at_boundary = after_eq == gap.len()
        || is_escaped_boundary(gap, after_eq)
        || gap[after_eq..]
            .chars()
            .next()
            .is_some_and(is_hard_delimiter);

    if at_boundary { after_eq } else { tok_end }
}

fn match_configured_prefix_in_context<'a>(
    tok: &str,
    full_tail: &str,
    cfg: &'a RedactionConfig,
) -> Option<&'a str> {
    for prefix in &cfg.prefixes {
        if prefix.is_empty() || !tok.starts_with(prefix.as_str()) {
            continue;
        }
        // Only treat `-----BEGIN` as a PEM marker when followed by whitespace and a label letter,
        // so the bare 10-byte config literal `"-----BEGIN"` does not trigger false positives.
        if prefix == PEM_BEGIN_PREFIX {
            if has_pem_label_after_prefix(full_tail) {
                return Some(prefix.as_str());
            }
            continue;
        }
        // Require a suffix so bare prefix literals (e.g. "github_pat_" or "sk-") are not clobbered.
        let min_len = if prefix == "sk-" {
            prefix.len().saturating_add(6)
        } else {
            8.max(prefix.len().saturating_add(4))
        };
        if tok.len() >= min_len {
            return Some(prefix.as_str());
        }
    }
    None
}

/// Returns `true` when `full_tail` starts with `PEM_BEGIN_PREFIX`, followed by whitespace and at least
/// one ASCII letter (for example an RSA private-key header or a truncated `PRIVATE` label).
fn has_pem_label_after_prefix(full_tail: &str) -> bool {
    let Some(rest) = full_tail.strip_prefix(PEM_BEGIN_PREFIX) else {
        return false;
    };
    let mut chars = rest.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_whitespace() {
        return false;
    }
    chars
        .find(|c| !c.is_whitespace())
        .is_some_and(|c| c.is_ascii_alphabetic())
}

fn matches_entropy(tok: &str, cfg: &RedactionConfig) -> bool {
    let min_len = cfg.min_entropy_len.max(8);
    if !tok.is_ascii() || tok.len() < min_len {
        return false;
    }
    if char_class_count(tok) < 2 {
        return false;
    }
    if is_identifier_path(tok) || is_snake_case_identifier(tok) {
        return false;
    }
    shannon_entropy(tok) > cfg.entropy_threshold
}

/// Returns `true` for normal single-case `snake_case` or `SCREAMING_SNAKE_CASE`
/// identifiers containing short technical suffixes (e.g. `sha256`, `utf8`, `v2`),
/// while still rejecting mixed-case tokens and randomized alphanumeric strings.
fn is_snake_case_identifier(tok: &str) -> bool {
    let mut parts = tok.split('_').filter(|s| !s.is_empty());
    let mut seg_count = 0usize;
    let mut saw_lower = false;
    let mut saw_upper = false;

    for seg in &mut parts {
        seg_count += 1;
        let bytes = seg.as_bytes();
        // Split each segment into an alphabetic head and an optional short numeric suffix (<= 3 digits).
        let alpha_end = bytes
            .iter()
            .position(|b| !b.is_ascii_alphabetic())
            .unwrap_or(bytes.len());
        if alpha_end == 0 {
            return false;
        }
        let head = &bytes[..alpha_end];
        let tail = &bytes[alpha_end..];
        if tail.len() > 3 || !tail.iter().all(|b| b.is_ascii_digit()) {
            return false;
        }
        for &b in head {
            if b.is_ascii_lowercase() {
                saw_lower = true;
            } else if b.is_ascii_uppercase() {
                saw_upper = true;
            } else {
                return false;
            }
        }
        if saw_lower && saw_upper {
            return false;
        }
    }

    seg_count >= 3
}

/// Returns `true` for `.`- or `::`-separated identifier paths whose non-empty segments are
/// pure single-case ASCII letter/underscore identifiers (with optional leading `!`).
///
/// Any segment containing digits, mixed case, or other symbols disqualifies the token so JWTs,
/// base64 blobs, hex digests, and mixed-class secret segments are never suppressed.
fn is_identifier_path(tok: &str) -> bool {
    let candidate = tok.strip_prefix('!').unwrap_or(tok);
    if (!candidate.contains('.') && !candidate.contains("::"))
        || candidate.starts_with(['.', ':'])
        || candidate.ends_with(['.', ':'])
    {
        return false;
    }

    let mut seen_segment = false;
    for part in candidate.split("::") {
        for seg in part.split('.') {
            if seg.is_empty() {
                continue;
            }
            seen_segment = true;
            let pure_alpha_ident = seg.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_');
            if !pure_alpha_ident || char_class_count(seg) >= 2 {
                return false;
            }
        }
    }

    seen_segment
}

/// Counts distinct character classes among `{lower, upper, digit, other_symbol}`.
///
/// Underscore is excluded from `other_symbol` so long `snake_case` and
/// `SCREAMING_SNAKE_CASE` identifiers remain single-class and avoid false positives.
fn char_class_count(s: &str) -> u32 {
    let mut mask = 0u8;
    for ch in s.chars() {
        if ch.is_ascii_lowercase() {
            mask |= 1;
        } else if ch.is_ascii_uppercase() {
            mask |= 2;
        } else if ch.is_ascii_digit() {
            mask |= 4;
        } else if ch != '_' {
            mask |= 8;
        }
    }
    mask.count_ones()
}

fn is_hard_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | '`' | ',' | ';' | '=' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
        )
}

fn is_soft_delimiter(ch: char) -> bool {
    matches!(ch, ':' | '@' | '\\' | '?' | '&' | '|')
}

fn is_escaped_boundary(s: &str, pos: usize) -> bool {
    let bytes = s.as_bytes();
    pos + 1 < bytes.len()
        && bytes[pos] == b'\\'
        && matches!(bytes[pos + 1], b'n' | b'r' | b't' | b'"' | b'\'')
}

/// If `s[pos..]` begins with a valid `[REDACTED:len=N:fp=XXXXXXXX]` placeholder, returns its end offset.
fn redacted_placeholder_end(s: &str, pos: usize) -> Option<usize> {
    const PREFIX: &str = "[REDACTED:len=";
    let rest = &s[pos..];
    if !rest.starts_with(PREFIX) {
        return None;
    }

    let search_limit = rest.len().min(MAX_PLACEHOLDER_LEN);
    let close_rel = rest[..search_limit].find(']')?;
    let inner = &rest[PREFIX.len()..close_rel];
    let (len_part, fp_part) = inner.split_once(":fp=")?;

    if len_part.is_empty() || !len_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if fp_part.len() != 8
        || !fp_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }

    Some(pos + close_rel + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ur_core::{Language, PocWitness, SanitizerMask, TaintLevel, TaintStep, TaintTrace};

    fn default_cfg() -> RedactionConfig {
        RedactionConfig::default()
    }

    /// Synthesizes a realistic-looking canary value at runtime so tests never embed raw real keys.
    fn make_canary(prefix: &str, body: &str) -> String {
        format!("{prefix}{body}")
    }

    #[test]
    fn crate_version_is_populated() {
        assert!(!CRATE_VERSION.is_empty());
    }

    #[test]
    fn shannon_entropy_exact_reference_values() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaa"), 0.0);
        assert_eq!(shannon_entropy("zzzzzzzzzz"), 0.0);
        assert!((shannon_entropy("01") - 1.0).abs() < 1e-12);
        assert!((shannon_entropy("0123456789abcdef") - 4.0).abs() < 1e-12);
        // Ensure zero never carries a negative sign bit.
        assert!(!shannon_entropy("aaaa").is_sign_negative());
    }

    #[test]
    fn placeholder_matches_exact_format_and_sha256_prefix() {
        let canary = make_canary("AKIA", "IOSFODNN7EXAMPLE");
        let placeholder = redaction_placeholder(&canary);
        let expected_fp = ur_sha256::sha256_prefix(canary.as_bytes(), 8);
        assert_eq!(expected_fp.len(), 8);
        assert!(
            expected_fp
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(
            placeholder,
            format!("[REDACTED:len={}:fp={expected_fp}]", canary.len())
        );
        assert_eq!(
            redacted_placeholder_end(&placeholder, 0),
            Some(placeholder.len())
        );
    }

    #[test]
    fn redacts_all_known_prefixes_without_leaking_canary_bytes() {
        let cfg = default_cfg();
        let canaries = [
            ("AKIA", make_canary("AKIA", "IOSFODNN7EXAMPLE")),
            ("ASIA", make_canary("ASIA", "Z9X8C7V6B5N4M3L2")),
            (
                "ghp_",
                make_canary("ghp_", "9a8b7c6d5e4f3g2h1i0jKLMNOPQRSTUVWXYZ"),
            ),
            ("gho_", make_canary("gho_", "1a2b3c4d5e6f7g8h9i0jABCDEFGH")),
            ("ghu_", make_canary("ghu_", "QWERTYUIOP1234567890asdfghjk")),
            ("ghs_", make_canary("ghs_", "ZXCVBNM0987654321qwertyuiop")),
            (
                "github_pat_",
                make_canary("github_pat_", "11ABCDEF0_xyz1234567890abcdef"),
            ),
            ("sk-", make_canary("sk-", "proj-AbCdEf1234567890GhIjKl")),
            (
                "xoxb-",
                make_canary("xoxb-", "1234567890-9876543210-AbCdEfGh"),
            ),
            (
                "xoxp-",
                make_canary("xoxp-", "5555555555-6666666666-ZyXwVuTs"),
            ),
            (
                "AIza",
                make_canary("AIza", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5"),
            ),
            ("glpat-", make_canary("glpat-", "a1B2c3D4e5F6g7H8i9J0")),
        ];

        for (expected_prefix, canary) in canaries {
            let src = format!(r#"let token = "{canary}";"#);
            assert!(contains_secret(&src, &cfg), "missed {expected_prefix}");

            let res = redact_text(&src, &cfg);
            assert_eq!(res.redaction_count, 1, "bad count for {expected_prefix}");
            assert_eq!(res.matched_prefixes, vec![expected_prefix.to_string()]);
            assert!(
                !res.text.contains(&canary),
                "raw canary survived for {expected_prefix}"
            );
            assert_eq!(
                res.text,
                format!(r#"let token = "{}";"#, redaction_placeholder(&canary))
            );

            // Idempotency guarantee.
            let second = redact_text(&res.text, &cfg);
            assert_eq!(
                second.redaction_count, 0,
                "not idempotent for {expected_prefix}"
            );
            assert_eq!(second.text, res.text);
        }
    }

    #[test]
    fn redacts_multiline_escaped_and_truncated_pem_blocks() {
        let cfg = default_cfg();
        let line_a = "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M";
        let line_b = "9Q2w8E7r4T5y6U1i3O0pAsDfGhJkLzXcVbNmQWERTYUIOP1234";
        let pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{line_a}\n{line_b}\n-----END RSA PRIVATE KEY-----"
        );
        let input = format!("header\n{pem}\nfooter_ok");

        let res = redact_text(&input, &cfg);
        assert_eq!(res.redaction_count, 1);
        assert_eq!(res.matched_prefixes, vec!["-----BEGIN".to_string()]);
        assert!(!res.text.contains(line_a));
        assert!(!res.text.contains(line_b));
        assert!(!res.text.contains("PRIVATE KEY"));
        assert_eq!(
            res.text,
            format!("header\n{}\nfooter_ok", redaction_placeholder(&pem))
        );
        assert_eq!(redact_text(&res.text, &cfg).redaction_count, 0);

        // Single-line escaped PEM inside a string literal.
        let escaped_pem =
            format!("-----BEGIN EC PRIVATE KEY-----\\n{line_a}\\n-----END EC PRIVATE KEY-----");
        let escaped_input = format!(r#"const K = "{escaped_pem}";"#);
        let escaped_res = redact_text(&escaped_input, &cfg);
        assert_eq!(escaped_res.redaction_count, 1);
        assert!(!escaped_res.text.contains(line_a));
        assert_eq!(
            escaped_res.text,
            format!(r#"const K = "{}";"#, redaction_placeholder(&escaped_pem))
        );

        // Truncated multi-line PEM must fail closed to end-of-text (preserving trailing newline).
        let truncated_pem = format!("-----BEGIN RSA PRIVATE KEY-----\n{line_a}\n{line_b}");
        let truncated_input = format!("prefix\n{truncated_pem}\n");
        let trunc_res = redact_text(&truncated_input, &cfg);
        assert_eq!(trunc_res.redaction_count, 1);
        assert!(!trunc_res.text.contains(line_a));
        assert!(!trunc_res.text.contains(line_b));
        assert_eq!(
            trunc_res.text,
            format!("prefix\n{}\n", redaction_placeholder(&truncated_pem))
        );
        assert_eq!(redact_text(&trunc_res.text, &cfg).redaction_count, 0);

        // Truncated PEM header missing closing fence still fails closed.
        let broken_hdr = format!("-----BEGIN PRIVATE KEY\n{line_a}");
        let broken_res = redact_text(&broken_hdr, &cfg);
        assert_eq!(broken_res.redaction_count, 1);
        assert!(!broken_res.text.contains(line_a));
        assert_eq!(redact_text(&broken_res.text, &cfg).redaction_count, 0);
    }

    #[test]
    fn redacts_high_entropy_base64_jwt_and_hex_tokens() {
        let cfg = default_cfg();
        let aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let padded_b64 = "aB3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA==";
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let mixed_hex = "4F8a2C9e1B7d3E6f0A5c8D2b9E4f1A7c";

        for token in [aws_secret, padded_b64, jwt, mixed_hex] {
            let input = format!(r#"const S = "{token}";"#);
            let res = redact_text(&input, &cfg);
            assert_eq!(
                res.redaction_count, 1,
                "failed to redact high-entropy token {token}"
            );
            assert!(!res.text.contains(token));
            assert_eq!(
                res.text,
                format!(r#"const S = "{}";"#, redaction_placeholder(token))
            );
            assert_eq!(redact_text(&res.text, &cfg).redaction_count, 0);
        }

        // Pure lowercase hex caps at H = 4.0, so verify it redacts when threshold < 4.0.
        let lower_hex = "0123456789abcdef0123456789abcdef";
        let hex_cfg = RedactionConfig {
            entropy_threshold: 3.9,
            min_entropy_len: 20,
            prefixes: cfg.prefixes.clone(),
        };
        let hex_res = redact_text(&format!("digest={lower_hex}"), &hex_cfg);
        assert_eq!(hex_res.redaction_count, 1);
        assert!(!hex_res.text.contains(lower_hex));
        assert_eq!(redact_text(&hex_res.text, &hex_cfg).redaction_count, 0);
    }

    #[test]
    fn preserves_normal_code_identifiers_words_paths_and_comments() {
        let cfg = default_cfg();
        let samples = [
            "pub fn calculate_cognitive_complexity(input_path: &str) -> usize {",
            "fn determine_unquoted_boundary_checks(max_len: usize) -> bool {",
            "const MAXIMUM_ALLOWED_NESTING_DEPTH_LIMIT: usize = 10_000;",
            "let options = [\"skip-list\", \"task-id\", \"disk-123456789\", \"sk-a\", \"AKIA\", \"github_pat_\"];",
            "// Validate input bounds before computing the summary score.",
            "use std::collections::btree_map::BTreeMap;",
            "https://github.com/org/repo/blob/main/src/lib.rs",
            "let note = \"ระบบวิเคราะห์โค้ดภาษาไทยแบบละเอียดRust\";",
        ];

        for sample in samples {
            assert!(
                !contains_secret(sample, &cfg),
                "false positive on: {sample}"
            );
            let res = redact_text(sample, &cfg);
            assert_eq!(res.redaction_count, 0, "unexpected redaction on: {sample}");
            assert_eq!(res.text, sample);
            assert!(res.matched_prefixes.is_empty());
        }
    }

    #[test]
    fn handles_embedded_delimiters_and_url_userinfo() {
        let cfg = default_cfg();
        let akia = make_canary("AKIA", "IOSFODNN7EXAMPLE");
        let ghp = make_canary("ghp_", "9a8b7c6d5e4f3g2h1i0jKLMNOPQR");

        let cases = [
            format!("https://user:{ghp}@github.com/org/repo"),
            format!("aws_key:{akia}"),
            format!("obj.{akia}.clone()"),
            format!(r#"line1\n{akia}\nline2"#),
            format!("https://api.example.com/v1?api_key={akia}&format=json"),
        ];

        for input in cases {
            let res = redact_text(&input, &cfg);
            assert_eq!(res.redaction_count, 1, "expected 1 redaction for {input}");
            assert!(!res.text.contains(&akia));
            assert!(!res.text.contains(&ghp));
            assert_eq!(redact_text(&res.text, &cfg).redaction_count, 0);
        }

        // Preserve query key/value boundaries after '&'.
        let url = format!("https://api.example.com/v1?api_key={akia}&format=json");
        let url_res = redact_text(&url, &cfg);
        assert!(url_res.text.ends_with("&format=json"));

        // Custom prefix containing a soft delimiter stays intact.
        let custom_cfg = RedactionConfig {
            prefixes: vec!["tok:".to_string()],
            ..cfg.clone()
        };
        let custom_secret = "tok:12345678";
        let custom_res = redact_text(&format!("auth={custom_secret};"), &custom_cfg);
        assert_eq!(custom_res.redaction_count, 1);
        assert_eq!(custom_res.matched_prefixes, vec!["tok:".to_string()]);
        assert_eq!(
            custom_res.text,
            format!("auth={};", redaction_placeholder(custom_secret))
        );

        // Underscore-prefixed github_pat_ keeps the full prefix intact without splitting on '_'.
        let gpat = make_canary("github_pat_", "11ABCDEF0_xyz123456");
        let gpat_res = redact_text(&format!("env_{gpat}"), &cfg);
        assert_eq!(gpat_res.redaction_count, 1);
        assert_eq!(gpat_res.matched_prefixes, vec!["github_pat_".to_string()]);
        assert_eq!(
            gpat_res.text,
            format!("env_{}", redaction_placeholder(&gpat))
        );
        assert_eq!(redact_text(&gpat_res.text, &cfg).redaction_count, 0);
    }

    #[test]
    fn redact_finding_findings_and_poc_cover_all_fields() {
        let cfg = default_cfg();
        let akia = make_canary("AKIA", "IOSFODNN7EXAMPLE");
        let ghp = make_canary("ghp_", "1234567890abcdef1234567890ab");
        let sk = make_canary("sk-", "proj-999888777666555444333");
        let aiza = make_canary("AIza", "SyAbCdEfGhIjKlMnOpQrStUvWxYz");

        let mut finding = Finding {
            fingerprint: "deadbeef".to_string(),
            rule_id: "TEST-001".to_string(),
            pillar: Pillar::Security,
            severity: Severity::High,
            title: format!("Leak {akia}"),
            message: format!("Found {ghp} in config"),
            span: Span::synthetic("src/app.rs", 10),
            symbol: Some(format!("sym_{akia}")),
            snippet: format!(r#"let k = "{sk}";"#),
            taint_trace: Some(TaintTrace {
                source: format!("env({aiza})"),
                sink: format!("log({akia})"),
                required_sanitizer: SanitizerMask::NONE,
                missing_sanitizer: SanitizerMask::NONE,
                steps: vec![TaintStep {
                    kind: "assign".to_string(),
                    symbol: format!("tmp_{ghp}"),
                    span: Span::synthetic("src/app.rs", 10),
                    level: TaintLevel::Tainted,
                    mask: SanitizerMask::NONE,
                    note: format!("carried {sk}"),
                }],
            }),
            tags: vec!["test".to_string()],
            remediation: Some(format!("Rotate {aiza}")),
        };

        let mut findings = vec![finding.clone()];
        let count = redact_findings(&mut findings, &cfg);
        assert_eq!(count, 9);
        finding = findings.remove(0);

        for raw in [&akia, &ghp, &sk, &aiza] {
            assert!(!finding.title.contains(raw));
            assert!(!finding.message.contains(raw));
            assert!(!finding.snippet.contains(raw));
            assert!(!finding.symbol.as_deref().unwrap_or_default().contains(raw));
            assert!(
                !finding
                    .remediation
                    .as_deref()
                    .unwrap_or_default()
                    .contains(raw)
            );
            let trace = finding.taint_trace.as_ref().expect("trace present");
            assert!(!trace.source.contains(raw));
            assert!(!trace.sink.contains(raw));
            assert!(!trace.steps[0].symbol.contains(raw));
            assert!(!trace.steps[0].note.contains(raw));
        }
        assert_eq!(redact_finding(&mut finding, &cfg), 0);

        let mut poc = PocWitness {
            rule_id: "TEST-001".to_string(),
            language: Language::Python,
            file_path: "src/app.py".to_string(),
            line: 4,
            title: format!("Repro {akia}"),
            safe_to_execute: false,
            rationale: format!("Uses {ghp}"),
            script: format!("print('{sk}')"),
            expected_signal: format!("saw {aiza}"),
        };
        assert_eq!(redact_poc(&mut poc, &cfg), 4);
        for raw in [&akia, &ghp, &sk, &aiza] {
            assert!(!poc.title.contains(raw));
            assert!(!poc.rationale.contains(raw));
            assert!(!poc.script.contains(raw));
            assert!(!poc.expected_signal.contains(raw));
        }
        assert_eq!(redact_poc(&mut poc, &cfg), 0);
    }

    #[test]
    fn scan_for_secret_findings_emits_critical_redacted_findings() {
        let cfg = default_cfg();
        let akia = make_canary("AKIA", "IOSFODNN7EXAMPLE");
        let ghp = make_canary("ghp_", "9a8b7c6d5e4f3g2h1i0jKLMNOPQR");
        let pem_body = "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M";
        let pem =
            format!("-----BEGIN RSA PRIVATE KEY-----\n{pem_body}\n-----END RSA PRIVATE KEY-----");
        let src =
            format!("let safe = 1;\nlet a = \"{akia}\"; let b = \"{ghp}\";\n{pem}\nlet end = 2;\n");

        let mut findings = scan_for_secret_findings(r"src\secrets.rs", &src, &cfg);
        assert_eq!(findings.len(), 3);

        for f in &findings {
            assert_eq!(f.rule_id, "SEC-SECRET-001");
            assert_eq!(f.pillar, Pillar::Security);
            assert_eq!(f.severity, Severity::Critical);
            assert_eq!(f.span.file, "src/secrets.rs");
            for raw in [&akia, &ghp, pem_body] {
                assert!(!f.title.contains(raw));
                assert!(!f.message.contains(raw));
                assert!(!f.snippet.contains(raw));
                assert!(!f.fingerprint.contains(raw));
                assert!(!f.remediation.as_deref().unwrap_or_default().contains(raw));
            }
        }

        assert_eq!(findings[0].span.start_line, 2);
        assert_eq!(findings[1].span.start_line, 2);
        assert!(findings[0].span.start_col < findings[1].span.start_col);
        assert_ne!(findings[0].fingerprint, findings[1].fingerprint);
        assert_eq!(findings[2].span.start_line, 3);
        assert_eq!(findings[2].span.end_line, 5);
        assert!(findings[2].snippet.contains(&redaction_placeholder(&pem)));
        assert!(!findings[2].snippet.contains("END RSA"));

        // Running redact_findings over emitted findings must be a strict no-op.
        assert_eq!(redact_findings(&mut findings, &cfg), 0);
    }

    #[test]
    fn placeholder_parser_accepts_only_exact_format() {
        let cfg = RedactionConfig {
            min_entropy_len: 12,
            entropy_threshold: 3.5,
            prefixes: default_cfg().prefixes,
        };
        let valid = "[REDACTED:len=24:fp=0123abcd]";
        assert_eq!(redacted_placeholder_end(valid, 0), Some(valid.len()));
        assert_eq!(redact_text(valid, &cfg).redaction_count, 0);

        // Uppercase hex, wrong length, missing length, or unclosed brackets are rejected.
        assert!(redacted_placeholder_end("[REDACTED:len=24:fp=0123ABCD]", 0).is_none());
        assert!(redacted_placeholder_end("[REDACTED:len=24:fp=0123abc]", 0).is_none());
        assert!(redacted_placeholder_end("[REDACTED:len=:fp=0123abcd]", 0).is_none());
        assert!(redacted_placeholder_end("[REDACTED:len=24:fp=0123abcd", 0).is_none());

        // Under aggressive custom config, a valid placeholder stays protected atomically
        // while an invalid lookalike containing a high-entropy suffix is still scanned.
        let strict_cfg = RedactionConfig {
            min_entropy_len: 8,
            entropy_threshold: 2.5,
            prefixes: default_cfg().prefixes,
        };
        assert_eq!(redact_text(valid, &strict_cfg).redaction_count, 0);
        assert_eq!(
            redact_text("[REDACTED:len=24:fp=0123ABCD]", &strict_cfg).redaction_count,
            1
        );
    }

    #[test]
    fn deterministic_repeated_runs_and_bounded_minified_snippets() {
        let cfg = default_cfg();
        let sk = make_canary("sk-", "proj-AbCdEf1234567890GhIjKl");
        let aiza = make_canary("AIza", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3");
        let input = format!("{aiza} {sk} {aiza}");
        let r1 = redact_text(&input, &cfg);
        let r2 = redact_text(&input, &cfg);
        assert_eq!(r1, r2);
        assert_eq!(r1.redaction_count, 3);
        assert_eq!(
            r1.matched_prefixes,
            vec!["AIza".to_string(), "sk-".to_string()]
        );

        let minified = format!("{}\"{sk}\"{}", "x".repeat(400), "y".repeat(400));
        let findings = scan_for_secret_findings("dist/min.rs", &minified, &cfg);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].snippet.len() <= MAX_SNIPPET_BYTES);
        assert!(findings[0].snippet.contains(&redaction_placeholder(&sk)));
        assert!(!findings[0].snippet.contains(&sk));
    }

    #[test]
    fn dash_boundary_prefix_redacts_prefixed_identifiers_without_false_positives() {
        let cfg = default_cfg();
        let aws = make_canary("AKIA", "IOSFODNN7EXAMPLE");
        let gh = make_canary("ghp_", "AbCdEfGhIjKlMnOpQrStUvWx");
        let sk = make_canary("sk-", "proj1234567890abcdef");
        let sample = format!("repo-{aws} SCC-{gh} my-{sk} disk-123456789");
        let res = redact_text(&sample, &cfg);
        assert_eq!(res.redaction_count, 3);
        assert!(!res.text.contains(&aws));
        assert!(!res.text.contains(&gh));
        assert!(!res.text.contains(&sk));
        assert!(res.text.contains("disk-123456789"));
        assert_eq!(redact_text(&res.text, &cfg).redaction_count, 0);
    }

    #[test]
    fn suppresses_identifier_paths_doc_urls_and_bare_pem_prefix() {
        let cfg = default_cfg();
        let true_negatives = [
            "MANIFEST_SCHEMA_VERSION.to_owned",
            "CARGO_MANIFEST_DIR",
            "crate_version_is_populated",
            "assert!(!CRATE_VERSION.is_empty());",
            "is_known_external_prefix(&short.as_ref())",
            "bundle.graph.layer_violations.is_empty()",
            "self.buffer_len..PADDING_THRESHOLD",
            "https://en.wikipedia.org/wiki/Don%27t_repeat_yourself",
            "https://doc.rust-lang.org/book/ch06-01-defining-an-enum.html",
            "https://docs.python.org/3/faq/programming.html#why-are-default-values-shared-between-objects",
            r#""-----BEGIN","#,
            "-----BEGIN",
            "-----BEGIN   ",
            "-----BEGIN 123",
            "-----BEGIN_LITERAL",
        ];

        for sample in true_negatives {
            assert!(
                !contains_secret(sample, &cfg),
                "unexpected false positive on: {sample}"
            );
            let res = redact_text(sample, &cfg);
            assert_eq!(res.redaction_count, 0, "unexpected redaction on: {sample}");
            assert_eq!(res.text, sample);
        }

        // Direct unit coverage for identifier-path classification including `::` and mixed-class rejection.
        assert!(is_identifier_path("std::path::new"));
        assert!(is_identifier_path("MANIFEST_SCHEMA_VERSION.to_owned"));
        assert!(!is_identifier_path(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig1234"
        ));
        assert!(!is_identifier_path("prefix.aB3dE5gH7jK9mN1p"));
        assert!(!is_identifier_path("prefix.bar123"));
        assert!(!is_identifier_path("prefix.CamelCase"));
        assert!(!is_identifier_path("user:pass.word"));
        assert!(!is_identifier_path(".leading_dot"));
        assert!(!is_identifier_path("trailing_dot."));
    }

    #[test]
    fn retains_detection_on_secrets_urls_userinfo_and_truncated_pem() {
        let cfg = default_cfg();
        let akia = make_canary("AKIA", "IOSFODNN7EXAMPLE");
        let ghp = make_canary("ghp_", "1234567890AbCdEfGhIjKl");
        let sk = make_canary("sk-", "proj-AbCdEf1234567890GhIjKl");
        let repo_akia = format!("repo-{akia}");
        let query_secret = "Ab3dEf9gH1jK2mN4pQ5rS";
        let userinfo_url = "https://admin:s3cr3tPass@example.com";
        let query_url = format!("https://api.example.com?token={query_secret}");
        let frag_url = format!("https://api.example.com#access_token={query_secret}");
        let prefix_url = format!("https://example.com/{ghp}");
        let trunc_pem = "-----BEGIN RSA PRIVATE KEY";
        let trunc_pem_no_key = "-----BEGIN PRIVATE";

        let cases = [
            (akia.as_str(), akia.as_str(), Some("AKIA")),
            (ghp.as_str(), ghp.as_str(), Some("ghp_")),
            (sk.as_str(), sk.as_str(), Some("sk-")),
            (repo_akia.as_str(), akia.as_str(), Some("AKIA")),
            (userinfo_url, "s3cr3tPass", None),
            (query_url.as_str(), query_secret, None),
            (frag_url.as_str(), query_secret, None),
            (prefix_url.as_str(), ghp.as_str(), Some("ghp_")),
            (trunc_pem, "-----BEGIN", Some("-----BEGIN")),
            (trunc_pem_no_key, "-----BEGIN", Some("-----BEGIN")),
        ];

        for (input, secret, expected_prefix) in cases {
            assert!(contains_secret(input, &cfg), "missed secret in: {input}");
            let res = redact_text(input, &cfg);
            assert_eq!(res.redaction_count, 1, "bad count for: {input}");
            assert!(
                !res.text.contains(secret),
                "raw secret survived in: {input}"
            );
            if let Some(prefix) = expected_prefix {
                assert_eq!(
                    res.matched_prefixes,
                    vec![prefix.to_string()],
                    "unexpected prefixes for: {input}"
                );
            }
            let second = redact_text(&res.text, &cfg);
            assert_eq!(second.redaction_count, 0, "not idempotent for: {input}");
            assert_eq!(second.text, res.text);
        }

        // High-entropy username (no colon) before `@` must still trigger entropy redaction.
        let user_token = format!("https://{query_secret}@example.com");
        let user_res = redact_text(&user_token, &cfg);
        assert_eq!(user_res.redaction_count, 1);
        assert!(!user_res.text.contains(query_secret));
        assert_eq!(redact_text(&user_res.text, &cfg).redaction_count, 0);

        // Doc URL followed on the same line by a high-entropy token must still catch the token.
        let mixed_line =
            format!("https://en.wikipedia.org/wiki/Don%27t_repeat_yourself {query_secret}");
        let mixed_res = redact_text(&mixed_line, &cfg);
        assert_eq!(mixed_res.redaction_count, 1);
        assert!(
            mixed_res
                .text
                .contains("https://en.wikipedia.org/wiki/Don%27t_repeat_yourself")
        );
        assert!(!mixed_res.text.contains(query_secret));
    }

    #[test]
    fn pem_span_is_bounded_and_does_not_swallow_following_source_code() {
        let cfg = default_cfg();
        let comment_and_code = "# Example: -----BEGIN RSA PRIVATE KEY-----\ndef load_config(data: str):\n    return eval(data)\n";
        let findings = scan_for_secret_findings("src/doc_and_bug.py", comment_and_code, &cfg);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].span.start_line, 1);
        assert_eq!(findings[0].span.end_line, 1);
        let red = redact_text(comment_and_code, &cfg);
        assert!(red.text.contains("def load_config(data: str):"));
        assert!(red.text.contains("return eval(data)"));

        // Non-PEM source code between literal BEGIN and END markers must not be swallowed.
        let fake_detector = format!(
            "hdr = \"-----BEGIN RSA PRIVATE KEY-----\"\n{}\nftr = \"-----END RSA PRIVATE KEY-----\"\n",
            "x = some_code_line()\n".repeat(1200)
        );
        let det_red = redact_text(&fake_detector, &cfg);
        assert!(det_red.text.contains("x = some_code_line()"));
        assert!(det_red.text.len() > 20_000);
    }

    #[test]
    fn suppresses_snake_case_with_short_suffix_and_tiny_low_entropy_findings() {
        let cfg = default_cfg();
        let fn_src = "fn fallback_embeds_deterministic_sha256_prefix_fingerprint() {}\n";
        assert!(!contains_secret(fn_src, &cfg));
        assert!(scan_for_secret_findings("crates/ur-poc/src/lib.rs", fn_src, &cfg).is_empty());

        // Dummy 4-char password in URL userinfo must not emit high-entropy SEC-SECRET-001 finding.
        let dummy_url = r#"url = "https://user:pass@example.com""#;
        assert!(scan_for_secret_findings("tests/test_sec.py", dummy_url, &cfg).is_empty());
    }

    #[test]
    fn redact_path_preserves_safe_segments_and_extensions_and_matches_finding() {
        let cfg = default_cfg();
        let secret = make_canary("sk-", "fileNameSecret9988776655AbCd");
        let raw_path = format!("src/mod_{secret}.py");
        let safe = redact_path(&raw_path, &cfg);
        assert!(safe.starts_with("src/mod_[REDACTED:len="));
        assert!(safe.ends_with(".py"));
        assert!(!safe.contains(&secret));
        assert_eq!(redact_path(&safe, &cfg), safe);

        // Long safe path containing digits must never collapse into a single opaque placeholder.
        let safe_long = "tauhaulity/pillars/p07_egress_checker_v2_2026.py";
        assert_eq!(redact_path(safe_long, &cfg), safe_long);

        let mut finding = Finding {
            fingerprint: "fp1".to_string(),
            rule_id: "SEC-SECRET-001".to_string(),
            pillar: Pillar::Security,
            severity: Severity::Critical,
            title: "t".to_string(),
            message: "m".to_string(),
            span: Span::synthetic(&raw_path, 1),
            symbol: None,
            snippet: String::new(),
            taint_trace: None,
            tags: Vec::new(),
            remediation: None,
        };
        let n = redact_finding(&mut finding, &cfg);
        assert!(n >= 1);
        assert_eq!(finding.span.file, safe);
        assert_eq!(redact_finding(&mut finding, &cfg), 0);
    }

    #[test]
    fn doc_comment_prose_clean_while_real_pem_in_rust_doc_comment_still_flagged() {
        let cfg = default_cfg();
        let clean_docs = concat!(
            "/// Locates full or truncated PEM private-key blocks (header starting with `PEM_BEGIN_OPEN`,\n",
            "/// containing `PRIVATE KEY`, and closing with `PEM_FENCE`).\n",
            "/// Returns `true` when `full_tail` starts with `PEM_BEGIN_PREFIX`, followed by whitespace and at least\n",
            "/// one ASCII letter (for example an RSA private-key header or a truncated `PRIVATE` label).\n",
        );
        assert!(
            scan_for_secret_findings("crates/ur-redact/src/lib.rs", clean_docs, &cfg).is_empty()
        );

        let real_leak_in_doc = concat!(
            "/// accidentally pasted key: ",
            "-----BEGIN RSA ",
            "PRIVATE KEY-----\n",
            "/// MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n",
            "/// -----END RSA ",
            "PRIVATE KEY-----\n",
        );
        let leak_findings =
            scan_for_secret_findings("crates/demo/src/lib.rs", real_leak_in_doc, &cfg);
        assert!(
            leak_findings
                .iter()
                .any(|f| f.tags.iter().any(|t| t == "pem-key")),
            "expected pem-key finding in doc comment leak: {leak_findings:#?}"
        );
        assert!(
            leak_findings
                .iter()
                .all(|f| f.rule_id == SECRET_RULE_ID && f.severity == Severity::Critical)
        );
    }
}
