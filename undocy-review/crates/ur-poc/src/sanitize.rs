//! Deterministic sanitization, escaping, language inference, and fingerprinting helpers.

use std::fmt::Write as _;

use ur_core::Language;

/// Maximum number of Unicode scalar values retained from caller-supplied labels.
///
/// Caps generated comment and string-literal sizes so pathological inputs cannot
/// inflate witness output unboundedly.
const MAX_INLINE_CHARS: usize = 512;

/// Suffix appended when an inline label exceeds [`MAX_INLINE_CHARS`].
const TRUNCATION_SUFFIX: &str = "...[truncated]";

/// Hexadecimal prefix length used for deterministic witness fingerprints.
const FINGERPRINT_HEX_LEN: usize = 16;

/// Infers the target [`Language`] from `file_path`'s extension, defaulting to Python.
///
/// Splits manually on both `/` and `\` so Windows-style paths resolve identically on
/// every host platform. Dotfiles without a stem (for example `".rs"`) and unknown or
/// malformed extensions fall back to [`Language::Python`].
pub(crate) fn infer_language(file_path: &str) -> Language {
    let trimmed = file_path.trim();
    let basename = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let Some((stem, ext)) = basename.rsplit_once('.') else {
        return Language::Python;
    };
    if stem.is_empty() || ext.is_empty() {
        return Language::Python;
    }
    Language::from_extension(ext).unwrap_or(Language::Python)
}

/// Sanitizes untrusted text for single-line comments, titles, and summary fields.
///
/// Escapes CR, LF, tab, NUL, C0/DEL/C1 control characters, Unicode line/paragraph
/// separators (`U+2028`/`U+2029`), and bidirectional override/isolate controls so
/// caller input cannot break out of a line comment or spoof rendered source lines.
pub(crate) fn sanitize_inline(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_INLINE_CHARS));
    for (idx, ch) in input.chars().enumerate() {
        if idx == MAX_INLINE_CHARS {
            out.push_str(TRUNCATION_SUFFIX);
            break;
        }
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if is_unsafe_control_or_bidi(c) => {
                let _ = write!(&mut out, "\\u{{{:04x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Escapes untrusted text for safe placement inside a double-quoted Python string literal.
///
/// Uses Python-compatible `\uXXXX` / `\UXXXXXXXX` escapes (not Rust brace syntax).
pub(crate) fn escape_py_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_INLINE_CHARS));
    for (idx, ch) in input.chars().enumerate() {
        if idx == MAX_INLINE_CHARS {
            out.push_str(TRUNCATION_SUFFIX);
            break;
        }
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\x00"),
            c if is_unsafe_control_or_bidi(c) => {
                let code = c as u32;
                if code <= 0xFFFF {
                    let _ = write!(&mut out, "\\u{code:04x}");
                } else {
                    let _ = write!(&mut out, "\\U{code:08x}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Escapes untrusted text for safe placement inside a double-quoted Rust string literal.
pub(crate) fn escape_rs_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_INLINE_CHARS));
    for (idx, ch) in input.chars().enumerate() {
        if idx == MAX_INLINE_CHARS {
            out.push_str(TRUNCATION_SUFFIX);
            break;
        }
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if is_unsafe_control_or_bidi(c) => {
                let _ = write!(&mut out, "\\u{{{:04x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Computes a deterministic 16-hex-character SHA-256 fingerprint for a witness request.
///
/// Length-prefixes variable-width fields so distinct `(rule_id, file_path)` pairs
/// cannot collide across delimiter boundaries.
pub(crate) fn witness_fingerprint(
    rule_id: &str,
    language: Language,
    raw_file: &str,
    line: u32,
) -> String {
    let payload = format!(
        "{}:{}|{}|{}:{}|{}",
        rule_id.len(),
        rule_id,
        language.as_str(),
        raw_file.len(),
        raw_file,
        line
    );
    ur_sha256::sha256_prefix(payload.as_bytes(), FINGERPRINT_HEX_LEN)
}

/// Returns `true` for ASCII/C1 control codes, Unicode line/paragraph breaks, BiDi, and tag controls.
const fn is_unsafe_control_or_bidi(ch: char) -> bool {
    let code = ch as u32;
    matches!(
        code,
        0x0000..=0x001F
            | 0x007F..=0x009F
            | 0x061C
            | 0x200E..=0x200F
            | 0x2028..=0x202E
            | 0x2066..=0x2069
            | 0xE0000..=0xE007F
    )
}
