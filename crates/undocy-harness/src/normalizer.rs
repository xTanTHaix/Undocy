//! Output canonicalizer masking nondeterministic UUIDs, timestamps, hex addresses,
//! traceback noise, and JSON object key-order jitter (Traps #3 & #10).
//!
//! Uses deterministic linear-time byte/char scanners (zero regex backtracking / ReDoS).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Optional user-defined string replacement rule applied during canonicalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizerRule {
    /// Human-readable rule identifier.
    pub id: String,
    /// Exact literal substring to replace.
    pub find_literal: String,
    /// Replacement token (e.g. `<SESSION_ID>`).
    pub replacement: String,
}

/// Canonicalized output alongside its preserved raw sample for inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedOutput {
    /// Stable abstract symbol label suitable for TTT equality comparisons.
    pub canonical: String,
    /// Raw unmodified output text captured from the target.
    pub raw: String,
    /// BLAKE3 short hex hash of `canonical`.
    pub digest: String,
}

/// Deterministic output normalizer shared by Python and Rust drivers.
#[derive(Debug, Clone, Default)]
pub struct OutputNormalizer {
    custom_rules: Vec<NormalizerRule>,
    mask_uuids: bool,
    mask_timestamps: bool,
    mask_hex_addrs: bool,
    sort_json_keys: bool,
}

impl OutputNormalizer {
    /// Construct the default normalizer enabling JSON key sorting and UUID/TS/hex masking.
    #[must_use]
    pub fn new() -> Self {
        Self {
            custom_rules: Vec::new(),
            mask_uuids: true,
            mask_timestamps: true,
            mask_hex_addrs: true,
            sort_json_keys: true,
        }
    }

    /// Attach custom literal masking rules.
    #[must_use]
    pub fn with_rules(mut self, rules: Vec<NormalizerRule>) -> Self {
        self.custom_rules = rules;
        self
    }

    /// Canonicalize `raw` into a stable symbol label and retain the original text.
    #[must_use]
    pub fn normalize(&self, raw: &str) -> NormalizedOutput {
        let trimmed = raw.trim();
        let stage1 = if self.sort_json_keys
            && (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
        {
            let sorted = canonicalize_json(parsed, self.mask_timestamps);
            serde_json::to_string(&sorted).unwrap_or_else(|_| trimmed.to_owned())
        } else {
            trimmed.to_owned()
        };

        let mut text = stage1;
        if self.mask_uuids {
            text = mask_uuids(&text);
        }
        if self.mask_timestamps {
            text = mask_iso_timestamps(&text);
            text = mask_epoch_numbers(&text);
        }
        if self.mask_hex_addrs {
            text = mask_hex_pointers(&text);
        }
        text = mask_traceback_noise(&text);

        for rule in &self.custom_rules {
            if !rule.find_literal.is_empty() {
                text = text.replace(&rule.find_literal, &rule.replacement);
            }
        }

        let digest = blake3::hash(text.as_bytes()).to_hex().to_string();
        NormalizedOutput {
            canonical: text,
            raw: raw.to_owned(),
            digest,
        }
    }
}

fn canonicalize_json(value: Value, mask_ts_fields: bool) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                let is_ts_key = mask_ts_fields
                    && matches!(
                        k.to_ascii_lowercase().as_str(),
                        "ts" | "timestamp" | "created_at" | "updated_at" | "time" | "epoch"
                    );
                let normalized_val = if is_ts_key && (v.is_number() || v.is_string()) {
                    Value::String("<TS>".to_owned())
                } else {
                    canonicalize_json(v, mask_ts_fields)
                };
                sorted.insert(k, normalized_val);
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|v| canonicalize_json(v, mask_ts_fields))
                .collect(),
        ),
        other => other,
    }
}

fn is_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

/// Mask canonical RFC 4122 UUIDs (`8-4-4-4-12` hex digits) in linear time.
#[must_use]
pub fn mask_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 36 <= bytes.len() && matches_uuid(&bytes[i..i + 36]) {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            let next_ok = i + 36 == bytes.len() || !bytes[i + 36].is_ascii_alphanumeric();
            if prev_ok && next_ok {
                out.push_str("<UUID>");
                i += 36;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn matches_uuid(s: &[u8]) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (idx, &b) in s.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !is_hex(b) {
            return false;
        }
    }
    true
}

/// Mask ISO-8601 timestamps like `2026-12-19T14:40:51Z` or `2026-12-19T14:40:51.123+07:00`.
#[must_use]
pub fn mask_iso_timestamps(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 19 <= bytes.len() && matches_iso_head(&bytes[i..i + 19]) {
            let mut end = i + 19;
            if end < bytes.len() && bytes[end] == b'.' {
                end += 1;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
            }
            if end < bytes.len() && (bytes[end] == b'Z' || bytes[end] == b'z') {
                end += 1;
            } else if end + 6 <= bytes.len()
                && (bytes[end] == b'+' || bytes[end] == b'-')
                && bytes[end + 1].is_ascii_digit()
                && bytes[end + 2].is_ascii_digit()
                && bytes[end + 3] == b':'
                && bytes[end + 4].is_ascii_digit()
                && bytes[end + 5].is_ascii_digit()
            {
                end += 6;
            }
            out.push_str("<TS>");
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn matches_iso_head(s: &[u8]) -> bool {
    s.len() >= 19
        && s[0..4].iter().all(u8::is_ascii_digit)
        && s[4] == b'-'
        && s[5..7].iter().all(u8::is_ascii_digit)
        && s[7] == b'-'
        && s[8..10].iter().all(u8::is_ascii_digit)
        && (s[10] == b'T' || s[10] == b't' || s[10] == b' ')
        && s[11..13].iter().all(u8::is_ascii_digit)
        && s[13] == b':'
        && s[14..16].iter().all(u8::is_ascii_digit)
        && s[16] == b':'
        && s[17..19].iter().all(u8::is_ascii_digit)
}

/// Mask standalone 10-digit or 13-digit Unix epoch timestamps (2001–2286 range).
#[must_use]
pub fn mask_epoch_numbers(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let len = end - i;
            let after_ok =
                end == bytes.len() || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'.');
            let after_frac_ok = end < bytes.len() && bytes[end] == b'.';
            if (len == 10 || len == 13) && (bytes[i] == b'1' || bytes[i] == b'2') && after_ok {
                out.push_str("<TS>");
                i = end;
                continue;
            }
            if len == 10 && (bytes[i] == b'1' || bytes[i] == b'2') && after_frac_ok {
                let mut f_end = end + 1;
                while f_end < bytes.len() && bytes[f_end].is_ascii_digit() {
                    f_end += 1;
                }
                if f_end > end + 1 {
                    out.push_str("<TS>");
                    i = f_end;
                    continue;
                }
            }
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Mask hex memory addresses (`0x...` with >= 6 hex digits).
#[must_use]
pub fn mask_hex_pointers(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len()
            && bytes[i] == b'0'
            && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let mut end = i + 2;
            while end < bytes.len() && is_hex(bytes[end]) {
                end += 1;
            }
            if end - (i + 2) >= 6 && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric()) {
                out.push_str("<HEX_ADDR>");
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Collapse Python traceback line numbers (`line 123`) while preserving exception type.
#[must_use]
pub fn mask_traceback_noise(input: &str) -> String {
    if !input.contains("Traceback (most recent call last)") && !input.contains(", line ") {
        return input.to_owned();
    }
    let bytes = input.as_bytes();
    let needle = b", line ";
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(needle) {
            out.push_str(", line <LINE>");
            i += needle.len();
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizer_collapses_json_order_uuid_ts_and_hex() {
        let norm = OutputNormalizer::new();
        let a = norm.normalize(
            r#"{"z":"ok","tx":"123e4567-e89b-12d3-a456-426614174000","ts":1766041200,"ptr":"0x7ffdf1a0b2c0"}"#,
        );
        let b = norm.normalize(
            r#"{"ptr":"0x00001234abcd","ts":1766049999,"tx":"999e4567-e89b-12d3-a456-426614174999","z":"ok"}"#,
        );
        assert_eq!(a.canonical, b.canonical);
        assert_eq!(a.digest, b.digest);
        assert!(a.canonical.contains("<UUID>"));
        assert!(a.canonical.contains("<TS>"));
        assert!(a.canonical.contains("<HEX_ADDR>"));

        let err = norm.normalize(r#"{"status":"401_DENIED"}"#);
        let ok = norm.normalize(r#"{"status":"200_OK"}"#);
        assert_ne!(err.canonical, ok.canonical);
    }
}
