//! Masked-only potential hardcoded secret scanner.
//!
//! Security invariants:
//! - Strictly refuses real `.env*`, `.pem`, `.key`, and binary files.
//! - NEVER stores, returns, or logs raw matched secret text; emits `"[REDACTED]"` hints only.

use std::fs;
use std::path::Path;

use crate::graph_ir::SecretFinding;
use crate::manifest::strip_utf8_bom;
use crate::watcher::is_forbidden_env_file;

/// Placeholder substrings excluded from hardcoded credential heuristics to curb noise.
const SAFE_PLACEHOLDERS: &[&str] = &[
    "example",
    "changeme",
    "placeholder",
    "dummy",
    "sample",
    "your_",
    "replace_me",
    "todo",
    "redacted",
    "mock",
    "test_password",
    "fake",
    "xxx",
    "***",
];

/// Assignment key substrings indicating potential hardcoded secret literals.
const SECRET_ASSIGN_KEYS: &[&str] = &[
    "password",
    "passwd",
    "api_key",
    "apikey",
    "secret_key",
    "client_secret",
    "access_token",
    "auth_token",
    "private_key",
    "bearer_token",
];

/// Scan a single workspace file on disk, refusing symlinks, non-regular files, forbidden
/// `.env*`/key/binary files, and files over 2 MiB *before* reading into memory.
#[must_use]
pub fn scan_file_for_secrets(rel_path: &str, abs_path: &Path) -> Vec<SecretFinding> {
    // Fail closed on non-UTF-8 or missing filenames.
    let Some(base) = abs_path.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    if is_forbidden_env_file(base) {
        return Vec::new();
    }
    let norm_rel = rel_path.replace('\\', "/");
    let rel_base = norm_rel.rsplit('/').next().unwrap_or(&norm_rel);
    if is_forbidden_env_file(rel_base) {
        return Vec::new();
    }
    let lower_base = rel_base.to_ascii_lowercase();
    if matches!(
        lower_base.as_str(),
        ".env.example" | ".env.sample" | ".env.template"
    ) {
        return Vec::new();
    }
    // Reject symlinks and non-regular files before opening/reading.
    let Ok(meta) = fs::symlink_metadata(abs_path) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Vec::new();
    }
    if meta.len() > 2 * 1024 * 1024 {
        return Vec::new();
    }
    let Ok(bytes) = fs::read(abs_path) else {
        return Vec::new();
    };
    // Skip binary files containing NUL bytes.
    if bytes.contains(&0) {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    scan_source_for_secrets(&norm_rel, strip_utf8_bom(text))
}

/// Pure string secret scanner returning strictly redacted [`SecretFinding`] metadata.
#[must_use]
pub fn scan_source_for_secrets(rel_path: &str, src: &str) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    let norm_rel = rel_path.replace('\\', "/");
    let base = norm_rel.rsplit('/').next().unwrap_or(&norm_rel);
    if is_forbidden_env_file(base) {
        return findings;
    }

    for (idx, line) in src.lines().enumerate() {
        let line_no = u32::try_from(idx).unwrap_or(0).saturating_add(1);
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with('*') {
            continue;
        }

        // Rule 1: Private key PEM header (assembled without storing any real key body).
        if trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----") {
            findings.push(SecretFinding {
                rule_id: "private_key_header".to_owned(),
                file: rel_path.to_owned(),
                line: line_no,
                variable_name: "pem_block".to_owned(),
                length: trimmed.len(),
                masked_hint: "[REDACTED]".to_owned(),
            });
            continue;
        }

        // Rule 2: High-confidence provider token prefixes (prefix match only; zero value saved).
        if let Some((rule_id, len)) = detect_token_prefix(trimmed) {
            findings.push(SecretFinding {
                rule_id: rule_id.to_owned(),
                file: rel_path.to_owned(),
                line: line_no,
                variable_name: extract_lhs_name(trimmed).unwrap_or_else(|| "token".to_owned()),
                length: len,
                masked_hint: "[REDACTED]".to_owned(),
            });
            continue;
        }

        // Rule 3: Hardcoded password / secret / bearer literal assignment.
        if let Some((var_name, lit_len, is_bearer)) = detect_secret_assignment(trimmed) {
            findings.push(SecretFinding {
                rule_id: if is_bearer {
                    "hardcoded_bearer_token".to_owned()
                } else {
                    "hardcoded_secret_literal".to_owned()
                },
                file: rel_path.to_owned(),
                line: line_no,
                variable_name: var_name,
                length: lit_len,
                masked_hint: "[REDACTED]".to_owned(),
            });
        }
    }

    findings.sort();
    findings.dedup();
    findings
}

fn detect_token_prefix(line: &str) -> Option<(&'static str, usize)> {
    let patterns: &[(&str, &str, usize)] = &[
        ("sk-", "provider_api_key", 24),
        ("AKIA", "aws_access_key", 20),
        ("ghp_", "github_token", 24),
        ("github_pat_", "github_token", 24),
        ("xoxb-", "slack_token", 24),
    ];
    for token in line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-') {
        for &(prefix, rule_id, min_len) in patterns {
            if token.starts_with(prefix) && token.len() >= min_len && is_mixed_entropy(token) {
                return Some((rule_id, token.len()));
            }
        }
    }
    None
}

fn detect_secret_assignment(line: &str) -> Option<(String, usize, bool)> {
    let sep_idx = line.find('=').or_else(|| line.find(':'))?;
    let lhs_raw = line[..sep_idx].trim();
    let rhs_raw = line[sep_idx + 1..].trim();
    let lhs_clean = lhs_raw
        .trim_end_matches(':')
        .split_whitespace()
        .last()
        .unwrap_or(lhs_raw)
        .trim_matches(|c| c == '"' || c == '\'');
    let safe_lhs = sanitize_var_name(lhs_clean, "secret");
    let lhs_lower = lhs_clean.to_ascii_lowercase();

    let is_bearer = rhs_raw.to_ascii_lowercase().starts_with("\"bearer ")
        || rhs_raw.to_ascii_lowercase().starts_with("'bearer ");
    let key_hit = SECRET_ASSIGN_KEYS.iter().any(|k| lhs_lower.contains(k));
    if !key_hit && !is_bearer {
        return None;
    }

    let lit = extract_quoted_literal(rhs_raw)?;
    if lit.len() < 8 {
        return None;
    }
    let lit_lower = lit.to_ascii_lowercase();
    if SAFE_PLACEHOLDERS.iter().any(|p| lit_lower.contains(p)) {
        return None;
    }
    if lit.starts_with("${")
        || lit.starts_with("$")
        || lit.contains("env(")
        || lit.contains("getenv")
    {
        return None;
    }
    // Reject simple all-lowercase dictionary words on non-bearer literals to avoid noisy flags.
    if !is_bearer
        && !lit
            .chars()
            .any(|c| c.is_ascii_digit() || c.is_ascii_uppercase())
    {
        return None;
    }
    Some((safe_lhs, lit.len(), is_bearer))
}

fn extract_quoted_literal(rhs: &str) -> Option<&str> {
    let quote = if rhs.starts_with('"') {
        '"'
    } else if rhs.starts_with('\'') {
        '\''
    } else {
        return None;
    };
    let rest = &rhs[1..];
    let end = rest.find(quote)?;
    Some(&rest[..end])
}

fn extract_lhs_name(line: &str) -> Option<String> {
    let idx = line.find('=').or_else(|| line.find(':'))?;
    let candidate = line[..idx]
        .split_whitespace()
        .last()?
        .trim_matches(|c| c == '"' || c == '\'' || c == ':');
    let safe = sanitize_var_name(candidate, "");
    if safe.is_empty() { None } else { Some(safe) }
}

/// Strictly allow only safe identifier names in `SecretFinding::variable_name` (preventing H1
/// leaks when a secret appears as a dict key, subscript key, or positional arg before `=`).
fn sanitize_var_name(raw: &str, fallback: &str) -> String {
    let token_prefixes = ["sk-", "AKIA", "ghp_", "github_pat_", "xoxb-"];
    if raw.is_empty() || raw.len() > 48 || token_prefixes.iter().any(|p| raw.contains(p)) {
        return fallback.to_owned();
    }
    let mut chars = raw.chars();
    let Some(first) = chars.next() else {
        return fallback.to_owned();
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return fallback.to_owned();
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
        return fallback.to_owned();
    }
    raw.to_owned()
}

fn is_mixed_entropy(token: &str) -> bool {
    let has_alpha = token.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = token.chars().any(|c| c.is_ascii_digit());
    has_alpha && has_digit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_runtime_assembled_secrets_without_leaking_raw_value() {
        // Assemble synthetic patterns at runtime so static scanners never flag test source (B20).
        let fake_key = ["s", "k", "-", "9A8B7C6D5E4F3G2H1J0K9L8M"].concat();
        let fake_pwd = ["P@", "ss", "Word", "998877"].concat();
        let fake_hdr = ["-----BEGIN ", "RSA PRIVATE KEY-----"].concat();
        let src = format!(
            "api_token = \"{fake_key}\"\ndb_password = \"{fake_pwd}\"\nplaceholder = \"example_value_123\"\n{fake_hdr}\n"
        );

        let findings = scan_source_for_secrets("src/config.py", &src);
        assert_eq!(findings.len(), 3);
        let serialized = serde_json::to_string(&findings).expect("serialize findings");
        assert!(!serialized.contains(&fake_key));
        assert!(!serialized.contains(&fake_pwd));
        assert!(findings.iter().all(|f| f.masked_hint == "[REDACTED]"));
        assert!(scan_source_for_secrets("app/.env", &src).is_empty());
        assert!(scan_source_for_secrets("app\\.env", &src).is_empty());
        assert!(scan_source_for_secrets("app/.env::$DATA", &src).is_empty());

        let dict_src = format!("\"{fake_key}\": \"prod\"\nenv[\"{fake_key}\"] = \"active\"\n");
        let dict_findings = scan_source_for_secrets("src/dict.py", &dict_src);
        let dict_json = serde_json::to_string(&dict_findings).expect("serialize dict findings");
        assert!(!dict_json.contains(&fake_key));
    }
}
