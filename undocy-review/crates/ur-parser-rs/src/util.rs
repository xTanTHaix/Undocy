//! Shared zero-copy token helpers, bracket matching, path normalization,
//! diagnostic capping, and suppression-directive scanners.

use ur_core::{ParseDiagnostic, Severity, Span, SuppressionNote};
use ur_lexer::{Token, TokenKind, compute_span};

/// Maximum number of non-fatal parse diagnostics retained per module.
pub(crate) const MAX_DIAGNOSTICS: usize = 256;

/// Maximum byte length of formatted expression/condition strings stored in UIR ops.
///
/// Bounding formatted text prevents O(N^2) memory blowup on deeply nested
/// pathological expressions such as 10,000 nested parentheses.
pub(crate) const MAX_EXPR_TEXT: usize = 256;

/// Returns the raw byte slice referenced by `tok`.
#[inline]
pub(crate) fn tok_bytes<'a>(tok: &Token, src: &'a [u8]) -> &'a [u8] {
    tok.slice(src)
}

/// Returns `true` if `tok`'s raw bytes equal `lit`.
#[inline]
pub(crate) fn tok_eq(tok: &Token, src: &[u8], lit: &[u8]) -> bool {
    tok.slice(src) == lit
}

/// Returns `true` if `tok` is a punctuation token matching `lit`.
#[inline]
pub(crate) fn is_punct(tok: &Token, src: &[u8], lit: &[u8]) -> bool {
    tok.kind == TokenKind::Punct && tok.slice(src) == lit
}

/// Returns `true` if `tok` is a keyword token matching `lit`.
#[inline]
pub(crate) fn is_kw(tok: &Token, src: &[u8], lit: &[u8]) -> bool {
    tok.kind == TokenKind::Keyword && tok.slice(src) == lit
}

/// Returns `true` if `tok` is an identifier token.
#[inline]
pub(crate) fn is_ident(tok: &Token) -> bool {
    tok.kind == TokenKind::Ident
}

/// Returns `true` if `tok` is an identifier or keyword token.
#[inline]
pub(crate) fn is_ident_like(tok: &Token) -> bool {
    matches!(tok.kind, TokenKind::Ident | TokenKind::Keyword)
}

/// Returns a lossy UTF-8 string for a single token.
#[inline]
pub(crate) fn tok_text(tok: &Token, src: &[u8]) -> String {
    tok.text_lossy(src).into_owned()
}

/// Builds a [`Span`] covering `[start_tok, end_tok]` inclusive.
pub(crate) fn span_between(file: &str, src: &[u8], start_tok: &Token, end_tok: &Token) -> Span {
    let s = compute_span(file, src, start_tok);
    let e = compute_span(file, src, end_tok);
    Span {
        file: file.to_string(),
        start_byte: s.start_byte,
        end_byte: e.end_byte.max(s.start_byte),
        start_line: s.start_line,
        start_col: s.start_col,
        end_line: e.end_line.max(s.start_line),
        end_col: if e.end_line > s.start_line {
            e.end_col
        } else {
            e.end_col.max(s.start_col)
        },
    }
}

/// Formats `tokens` into a compact, deterministic string capped at `max_bytes`.
pub(crate) fn format_tokens(tokens: &[Token], src: &[u8], max_bytes: usize) -> String {
    let mut out = String::new();
    let mut prev_kind: Option<TokenKind> = None;
    let mut prev_bytes: &[u8] = &[];
    let mut truncated = false;

    for tok in tokens {
        let cur = tok.slice(src);
        let need_space = if let Some(pk) = prev_kind {
            needs_space_between(pk, prev_bytes, tok.kind, cur)
        } else {
            false
        };
        let extra = usize::from(need_space).saturating_add(cur.len());
        if out.len().saturating_add(extra) > max_bytes {
            truncated = true;
            break;
        }
        if need_space {
            out.push(' ');
        }
        out.push_str(&tok.text_lossy(src));
        prev_kind = Some(tok.kind);
        prev_bytes = cur;
    }

    if truncated {
        out.push_str("...");
    }
    out
}

/// Determines whether a single space separates two consecutive Rust tokens in formatted text.
fn needs_space_between(
    prev_kind: TokenKind,
    prev: &[u8],
    next_kind: TokenKind,
    next: &[u8],
) -> bool {
    if prev == b"::"
        || next == b"::"
        || prev == b"."
        || next == b"."
        || prev == b"("
        || next == b")"
        || prev == b"["
        || next == b"]"
        || next == b","
        || next == b";"
        || next == b":"
        || next == b"?"
        || next == b"!"
        || prev == b"!"
        || prev == b"#"
        || prev == b"'"
    {
        return false;
    }
    if prev == b"&" || prev == b"*" {
        return next == b"mut" || next == b"const" || next == b"dyn";
    }
    if next == b"(" {
        return matches!(
            prev,
            b"if" | b"else" | b"while" | b"for" | b"match" | b"return" | b"in" | b"as" | b"="
        ) || is_bin_or_cmp_punct(prev);
    }
    if next == b"[" {
        return prev_kind == TokenKind::Keyword || prev == b"=" || is_bin_or_cmp_punct(prev);
    }
    if matches!(next, b"<" | b">") && matches!(prev, b"," | b":" | b"::") {
        return false;
    }
    if prev == b"<" && next == b"'" {
        return false;
    }
    if matches!(prev, b"{" | b"}" | b"," | b";" | b"=>" | b"->" | b"=") {
        return true;
    }
    if matches!(next, b"{" | b"}" | b"=>" | b"->" | b"=") {
        return true;
    }
    if is_bin_or_cmp_punct(prev) || is_bin_or_cmp_punct(next) {
        return true;
    }
    if prev == b":" {
        return true;
    }
    matches!(
        (prev_kind, next_kind),
        (
            TokenKind::Ident
                | TokenKind::Keyword
                | TokenKind::IntLit
                | TokenKind::FloatLit
                | TokenKind::StringLit
                | TokenKind::RawStringLit
                | TokenKind::ByteStringLit
                | TokenKind::CharLit,
            TokenKind::Ident
                | TokenKind::Keyword
                | TokenKind::IntLit
                | TokenKind::FloatLit
                | TokenKind::StringLit
                | TokenKind::RawStringLit
                | TokenKind::ByteStringLit
                | TokenKind::CharLit
        )
    )
}

#[inline]
fn is_bin_or_cmp_punct(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        b"+" | b"-"
            | b"*"
            | b"/"
            | b"%"
            | b"=="
            | b"!="
            | b"<"
            | b"<="
            | b">"
            | b">="
            | b"&&"
            | b"||"
            | b"&"
            | b"|"
            | b"^"
            | b"<<"
            | b">>"
            | b"+="
            | b"-="
            | b"*="
            | b"/="
            | b"%="
            | b"&="
            | b"|="
            | b"^="
            | b"<<="
            | b">>="
    )
}

/// Computes matching delimiter indices for `()`, `[]`, and `{}` in one O(N) iterative pass.
///
/// Unmatched delimiters map to `None`.
pub(crate) fn build_bracket_map(tokens: &[Token], src: &[u8]) -> Vec<Option<usize>> {
    let mut map = vec![None; tokens.len()];
    let mut stack: Vec<(u8, usize)> = Vec::new();

    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind != TokenKind::Punct {
            continue;
        }
        let b = tok.slice(src);
        match b {
            b"(" => stack.push((b')', i)),
            b"[" => stack.push((b']', i)),
            b"{" => stack.push((b'}', i)),
            b")" | b"]" | b"}" => {
                let close = b[0];
                // Unwind only on matching delimiter to tolerate minor syntax errors locally.
                if let Some(&(expected, open_idx)) = stack.last() {
                    if expected == close {
                        stack.pop();
                        map[open_idx] = Some(i);
                        map[i] = Some(open_idx);
                    }
                }
            }
            _ => {}
        }
    }

    map
}

/// Finds the matching closing delimiter starting from `open_idx` using a heap stack.
///
/// Returns `None` if `tokens[open_idx]` is not an opener or remains unmatched.
pub(crate) fn find_matching_delim(tokens: &[Token], src: &[u8], open_idx: usize) -> Option<usize> {
    let open = tokens.get(open_idx)?;
    if open.kind != TokenKind::Punct {
        return None;
    }
    let first_close = match open.slice(src) {
        b"(" => b')',
        b"[" => b']',
        b"{" => b'}',
        b"<" => b'>',
        _ => return None,
    };

    let mut stack: Vec<u8> = vec![first_close];
    let mut i = open_idx.saturating_add(1);
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok.kind == TokenKind::Punct {
            match tok.slice(src) {
                b"(" => stack.push(b')'),
                b"[" => stack.push(b']'),
                b"{" => stack.push(b'}'),
                b"<" if first_close == b'>' => stack.push(b'>'),
                b">>" if first_close == b'>' => {
                    // Handle nested generics like `Vec<Vec<T>>` where lexer emits `>>`.
                    if stack.last() == Some(&b'>') {
                        stack.pop();
                    }
                    if stack.is_empty() {
                        return Some(i);
                    }
                    if stack.last() == Some(&b'>') {
                        stack.pop();
                    }
                    if stack.is_empty() {
                        return Some(i);
                    }
                }
                b")" | b"]" | b"}" | b">" => {
                    let close = tok.slice(src)[0];
                    if stack.last() == Some(&close) {
                        stack.pop();
                        if stack.is_empty() {
                            return Some(i);
                        }
                    }
                }
                _ => {}
            }
        }
        i = i.saturating_add(1);
    }
    None
}

/// Appends a diagnostic to `diags` unless `MAX_DIAGNOSTICS` has been reached.
pub(crate) fn push_diag(
    diags: &mut Vec<ParseDiagnostic>,
    file: &str,
    span: Span,
    severity: Severity,
    code: &str,
    message: impl Into<String>,
) {
    if diags.len() < MAX_DIAGNOSTICS {
        diags.push(ParseDiagnostic {
            file: file.to_string(),
            span,
            severity,
            message: message.into(),
            code: code.to_string(),
        });
    }
}

/// Derives a deterministic Rust module path prefix from a workspace-relative file path.
pub(crate) fn module_prefix_from_path(rel_path: &str) -> String {
    let normalized = rel_path.replace('\\', "/");
    let stripped = normalized.trim_start_matches("./").trim_end_matches('/');
    let without_src = stripped.strip_prefix("src/").unwrap_or(stripped);
    let without_ext = without_src.strip_suffix(".rs").unwrap_or(without_src);
    let trimmed = if let Some(parent) = without_ext.strip_suffix("/mod") {
        parent
    } else {
        without_ext
    };
    let clean = trimmed.trim_matches('/');
    if clean.is_empty() {
        "crate".to_string()
    } else {
        clean.replace('/', "::")
    }
}

/// Derives a deterministic non-zero [`ur_core::FileId`] using FNV-1a 32-bit hashing.
pub(crate) fn file_id_from_path(rel_path: &str) -> ur_core::FileId {
    let mut hash: u32 = 0x811C_9DC5;
    for b in rel_path.as_bytes() {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    ur_core::FileId(if hash == 0 { 1 } else { hash })
}

/// Scans a non-doc comment token for suppression markers.
///
/// Recognizes `#[allow(...)]`, `ur-ignore`, `undocy-ignore`, `noqa`, and `safety:`.
pub(crate) fn extract_comment_suppression(
    file: &str,
    src: &[u8],
    tok: &Token,
) -> Option<SuppressionNote> {
    let raw = tok.text_lossy(src);
    let body = strip_comment_delimiters(&raw);
    if body.is_empty() {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let span = compute_span(file, src, tok);

    if let Some(pos) = lower.find("#[allow(") {
        let after = body.get(pos.saturating_add(8)..)?;
        let (rules_part, tail) = split_balanced_paren(after);
        let rules = split_rule_list(rules_part);
        let reason = clean_optional_reason(tail);
        return Some(SuppressionNote {
            kind: "allow".to_string(),
            rules,
            reason,
            span,
        });
    }

    for marker in ["undocy-ignore", "ur-ignore"] {
        if let Some(pos) = lower.find(marker) {
            let after = body.get(pos.saturating_add(marker.len())..).unwrap_or("");
            let (rules, reason) = parse_ignore_tail(after);
            return Some(SuppressionNote {
                kind: marker.to_string(),
                rules,
                reason,
                span,
            });
        }
    }

    if let Some(pos) = lower.find("noqa") {
        let valid_prefix = pos == 0
            || !lower
                .as_bytes()
                .get(pos.saturating_sub(1))
                .is_some_and(u8::is_ascii_alphanumeric);
        if valid_prefix {
            let after = body.get(pos.saturating_add(4)..).unwrap_or("");
            let valid_suffix = after.is_empty()
                || after.starts_with(':')
                || after.starts_with(' ')
                || after.starts_with('\t');
            if valid_suffix {
                let (rules, reason) = parse_ignore_tail(after);
                return Some(SuppressionNote {
                    kind: "noqa".to_string(),
                    rules,
                    reason,
                    span,
                });
            }
        }
    }

    if let Some(rest) = strip_prefix_case_insensitive(body, "safety:") {
        let reason = clean_optional_reason(rest);
        return Some(SuppressionNote {
            kind: "safety".to_string(),
            rules: Vec::new(),
            reason,
            span,
        });
    }

    None
}

/// Extracts a [`SuppressionNote`] from a `#[allow(...)]` or `#![allow(...)]` attribute.
pub(crate) fn extract_allow_attr_suppression(
    attr_tokens: &[Token],
    src: &[u8],
    span: Span,
) -> Option<SuppressionNote> {
    // Expected shapes: `# [ allow ( ... ) ]` or `# ! [ allow ( ... ) ]`.
    let mut i: usize = 0;
    if attr_tokens.get(i).is_some_and(|t| is_punct(t, src, b"#")) {
        i = i.saturating_add(1);
    }
    if attr_tokens.get(i).is_some_and(|t| is_punct(t, src, b"!")) {
        i = i.saturating_add(1);
    }
    if !attr_tokens.get(i).is_some_and(|t| is_punct(t, src, b"[")) {
        return None;
    }
    i = i.saturating_add(1);
    let name = attr_tokens.get(i)?;
    if !tok_eq(name, src, b"allow") {
        return None;
    }
    i = i.saturating_add(1);
    if !attr_tokens.get(i).is_some_and(|t| is_punct(t, src, b"(")) {
        return None;
    }
    let close = find_matching_delim(attr_tokens, src, i)?;
    let inner = format_tokens(
        attr_tokens.get(i.saturating_add(1)..close).unwrap_or(&[]),
        src,
        MAX_EXPR_TEXT,
    );
    let rules = split_rule_list(&inner);
    Some(SuppressionNote {
        kind: "allow".to_string(),
        rules,
        reason: None,
        span,
    })
}

fn strip_comment_delimiters(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("//") {
        rest.trim()
    } else if let Some(rest) = trimmed.strip_prefix("/*") {
        let inner = rest.strip_suffix("*/").unwrap_or(rest);
        inner.trim()
    } else {
        trimmed
    }
}

fn strip_prefix_case_insensitive<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() < prefix.len() {
        return None;
    }
    let head = text.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        text.get(prefix.len()..)
    } else {
        None
    }
}

fn split_balanced_paren(after_open: &str) -> (&str, &str) {
    let mut depth: usize = 1;
    for (idx, ch) in after_open.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let head = after_open.get(..idx).unwrap_or("");
                    let tail = after_open.get(idx.saturating_add(1)..).unwrap_or("");
                    return (head, tail);
                }
            }
            _ => {}
        }
    }
    (after_open, "")
}

fn parse_ignore_tail(tail: &str) -> (Vec<String>, Option<String>) {
    let trimmed = tail.trim_start_matches([':', ' ', '\t']);
    if trimmed.is_empty() {
        return (Vec::new(), None);
    }
    // Split optional reason introduced by `--`, ` - `, or `#`.
    let (rules_part, reason_part) = if let Some((l, r)) = trimmed.split_once("--") {
        (l, Some(r))
    } else if let Some((l, r)) = trimmed.split_once('#') {
        (l, Some(r))
    } else if let Some((l, r)) = trimmed.split_once('(') {
        let (inside, _rest) = split_balanced_paren(r);
        (l, Some(inside))
    } else {
        (trimmed, None)
    };
    let rules = split_rule_list(rules_part);
    let reason = reason_part.and_then(clean_optional_reason);
    (rules, reason)
}

fn split_rule_list(raw: &str) -> Vec<String> {
    let mut rules = Vec::new();
    for part in raw.split([',', ';']) {
        let cleaned = part.trim().trim_matches(|c: char| c == ']' || c == ')');
        for tok in cleaned.split_whitespace() {
            let rule = tok.trim_matches(|c: char| c == ']' || c == ')');
            if !rule.is_empty() && !rule.eq_ignore_ascii_case("reason") {
                rules.push(rule.to_string());
            }
        }
    }
    rules
}

fn clean_optional_reason(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim()
        .trim_start_matches(['-', ':', ']'])
        .trim_end_matches(']')
        .trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

/// Returns `true` for Rust attribute-like or declaration-starting tokens used during error recovery.
#[inline]
pub(crate) fn is_resync_item_start(tok: &Token, src: &[u8]) -> bool {
    if is_punct(tok, src, b"#") {
        return true;
    }
    tok.kind == TokenKind::Keyword
        && matches!(
            tok.slice(src),
            b"fn"
                | b"struct"
                | b"enum"
                | b"trait"
                | b"impl"
                | b"pub"
                | b"mod"
                | b"use"
                | b"static"
                | b"const"
                | b"async"
                | b"unsafe"
                | b"extern"
                | b"type"
        )
}

/// Returns `true` for Rust keywords that should not be recorded as variable reads.
#[inline]
pub(crate) fn is_non_var_keyword(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        b"as"
            | b"async"
            | b"await"
            | b"break"
            | b"const"
            | b"continue"
            | b"crate"
            | b"dyn"
            | b"else"
            | b"enum"
            | b"extern"
            | b"false"
            | b"fn"
            | b"for"
            | b"if"
            | b"impl"
            | b"in"
            | b"let"
            | b"loop"
            | b"match"
            | b"mod"
            | b"move"
            | b"mut"
            | b"pub"
            | b"ref"
            | b"return"
            | b"static"
            | b"struct"
            | b"super"
            | b"trait"
            | b"true"
            | b"type"
            | b"unsafe"
            | b"use"
            | b"where"
            | b"while"
            | b"Self"
    )
}
