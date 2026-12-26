//! Token normalization, alpha-renaming, and UIR op-flattening fallback.
//!
//! Normalizing identifiers per function (`$V0`, `$V1`, ...) and collapsing
//! numeric and string literals to `$NUM` and `$STR` enables Type-2 and near
//! Type-3 clone detection while keeping language syntax intact.

use std::collections::BTreeMap;

use ur_core::{Language, UirFunction, UirOp};

/// Placeholder emitted for numeric literals.
const LIT_NUM: &str = "$NUM";

/// Placeholder emitted for string, raw-string, byte-string, and char literals.
const LIT_STR: &str = "$STR";

/// Zero-copy normalized token representation used during shingling.
///
/// Avoids allocating a `String` per token when extracting clone candidates
/// directly from `module.tokens`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum NormTok<'a> {
    Static(&'a str),
    Var(usize),
}

/// Formats `$V{id}` into a stack buffer with zero heap allocation.
///
/// On 64-bit targets `usize::MAX` has 20 decimal digits, so 22 bytes always
/// fit `"$V"` plus all digits.
#[inline]
pub(crate) fn format_var_bytes(mut id: usize, buf: &mut [u8; 22]) -> &[u8] {
    let mut pos = buf.len();
    if id == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while id > 0 {
            pos -= 1;
            buf[pos] = b'0' + (id % 10) as u8;
            id /= 10;
        }
    }
    pos -= 2;
    buf[pos] = b'$';
    buf[pos + 1] = b'V';
    &buf[pos..]
}

/// Converts a variable id to its canonical `$V{id}` string without `std::fmt`.
#[inline]
fn var_id_to_string(id: usize) -> String {
    let mut buf = [0u8; 22];
    let bytes = format_var_bytes(id, &mut buf);
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        // Every byte written by `format_var_bytes` is strictly ASCII.
        out.push(byte as char);
    }
    out
}

/// Deterministic per-function alpha-renamer backed by a `BTreeMap` borrowing keys.
#[derive(Default)]
pub(crate) struct AlphaRenamer<'a> {
    mapping: BTreeMap<&'a str, usize>,
    next_id: usize,
}

impl<'a> AlphaRenamer<'a> {
    #[inline]
    pub(crate) fn clear(&mut self) {
        self.mapping.clear();
        self.next_id = 0;
    }

    #[inline]
    fn id_for(&mut self, ident: &'a str) -> usize {
        if let Some(&existing) = self.mapping.get(ident) {
            return existing;
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.mapping.insert(ident, id);
        id
    }

    #[inline]
    fn rename(&mut self, ident: &'a str) -> String {
        var_id_to_string(self.id_for(ident))
    }
}

/// Normalizes a single raw token into a zero-copy [`NormTok`], returning `None`
/// for blank tokens and comments.
#[inline]
pub(crate) fn normalize_raw_token<'a>(
    raw: &'a str,
    language: Language,
    renamer: &mut AlphaRenamer<'a>,
) -> Option<NormTok<'a>> {
    let tok = raw.trim();
    if tok.is_empty() || is_comment_token(tok, language) {
        return None;
    }
    if is_string_literal(tok, language) {
        Some(NormTok::Static(LIT_STR))
    } else if is_numeric_literal(tok) {
        Some(NormTok::Static(LIT_NUM))
    } else if is_keyword(tok, language) || tok == "_" {
        Some(NormTok::Static(tok))
    } else if is_identifier(tok, language) {
        Some(NormTok::Var(renamer.id_for(tok)))
    } else {
        Some(NormTok::Static(tok))
    }
}

/// Normalizes a single function's raw token sequence for structural clone detection.
///
/// Identifiers are consistently alpha-renamed per function (`$V0`, `$V1`, ...),
/// numeric literals become `$NUM`, string/char literals become `$STR`, comments
/// and blank tokens are skipped, and language keywords, the `_` wildcard, and
/// punctuators remain intact.
pub fn normalize_function_tokens(tokens: &[String], language: Language) -> Vec<String> {
    let mut renamer = AlphaRenamer::default();
    let mut out = Vec::with_capacity(tokens.len());

    for raw in tokens {
        if let Some(norm) = normalize_raw_token(raw.as_str(), language, &mut renamer) {
            match norm {
                NormTok::Static(text) => out.push(text.to_string()),
                NormTok::Var(id) => out.push(var_id_to_string(id)),
            }
        }
    }

    out
}

/// Flattens a function's flat UIR operations into canonical normalized tokens.
///
/// Used as a deterministic fallback when a module has no populated `tokens`
/// slice overlapping the function's byte span.
pub fn flatten_function_ops<'a>(
    func: &'a UirFunction,
    ops: &'a [UirOp],
    language: Language,
) -> Vec<String> {
    if ops.is_empty() {
        return Vec::new();
    }

    let mut renamer = AlphaRenamer::default();
    let mut out = Vec::with_capacity(
        ops.len()
            .saturating_mul(4)
            .saturating_add(func.params.len()),
    );

    // Prefix canonical signature tokens so parameter arity contributes to structure.
    out.push("OP_FN".to_string());
    out.push(renamer.rename(&func.name));
    out.push("(".to_string());
    for param in &func.params {
        if param.is_self && language == Language::Rust {
            out.push("self".to_string());
        } else {
            out.push(renamer.rename(&param.name));
        }
        out.push(",".to_string());
    }
    out.push(")".to_string());

    for op in ops {
        match op {
            UirOp::ScopeEnter { kind, .. } => {
                out.push("OP_ENTER".to_string());
                out.push(kind.as_str().to_string());
            }
            UirOp::ScopeExit { kind, .. } => {
                out.push("OP_EXIT".to_string());
                out.push(kind.as_str().to_string());
            }
            UirOp::Assign {
                target,
                value_expr,
                source_vars,
                is_decl,
                is_mut,
                ..
            } => {
                out.push("OP_ASSIGN".to_string());
                if *is_decl {
                    out.push("DECL".to_string());
                }
                if *is_mut {
                    out.push("MUT".to_string());
                }
                out.push(normalize_atom(target, language, &mut renamer));
                out.push("=".to_string());
                if source_vars.is_empty() {
                    if !value_expr.trim().is_empty() {
                        out.push(normalize_atom(value_expr, language, &mut renamer));
                    }
                } else {
                    for src in source_vars {
                        out.push(normalize_atom(src, language, &mut renamer));
                    }
                }
            }
            UirOp::Call {
                callee,
                receiver,
                args,
                kwargs,
                result_var,
                is_method,
                ..
            } => {
                out.push(if *is_method {
                    "OP_METHOD_CALL".to_string()
                } else {
                    "OP_CALL".to_string()
                });
                if let Some(recv) = receiver {
                    out.push(normalize_atom(recv, language, &mut renamer));
                    out.push(".".to_string());
                }
                out.push(normalize_atom(callee, language, &mut renamer));
                out.push("(".to_string());
                for arg in args {
                    out.push(normalize_atom(arg, language, &mut renamer));
                    out.push(",".to_string());
                }
                for (k, v) in kwargs {
                    out.push(renamer.rename(k));
                    out.push("=".to_string());
                    out.push(normalize_atom(v, language, &mut renamer));
                    out.push(",".to_string());
                }
                out.push(")".to_string());
                if let Some(res) = result_var {
                    out.push("->".to_string());
                    out.push(normalize_atom(res, language, &mut renamer));
                }
            }
            UirOp::Return { expr, .. } => {
                out.push("OP_RETURN".to_string());
                if let Some(val) = expr {
                    out.push(normalize_atom(val, language, &mut renamer));
                }
            }
            UirOp::Raise {
                exception_type,
                expr,
                ..
            } => {
                out.push("OP_RAISE".to_string());
                if let Some(ty) = exception_type {
                    out.push(normalize_atom(ty, language, &mut renamer));
                }
                if let Some(val) = expr {
                    out.push(normalize_atom(val, language, &mut renamer));
                }
            }
            UirOp::Await {
                expr, result_var, ..
            } => {
                out.push("OP_AWAIT".to_string());
                out.push(normalize_atom(expr, language, &mut renamer));
                if let Some(res) = result_var {
                    out.push("->".to_string());
                    out.push(normalize_atom(res, language, &mut renamer));
                }
            }
            UirOp::LockAcquire {
                target,
                lock_kind,
                guard_var,
                ..
            } => {
                out.push("OP_LOCK_ACQ".to_string());
                out.push(lock_kind.clone());
                out.push(normalize_atom(target, language, &mut renamer));
                if let Some(guard) = guard_var {
                    out.push(normalize_atom(guard, language, &mut renamer));
                }
            }
            UirOp::LockRelease { target, .. } => {
                out.push("OP_LOCK_REL".to_string());
                out.push(normalize_atom(target, language, &mut renamer));
            }
            UirOp::ResourceAcquire {
                target,
                kind,
                var,
                scoped,
                ..
            } => {
                out.push("OP_RES_ACQ".to_string());
                out.push(kind.clone());
                out.push(if *scoped {
                    "SCOPED".to_string()
                } else {
                    "UNSCOPED".to_string()
                });
                out.push(normalize_atom(target, language, &mut renamer));
                if let Some(binding) = var {
                    out.push(normalize_atom(binding, language, &mut renamer));
                }
            }
            UirOp::ResourceRelease { target, .. } => {
                out.push("OP_RES_REL".to_string());
                out.push(normalize_atom(target, language, &mut renamer));
            }
            UirOp::BinOp {
                op: bin_op,
                lhs,
                rhs,
                result_var,
                ..
            } => {
                out.push("OP_BINOP".to_string());
                out.push(bin_op.clone());
                out.push(normalize_atom(lhs, language, &mut renamer));
                out.push(normalize_atom(rhs, language, &mut renamer));
                if let Some(res) = result_var {
                    out.push("->".to_string());
                    out.push(normalize_atom(res, language, &mut renamer));
                }
            }
            UirOp::Index {
                target,
                index,
                result_var,
                ..
            } => {
                out.push("OP_INDEX".to_string());
                out.push(normalize_atom(target, language, &mut renamer));
                out.push(normalize_atom(index, language, &mut renamer));
                if let Some(res) = result_var {
                    out.push("->".to_string());
                    out.push(normalize_atom(res, language, &mut renamer));
                }
            }
            UirOp::BranchCond {
                kind,
                cond,
                is_guard,
                ..
            } => {
                out.push("OP_BRANCH".to_string());
                out.push(kind.clone());
                if *is_guard {
                    out.push("GUARD".to_string());
                }
                if !cond.trim().is_empty() {
                    out.push(normalize_atom(cond, language, &mut renamer));
                }
            }
            UirOp::Compare {
                op: cmp_op,
                lhs,
                rhs,
                ..
            } => {
                out.push("OP_CMP".to_string());
                out.push(cmp_op.clone());
                out.push(normalize_atom(lhs, language, &mut renamer));
                out.push(normalize_atom(rhs, language, &mut renamer));
            }
            UirOp::UnwrapOrDeref { kind, target, .. } => {
                out.push("OP_UNWRAP".to_string());
                out.push(kind.clone());
                out.push(normalize_atom(target, language, &mut renamer));
            }
            UirOp::ExceptHandler {
                exception_types,
                binding,
                is_bare,
                is_swallowed,
                ..
            } => {
                out.push("OP_EXCEPT".to_string());
                if *is_bare {
                    out.push("BARE".to_string());
                }
                if *is_swallowed {
                    out.push("SWALLOWED".to_string());
                }
                for ty in exception_types {
                    out.push(normalize_atom(ty, language, &mut renamer));
                }
                if let Some(b) = binding {
                    out.push(normalize_atom(b, language, &mut renamer));
                }
            }
            UirOp::UnsafeOp { kind, .. } => {
                out.push("OP_UNSAFE".to_string());
                out.push(kind.clone());
            }
            UirOp::GlobalMut { target, kind, .. } => {
                out.push("OP_GLOBAL_MUT".to_string());
                out.push(kind.clone());
                out.push(normalize_atom(target, language, &mut renamer));
            }
            UirOp::SpawnTask {
                callee, detached, ..
            } => {
                out.push("OP_SPAWN".to_string());
                if *detached {
                    out.push("DETACHED".to_string());
                }
                out.push(normalize_atom(callee, language, &mut renamer));
            }
            UirOp::Assert {
                cond,
                is_test_assert,
                ..
            } => {
                out.push("OP_ASSERT".to_string());
                if *is_test_assert {
                    out.push("TEST".to_string());
                }
                out.push(normalize_atom(cond, language, &mut renamer));
            }
            UirOp::StringLit { .. } => {
                out.push(LIT_STR.to_string());
            }
            UirOp::Suppression { .. } => {
                // Ignore inline lint suppression directives so comments do not mask clones.
            }
        }
    }

    out
}

fn normalize_atom<'a>(raw: &'a str, language: Language, renamer: &mut AlphaRenamer<'a>) -> String {
    let tok = raw.trim();
    if tok.is_empty() {
        return "$EMPTY".to_string();
    }
    if is_string_literal(tok, language) {
        return LIT_STR.to_string();
    }
    if is_numeric_literal(tok)
        || tok
            .strip_prefix('-')
            .is_some_and(|rest| !rest.is_empty() && is_numeric_literal(rest))
    {
        return LIT_NUM.to_string();
    }
    if is_keyword(tok, language) || tok == "_" {
        return tok.to_string();
    }
    if is_identifier(tok, language) {
        return renamer.rename(tok);
    }
    // Fall back to alpha-renaming dotted/path expressions consistently by segment.
    let mut parts = Vec::new();
    let sep = if tok.contains("::") { "::" } else { "." };
    if tok.contains(sep) {
        for seg in tok.split(sep) {
            let trimmed = seg.trim();
            if is_keyword(trimmed, language) {
                parts.push(trimmed.to_string());
            } else if is_identifier(trimmed, language) {
                parts.push(renamer.rename(trimmed));
            } else if is_numeric_literal(trimmed) {
                parts.push(LIT_NUM.to_string());
            } else if is_string_literal(trimmed, language) {
                parts.push(LIT_STR.to_string());
            } else {
                parts.push(trimmed.to_string());
            }
        }
        return parts.join(sep);
    }
    renamer.rename(tok)
}

fn is_comment_token(tok: &str, language: Language) -> bool {
    match language {
        Language::Rust => tok.starts_with("//") || tok.starts_with("/*"),
        Language::Python => tok.starts_with('#'),
    }
}

fn is_string_literal(tok: &str, language: Language) -> bool {
    match language {
        Language::Rust => is_rust_string_or_char(tok),
        Language::Python => is_python_string(tok),
    }
}

fn is_rust_string_or_char(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.is_empty() {
        return false;
    }

    // Standard double-quoted string (`"..."`, `b"..."`, `c"..."`).
    if bytes[0] == b'"' && bytes.len() >= 2 {
        return true;
    }
    if matches!(bytes[0], b'b' | b'c') && bytes.get(1) == Some(&b'"') && bytes.len() >= 3 {
        return true;
    }

    // Raw string literals (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`).
    let mut idx = 0usize;
    if matches!(bytes[0], b'b' | b'c') {
        idx = 1;
    }
    if bytes.get(idx) == Some(&b'r') {
        let mut cursor = idx + 1;
        while bytes.get(cursor) == Some(&b'#') {
            cursor += 1;
        }
        if bytes.get(cursor) == Some(&b'"') {
            return true;
        }
    }

    // Char or byte-char literals (`'a'`, `'\n'`, `b'a'`). Exclude lifetimes like `'a`.
    let char_start = if bytes[0] == b'b' { 1 } else { 0 };
    if let Some(rest) = bytes.get(char_start..)
        && rest.len() >= 3
        && rest[0] == b'\''
        && rest[rest.len() - 1] == b'\''
    {
        return true;
    }

    false
}

fn is_python_string(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.is_empty() {
        return false;
    }

    let mut prefix_len = 0usize;
    while prefix_len < bytes.len()
        && prefix_len < 2
        && matches!(
            bytes[prefix_len].to_ascii_lowercase(),
            b'r' | b'u' | b'b' | b'f'
        )
    {
        prefix_len += 1;
    }

    // Validate only legal Python string prefixes so identifiers never match.
    let valid_prefix = match prefix_len {
        0 => true,
        1 => true,
        2 => {
            let p0 = bytes[0].to_ascii_lowercase();
            let p1 = bytes[1].to_ascii_lowercase();
            matches!(
                (p0, p1),
                (b'r', b'b') | (b'b', b'r') | (b'r', b'f') | (b'f', b'r')
            )
        }
        _ => false,
    };
    if !valid_prefix {
        return false;
    }

    let Some(rest) = bytes.get(prefix_len..) else {
        return false;
    };
    let Some(&quote) = rest.first() else {
        return false;
    };
    if quote != b'"' && quote != b'\'' {
        return false;
    }

    // Require at least two bytes after the prefix so a stray quote stays punctuation.
    rest.len() >= 2
}

fn is_numeric_literal(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    bytes[0].is_ascii_digit() || (bytes.len() >= 2 && bytes[0] == b'.' && bytes[1].is_ascii_digit())
}

fn is_identifier(tok: &str, language: Language) -> bool {
    let candidate = if language == Language::Rust {
        if let Some(raw_ident) = tok.strip_prefix("r#") {
            if raw_ident.is_empty() {
                return false;
            }
            raw_ident
        } else {
            tok
        }
    } else {
        tok
    };

    if candidate.is_ascii() {
        let bytes = candidate.as_bytes();
        let Some(&first) = bytes.first() else {
            return false;
        };
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return false;
        }
        return bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    }

    let mut chars = candidate.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|ch| ch.is_alphanumeric() || ch == '_')
}

fn is_keyword(tok: &str, language: Language) -> bool {
    match language {
        Language::Rust => is_rust_keyword(tok),
        Language::Python => is_python_keyword(tok),
    }
}

/// Rust keyword table matching `ur-lexer`.
fn is_rust_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "as" | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "crate"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "abstract"
            | "become"
            | "box"
            | "do"
            | "final"
            | "macro"
            | "override"
            | "priv"
            | "try"
            | "typeof"
            | "unsized"
            | "virtual"
            | "yield"
    )
}

/// Python keyword table matching `ur-lexer`.
fn is_python_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "def"
            | "async"
            | "await"
            | "class"
            | "import"
            | "from"
            | "as"
            | "if"
            | "elif"
            | "else"
            | "for"
            | "while"
            | "try"
            | "except"
            | "finally"
            | "with"
            | "return"
            | "raise"
            | "yield"
            | "pass"
            | "break"
            | "continue"
            | "lambda"
            | "and"
            | "or"
            | "not"
            | "in"
            | "is"
            | "None"
            | "True"
            | "False"
            | "global"
            | "nonlocal"
            | "assert"
            | "del"
            | "match"
            | "case"
    )
}
