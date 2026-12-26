//! Condition, guard, literal, container-length, and expression helpers for
//! intraprocedural interval and nullability flow analysis.

use ur_core::Language;

use crate::interval::Interval;

/// Maximum expression-evaluation recursion depth (defense-in-depth against deep parens).
const MAX_EVAL_DEPTH: usize = 32;

/// Relational comparison operator recognized inside branch guards and assertions.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl CmpOp {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "==" => Some(Self::Eq),
            "!=" => Some(Self::Ne),
            "<" => Some(Self::Lt),
            "<=" => Some(Self::Le),
            ">" => Some(Self::Gt),
            ">=" => Some(Self::Ge),
            _ => None,
        }
    }

    fn flip(self) -> Self {
        match self {
            Self::Eq => Self::Eq,
            Self::Ne => Self::Ne,
            Self::Lt => Self::Gt,
            Self::Le => Self::Ge,
            Self::Gt => Self::Lt,
            Self::Ge => Self::Le,
        }
    }

    fn negate(self) -> Self {
        match self {
            Self::Eq => Self::Ne,
            Self::Ne => Self::Eq,
            Self::Lt => Self::Ge,
            Self::Le => Self::Gt,
            Self::Gt => Self::Le,
            Self::Ge => Self::Lt,
        }
    }
}

/// Atomic path fact extracted from a branch condition, assertion, or `for` header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum GuardAtom {
    NonZero(String),
    IsZero(String),
    CmpConst {
        var: String,
        op: CmpOp,
        value: i128,
    },
    LtLen {
        index: String,
        container: String,
    },
    LeLenMinusOne {
        index: String,
        container: String,
    },
    GeLen {
        index: String,
        container: String,
    },
    NonNull(String),
    IsNull(String),
    LetSomeBinding {
        binding: String,
    },
    ForRange {
        var: String,
        lo: i128,
        hi: Option<i128>,
        bounded_container: Option<String>,
    },
    /// Python truthiness check (`if x:`) guarantees non-null and non-zero.
    PyTruthy(String),
    /// Python negated truthiness check (`if not x:`); its negation guarantees `PyTruthy(x)`.
    PyFalsy(String),
}

impl GuardAtom {
    /// Returns the logical negation when representable as a single sound atom.
    pub(crate) fn negate(&self) -> Option<Self> {
        match self {
            Self::NonZero(v) => Some(Self::IsZero(v.clone())),
            Self::IsZero(v) => Some(Self::NonZero(v.clone())),
            Self::CmpConst { var, op, value } => Some(Self::CmpConst {
                var: var.clone(),
                op: op.negate(),
                value: *value,
            }),
            Self::LtLen { index, container } => Some(Self::GeLen {
                index: index.clone(),
                container: container.clone(),
            }),
            Self::GeLen { index, container } => Some(Self::LtLen {
                index: index.clone(),
                container: container.clone(),
            }),
            Self::LeLenMinusOne { .. } => None,
            Self::NonNull(v) => Some(Self::IsNull(v.clone())),
            Self::IsNull(v) => Some(Self::NonNull(v.clone())),
            Self::PyTruthy(v) => Some(Self::PyFalsy(v.clone())),
            Self::PyFalsy(v) => Some(Self::PyTruthy(v.clone())),
            Self::LetSomeBinding { .. } | Self::ForRange { .. } => None,
        }
    }
}

/// Structured boolean condition supporting sound De Morgan negation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) enum GuardCond {
    #[default]
    Empty,
    /// Conjunctive clauses (`A && B`); all atoms hold on the true branch.
    And(Vec<GuardAtom>),
    /// Disjunctive clauses (`A || B`); all negated atoms hold on the false branch.
    Or(Vec<GuardAtom>),
}

impl GuardCond {
    /// Returns atoms guaranteed to hold when this condition evaluates to `true`.
    pub(crate) fn true_atoms(&self) -> &[GuardAtom] {
        match self {
            Self::And(atoms) => atoms,
            Self::Or(_) | Self::Empty => &[],
        }
    }

    /// Returns atoms guaranteed to hold when this condition evaluates to `false`.
    ///
    /// By De Morgan's laws:
    /// - `!(A)` => `!A`
    /// - `!(A || B)` => `!A && !B`
    /// - `!(A && B)` => `!A || !B` (cannot be weakened to a conjunction soundly).
    pub(crate) fn false_atoms(&self) -> Vec<GuardAtom> {
        match self {
            Self::And(atoms) if atoms.len() == 1 => atoms[0].negate().into_iter().collect(),
            Self::Or(atoms) => atoms.iter().filter_map(GuardAtom::negate).collect(),
            _ => Vec::new(),
        }
    }
}

/// Strips balanced outer parentheses repeatedly and trims surrounding whitespace.
pub(crate) fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        if !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
            return trimmed;
        }
        let mut depth = 0usize;
        let mut wraps_all = true;
        for (idx, ch) in trimmed.char_indices() {
            match ch {
                '(' => depth = depth.saturating_add(1),
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && idx + ch.len_utf8() < trimmed.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 {
            s = &trimmed[1..trimmed.len() - 1];
        } else {
            return trimmed;
        }
    }
}

/// Normalizes an expression key by removing outer parentheses and spaces around `.` and `::`.
pub(crate) fn normalize_expr(expr: &str) -> String {
    let stripped = strip_outer_parens(expr);
    let mut out = String::with_capacity(stripped.len());
    let chars: Vec<char> = stripped.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            let prev = out.chars().last();
            let next = chars[i..].iter().copied().find(|c| !c.is_whitespace());
            let tight_prev = matches!(prev, Some('.' | ':' | '(' | '['));
            let tight_next = matches!(next, Some('.' | ':' | ')' | ']' | '(' | ','));
            if !tight_prev && !tight_next && next.is_some() && !out.is_empty() {
                out.push(' ');
            }
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// Returns `true` if `s` is a plain identifier (`[A-Za-z_][A-Za-z0-9_]*`).
pub(crate) fn is_simple_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Returns `true` if `s` is a dotted identifier chain (`a.b.c`) with no calls or operators.
pub(crate) fn is_dotted_ident(s: &str) -> bool {
    !s.is_empty() && s.split('.').all(is_simple_ident)
}

/// Returns the root identifier of a bare or dotted variable path (`user.profile` -> `user`).
pub(crate) fn root_var_name(expr: &str) -> Option<&str> {
    let trimmed = strip_outer_parens(expr);
    let head = trimmed.split('.').next()?.trim();
    is_simple_ident(head).then_some(head)
}

/// Parses an integer literal with optional sign, base prefix, `_` separators, and Rust type suffix.
pub(crate) fn parse_int_literal(raw: &str) -> Option<i128> {
    let s = strip_outer_parens(raw).trim();
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r.trim())
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r.trim())
    } else {
        (false, s)
    };
    if rest.is_empty() {
        return None;
    }

    let cleaned = strip_rust_int_suffix(rest);
    if cleaned.is_empty() {
        return None;
    }

    let mag_str = cleaned.replace('_', "");
    let mag: u128 = if let Some(hex) = mag_str
        .strip_prefix("0x")
        .or_else(|| mag_str.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u128::from_str_radix(hex, 16).ok()?
    } else if let Some(bin) = mag_str
        .strip_prefix("0b")
        .or_else(|| mag_str.strip_prefix("0B"))
    {
        if bin.is_empty() || !bin.bytes().all(|b| matches!(b, b'0' | b'1')) {
            return None;
        }
        u128::from_str_radix(bin, 2).ok()?
    } else if let Some(oct) = mag_str
        .strip_prefix("0o")
        .or_else(|| mag_str.strip_prefix("0O"))
    {
        if oct.is_empty() || !oct.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        u128::from_str_radix(oct, 8).ok()?
    } else {
        if !mag_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        mag_str.parse::<u128>().ok()?
    };

    if neg {
        if mag == (i128::MAX as u128) + 1 {
            Some(i128::MIN)
        } else {
            let signed = i128::try_from(mag).ok()?;
            signed.checked_neg()
        }
    } else {
        i128::try_from(mag).ok()
    }
}

fn strip_rust_int_suffix(s: &str) -> &str {
    const SUFFIXES: &[&str] = &[
        "i128", "u128", "isize", "usize", "i64", "u64", "i32", "u32", "i16", "u16", "i8", "u8",
    ];
    for suf in SUFFIXES {
        if let Some(head) = s.strip_suffix(suf) {
            let trimmed = head.trim_end_matches('_');
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
    }
    s
}

/// Returns `true` if `raw` is a floating-point literal equal to zero (`0.0`, `-0.0`, `0.0_f64`, `0e0`).
pub(crate) fn is_zero_float_literal(raw: &str) -> bool {
    let s = strip_outer_parens(raw).trim();
    let rest = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s)
        .trim();
    let trimmed = rest
        .strip_suffix("f64")
        .or_else(|| rest.strip_suffix("f32"))
        .unwrap_or(rest)
        .trim_end_matches('_');
    if !(trimmed.contains('.') || trimmed.contains('e') || trimmed.contains('E')) {
        return false;
    }
    let cleaned = trimmed.replace('_', "");
    cleaned
        .parse::<f64>()
        .is_ok_and(|val| val.is_finite() && val == 0.0)
}

/// Canonical state key for a container's length interval and non-zero facts.
pub(crate) fn canonical_len_key(container: &str) -> String {
    format!("{container}.len()")
}

/// Extracts the container name from `len(arr)` (Python) or `arr.len()` (Rust).
pub(crate) fn extract_len_operand(expr: &str) -> Option<String> {
    let norm = normalize_expr(expr);
    if let Some(inner) = norm.strip_prefix("len(").and_then(|r| r.strip_suffix(')')) {
        let target = normalize_expr(inner);
        if is_dotted_ident(&target) {
            return Some(target);
        }
    }
    if let Some(prefix) = norm.strip_suffix(".len()") {
        let target = normalize_expr(prefix);
        if is_dotted_ident(&target) {
            return Some(target);
        }
    }
    None
}

/// Extracts a container's known length from literal initializers
/// (`[a, b]`, `(a, b)`, `"abc"`, `vec![a; 5]`, `Vec::new()`).
pub(crate) fn extract_container_literal_len(expr: &str, language: Language) -> Option<usize> {
    let trimmed = expr.trim();
    if let Some(tuple_len) = parse_tuple_literal_len(trimmed) {
        return Some(tuple_len);
    }

    let s = strip_outer_parens(trimmed).trim();
    if matches!(
        s,
        "Vec::new()" | "list()" | "dict()" | "set()" | "[]" | "{}"
    ) {
        return Some(0);
    }
    if let Some(str_len) = parse_string_literal_len(s, language) {
        return Some(str_len);
    }
    if let Some(inner) = s.strip_prefix("vec![").and_then(|r| r.strip_suffix(']')) {
        return parse_array_body_len(inner);
    }
    if let Some(inner) = s.strip_prefix("vec!(").and_then(|r| r.strip_suffix(')')) {
        return parse_array_body_len(inner);
    }
    // Python list/tuple repetition: `[0] * 5`, `5 * [0]`, `("a",) * 4`, or `4 * ("a",)`.
    if let Some((lhs, rhs)) = split_top_level_once(s, '*') {
        let l = lhs.trim();
        let r = rhs.trim();
        if let Some(elem_len) = parse_bracket_list_len(l).or_else(|| parse_tuple_literal_len(l))
            && let Some(mult) = parse_int_literal(r)
            && mult >= 0
        {
            return usize::try_from(mult)
                .ok()
                .and_then(|m| elem_len.checked_mul(m));
        }
        if let Some(elem_len) = parse_bracket_list_len(r).or_else(|| parse_tuple_literal_len(r))
            && let Some(mult) = parse_int_literal(l)
            && mult >= 0
        {
            return usize::try_from(mult)
                .ok()
                .and_then(|m| elem_len.checked_mul(m));
        }
    }
    parse_bracket_list_len(s)
}

/// Returns `true` when `expr` is a literal collection guaranteed to have at least 1 element
/// even when its exact length cannot be bounded soundly (e.g. dicts/sets with possible
/// duplicate keys, or lists/tuples containing `*unpack` alongside concrete elements).
pub(crate) fn is_non_empty_container_literal(expr: &str, language: Language) -> bool {
    if extract_container_literal_len(expr, language).is_some_and(|n| n > 0) {
        return true;
    }
    let trimmed = expr.trim();
    if let Some(inner) =
        unwrap_outer_delim(trimmed, b'[', b']').or_else(|| unwrap_outer_delim(trimmed, b'{', b'}'))
    {
        if find_top_level_keyword(inner, "for").is_some() {
            return false;
        }
        return split_top_level_str(inner, ",").iter().any(|part| {
            let p = part.trim();
            !p.is_empty() && !p.starts_with('*')
        });
    }
    if let Some(inner) = unwrap_single_paren_group(trimmed) {
        if find_top_level_keyword(inner, "for").is_some() {
            return false;
        }
        let parts = split_top_level_str(inner, ",");
        if parts.len() >= 2 {
            return parts.iter().any(|part| {
                let p = part.trim();
                !p.is_empty() && !p.starts_with('*')
            });
        }
    }
    false
}

/// Parses a Python tuple literal `(a, b)`, `(a,)`, or `()` without stripping tuple parens.
fn parse_tuple_literal_len(raw: &str) -> Option<usize> {
    let mut s = raw.trim();
    while let Some(inner) = unwrap_single_paren_group(s) {
        let inner_trim = inner.trim();
        if inner_trim.is_empty() {
            return Some(0);
        }
        if find_top_level_keyword(inner_trim, "for").is_some() {
            return None;
        }
        let parts = split_top_level_str(inner_trim, ",");
        if parts.len() >= 2 {
            if parts.iter().any(|p| p.trim_start().starts_with('*')) {
                return None;
            }
            return Some(parts.iter().filter(|p| !p.trim().is_empty()).count());
        }
        // Single grouping parens around another expression; unwrap and continue.
        s = inner_trim;
    }
    None
}

fn unwrap_single_paren_group(s: &str) -> Option<&str> {
    unwrap_outer_delim(s, b'(', b')')
}

fn unwrap_outer_delim(s: &str, open: u8, close: u8) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes[0] != open || bytes[bytes.len() - 1] != close {
        return None;
    }
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            i = skip_string_literal(bytes, i);
            continue;
        }
        if b == open {
            depth = depth.saturating_add(1);
        } else if b == close {
            depth = depth.saturating_sub(1);
            if depth == 0 && i + 1 < bytes.len() {
                return None;
            }
        }
        i += 1;
    }
    if depth == 0 {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

/// Parses exact length for plain/raw/byte single-line string literals (chars in Python, UTF-8 bytes in Rust).
fn parse_string_literal_len(s: &str, language: Language) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut is_raw = false;
    while i < bytes.len() && matches!(bytes[i], b'r' | b'R' | b'b' | b'B' | b'u' | b'U') {
        if matches!(bytes[i], b'r' | b'R') {
            is_raw = true;
        }
        i += 1;
    }
    if i >= bytes.len() || !matches!(bytes[i], b'"' | b'\'') {
        return None;
    }
    let quote = bytes[i];
    // Exclude triple-quoted strings (can span multi-line escapes) and f-strings (dynamic).
    if bytes.get(i + 1) == Some(&quote) && bytes.get(i + 2) == Some(&quote) {
        return None;
    }
    let body_start = i + 1;
    let mut j = body_start;
    let mut count = 0usize;
    while j < bytes.len() {
        let ch = s[j..].chars().next()?;
        if !is_raw && ch == '\\' {
            let next = s[j + 1..].chars().next()?;
            if !matches!(
                next,
                '\\' | '\'' | '"' | 'n' | 'r' | 't' | '0' | 'a' | 'b' | 'f' | 'v'
            ) {
                return None;
            }
            j += 1 + next.len_utf8();
            count = count.saturating_add(1);
            continue;
        }
        if ch as u32 == quote as u32 {
            if j + 1 != bytes.len() {
                return None;
            }
            return Some(count);
        }
        j += ch.len_utf8();
        count = count.saturating_add(if language == Language::Rust {
            ch.len_utf8()
        } else {
            1
        });
    }
    None
}

fn parse_bracket_list_len(s: &str) -> Option<usize> {
    let inner = s.strip_prefix('[').and_then(|r| r.strip_suffix(']'))?;
    // Guard against nested indexing/comprehension expressions.
    if find_top_level_keyword(inner, "for").is_some() {
        return None;
    }
    parse_array_body_len(inner)
}

fn parse_array_body_len(inner: &str) -> Option<usize> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    // Rust repeat syntax: `[val; count]`.
    if let Some((_val, count_str)) = split_top_level_once(trimmed, ';') {
        let count = parse_int_literal(count_str)?;
        if count >= 0 {
            return usize::try_from(count).ok();
        }
        return None;
    }
    let parts = split_top_level_str(trimmed, ",");
    if parts.iter().any(|p| p.trim_start().starts_with('*')) {
        return None;
    }
    let non_empty = parts.iter().filter(|p| !p.trim().is_empty()).count();
    Some(non_empty)
}

/// Evaluates an expression to an [`Interval`] using known variable intervals and container lengths.
pub(crate) fn eval_expr_interval<F, L>(expr: &str, lookup_var: &F, lookup_len: &L) -> Interval
where
    F: Fn(&str) -> Interval,
    L: Fn(&str) -> Option<usize>,
{
    eval_expr_rec(expr, lookup_var, lookup_len, 0)
}

fn eval_expr_rec<F, L>(expr: &str, lookup_var: &F, lookup_len: &L, depth: usize) -> Interval
where
    F: Fn(&str) -> Interval,
    L: Fn(&str) -> Option<usize>,
{
    if depth >= MAX_EVAL_DEPTH {
        return Interval::Unknown;
    }
    let s = strip_outer_parens(expr).trim();
    if s.is_empty() {
        return Interval::Unknown;
    }
    if let Some(val) = parse_int_literal(s) {
        return Interval::const_val(val);
    }
    if is_zero_float_literal(s) {
        return Interval::const_val(0);
    }
    if let Some(container) = extract_len_operand(s) {
        return match lookup_len(&container) {
            Some(n) => Interval::const_val(n as i128),
            None => lookup_var(&canonical_len_key(&container)).meet(&Interval::non_negative()),
        };
    }

    // Lowest precedence: binary `+` / `-` scanned right-to-left outside brackets.
    if let Some((pos, op)) = find_lowest_arith_op(s, &['+', '-']) {
        let lhs = eval_expr_rec(&s[..pos], lookup_var, lookup_len, depth + 1);
        let rhs = eval_expr_rec(&s[pos + 1..], lookup_var, lookup_len, depth + 1);
        return if op == '+' {
            lhs.add(&rhs)
        } else {
            lhs.sub(&rhs)
        };
    }

    // Next precedence: binary `*`.
    if let Some((pos, _)) = find_lowest_arith_op(s, &['*']) {
        let lhs = eval_expr_rec(&s[..pos], lookup_var, lookup_len, depth + 1);
        let rhs = eval_expr_rec(&s[pos + 1..], lookup_var, lookup_len, depth + 1);
        return lhs.mul(&rhs);
    }

    // Unary prefix `-` / `+`.
    if let Some(rest) = s.strip_prefix('-') {
        return eval_expr_rec(rest, lookup_var, lookup_len, depth + 1).neg();
    }
    if let Some(rest) = s.strip_prefix('+') {
        return eval_expr_rec(rest, lookup_var, lookup_len, depth + 1);
    }

    // Variable reference.
    let norm = normalize_expr(s);
    if is_dotted_ident(&norm) {
        return lookup_var(&norm);
    }

    Interval::Unknown
}

/// Finds the rightmost top-level binary operator in `ops` (ignoring unary signs).
fn find_lowest_arith_op(s: &str, ops: &[char]) -> Option<(usize, char)> {
    let bytes = s.as_bytes();
    let mut depth_paren = 0usize;
    let mut depth_bracket = 0usize;
    let mut depth_brace = 0usize;
    let mut found = None;

    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth_paren = depth_paren.saturating_add(1),
            b')' => depth_paren = depth_paren.saturating_sub(1),
            b'[' => depth_bracket = depth_bracket.saturating_add(1),
            b']' => depth_bracket = depth_bracket.saturating_sub(1),
            b'{' => depth_brace = depth_brace.saturating_add(1),
            b'}' => depth_brace = depth_brace.saturating_sub(1),
            _ if depth_paren == 0 && depth_bracket == 0 && depth_brace == 0 => {
                let ch = b as char;
                if !ops.contains(&ch) || i == 0 || i + 1 >= bytes.len() {
                    continue;
                }
                // Find the previous non-whitespace byte to avoid matching unary `-` after operators.
                let Some(prev) = bytes[..i]
                    .iter()
                    .rev()
                    .copied()
                    .find(|c| !c.is_ascii_whitespace())
                else {
                    continue;
                };
                if prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b')' | b']' | b'}') {
                    found = Some((i, ch));
                }
            }
            _ => {}
        }
    }
    found
}

/// Parses a branch or assert condition into a [`GuardCond`].
pub(crate) fn parse_guard_cond(cond: &str, language: Language) -> GuardCond {
    let stripped = strip_outer_parens(cond);
    if stripped.is_empty() {
        return GuardCond::Empty;
    }

    // Rust `if let Some(binding) = scrutinee` / `if let Ok(binding) = scrutinee`.
    if let Some(binding) = parse_let_some_binding(stripped) {
        return GuardCond::And(vec![GuardAtom::LetSomeBinding { binding }]);
    }

    let disj = split_top_level_bool(stripped, language, false);
    if disj.len() > 1 {
        let mut atoms = Vec::new();
        for part in disj {
            let sub = parse_guard_atom(part, language);
            if let Some(atom) = sub {
                atoms.push(atom);
            } else {
                // Unknown disjunct prevents sound De Morgan negation of the whole `||`.
                return GuardCond::Empty;
            }
        }
        return GuardCond::Or(atoms);
    }

    let conj = split_top_level_bool(stripped, language, true);
    let mut atoms = Vec::new();
    for part in conj {
        if let Some(atom) = parse_guard_atom(part, language) {
            atoms.push(atom);
        }
    }
    if atoms.is_empty() {
        GuardCond::Empty
    } else {
        GuardCond::And(atoms)
    }
}

/// Returns atoms guaranteed by earlier `&&` / `and` clauses (positive) or earlier
/// `||` / `or` clauses (negated) preceding later short-circuit clauses in `cond`.
pub(crate) fn parse_prefix_conjuncts(cond: &str, language: Language) -> Vec<GuardAtom> {
    let stripped = strip_outer_parens(cond);
    let disj = split_top_level_bool(stripped, language, false);
    if disj.len() > 1 {
        let mut atoms = Vec::new();
        // Under short-circuit `A || B`, `B` executes only when `A` evaluated to false.
        for part in &disj[..disj.len() - 1] {
            if let Some(neg) = parse_guard_atom(part, language).and_then(|a| a.negate()) {
                atoms.push(neg);
            }
        }
        return atoms;
    }
    let conj = split_top_level_bool(stripped, language, true);
    if conj.len() <= 1 {
        return Vec::new();
    }
    let mut atoms = Vec::new();
    // All clauses except the last may guard expressions evaluated in later clauses.
    for part in &conj[..conj.len() - 1] {
        if let Some(atom) = parse_guard_atom(part, language) {
            atoms.push(atom);
        }
    }
    atoms
}

/// Parses a `for` loop header such as `i in 0..3`, `i in 0..=n`, or `i in range(len(arr))`.
pub(crate) fn parse_for_range(cond: &str) -> Option<GuardAtom> {
    let trimmed = cond.trim();
    let in_pos = find_top_level_keyword(trimmed, "in")?;
    let var_part = normalize_expr(&trimmed[..in_pos]);
    if !is_simple_ident(&var_part) {
        return None;
    }
    let iter_part = strip_outer_parens(&trimmed[in_pos + 2..]);

    // Python `range(stop)` or `range(start, stop)`.
    if let Some(inner) = iter_part
        .strip_prefix("range(")
        .and_then(|r| r.strip_suffix(')'))
    {
        let args = split_top_level_str(inner, ",");
        return match args.as_slice() {
            [stop] => {
                if let Some(container) = extract_len_operand(stop) {
                    Some(GuardAtom::ForRange {
                        var: var_part,
                        lo: 0,
                        hi: None,
                        bounded_container: Some(container),
                    })
                } else {
                    let stop_val = parse_int_literal(stop)?;
                    let hi = if stop_val <= 0 {
                        -1
                    } else {
                        stop_val.checked_sub(1)?
                    };
                    Some(GuardAtom::ForRange {
                        var: var_part,
                        lo: 0,
                        hi: Some(hi),
                        bounded_container: None,
                    })
                }
            }
            [start, stop, ..] => {
                let lo = parse_int_literal(start)?;
                if let Some(container) = extract_len_operand(stop) {
                    Some(GuardAtom::ForRange {
                        var: var_part,
                        lo,
                        hi: None,
                        bounded_container: Some(container),
                    })
                } else {
                    let stop_val = parse_int_literal(stop)?;
                    let hi = stop_val.checked_sub(1)?;
                    Some(GuardAtom::ForRange {
                        var: var_part,
                        lo,
                        hi: Some(hi),
                        bounded_container: None,
                    })
                }
            }
            _ => None,
        };
    }

    // Rust inclusive range `start..=end`.
    if let Some((start_s, end_s)) = split_top_level_seq(iter_part, "..=") {
        let lo = parse_int_literal(start_s)?;
        let hi = parse_int_literal(end_s)?;
        return Some(GuardAtom::ForRange {
            var: var_part,
            lo,
            hi: Some(hi),
            bounded_container: None,
        });
    }

    // Rust half-open range `start..end`.
    if let Some((start_s, end_s)) = split_top_level_seq(iter_part, "..") {
        let lo = parse_int_literal(start_s)?;
        if let Some(container) = extract_len_operand(end_s) {
            return Some(GuardAtom::ForRange {
                var: var_part,
                lo,
                hi: None,
                bounded_container: Some(container),
            });
        }
        let end_val = parse_int_literal(end_s)?;
        let hi = end_val.checked_sub(1)?;
        return Some(GuardAtom::ForRange {
            var: var_part,
            lo,
            hi: Some(hi),
            bounded_container: None,
        });
    }

    None
}

/// Parses `let Some(binding) = ...` or `let Ok(binding) = ...` (stripping optional `mut`/`ref`).
fn parse_let_some_binding(cond: &str) -> Option<String> {
    let trimmed = cond.trim();
    let rest = trimmed.strip_prefix("let ")?.trim();
    let (pat, _scrutinee) = split_top_level_once(rest, '=')?;
    let pat = pat.trim();
    let inner = pat
        .strip_prefix("Some(")
        .or_else(|| pat.strip_prefix("Option::Some("))
        .or_else(|| pat.strip_prefix("Ok("))
        .and_then(|r| r.strip_suffix(')'))?
        .trim();
    let inner = inner
        .strip_prefix("mut ")
        .or_else(|| inner.strip_prefix("ref mut "))
        .or_else(|| inner.strip_prefix("ref "))
        .unwrap_or(inner)
        .trim();
    is_simple_ident(inner).then(|| inner.to_string())
}

pub(crate) fn parse_guard_atom(raw: &str, language: Language) -> Option<GuardAtom> {
    let s = strip_outer_parens(raw);
    if s.is_empty() {
        return None;
    }

    // Negation prefixes (`!expr` in Rust, `not expr` in Python).
    if let Some(inner) = s
        .strip_prefix('!')
        .filter(|r| !r.starts_with('='))
        .or_else(|| s.strip_prefix("not "))
    {
        let inner = strip_outer_parens(inner);
        if let Some(target) = strip_method_call(inner, ".is_none()") {
            return Some(GuardAtom::NonNull(target));
        }
        if let Some(target) = strip_method_call(inner, ".is_some()") {
            return Some(GuardAtom::IsNull(target));
        }
        if let Some(target) = strip_method_call(inner, ".is_empty()") {
            return Some(GuardAtom::NonZero(canonical_len_key(&target)));
        }
        if language == Language::Python && is_dotted_ident(&normalize_expr(inner)) {
            return Some(GuardAtom::PyFalsy(normalize_expr(inner)));
        }
        if let Some(atom) = parse_guard_atom(inner, language) {
            return atom.negate();
        }
        return None;
    }

    // Rust Option predicate calls.
    if let Some(target) = strip_method_call(s, ".is_some()") {
        return Some(GuardAtom::NonNull(target));
    }
    if let Some(target) = strip_method_call(s, ".is_none()") {
        return Some(GuardAtom::IsNull(target));
    }
    if let Some(target) = strip_method_call(s, ".is_empty()") {
        return Some(GuardAtom::IsZero(canonical_len_key(&target)));
    }

    // Python `x is not None` / `x is None`.
    if let Some((lhs, rhs)) = split_top_level_keyword_op(s, "is not") {
        if is_python_none(rhs) {
            let var = normalize_expr(lhs);
            if is_dotted_ident(&var) {
                return Some(GuardAtom::NonNull(var));
            }
        }
        return None;
    }
    if let Some((lhs, rhs)) = split_top_level_keyword_op(s, "is") {
        if is_python_none(rhs) {
            let var = normalize_expr(lhs);
            if is_dotted_ident(&var) {
                return Some(GuardAtom::IsNull(var));
            }
        }
        return None;
    }

    // Relational comparison `lhs <op> rhs`.
    if let Some((lhs, op_str, rhs)) = split_top_level_cmp(s) {
        let op = CmpOp::parse(op_str)?;
        return interpret_comparison(lhs, op, rhs);
    }

    // Bare Python truthiness (`if x:` / `if user:`).
    if language == Language::Python {
        let norm = normalize_expr(s);
        if is_dotted_ident(&norm) && !is_python_keyword_literal(&norm) {
            return Some(GuardAtom::PyTruthy(norm));
        }
    }

    None
}

fn interpret_comparison(lhs: &str, op: CmpOp, rhs: &str) -> Option<GuardAtom> {
    let l = normalize_expr(lhs);
    let r = normalize_expr(rhs);

    // Null equality/inequality (`x != None`, `None == x`, `x != Option::None`).
    if is_none_literal(&r) && is_dotted_ident(&l) {
        return match op {
            CmpOp::Ne => Some(GuardAtom::NonNull(l)),
            CmpOp::Eq => Some(GuardAtom::IsNull(l)),
            _ => None,
        };
    }
    if is_none_literal(&l) && is_dotted_ident(&r) {
        return match op {
            CmpOp::Ne => Some(GuardAtom::NonNull(r)),
            CmpOp::Eq => Some(GuardAtom::IsNull(r)),
            _ => None,
        };
    }

    // Bounds check against container length (`i < arr.len()`, `i < len(arr)`).
    if let Some(container) = extract_len_operand(&r) {
        if is_dotted_ident(&l) {
            return match op {
                CmpOp::Lt => Some(GuardAtom::LtLen {
                    index: l,
                    container,
                }),
                CmpOp::Ge => Some(GuardAtom::GeLen {
                    index: l,
                    container,
                }),
                _ => None,
            };
        }
    }
    if let Some(container) = extract_len_operand(&l) {
        if is_dotted_ident(&r) {
            return match op.flip() {
                CmpOp::Lt => Some(GuardAtom::LtLen {
                    index: r,
                    container,
                }),
                CmpOp::Ge => Some(GuardAtom::GeLen {
                    index: r,
                    container,
                }),
                _ => None,
            };
        }
    }

    // Bounds check against `arr.len() - 1` or `len(arr) - 1`.
    if let Some(container) = extract_len_minus_one(&r)
        && op == CmpOp::Le
        && is_dotted_ident(&l)
    {
        return Some(GuardAtom::LeLenMinusOne {
            index: l,
            container,
        });
    }

    // Constant comparison (`b != 0`, `b > 0`, `0 < b`, `i < 3`, etc.).
    let (var, eff_op, value) = if let Some(v) = parse_const_int_or_zero(&r) {
        (l, op, v)
    } else {
        let v = parse_const_int_or_zero(&l)?;
        (r, op.flip(), v)
    };

    if is_dotted_ident(&var) || extract_len_operand(&var).is_some() {
        let key = match extract_len_operand(&var) {
            Some(container) => canonical_len_key(&container),
            None => var,
        };
        return Some(GuardAtom::CmpConst {
            var: key,
            op: eff_op,
            value,
        });
    }
    None
}

fn parse_const_int_or_zero(expr: &str) -> Option<i128> {
    if let Some(v) = parse_int_literal(expr) {
        return Some(v);
    }
    if is_zero_float_literal(expr) {
        return Some(0);
    }
    None
}

fn extract_len_minus_one(expr: &str) -> Option<String> {
    let (lhs, rhs) = split_top_level_once(expr, '-')?;
    if parse_int_literal(rhs) == Some(1) {
        return extract_len_operand(lhs);
    }
    None
}

fn strip_method_call(expr: &str, suffix: &str) -> Option<String> {
    let norm = normalize_expr(expr);
    let prefix = norm.strip_suffix(suffix)?;
    let target = normalize_expr(prefix);
    is_dotted_ident(&target).then_some(target)
}

/// Returns `true` if `expr` is Python's `None` literal.
pub(crate) fn is_python_none(expr: &str) -> bool {
    strip_outer_parens(expr) == "None"
}

/// Returns `true` if `expr` is Python `None` or Rust `None` / `Option::None`.
pub(crate) fn is_none_literal(expr: &str) -> bool {
    matches!(
        normalize_expr(expr).as_str(),
        "None" | "Option::None" | "std::option::Option::None" | "core::option::Option::None"
    )
}

/// Returns `true` if `expr` is a Rust `Some(...)` constructor.
pub(crate) fn is_rust_some_expr(expr: &str) -> bool {
    let s = strip_outer_parens(expr);
    (s.starts_with("Some(")
        || s.starts_with("Option::Some(")
        || s.starts_with("std::option::Option::Some(")
        || s.starts_with("core::option::Option::Some("))
        && s.ends_with(')')
}

/// Returns `true` if `expr` is unmistakably a non-null literal (number, string, bool, container).
pub(crate) fn is_non_null_literal(expr: &str) -> bool {
    let s = strip_outer_parens(expr);
    if s.is_empty() || is_none_literal(s) {
        return false;
    }
    if matches!(
        s,
        "true" | "false" | "True" | "False" | "Vec::new()" | "list()" | "dict()"
    ) {
        return true;
    }
    if parse_int_literal(s).is_some() || is_zero_float_literal(s) {
        return true;
    }
    if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
        || (s.starts_with('[') && s.ends_with(']'))
        || (s.starts_with('{') && s.ends_with('}'))
        || s.starts_with("vec![")
    {
        return true;
    }
    // Simple float literal like `3.14` or `1.0`.
    s.parse::<f64>().is_ok()
}

/// Returns `true` if `expr` is a direct call expression `callee(...)` and extracts `callee`.
pub(crate) fn extract_call_callee(expr: &str) -> Option<String> {
    let s = strip_outer_parens(expr);
    let open = s.find('(')?;
    if !s.ends_with(')') {
        return None;
    }
    // Ensure the opening `(` matches the very final `)`.
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices().skip(open) {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && idx + ch.len_utf8() < s.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    let callee = normalize_expr(&s[..open]);
    if callee.is_empty() || callee.contains(' ') {
        return None;
    }
    Some(callee)
}

/// Extracts root variable identifiers dereferenced via attribute access (`x.attr`) in Python code.
///
/// String literals and floating-point literals are ignored.
pub(crate) fn extract_python_attr_bases(expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        // Skip quoted string literals.
        if ch == '"' || ch == '\'' {
            let quote = ch;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    i += 2;
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            // Skip attribute names immediately following a `.`.
            let after_dot = i > 0 && chars[i - 1] == '.';
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            if after_dot {
                continue;
            }
            let ident: String = chars[start..i].iter().collect();
            if is_python_keyword_literal(&ident) {
                continue;
            }
            // Look ahead past optional spaces for `.attr`.
            let mut j = i;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j + 1 < chars.len()
                && chars[j] == '.'
                && (chars[j + 1].is_ascii_alphabetic() || chars[j + 1] == '_')
                && !out.contains(&ident)
            {
                out.push(ident);
            }
            continue;
        }
        i += 1;
    }

    out
}

fn is_python_keyword_literal(s: &str) -> bool {
    matches!(
        s,
        "None"
            | "True"
            | "False"
            | "and"
            | "or"
            | "not"
            | "is"
            | "in"
            | "if"
            | "else"
            | "for"
            | "while"
            | "return"
            | "lambda"
            | "await"
            | "yield"
            | "class"
            | "def"
            | "import"
            | "from"
            | "as"
    )
}

pub(crate) fn split_top_level_bool(s: &str, language: Language, conjunctive: bool) -> Vec<&str> {
    let (sym, kw) = if conjunctive {
        ("&&", "and")
    } else {
        ("||", "or")
    };
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut depth_p = 0usize;
    let mut depth_b = 0usize;
    let mut depth_c = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'"' | b'\'' => {
                i = skip_string_literal(bytes, i);
                continue;
            }
            b'(' => depth_p = depth_p.saturating_add(1),
            b')' => depth_p = depth_p.saturating_sub(1),
            b'[' => depth_b = depth_b.saturating_add(1),
            b']' => depth_b = depth_b.saturating_sub(1),
            b'{' => depth_c = depth_c.saturating_add(1),
            b'}' => depth_c = depth_c.saturating_sub(1),
            _ if depth_p == 0 && depth_b == 0 && depth_c == 0 => {
                if bytes[i..].starts_with(sym.as_bytes()) {
                    parts.push(s[start..i].trim());
                    i += sym.len();
                    start = i;
                    continue;
                }
                if language == Language::Python && matches_keyword_at(bytes, i, kw.as_bytes()) {
                    parts.push(s[start..i].trim());
                    i += kw.len();
                    start = i;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn split_top_level_cmp(s: &str) -> Option<(&str, &'static str, &str)> {
    const OPS: &[&str] = &["==", "!=", "<=", ">=", "<", ">"];
    let bytes = s.as_bytes();
    let mut depth_p = 0usize;
    let mut depth_b = 0usize;
    let mut depth_c = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                i = skip_string_literal(bytes, i);
                continue;
            }
            b'(' => depth_p = depth_p.saturating_add(1),
            b')' => depth_p = depth_p.saturating_sub(1),
            b'[' => depth_b = depth_b.saturating_add(1),
            b']' => depth_b = depth_b.saturating_sub(1),
            b'{' => depth_c = depth_c.saturating_add(1),
            b'}' => depth_c = depth_c.saturating_sub(1),
            _ if depth_p == 0 && depth_b == 0 && depth_c == 0 => {
                for &op in OPS {
                    if bytes[i..].starts_with(op.as_bytes()) {
                        // Avoid matching `=>`, `->`, `<<`, `>>`.
                        if op == "<" && bytes[i..].starts_with(b"<<") {
                            i += 1;
                            break;
                        }
                        if op == ">" && bytes[i..].starts_with(b">>") {
                            i += 1;
                            break;
                        }
                        let lhs = s[..i].trim();
                        let rhs = s[i + op.len()..].trim();
                        if !lhs.is_empty() && !rhs.is_empty() {
                            return Some((lhs, op, rhs));
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_keyword_op<'a>(s: &'a str, kw: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let mut depth_p = 0usize;
    let mut depth_b = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                i = skip_string_literal(bytes, i);
                continue;
            }
            b'(' => depth_p = depth_p.saturating_add(1),
            b')' => depth_p = depth_p.saturating_sub(1),
            b'[' => depth_b = depth_b.saturating_add(1),
            b']' => depth_b = depth_b.saturating_sub(1),
            _ if depth_p == 0 && depth_b == 0 && matches_keyword_at(bytes, i, kw.as_bytes()) => {
                let lhs = s[..i].trim();
                let rhs = s[i + kw.len()..].trim();
                if !lhs.is_empty() && !rhs.is_empty() {
                    return Some((lhs, rhs));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn find_top_level_keyword(s: &str, kw: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth_p = 0usize;
    let mut depth_b = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                i = skip_string_literal(bytes, i);
                continue;
            }
            b'(' => depth_p = depth_p.saturating_add(1),
            b')' => depth_p = depth_p.saturating_sub(1),
            b'[' => depth_b = depth_b.saturating_add(1),
            b']' => depth_b = depth_b.saturating_sub(1),
            _ if depth_p == 0 && depth_b == 0 && matches_keyword_at(bytes, i, kw.as_bytes()) => {
                return Some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn matches_keyword_at(bytes: &[u8], pos: usize, kw: &[u8]) -> bool {
    if !bytes[pos..].starts_with(kw) {
        return false;
    }
    let before_ok = pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
    let after = pos + kw.len();
    let after_ok =
        after >= bytes.len() || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
    before_ok && after_ok
}

fn split_top_level_once(s: &str, delim: char) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth_p = 0usize;
    let mut depth_b = 0usize;
    let mut depth_c = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                i = skip_string_literal(bytes, i);
                continue;
            }
            b'(' => depth_p = depth_p.saturating_add(1),
            b')' => depth_p = depth_p.saturating_sub(1),
            b'[' => depth_b = depth_b.saturating_add(1),
            b']' => depth_b = depth_b.saturating_sub(1),
            b'{' => depth_c = depth_c.saturating_add(1),
            b'}' => depth_c = depth_c.saturating_sub(1),
            b if depth_p == 0 && depth_b == 0 && depth_c == 0 && b as char == delim => {
                return Some((s[..i].trim(), s[i + 1..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_seq<'a>(s: &'a str, seq: &str) -> Option<(&'a str, &'a str)> {
    let bytes = s.as_bytes();
    let mut depth_p = 0usize;
    let mut depth_b = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                i = skip_string_literal(bytes, i);
                continue;
            }
            b'(' => depth_p = depth_p.saturating_add(1),
            b')' => depth_p = depth_p.saturating_sub(1),
            b'[' => depth_b = depth_b.saturating_add(1),
            b']' => depth_b = depth_b.saturating_sub(1),
            _ if depth_p == 0 && depth_b == 0 && bytes[i..].starts_with(seq.as_bytes()) => {
                return Some((s[..i].trim(), s[i + seq.len()..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_str<'a>(s: &'a str, delim: &str) -> Vec<&'a str> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut depth_p = 0usize;
    let mut depth_b = 0usize;
    let mut depth_c = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'"' | b'\'' => {
                i = skip_string_literal(bytes, i);
                continue;
            }
            b'(' => depth_p = depth_p.saturating_add(1),
            b')' => depth_p = depth_p.saturating_sub(1),
            b'[' => depth_b = depth_b.saturating_add(1),
            b']' => depth_b = depth_b.saturating_sub(1),
            b'{' => depth_c = depth_c.saturating_add(1),
            b'}' => depth_c = depth_c.saturating_sub(1),
            _ if depth_p == 0
                && depth_b == 0
                && depth_c == 0
                && bytes[i..].starts_with(delim.as_bytes()) =>
            {
                parts.push(s[start..i].trim());
                i += delim.len();
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(s[start..].trim());
    parts
}

fn skip_string_literal(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}
