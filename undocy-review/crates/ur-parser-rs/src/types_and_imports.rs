//! Iterative parsers for Rust attributes, `use` trees, type annotations,
//! function signatures, and `struct`/`enum`/`trait`/`impl` headers.

use std::collections::BTreeMap;

use ur_core::{SuppressionNote, TypeKind, UirImport, UirParam};
use ur_lexer::{Token, TokenKind};

use crate::util::{
    MAX_EXPR_TEXT, extract_allow_attr_suppression, find_matching_delim, format_tokens, is_ident,
    is_ident_like, is_kw, is_punct, span_between, tok_bytes, tok_eq, tok_text,
};

/// Parsed metadata for a single `#[...]` or `#![...]` attribute.
#[derive(Clone, Debug)]
pub(crate) struct ParsedAttr {
    pub(crate) raw: String,
    pub(crate) is_inner: bool,
    pub(crate) is_test: bool,
    pub(crate) is_cfg_test: bool,
    pub(crate) suppression: Option<SuppressionNote>,
}

/// Extracted header information for an `impl` block.
#[derive(Clone, Debug)]
pub(crate) struct ImplHeader {
    pub(crate) parent_type: String,
    pub(crate) trait_name: Option<String>,
}

/// Parses one `#[...]` or `#![...]` attribute starting at `start`.
///
/// Returns the parsed attribute and the index immediately after the closing `]`.
pub(crate) fn parse_attribute(
    tokens: &[Token],
    src: &[u8],
    start: usize,
    file: &str,
) -> Option<(ParsedAttr, usize)> {
    if !tokens.get(start).is_some_and(|t| is_punct(t, src, b"#")) {
        return None;
    }
    let mut i = start.saturating_add(1);
    let mut is_inner = false;
    if tokens.get(i).is_some_and(|t| is_punct(t, src, b"!")) {
        is_inner = true;
        i = i.saturating_add(1);
    }
    if !tokens.get(i).is_some_and(|t| is_punct(t, src, b"[")) {
        return None;
    }
    let close = find_matching_delim(tokens, src, i)?;
    let attr_slice = tokens.get(start..=close).unwrap_or(&[]);
    let span = span_between(file, src, &tokens[start], &tokens[close]);
    let raw = format_tokens(attr_slice, src, MAX_EXPR_TEXT);

    let inner = tokens.get(i.saturating_add(1)..close).unwrap_or(&[]);
    let suppression = extract_allow_attr_suppression(attr_slice, src, span);
    let is_test = is_test_attribute(inner, src);
    let is_cfg_test = is_cfg_test_attribute(inner, src);

    Some((
        ParsedAttr {
            raw,
            is_inner,
            is_test,
            is_cfg_test,
            suppression,
        },
        close.saturating_add(1),
    ))
}

fn is_test_attribute(inner: &[Token], src: &[u8]) -> bool {
    // Match `test`, `tokio::test`, `async_std::test`, `sqlx::test`, `actix_rt::test`, `rstest`, etc.
    let mut last_seg: Option<&[u8]> = None;
    let mut i: usize = 0;
    while i < inner.len() {
        let tok = &inner[i];
        if is_punct(tok, src, b"(") {
            break;
        }
        if is_ident_like(tok) {
            last_seg = Some(tok_bytes(tok, src));
        } else if !is_punct(tok, src, b"::") {
            return false;
        }
        i = i.saturating_add(1);
    }
    matches!(last_seg, Some(b"test" | b"rstest"))
}

fn is_cfg_test_attribute(inner: &[Token], src: &[u8]) -> bool {
    if !inner.first().is_some_and(|t| tok_eq(t, src, b"cfg")) {
        return false;
    }
    if !inner.get(1).is_some_and(|t| is_punct(t, src, b"(")) {
        return false;
    }
    let Some(close) = find_matching_delim(inner, src, 1) else {
        return false;
    };
    let args = inner.get(2..close).unwrap_or(&[]);
    // Direct `#[cfg(test)]`
    if args.len() == 1 && tok_eq(&args[0], src, b"test") {
        return true;
    }
    // Check `#[cfg(all(test, ...))]` while ignoring `not(test)`.
    let mut i: usize = 0;
    let mut in_not_depth: usize = 0;
    let mut not_stack: Vec<usize> = Vec::new();
    let mut paren_depth: usize = 0;
    while i < args.len() {
        let tok = &args[i];
        if tok_eq(tok, src, b"not")
            && args
                .get(i.saturating_add(1))
                .is_some_and(|t| is_punct(t, src, b"("))
        {
            not_stack.push(paren_depth);
            in_not_depth = in_not_depth.saturating_add(1);
        } else if is_punct(tok, src, b"(") {
            paren_depth = paren_depth.saturating_add(1);
        } else if is_punct(tok, src, b")") {
            paren_depth = paren_depth.saturating_sub(1);
            if not_stack.last() == Some(&paren_depth) {
                not_stack.pop();
                in_not_depth = in_not_depth.saturating_sub(1);
            }
        } else if in_not_depth == 0 && tok_eq(tok, src, b"test") {
            // Avoid matching `feature = "test"` (which is a string literal anyway) or `test = ...`.
            let followed_by_eq = args
                .get(i.saturating_add(1))
                .is_some_and(|t| is_punct(t, src, b"="));
            if !followed_by_eq {
                return true;
            }
        }
        i = i.saturating_add(1);
    }
    false
}

/// Skips optional Rust visibility (`pub`, `pub(crate)`, `pub(super)`, `pub(in ...)`).
///
/// Returns `(is_public, next_index)`.
pub(crate) fn skip_visibility(tokens: &[Token], src: &[u8], start: usize) -> (bool, usize) {
    if !tokens.get(start).is_some_and(|t| is_kw(t, src, b"pub")) {
        return (false, start);
    }
    let mut i = start.saturating_add(1);
    if tokens.get(i).is_some_and(|t| is_punct(t, src, b"(")) {
        if let Some(close) = find_matching_delim(tokens, src, i) {
            let inner = tokens.get(i.saturating_add(1)..close).unwrap_or(&[]);
            // Restricted visibility (`pub(crate)`, `pub(super)`, `pub(self)`, `pub(in ...)`)
            // is narrower than module-public export.
            let is_restricted = inner.first().is_some_and(|t| {
                matches!(tok_bytes(t, src), b"crate" | b"super" | b"self" | b"in")
            });
            i = close.saturating_add(1);
            return (!is_restricted, i);
        }
    }
    (true, i)
}

/// Skips a balanced `<...>` generic parameter or argument list starting at `idx`.
///
/// If `tokens[idx]` is not `<` or is unmatched, returns `idx` unchanged.
pub(crate) fn skip_generic_list(tokens: &[Token], src: &[u8], idx: usize) -> usize {
    if !tokens.get(idx).is_some_and(|t| is_punct(t, src, b"<")) {
        return idx;
    }
    if let Some(close) = find_matching_delim(tokens, src, idx) {
        close.saturating_add(1)
    } else {
        idx
    }
}

struct UseFrame {
    prefix: Vec<String>,
    start: usize,
    end: usize,
}

#[derive(Default)]
struct ImportGroup {
    module: String,
    items: Vec<String>,
    alias: Option<String>,
    is_wildcard: bool,
    single_item_count: usize,
}

/// Iteratively parses a `use` tree slice (excluding the leading `use` keyword and trailing `;`).
///
/// Simple single-level groups like `use std::collections::{BTreeMap, BTreeSet};`
/// produce one [`UirImport`] with `module = "std::collections"` and
/// `items = ["BTreeMap", "BTreeSet"]`. Nested groups expand iteratively using a
/// heap stack so arbitrarily deep brace trees never overflow the call stack.
pub(crate) fn parse_use_tree(
    tokens: &[Token],
    src: &[u8],
    raw: String,
    span: ur_core::Span,
) -> Vec<UirImport> {
    if tokens.is_empty() {
        return Vec::new();
    }

    let mut stack = vec![UseFrame {
        prefix: Vec::new(),
        start: 0,
        end: tokens.len(),
    }];
    let mut group_order: Vec<String> = Vec::new();
    let mut groups: BTreeMap<String, ImportGroup> = BTreeMap::new();

    while let Some(frame) = stack.pop() {
        let mut pos = frame.start;
        if pos >= frame.end {
            continue;
        }
        // Leading `::` for absolute Rust 2015 paths.
        if is_punct(&tokens[pos], src, b"::") {
            pos = pos.saturating_add(1);
        }

        let mut segments = frame.prefix;
        let mut alias: Option<String> = None;
        let mut is_wildcard = false;
        let mut branched = false;

        while pos < frame.end {
            let tok = &tokens[pos];
            if is_punct(tok, src, b"{") {
                let close = find_matching_delim(tokens, src, pos).unwrap_or(frame.end);
                let inner_end = close.min(frame.end);
                // Split comma-separated sub-trees at top level in reverse order so
                // popping from the LIFO stack preserves original source order.
                let subs = split_top_level_commas(tokens, src, pos.saturating_add(1), inner_end);
                for (s, e) in subs.into_iter().rev() {
                    if s < e {
                        stack.push(UseFrame {
                            prefix: segments.clone(),
                            start: s,
                            end: e,
                        });
                    }
                }
                branched = true;
                break;
            }
            if is_punct(tok, src, b"::") {
                pos = pos.saturating_add(1);
                continue;
            }
            if is_punct(tok, src, b"*") {
                is_wildcard = true;
                pos = pos.saturating_add(1);
                continue;
            }
            if is_kw(tok, src, b"as") {
                if let Some(alias_tok) = tokens.get(pos.saturating_add(1)) {
                    if is_ident_like(alias_tok) {
                        alias = Some(tok_text(alias_tok, src));
                        pos = pos.saturating_add(2);
                        continue;
                    }
                }
                pos = pos.saturating_add(1);
                continue;
            }
            if is_ident_like(tok) {
                segments.push(tok_text(tok, src));
                pos = pos.saturating_add(1);
                continue;
            }
            pos = pos.saturating_add(1);
        }

        if branched || (segments.is_empty() && !is_wildcard) {
            continue;
        }

        let (group_key, item_name) = if is_wildcard {
            let mod_path = segments.join("::");
            (format!("wild:{mod_path}"), "*".to_string())
        } else if frame.start > 0 && segments.len() >= 2 {
            // Inside a brace group: group leaf identifiers under their immediate parent module.
            let leaf = segments.last().cloned().unwrap_or_default();
            let parent = segments[..segments.len().saturating_sub(1)].join("::");
            (format!("grp:{parent}"), leaf)
        } else {
            let mod_path = segments.join("::");
            let leaf = segments.last().cloned().unwrap_or_default();
            (format!("single:{mod_path}"), leaf)
        };

        let module_name = group_key
            .strip_prefix("wild:")
            .or_else(|| group_key.strip_prefix("grp:"))
            .or_else(|| group_key.strip_prefix("single:"))
            .unwrap_or(&group_key)
            .to_string();

        let entry = groups.entry(group_key.clone()).or_insert_with(|| {
            group_order.push(group_key.clone());
            ImportGroup {
                module: module_name,
                ..ImportGroup::default()
            }
        });
        entry.single_item_count = entry.single_item_count.saturating_add(1);
        entry.is_wildcard |= is_wildcard;
        if let Some(a) = alias {
            if entry.single_item_count == 1 {
                entry.alias = Some(a);
            } else {
                entry.alias = None;
            }
        } else if entry.single_item_count > 1 {
            entry.alias = None;
        }
        if !entry.items.contains(&item_name) {
            entry.items.push(item_name);
        }
    }

    let mut imports = Vec::with_capacity(group_order.len());
    for key in group_order {
        if let Some(group) = groups.remove(&key) {
            let is_relative = group.module == "crate"
                || group.module == "super"
                || group.module == "self"
                || group.module.starts_with("crate::")
                || group.module.starts_with("super::")
                || group.module.starts_with("self::");
            imports.push(UirImport {
                raw: raw.clone(),
                module: group.module,
                items: group.items,
                alias: group.alias,
                is_wildcard: group.is_wildcard,
                is_relative,
                span: span.clone(),
            });
        }
    }
    imports
}

/// Splits `[start, end)` on commas at zero brace/paren/bracket/angle nesting.
pub(crate) fn split_top_level_commas(
    tokens: &[Token],
    src: &[u8],
    start: usize,
    end: usize,
) -> Vec<(usize, usize)> {
    let mut parts = Vec::new();
    let mut seg_start = start;
    let mut paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;
    let mut brace_depth: usize = 0;
    let mut angle_depth: usize = 0;

    let mut i = start;
    while i < end {
        let tok = &tokens[i];
        if tok.kind == TokenKind::Punct {
            match tok.slice(src) {
                b"(" => paren_depth = paren_depth.saturating_add(1),
                b")" => paren_depth = paren_depth.saturating_sub(1),
                b"[" => bracket_depth = bracket_depth.saturating_add(1),
                b"]" => bracket_depth = bracket_depth.saturating_sub(1),
                b"{" => brace_depth = brace_depth.saturating_add(1),
                b"}" => brace_depth = brace_depth.saturating_sub(1),
                b"<" => angle_depth = angle_depth.saturating_add(1),
                b">" => angle_depth = angle_depth.saturating_sub(1),
                b">>" => angle_depth = angle_depth.saturating_sub(2),
                b"," if paren_depth == 0
                    && bracket_depth == 0
                    && brace_depth == 0
                    && angle_depth == 0 =>
                {
                    parts.push((seg_start, i));
                    seg_start = i.saturating_add(1);
                }
                _ => {}
            }
        }
        i = i.saturating_add(1);
    }

    if seg_start < end {
        parts.push((seg_start, end));
    }
    parts
}

/// Classifies a Rust type token slice into a [`TypeKind`] without recursion.
pub(crate) fn parse_type_kind(tokens: &[Token], src: &[u8]) -> TypeKind {
    if tokens.is_empty() {
        return TypeKind::Unknown;
    }

    // Handle `&[ 'lifetime ] [mut] T` references first.
    if is_punct(&tokens[0], src, b"&") {
        let mut i: usize = 1;
        // Skip optional lifetime `'static` or `'a`.
        if tokens.get(i).is_some_and(|t| is_punct(t, src, b"'")) {
            i = i.saturating_add(1);
            if tokens.get(i).is_some_and(is_ident_like) {
                i = i.saturating_add(1);
            }
        }
        let mutable = if tokens.get(i).is_some_and(|t| is_kw(t, src, b"mut")) {
            i = i.saturating_add(1);
            true
        } else {
            false
        };
        let target = format_tokens(tokens.get(i..).unwrap_or(&[]), src, MAX_EXPR_TEXT);
        return TypeKind::Reference { mutable, target };
    }

    // Unit type `()` or tuple `(A, B, ...)`.
    if is_punct(&tokens[0], src, b"(") {
        if let Some(close) = find_matching_delim(tokens, src, 0) {
            if close == tokens.len().saturating_sub(1) {
                if close == 1 {
                    return TypeKind::Primitive("()".to_string());
                }
                let elems = split_top_level_commas(tokens, src, 1, close);
                let mut names = Vec::with_capacity(elems.len());
                for (s, e) in elems {
                    let item = format_tokens(tokens.get(s..e).unwrap_or(&[]), src, MAX_EXPR_TEXT);
                    if !item.is_empty() {
                        names.push(item);
                    }
                }
                return TypeKind::Tuple(names);
            }
        }
    }

    // Slice or fixed array `[T]` / `[T; N]`.
    if is_punct(&tokens[0], src, b"[") {
        if let Some(close) = find_matching_delim(tokens, src, 0) {
            if close == tokens.len().saturating_sub(1) {
                return TypeKind::Collection(format_tokens(tokens, src, MAX_EXPR_TEXT));
            }
        }
    }

    // Single primitive token.
    if tokens.len() == 1 && is_primitive_type(tok_bytes(&tokens[0], src)) {
        return TypeKind::Primitive(tok_text(&tokens[0], src));
    }

    // Check outer path head before optional `<...>` generic arguments.
    let mut head_end: usize = 0;
    let mut last_seg: Option<&[u8]> = None;
    while head_end < tokens.len() {
        let tok = &tokens[head_end];
        if is_ident_like(tok) {
            last_seg = Some(tok_bytes(tok, src));
            head_end = head_end.saturating_add(1);
        } else if is_punct(tok, src, b"::") {
            head_end = head_end.saturating_add(1);
        } else {
            break;
        }
    }

    if let Some(seg) = last_seg {
        if tokens.get(head_end).is_some_and(|t| is_punct(t, src, b"<")) {
            if let Some(close) = find_matching_delim(tokens, src, head_end) {
                let inner_slice = tokens.get(head_end.saturating_add(1)..close).unwrap_or(&[]);
                let inner_text = format_tokens(inner_slice, src, MAX_EXPR_TEXT);
                if seg == b"Option" {
                    return TypeKind::Optional(inner_text);
                }
                if seg == b"Result" {
                    return TypeKind::Result(inner_text);
                }
                if matches!(
                    seg,
                    b"Vec"
                        | b"VecDeque"
                        | b"LinkedList"
                        | b"BTreeMap"
                        | b"HashMap"
                        | b"BTreeSet"
                        | b"HashSet"
                        | b"BinaryHeap"
                ) {
                    return TypeKind::Collection(format_tokens(tokens, src, MAX_EXPR_TEXT));
                }
            }
        } else if seg == b"Result" {
            return TypeKind::Result(format_tokens(tokens, src, MAX_EXPR_TEXT));
        } else if seg == b"Option" {
            return TypeKind::Optional(format_tokens(tokens, src, MAX_EXPR_TEXT));
        }
    }

    TypeKind::Named(format_tokens(tokens, src, MAX_EXPR_TEXT))
}

#[inline]
fn is_primitive_type(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        b"bool"
            | b"char"
            | b"str"
            | b"i8"
            | b"i16"
            | b"i32"
            | b"i64"
            | b"i128"
            | b"isize"
            | b"u8"
            | b"u16"
            | b"u32"
            | b"u64"
            | b"u128"
            | b"usize"
            | b"f32"
            | b"f64"
            | b"!"
    )
}

/// Parses a function parameter list inside `tokens[open_paren + 1 .. close_paren]`.
pub(crate) fn parse_fn_params(
    tokens: &[Token],
    src: &[u8],
    open_paren: usize,
    close_paren: usize,
    file: &str,
) -> Vec<UirParam> {
    let start = open_paren.saturating_add(1);
    if start >= close_paren {
        return Vec::new();
    }
    let parts = split_top_level_commas(tokens, src, start, close_paren);
    let mut params = Vec::with_capacity(parts.len());

    for (s, e) in parts {
        let slice = tokens.get(s..e).unwrap_or(&[]);
        if slice.is_empty() {
            continue;
        }
        let span = span_between(file, src, &slice[0], &slice[slice.len().saturating_sub(1)]);

        // Variadic FFI parameter `...`.
        if slice.len() == 1 && is_punct(&slice[0], src, b"...") {
            params.push(UirParam {
                name: "...".to_string(),
                type_hint: None,
                default_value: None,
                is_mut: false,
                is_self: false,
                is_variadic: true,
                span,
            });
            continue;
        }

        // Skip leading attributes on a parameter (e.g., `#[allow(unused)] x: i32`).
        let mut idx: usize = 0;
        while idx < slice.len() && is_punct(&slice[idx], src, b"#") {
            if slice
                .get(idx.saturating_add(1))
                .is_some_and(|t| is_punct(t, src, b"["))
            {
                if let Some(attr_close) = find_matching_delim(slice, src, idx.saturating_add(1)) {
                    idx = attr_close.saturating_add(1);
                    continue;
                }
            }
            break;
        }
        let pslice = slice.get(idx..).unwrap_or(&[]);
        if pslice.is_empty() {
            continue;
        }

        // Receiver forms: `self`, `mut self`, `&self`, `&'a mut self`, `self: Box<Self>`.
        if let Some(self_param) = try_parse_self_param(pslice, src, span.clone()) {
            params.push(self_param);
            continue;
        }

        // Standard `pat: Type` parameter.
        if let Some(colon_pos) = find_top_level_colon(pslice, src) {
            let pat = pslice.get(..colon_pos).unwrap_or(&[]);
            let ty_slice = pslice.get(colon_pos.saturating_add(1)..).unwrap_or(&[]);
            let (name, is_mut) = extract_param_binding(pat, src);
            let type_hint = if ty_slice.is_empty() {
                None
            } else {
                Some(parse_type_kind(ty_slice, src))
            };
            params.push(UirParam {
                name,
                type_hint,
                default_value: None,
                is_mut,
                is_self: false,
                is_variadic: false,
                span,
            });
        } else {
            let (name, is_mut) = extract_param_binding(pslice, src);
            params.push(UirParam {
                name,
                type_hint: None,
                default_value: None,
                is_mut,
                is_self: false,
                is_variadic: false,
                span,
            });
        }
    }

    params
}

fn try_parse_self_param(slice: &[Token], src: &[u8], span: ur_core::Span) -> Option<UirParam> {
    let mut i: usize = 0;
    let mut is_ref = false;
    let mut is_mut = false;
    if slice.get(i).is_some_and(|t| is_punct(t, src, b"&")) {
        is_ref = true;
        i = i.saturating_add(1);
        if slice.get(i).is_some_and(|t| is_punct(t, src, b"'")) {
            i = i.saturating_add(1);
            if slice.get(i).is_some_and(is_ident_like) {
                i = i.saturating_add(1);
            }
        }
    }
    if slice.get(i).is_some_and(|t| is_kw(t, src, b"mut")) {
        is_mut = true;
        i = i.saturating_add(1);
    }
    if !slice.get(i).is_some_and(|t| is_kw(t, src, b"self")) {
        return None;
    }
    let after = i.saturating_add(1);
    let type_hint = if after < slice.len() && is_punct(&slice[after], src, b":") {
        Some(parse_type_kind(
            slice.get(after.saturating_add(1)..).unwrap_or(&[]),
            src,
        ))
    } else if is_ref {
        Some(TypeKind::Reference {
            mutable: is_mut,
            target: "Self".to_string(),
        })
    } else {
        Some(TypeKind::Named("Self".to_string()))
    };

    Some(UirParam {
        name: "self".to_string(),
        type_hint,
        default_value: None,
        is_mut,
        is_self: true,
        is_variadic: false,
        span,
    })
}

fn find_top_level_colon(tokens: &[Token], src: &[u8]) -> Option<usize> {
    let mut paren: usize = 0;
    let mut bracket: usize = 0;
    let mut brace: usize = 0;
    let mut angle: usize = 0;

    for (i, tok) in tokens.iter().enumerate() {
        if tok.kind != TokenKind::Punct {
            continue;
        }
        match tok.slice(src) {
            b"(" => paren = paren.saturating_add(1),
            b")" => paren = paren.saturating_sub(1),
            b"[" => bracket = bracket.saturating_add(1),
            b"]" => bracket = bracket.saturating_sub(1),
            b"{" => brace = brace.saturating_add(1),
            b"}" => brace = brace.saturating_sub(1),
            b"<" => angle = angle.saturating_add(1),
            b">" => angle = angle.saturating_sub(1),
            b":" if paren == 0 && bracket == 0 && brace == 0 && angle == 0 => {
                return Some(i);
            }
            _ => {}
        }
    }
    None
}

fn extract_param_binding(pat: &[Token], src: &[u8]) -> (String, bool) {
    let mut i: usize = 0;
    let mut is_mut = false;
    while i < pat.len() {
        if is_kw(&pat[i], src, b"mut") {
            is_mut = true;
            i = i.saturating_add(1);
        } else if is_kw(&pat[i], src, b"ref") {
            i = i.saturating_add(1);
        } else {
            break;
        }
    }
    let rest = pat.get(i..).unwrap_or(&[]);
    if rest.len() == 1 && is_ident_like(&rest[0]) {
        (tok_text(&rest[0], src), is_mut)
    } else {
        (format_tokens(rest, src, MAX_EXPR_TEXT), is_mut)
    }
}

/// Extracts named field names from a brace-delimited `struct` body slice.
pub(crate) fn parse_struct_fields(
    tokens: &[Token],
    src: &[u8],
    start: usize,
    end: usize,
) -> Vec<String> {
    let mut fields = Vec::new();
    let parts = split_top_level_commas(tokens, src, start, end);
    for (s, e) in parts {
        let slice = tokens.get(s..e).unwrap_or(&[]);
        let mut i: usize = 0;
        // Skip attributes on the field.
        while i < slice.len() && is_punct(&slice[i], src, b"#") {
            if slice
                .get(i.saturating_add(1))
                .is_some_and(|t| is_punct(t, src, b"["))
            {
                if let Some(close) = find_matching_delim(slice, src, idx_plus(i, 1)) {
                    i = close.saturating_add(1);
                    continue;
                }
            }
            break;
        }
        let (_is_pub, after_vis) = skip_visibility(slice, src, i);
        if let Some(name_tok) = slice.get(after_vis) {
            if is_ident(name_tok)
                && slice
                    .get(after_vis.saturating_add(1))
                    .is_some_and(|t| is_punct(t, src, b":"))
            {
                fields.push(tok_text(name_tok, src));
            }
        }
    }
    fields
}

/// Extracts variant names from a brace-delimited `enum` body slice.
pub(crate) fn parse_enum_variants(
    tokens: &[Token],
    src: &[u8],
    start: usize,
    end: usize,
) -> Vec<String> {
    let mut variants = Vec::new();
    let parts = split_top_level_commas(tokens, src, start, end);
    for (s, e) in parts {
        let slice = tokens.get(s..e).unwrap_or(&[]);
        let mut i: usize = 0;
        while i < slice.len() && is_punct(&slice[i], src, b"#") {
            if slice
                .get(i.saturating_add(1))
                .is_some_and(|t| is_punct(t, src, b"["))
            {
                if let Some(close) = find_matching_delim(slice, src, idx_plus(i, 1)) {
                    i = close.saturating_add(1);
                    continue;
                }
            }
            break;
        }
        if let Some(name_tok) = slice.get(i) {
            if is_ident(name_tok) {
                variants.push(tok_text(name_tok, src));
            }
        }
    }
    variants
}

/// Extracts supertrait names from a trait bound slice (`: Foo + Bar<'a>`).
pub(crate) fn parse_trait_bases(
    tokens: &[Token],
    src: &[u8],
    start: usize,
    end: usize,
) -> Vec<String> {
    let mut bases = Vec::new();
    let mut i = start;
    while i < end {
        if is_kw(&tokens[i], src, b"where") {
            break;
        }
        if is_punct(&tokens[i], src, b"+") || is_punct(&tokens[i], src, b":") {
            i = i.saturating_add(1);
            continue;
        }
        // Skip lifetime bounds `'a` / `'static`.
        if is_punct(&tokens[i], src, b"'") {
            i = i.saturating_add(2);
            continue;
        }
        let seg_start = i;
        while i < end && (is_ident_like(&tokens[i]) || is_punct(&tokens[i], src, b"::")) {
            i = i.saturating_add(1);
        }
        if i > seg_start {
            let name = format_tokens(tokens.get(seg_start..i).unwrap_or(&[]), src, MAX_EXPR_TEXT);
            if !name.is_empty() {
                bases.push(name);
            }
            i = skip_generic_list(tokens, src, i);
        } else {
            i = i.saturating_add(1);
        }
    }
    bases
}

/// Parses an `impl` header slice (tokens between `impl` and `{`).
pub(crate) fn parse_impl_header(tokens: &[Token], src: &[u8]) -> ImplHeader {
    let mut i: usize = 0;
    // Skip `impl<...>` generic parameters.
    i = skip_generic_list(tokens, src, i);

    // Trim at top-level `where`.
    let mut header_end = tokens.len();
    let mut paren: usize = 0;
    let mut bracket: usize = 0;
    let mut angle: usize = 0;
    let mut for_pos: Option<usize> = None;

    let mut scan = i;
    while scan < tokens.len() {
        let tok = &tokens[scan];
        if tok.kind == TokenKind::Punct {
            match tok.slice(src) {
                b"(" => paren = paren.saturating_add(1),
                b")" => paren = paren.saturating_sub(1),
                b"[" => bracket = bracket.saturating_add(1),
                b"]" => bracket = bracket.saturating_sub(1),
                b"<" => angle = angle.saturating_add(1),
                b">" => angle = angle.saturating_sub(1),
                b">>" => angle = angle.saturating_sub(2),
                _ => {}
            }
        } else if paren == 0 && bracket == 0 && angle == 0 {
            if is_kw(tok, src, b"where") {
                header_end = scan;
                break;
            }
            if is_kw(tok, src, b"for") && for_pos.is_none() {
                for_pos = Some(scan);
            }
        }
        scan = scan.saturating_add(1);
    }

    if let Some(fp) = for_pos {
        let trait_slice = tokens.get(i..fp).unwrap_or(&[]);
        // Strip leading `!` in negative impls (`impl !Send for Foo`).
        let trait_clean = if trait_slice.first().is_some_and(|t| is_punct(t, src, b"!")) {
            trait_slice.get(1..).unwrap_or(&[])
        } else {
            trait_slice
        };
        let type_slice = tokens.get(fp.saturating_add(1)..header_end).unwrap_or(&[]);
        ImplHeader {
            parent_type: extract_type_base_name(type_slice, src),
            trait_name: non_empty_string(extract_type_base_name(trait_clean, src)),
        }
    } else {
        let type_slice = tokens.get(i..header_end).unwrap_or(&[]);
        ImplHeader {
            parent_type: extract_type_base_name(type_slice, src),
            trait_name: None,
        }
    }
}

/// Extracts the primary identifier/type name from a type slice, stripping generics.
pub(crate) fn extract_type_base_name(tokens: &[Token], src: &[u8]) -> String {
    if tokens.is_empty() {
        return String::new();
    }
    let mut last_ident: Option<String> = None;
    let mut i: usize = 0;
    let mut saw_path_char = false;

    while i < tokens.len() {
        let tok = &tokens[i];
        if is_ident(tok) || is_kw(tok, src, b"Self") {
            last_ident = Some(tok_text(tok, src));
            saw_path_char = true;
            i = i.saturating_add(1);
        } else if is_punct(tok, src, b"::") {
            saw_path_char = true;
            i = i.saturating_add(1);
        } else if is_punct(tok, src, b"<") {
            // Stop at generic arguments so `Foo<'a, T>` resolves to `Foo`.
            break;
        } else if is_punct(tok, src, b"&") || is_punct(tok, src, b"[") || is_punct(tok, src, b"(") {
            if !saw_path_char {
                return format_tokens(tokens, src, MAX_EXPR_TEXT);
            }
            break;
        } else {
            i = i.saturating_add(1);
        }
    }

    last_ident.unwrap_or_else(|| format_tokens(tokens, src, MAX_EXPR_TEXT))
}

#[inline]
fn non_empty_string(s: String) -> Option<String> {
    if s.is_empty() { None } else { Some(s) }
}

#[inline]
fn idx_plus(i: usize, n: usize) -> usize {
    i.saturating_add(n)
}
