//! Iterative Python type-annotation classifier.
//!
//! Recognizes `Optional[T]`, `typing.Optional[T]`, `T | None`, `None | T`,
//! `Union[T, None]`, primitives, standard collections, tuples, and named types
//! without recursion.

use ur_core::TypeKind;
use ur_lexer::{Token, TokenKind};

use crate::expr::{render_tokens, split_top_level_by_punct, strip_outer_parens};

/// Classifies a Python type annotation token slice into a [`TypeKind`].
pub(crate) fn parse_type_hint(src: &[u8], tokens: &[Token]) -> TypeKind {
    let slice = strip_outer_parens(src, tokens);
    if slice.is_empty() {
        return TypeKind::Unknown;
    }

    let raw = render_tokens(src, slice);
    let normalized = compact_type_text(src, slice);

    // Check PEP 604 union syntax `T | None` / `None | T` at bracket depth 0.
    let union_parts = split_top_level_by_punct(src, slice, b"|");
    if union_parts.len() >= 2 {
        let mut has_none = false;
        let mut others: Vec<String> = Vec::new();
        for part in &union_parts {
            let trimmed = strip_outer_parens(src, part);
            if is_none_slice(src, trimmed) {
                has_none = true;
            } else if !trimmed.is_empty() {
                others.push(compact_type_text(src, trimmed));
            }
        }
        if has_none {
            let inner = if others.is_empty() {
                "None".to_string()
            } else {
                others.join(" | ")
            };
            return TypeKind::Optional(inner);
        }
        return TypeKind::Named(raw);
    }

    // Check generic subscript syntax `Outer[Inner1, Inner2]`.
    if let Some((base_slice, arg_slice)) = split_generic_subscript(src, slice) {
        let base_name = compact_type_text(src, base_slice);
        let short_base = base_name.rsplit('.').next().unwrap_or(&base_name);
        let args = split_top_level_by_punct(src, arg_slice, b",");

        if short_base == "Optional" {
            let inner = args
                .first()
                .map(|a| compact_type_text(src, strip_outer_parens(src, a)))
                .unwrap_or_else(|| "Any".to_string());
            return TypeKind::Optional(inner);
        }

        if short_base == "Union" {
            let mut has_none = false;
            let mut others: Vec<String> = Vec::new();
            for arg in &args {
                let trimmed = strip_outer_parens(src, arg);
                if is_none_slice(src, trimmed) {
                    has_none = true;
                } else if !trimmed.is_empty() {
                    others.push(compact_type_text(src, trimmed));
                }
            }
            if has_none {
                let inner = if others.is_empty() {
                    "None".to_string()
                } else {
                    others.join(" | ")
                };
                return TypeKind::Optional(inner);
            }
            return TypeKind::Named(normalized);
        }

        if matches!(short_base, "tuple" | "Tuple") {
            let elems: Vec<String> = args
                .iter()
                .filter(|a| !a.is_empty())
                .map(|a| compact_type_text(src, strip_outer_parens(src, a)))
                .collect();
            return TypeKind::Tuple(elems);
        }

        if is_collection_name(short_base) {
            return TypeKind::Collection(normalized);
        }

        return TypeKind::Named(normalized);
    }

    // Bare type name (possibly dotted or stringified forward reference).
    let short_name = normalized.rsplit('.').next().unwrap_or(&normalized);
    if is_primitive_name(short_name) {
        return TypeKind::Primitive(normalized);
    }
    if is_collection_name(short_name) {
        return TypeKind::Collection(normalized);
    }
    if short_name == "tuple" || short_name == "Tuple" {
        return TypeKind::Tuple(Vec::new());
    }
    if is_none_slice(src, slice) {
        return TypeKind::Primitive("None".to_string());
    }
    if slice.len() == 1
        && matches!(
            slice[0].kind,
            TokenKind::StringLit | TokenKind::RawStringLit
        )
    {
        let inner = unquote_python_string(&slice[0].text_lossy(src)).0;
        if inner.contains("Optional[") || inner.contains("| None") || inner.contains("None |") {
            return TypeKind::Optional(inner);
        }
        return TypeKind::Named(inner);
    }

    TypeKind::Named(normalized)
}

/// Splits `Base[Args]` at the matching top-level brackets when `[` opens the suffix.
fn split_generic_subscript<'a>(
    src: &[u8],
    slice: &'a [Token],
) -> Option<(&'a [Token], &'a [Token])> {
    let open_idx = slice.iter().position(|t| t.slice(src) == b"[")?;
    if open_idx == 0 {
        return None;
    }
    // Verify the opening `[` matches the very last token `]`.
    let last = slice.last()?;
    if last.slice(src) != b"]" {
        return None;
    }
    let mut stack: Vec<u8> = Vec::new();
    for (idx, tok) in slice[open_idx..].iter().enumerate() {
        let raw = tok.slice(src);
        match raw {
            b"(" | b"[" | b"{" => stack.push(raw[0]),
            b")" | b"]" | b"}" => {
                let expected = match raw[0] {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                if stack.pop() != Some(expected) {
                    return None;
                }
                if stack.is_empty() {
                    let close_idx = open_idx + idx;
                    if close_idx + 1 == slice.len() {
                        return Some((&slice[..open_idx], &slice[open_idx + 1..close_idx]));
                    }
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

fn is_none_slice(src: &[u8], slice: &[Token]) -> bool {
    slice.len() == 1 && slice[0].slice(src) == b"None"
}

fn is_primitive_name(name: &str) -> bool {
    matches!(
        name,
        "int" | "float" | "str" | "bool" | "bytes" | "bytearray" | "complex" | "None" | "NoneType"
    )
}

fn is_collection_name(name: &str) -> bool {
    matches!(
        name,
        "list"
            | "List"
            | "dict"
            | "Dict"
            | "set"
            | "Set"
            | "frozenset"
            | "FrozenSet"
            | "Sequence"
            | "MutableSequence"
            | "Mapping"
            | "MutableMapping"
            | "Iterable"
            | "Iterator"
            | "Collection"
            | "AbstractSet"
            | "MutableSet"
            | "deque"
            | "DefaultDict"
            | "defaultdict"
    )
}

/// Renders a type annotation slice cleanly without spaces around `.`, `[`, `]`, or `(`.
pub(crate) fn compact_type_text(src: &[u8], slice: &[Token]) -> String {
    const MAX_LEN: usize = 256;
    let mut out = String::new();
    let mut prev: Option<&[u8]> = None;

    for tok in slice {
        if out.len() >= MAX_LEN {
            out.push_str("...");
            break;
        }
        let text = tok.text_lossy(src);
        let raw = tok.slice(src);
        let needs_space = match prev {
            None => false,
            Some(p) => {
                !matches!(raw, b"." | b"," | b"]" | b")" | b"}" | b"[")
                    && !matches!(p, b"." | b"[" | b"(" | b"{")
            }
        };
        if needs_space {
            out.push(' ');
        }
        out.push_str(&text);
        prev = Some(raw);
    }

    out
}

/// Strips a Python string literal prefix (`f`, `r`, `b`, `u`, `rf`, `fr`, `rb`, `br`)
/// and matching outer quotes, returning `(inner_text, is_format, is_raw)`.
pub(crate) fn unquote_python_string(literal: &str) -> (String, bool, bool) {
    let bytes = literal.as_bytes();
    let mut idx = 0usize;
    let mut is_format = false;
    let mut is_raw = false;

    while idx < bytes.len() && idx < 2 {
        let lower = bytes[idx].to_ascii_lowercase();
        match lower {
            b'f' => {
                is_format = true;
                idx += 1;
            }
            b'r' => {
                is_raw = true;
                idx += 1;
            }
            b'b' | b'u' => {
                idx += 1;
            }
            _ => break,
        }
    }

    let rest = literal.get(idx..).unwrap_or("");
    if rest.len() >= 6
        && ((rest.starts_with("\"\"\"") && rest.ends_with("\"\"\""))
            || (rest.starts_with("'''") && rest.ends_with("'''")))
    {
        return (rest[3..rest.len() - 3].to_string(), is_format, is_raw);
    }
    if rest.len() >= 2
        && ((rest.starts_with('"') && rest.ends_with('"'))
            || (rest.starts_with('\'') && rest.ends_with('\'')))
    {
        return (rest[1..rest.len() - 1].to_string(), is_format, is_raw);
    }
    // Unterminated string literal: strip only the opening quote delimiter.
    if rest.starts_with("\"\"\"") || rest.starts_with("'''") {
        return (rest[3..].to_string(), is_format, is_raw);
    }
    if rest.starts_with('"') || rest.starts_with('\'') {
        return (rest[1..].to_string(), is_format, is_raw);
    }

    (rest.to_string(), is_format, is_raw)
}
