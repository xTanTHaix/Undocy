//! Iterative, zero-copy lexer for Rust source files.
//!
//! Handles BUG-RS-004 cleanly: line/block comments (including nested block
//! comments) are scanned before literal parsing so English apostrophes never
//! open strings, and single-quote scanning is strictly bounded to one scalar
//! or escape sequence on the current line so lifetimes (`'a`, `'static`) and
//! loop labels (`'outer:`) fall back cleanly to `Punct("'")`.

use crate::cursor::{
    ByteCursor, LineClass, decode_utf8_len, is_ident_continue_char, is_ident_start_char,
    push_diagnostic,
};
use crate::{LexDiagnostic, LexOutput, Token, TokenKind};

/// Lexes Rust source bytes into zero-copy tokens, diagnostics, and line metrics.
pub fn lex_rust(src: &[u8]) -> LexOutput {
    let mut cursor = ByteCursor::new(src);
    let mut tokens = Vec::with_capacity(src.len() / 8 + 1);
    let mut diagnostics = Vec::new();

    while !cursor.is_eof() {
        let Some(b) = cursor.peek() else {
            break;
        };

        // Skip horizontal ASCII whitespace quickly.
        if matches!(b, b' ' | b'\t' | b'\x0B' | b'\x0C') {
            cursor.bump_ascii(1);
            continue;
        }

        // Track CRLF / LF / standalone CR line endings without emitting Newline tokens for Rust.
        if cursor.at_newline() {
            cursor.bump_newline(LineClass::Neutral);
            continue;
        }

        // Comments (line, doc, and iteratively nested block comments).
        if b == b'/' {
            match cursor.peek_at(1) {
                Some(b'/') => {
                    let tok = scan_line_comment(&mut cursor);
                    tokens.push(tok);
                    continue;
                }
                Some(b'*') => {
                    let tok = scan_block_comment(&mut cursor, &mut diagnostics);
                    tokens.push(tok);
                    continue;
                }
                _ => {}
            }
        }

        // Prefixed string / byte / C / raw literals and raw identifiers (`r#ident`).
        if matches!(b, b'r' | b'b' | b'c') {
            if let Some(tok) = try_scan_prefixed_rust_token(&mut cursor, &mut diagnostics) {
                tokens.push(tok);
                continue;
            }
        }

        // Standard double-quoted string literal.
        if b == b'"' {
            let tok = scan_double_quoted(&mut cursor, 0, TokenKind::StringLit, &mut diagnostics);
            tokens.push(tok);
            continue;
        }

        // Single-quote char literal vs lifetime / loop label disambiguation (BUG-RS-004).
        if b == b'\'' {
            let tok = scan_single_quote(&mut cursor, 0, &mut diagnostics);
            tokens.push(tok);
            continue;
        }

        // Integer and floating-point literals.
        if b.is_ascii_digit() {
            let tok = scan_number(&mut cursor);
            tokens.push(tok);
            continue;
        }

        // ASCII identifiers and keywords.
        if b.is_ascii_alphabetic() || b == b'_' {
            let tok = scan_ident_or_keyword(&mut cursor, 0, false);
            tokens.push(tok);
            continue;
        }

        // ASCII punctuation (longest match first).
        if b.is_ascii_punctuation() {
            let tok = scan_punct(&mut cursor);
            tokens.push(tok);
            continue;
        }

        // Non-ASCII UTF-8 handling: whitespace, identifier, or Unknown.
        if let Some((ch, _len)) = decode_utf8_len(cursor.src(), cursor.pos) {
            if ch.is_whitespace() {
                cursor.bump_char_or_byte();
                continue;
            }
            if is_ident_start_char(ch) {
                let tok = scan_ident_or_keyword(&mut cursor, 0, false);
                tokens.push(tok);
                continue;
            }
            let start = cursor.pos;
            let line = cursor.line;
            let col = cursor.col;
            cursor.mark_code();
            cursor.bump_char_or_byte();
            tokens.push(Token {
                kind: TokenKind::Unknown,
                start,
                end: cursor.pos,
                line,
                col,
                end_line: cursor.line,
                end_col: cursor.col,
            });
            continue;
        }

        // Invalid UTF-8 byte sequence: recover cleanly by emitting Unknown for 1 byte.
        let start = cursor.pos;
        let line = cursor.line;
        let col = cursor.col;
        cursor.mark_code();
        cursor.bump_char_or_byte();
        push_diagnostic(
            &mut diagnostics,
            format!("invalid UTF-8 byte 0x{b:02X}"),
            start,
            line,
            col,
        );
        tokens.push(Token {
            kind: TokenKind::Unknown,
            start,
            end: cursor.pos,
            line,
            col,
            end_line: cursor.line,
            end_col: cursor.col,
        });
    }

    cursor.finish_eof_metrics();
    tokens.push(Token {
        kind: TokenKind::Eof,
        start: cursor.pos,
        end: cursor.pos,
        line: cursor.line,
        col: cursor.col,
        end_line: cursor.line,
        end_col: cursor.col,
    });

    LexOutput {
        tokens,
        diagnostics,
        sloc: cursor.sloc,
        blank_lines: cursor.blank_lines,
        comment_lines: cursor.comment_lines,
    }
}

fn scan_line_comment(cursor: &mut ByteCursor<'_>) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_comment();

    let third = cursor.peek_at(2);
    let fourth = cursor.peek_at(3);
    // Rust reference: `///` (not followed by `/`) and `//!` are doc comments; `////` is plain.
    let kind = if (third == Some(b'/') && fourth != Some(b'/')) || third == Some(b'!') {
        TokenKind::DocComment
    } else {
        TokenKind::Comment
    };

    cursor.bump_ascii(2);
    while !cursor.is_eof() && !cursor.at_newline() {
        cursor.bump_char_or_byte();
    }

    Token {
        kind,
        start,
        end: cursor.pos,
        line,
        col,
        end_line: cursor.line,
        end_col: cursor.col,
    }
}

fn scan_block_comment(cursor: &mut ByteCursor<'_>, diagnostics: &mut Vec<LexDiagnostic>) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_comment();

    let third = cursor.peek_at(2);
    let fourth = cursor.peek_at(3);
    // `/**` (not `/**/` and not `/***`) and `/*!` are doc block comments.
    let is_outer_doc = third == Some(b'*') && fourth != Some(b'*') && fourth != Some(b'/');
    let is_inner_doc = third == Some(b'!');
    let kind = if is_outer_doc || is_inner_doc {
        TokenKind::DocComment
    } else {
        TokenKind::Comment
    };

    cursor.bump_ascii(2);
    let mut depth: usize = 1;
    while !cursor.is_eof() && depth > 0 {
        if cursor.starts_with(b"/*") {
            depth = depth.saturating_add(1);
            cursor.bump_ascii(2);
        } else if cursor.starts_with(b"*/") {
            depth = depth.saturating_sub(1);
            cursor.bump_ascii(2);
        } else if cursor.at_newline() {
            cursor.bump_newline(LineClass::Comment);
        } else {
            cursor.bump_char_or_byte();
        }
    }

    if depth > 0 {
        push_diagnostic(diagnostics, "unterminated block comment", start, line, col);
    }

    Token {
        kind,
        start,
        end: cursor.pos,
        line,
        col,
        end_line: cursor.line,
        end_col: cursor.col,
    }
}

fn try_scan_prefixed_rust_token(
    cursor: &mut ByteCursor<'_>,
    diagnostics: &mut Vec<LexDiagnostic>,
) -> Option<Token> {
    let b0 = cursor.peek()?;
    let b1 = cursor.peek_at(1);

    match (b0, b1) {
        (b'b', Some(b'"')) => Some(scan_double_quoted(
            cursor,
            1,
            TokenKind::ByteStringLit,
            diagnostics,
        )),
        (b'b', Some(b'\'')) => {
            if is_valid_or_likely_char_after_prefix(cursor.src(), cursor.pos.saturating_add(1)) {
                Some(scan_single_quote(cursor, 1, diagnostics))
            } else {
                None
            }
        }
        (b'b', Some(b'r')) => {
            let hashes = count_hashes(cursor.src(), cursor.pos.saturating_add(2));
            if cursor.peek_at(2usize.saturating_add(hashes)) == Some(b'"') {
                Some(scan_raw_string(
                    cursor,
                    2,
                    hashes,
                    TokenKind::ByteStringLit,
                    diagnostics,
                ))
            } else {
                None
            }
        }
        (b'c', Some(b'"')) => Some(scan_double_quoted(
            cursor,
            1,
            TokenKind::StringLit,
            diagnostics,
        )),
        (b'c', Some(b'r')) => {
            let hashes = count_hashes(cursor.src(), cursor.pos.saturating_add(2));
            if cursor.peek_at(2usize.saturating_add(hashes)) == Some(b'"') {
                Some(scan_raw_string(
                    cursor,
                    2,
                    hashes,
                    TokenKind::RawStringLit,
                    diagnostics,
                ))
            } else {
                None
            }
        }
        (b'r', Some(b'"')) => Some(scan_raw_string(
            cursor,
            1,
            0,
            TokenKind::RawStringLit,
            diagnostics,
        )),
        (b'r', Some(b'#')) => {
            let hashes = count_hashes(cursor.src(), cursor.pos.saturating_add(1));
            if cursor.peek_at(1usize.saturating_add(hashes)) == Some(b'"') {
                Some(scan_raw_string(
                    cursor,
                    1,
                    hashes,
                    TokenKind::RawStringLit,
                    diagnostics,
                ))
            } else if hashes == 1 {
                // Raw identifier `r#match`, `r#type`, etc.
                if let Some((ch, _len)) =
                    decode_utf8_len(cursor.src(), cursor.pos.saturating_add(2))
                {
                    if is_ident_start_char(ch) {
                        Some(scan_ident_or_keyword(cursor, 2, true))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

#[inline]
fn count_hashes(src: &[u8], start: usize) -> usize {
    let mut count: usize = 0;
    while src.get(start.saturating_add(count)) == Some(&b'#') {
        count = count.saturating_add(1);
    }
    count
}

fn scan_raw_string(
    cursor: &mut ByteCursor<'_>,
    prefix_len: usize,
    hashes: usize,
    kind: TokenKind,
    diagnostics: &mut Vec<LexDiagnostic>,
) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_code();

    // Consume prefix (`r`, `br`, `cr`), opening `#`s, and opening `"`.
    cursor.bump_ascii(prefix_len.saturating_add(hashes).saturating_add(1));

    let mut closed = false;
    while !cursor.is_eof() {
        if cursor.at_newline() {
            cursor.bump_newline(LineClass::Code);
            continue;
        }
        if cursor.peek() == Some(b'"') {
            cursor.bump_ascii(1);
            // Match exact number of trailing `#` bytes in linear O(N) time: if fewer
            // than `hashes` follow, advance past those `#` bytes because none can be `"`.
            let mut matched: usize = 0;
            while matched < hashes && cursor.peek() == Some(b'#') {
                cursor.bump_ascii(1);
                matched = matched.saturating_add(1);
            }
            if matched == hashes {
                closed = true;
                break;
            }
            continue;
        }
        cursor.bump_char_or_byte();
    }

    if !closed {
        push_diagnostic(
            diagnostics,
            "unterminated raw string literal",
            start,
            line,
            col,
        );
    }

    Token {
        kind,
        start,
        end: cursor.pos,
        line,
        col,
        end_line: cursor.line,
        end_col: cursor.col,
    }
}

fn scan_double_quoted(
    cursor: &mut ByteCursor<'_>,
    prefix_len: usize,
    kind: TokenKind,
    diagnostics: &mut Vec<LexDiagnostic>,
) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_code();

    // Consume optional prefix (`b`, `c`) and opening `"`.
    cursor.bump_ascii(prefix_len.saturating_add(1));

    let mut closed = false;
    while !cursor.is_eof() {
        match cursor.peek() {
            Some(b'\\') => {
                cursor.bump_ascii(1);
                if cursor.at_newline() {
                    cursor.bump_newline(LineClass::Code);
                } else if !cursor.is_eof() {
                    cursor.bump_char_or_byte();
                }
            }
            Some(b'"') => {
                cursor.bump_ascii(1);
                closed = true;
                break;
            }
            _ if cursor.at_newline() => {
                cursor.bump_newline(LineClass::Code);
            }
            _ => {
                cursor.bump_char_or_byte();
            }
        }
    }

    if !closed {
        push_diagnostic(diagnostics, "unterminated string literal", start, line, col);
    }

    Token {
        kind,
        start,
        end: cursor.pos,
        line,
        col,
        end_line: cursor.line,
        end_col: cursor.col,
    }
}

/// Checks whether a byte slice starting at `quote_pos` holds a closed char literal.
fn is_valid_or_likely_char_after_prefix(src: &[u8], quote_pos: usize) -> bool {
    matches!(probe_char_literal(src, quote_pos), CharProbe::Closed { .. })
}

enum CharProbe {
    Closed { end_byte: usize, valid_escape: bool },
    Empty,
    NotChar,
}

/// Strictly single-line, bounded O(1) probe distinguishing char literals from lifetimes.
fn probe_char_literal(src: &[u8], quote_pos: usize) -> CharProbe {
    let after_open = quote_pos.saturating_add(1);
    let Some(&first) = src.get(after_open) else {
        return CharProbe::NotChar;
    };
    if first == b'\n' || first == b'\r' {
        return CharProbe::NotChar;
    }
    if first == b'\'' {
        return CharProbe::Empty;
    }

    if first == b'\\' {
        let Some(&esc) = src.get(after_open.saturating_add(1)) else {
            return CharProbe::NotChar;
        };
        if esc == b'\n' || esc == b'\r' {
            return CharProbe::NotChar;
        }
        // Simple single-character escape: \n, \r, \t, \\, \0, \', \"
        if matches!(esc, b'n' | b'r' | b't' | b'\\' | b'0' | b'\'' | b'"') {
            let close_pos = after_open.saturating_add(2);
            if src.get(close_pos) == Some(&b'\'') {
                return CharProbe::Closed {
                    end_byte: close_pos.saturating_add(1),
                    valid_escape: true,
                };
            }
            return CharProbe::NotChar;
        }
        // Hex escape: \xHH
        if esc == b'x' {
            let h0 = src.get(after_open.saturating_add(2));
            let h1 = src.get(after_open.saturating_add(3));
            let close_pos = after_open.saturating_add(4);
            if let (Some(&b0), Some(&b1), Some(&b'\'')) = (h0, h1, src.get(close_pos)) {
                return CharProbe::Closed {
                    end_byte: close_pos.saturating_add(1),
                    valid_escape: b0.is_ascii_hexdigit() && b1.is_ascii_hexdigit(),
                };
            }
            return CharProbe::NotChar;
        }
        // Unicode escape: \u{...} (bounded scan so malformed lines stay O(1) per quote)
        if esc == b'u' && src.get(after_open.saturating_add(2)) == Some(&b'{') {
            let mut idx = after_open.saturating_add(3);
            let limit = idx.saturating_add(24).min(src.len());
            let mut hex_digits: usize = 0;
            while idx < limit {
                let Some(&ch) = src.get(idx) else {
                    break;
                };
                if ch == b'}' {
                    let close_pos = idx.saturating_add(1);
                    if src.get(close_pos) == Some(&b'\'') {
                        return CharProbe::Closed {
                            end_byte: close_pos.saturating_add(1),
                            valid_escape: (1..=6).contains(&hex_digits),
                        };
                    }
                    return CharProbe::NotChar;
                }
                if ch == b'\n' || ch == b'\r' {
                    return CharProbe::NotChar;
                }
                if ch.is_ascii_hexdigit() {
                    hex_digits = hex_digits.saturating_add(1);
                } else if ch != b'_' {
                    return CharProbe::NotChar;
                }
                idx = idx.saturating_add(1);
            }
            return CharProbe::NotChar;
        }
        // Invalid single-char escape closed immediately by `'`, e.g. `'\q'`.
        if let Some((_ch, len)) = decode_utf8_len(src, after_open.saturating_add(1)) {
            let close_pos = after_open.saturating_add(1).saturating_add(len);
            if src.get(close_pos) == Some(&b'\'') {
                return CharProbe::Closed {
                    end_byte: close_pos.saturating_add(1),
                    valid_escape: false,
                };
            }
        }
        return CharProbe::NotChar;
    }

    // Unescaped single UTF-8 scalar literal: `'a'`, `'ก'`, `'😀'`, `' '`.
    if let Some((_ch, len)) = decode_utf8_len(src, after_open) {
        let close_pos = after_open.saturating_add(len);
        if src.get(close_pos) == Some(&b'\'') {
            return CharProbe::Closed {
                end_byte: close_pos.saturating_add(1),
                valid_escape: true,
            };
        }
    }

    CharProbe::NotChar
}

fn scan_single_quote(
    cursor: &mut ByteCursor<'_>,
    prefix_len: usize,
    diagnostics: &mut Vec<LexDiagnostic>,
) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    let quote_pos = start.saturating_add(prefix_len);
    cursor.mark_code();

    match probe_char_literal(cursor.src(), quote_pos) {
        CharProbe::Closed {
            end_byte,
            valid_escape,
        } => {
            while cursor.pos < end_byte {
                cursor.bump_char_or_byte();
            }
            if !valid_escape {
                push_diagnostic(
                    diagnostics,
                    "invalid escape sequence in character literal",
                    start,
                    line,
                    col,
                );
            }
            Token {
                kind: TokenKind::CharLit,
                start,
                end: cursor.pos,
                line,
                col,
                end_line: cursor.line,
                end_col: cursor.col,
            }
        }
        CharProbe::Empty if prefix_len == 0 => {
            cursor.bump_ascii(2);
            push_diagnostic(diagnostics, "empty character literal", start, line, col);
            Token {
                kind: TokenKind::CharLit,
                start,
                end: cursor.pos,
                line,
                col,
                end_line: cursor.line,
                end_col: cursor.col,
            }
        }
        _ => {
            // Lifetime (`'a`, `'static`) or loop label (`'outer:`): emit Punct(') cleanly.
            cursor.bump_ascii(1);
            Token {
                kind: TokenKind::Punct,
                start,
                end: cursor.pos,
                line,
                col,
                end_line: cursor.line,
                end_col: cursor.col,
            }
        }
    }
}

fn scan_number(cursor: &mut ByteCursor<'_>) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_code();

    let mut is_float = false;
    let mut is_radix = false;

    if cursor.peek() == Some(b'0') {
        match cursor.peek_at(1) {
            Some(b'x' | b'X') => {
                is_radix = true;
                cursor.bump_ascii(2);
                while let Some(b) = cursor.peek() {
                    if b.is_ascii_hexdigit() || b == b'_' {
                        cursor.bump_ascii(1);
                    } else {
                        break;
                    }
                }
            }
            Some(b'o' | b'O') => {
                is_radix = true;
                cursor.bump_ascii(2);
                while let Some(b) = cursor.peek() {
                    if matches!(b, b'0'..=b'7' | b'_') {
                        cursor.bump_ascii(1);
                    } else {
                        break;
                    }
                }
            }
            Some(b'b' | b'B') => {
                is_radix = true;
                cursor.bump_ascii(2);
                while let Some(b) = cursor.peek() {
                    if matches!(b, b'0' | b'1' | b'_') {
                        cursor.bump_ascii(1);
                    } else {
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    if !is_radix {
        while let Some(b) = cursor.peek() {
            if b.is_ascii_digit() || b == b'_' {
                cursor.bump_ascii(1);
            } else {
                break;
            }
        }

        // Fractional dot: ignore range operator (`0..10`) and method calls (`1.abs()`).
        if cursor.peek() == Some(b'.') {
            let next = cursor.peek_at(1);
            let is_range = next == Some(b'.');
            let is_method_ident = next.is_some_and(|nb| nb.is_ascii_alphabetic() || nb == b'_')
                || decode_utf8_len(cursor.src(), cursor.pos.saturating_add(1))
                    .is_some_and(|(ch, _)| !ch.is_ascii() && is_ident_start_char(ch));
            if !is_range && !is_method_ident {
                is_float = true;
                cursor.bump_ascii(1);
                while let Some(b) = cursor.peek() {
                    if b.is_ascii_digit() || b == b'_' {
                        cursor.bump_ascii(1);
                    } else {
                        break;
                    }
                }
            }
        }

        // Exponent part (`1e10`, `2.5E-3`).
        if matches!(cursor.peek(), Some(b'e' | b'E')) {
            let next1 = cursor.peek_at(1);
            let next2 = cursor.peek_at(2);
            let has_exp_digits = next1.is_some_and(|b| b.is_ascii_digit())
                || (matches!(next1, Some(b'+' | b'-'))
                    && next2.is_some_and(|b| b.is_ascii_digit()));
            if has_exp_digits {
                is_float = true;
                cursor.bump_ascii(1);
                if matches!(cursor.peek(), Some(b'+' | b'-')) {
                    cursor.bump_ascii(1);
                }
                while let Some(b) = cursor.peek() {
                    if b.is_ascii_digit() || b == b'_' {
                        cursor.bump_ascii(1);
                    } else {
                        break;
                    }
                }
            }
        }
    }

    // Consume optional numeric suffix (e.g., `u8`, `i64`, `usize`, `f32`, `f64`).
    while let Some((ch, _len)) = decode_utf8_len(cursor.src(), cursor.pos) {
        if is_ident_continue_char(ch) {
            cursor.bump_char_or_byte();
        } else {
            break;
        }
    }

    Token {
        kind: if is_float {
            TokenKind::FloatLit
        } else {
            TokenKind::IntLit
        },
        start,
        end: cursor.pos,
        line,
        col,
        end_line: cursor.line,
        end_col: cursor.col,
    }
}

fn scan_ident_or_keyword(
    cursor: &mut ByteCursor<'_>,
    prefix_len: usize,
    is_raw_ident: bool,
) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_code();

    if prefix_len > 0 {
        cursor.bump_ascii(prefix_len);
    }
    while let Some((ch, _len)) = decode_utf8_len(cursor.src(), cursor.pos) {
        if is_ident_continue_char(ch) {
            cursor.bump_char_or_byte();
        } else {
            break;
        }
    }

    let kind = if !is_raw_ident
        && cursor
            .src()
            .get(start..cursor.pos)
            .is_some_and(is_rust_keyword)
    {
        TokenKind::Keyword
    } else {
        TokenKind::Ident
    };

    Token {
        kind,
        start,
        end: cursor.pos,
        line,
        col,
        end_line: cursor.line,
        end_col: cursor.col,
    }
}

fn scan_punct(cursor: &mut ByteCursor<'_>) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_code();

    let rest = cursor.src().get(cursor.pos..).unwrap_or(&[]);
    let len = if rest.starts_with(b"..=")
        || rest.starts_with(b"...")
        || rest.starts_with(b"<<=")
        || rest.starts_with(b">>=")
    {
        3
    } else if rest.starts_with(b"::")
        || rest.starts_with(b"->")
        || rest.starts_with(b"=>")
        || rest.starts_with(b"..")
        || rest.starts_with(b"==")
        || rest.starts_with(b"!=")
        || rest.starts_with(b"<=")
        || rest.starts_with(b">=")
        || rest.starts_with(b"&&")
        || rest.starts_with(b"||")
        || rest.starts_with(b"<<")
        || rest.starts_with(b">>")
        || rest.starts_with(b"+=")
        || rest.starts_with(b"-=")
        || rest.starts_with(b"*=")
        || rest.starts_with(b"/=")
        || rest.starts_with(b"%=")
        || rest.starts_with(b"&=")
        || rest.starts_with(b"|=")
        || rest.starts_with(b"^=")
    {
        2
    } else {
        1
    };

    cursor.bump_ascii(len);
    Token {
        kind: TokenKind::Punct,
        start,
        end: cursor.pos,
        line,
        col,
        end_line: cursor.line,
        end_col: cursor.col,
    }
}

/// Returns `true` for strict and reserved Rust keywords.
#[inline]
fn is_rust_keyword(bytes: &[u8]) -> bool {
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
            | b"self"
            | b"Self"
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
            | b"abstract"
            | b"become"
            | b"box"
            | b"do"
            | b"final"
            | b"macro"
            | b"override"
            | b"priv"
            | b"try"
            | b"typeof"
            | b"unsized"
            | b"virtual"
            | b"yield"
    )
}
