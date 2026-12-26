//! Iterative, zero-copy lexer for Python source files.
//!
//! Tracks `INDENT`/`DEDENT` via a heap stack with 8-column tab stops, suppresses
//! `NEWLINE`/`INDENT`/`DEDENT` inside `()`, `[]`, and `{}`, isolates `#` comments
//! from string parsing, and tokenizes arbitrarily nested f-strings iteratively
//! via an explicit frame stack without recursion.

use crate::cursor::{
    ByteCursor, LineClass, decode_utf8_len, is_ident_continue_char, is_ident_start_char,
    push_diagnostic,
};
use crate::{LexDiagnostic, LexOutput, Token, TokenKind};

/// Explicit state frame for iterative f-string scanning.
#[derive(Copy, Clone, Debug)]
enum FStringFrame {
    String {
        quote: u8,
        is_triple: bool,
        is_fstring: bool,
    },
    Expr {
        brace_depth: usize,
    },
}

/// Lexes Python source bytes into zero-copy tokens, diagnostics, and line metrics.
pub fn lex_python(src: &[u8]) -> LexOutput {
    let mut cursor = ByteCursor::new(src);
    let mut tokens = Vec::with_capacity(src.len() / 8 + 1);
    let mut diagnostics = Vec::new();
    let mut indent_stack: Vec<usize> = vec![0];
    let mut bracket_depth: usize = 0;
    let mut at_line_start = true;
    let mut logical_line_has_code = false;

    while !cursor.is_eof() {
        // Measure leading indentation at the start of a physical line outside brackets.
        if at_line_start && bracket_depth == 0 {
            let mut indent_cols: usize = 0;
            while let Some(b) = cursor.peek() {
                match b {
                    b' ' => {
                        indent_cols = indent_cols.saturating_add(1);
                        cursor.bump_ascii(1);
                    }
                    b'\t' => {
                        indent_cols = (indent_cols / 8).saturating_add(1).saturating_mul(8);
                        cursor.bump_ascii(1);
                    }
                    b'\x0C' => {
                        indent_cols = 0;
                        cursor.bump_ascii(1);
                    }
                    _ => break,
                }
            }

            if cursor.is_eof() {
                break;
            }
            if cursor.at_newline() {
                cursor.bump_newline(LineClass::Neutral);
                continue;
            }
            if cursor.peek() == Some(b'#') {
                tokens.push(scan_python_comment(&mut cursor));
                if cursor.at_newline() {
                    cursor.bump_newline(LineClass::Neutral);
                }
                continue;
            }

            at_line_start = false;
            emit_indent_or_dedent(
                &cursor,
                &mut indent_stack,
                indent_cols,
                &mut tokens,
                &mut diagnostics,
            );
        }

        let Some(b) = cursor.peek() else {
            break;
        };

        // Horizontal whitespace inside a logical line.
        if matches!(b, b' ' | b'\t' | b'\x0C' | b'\x0B') {
            cursor.bump_ascii(1);
            continue;
        }

        // Explicit backslash line continuation (`\<newline>`).
        if b == b'\\' && matches!(cursor.peek_at(1), Some(b'\n' | b'\r')) {
            cursor.bump_ascii(1);
            cursor.bump_newline(LineClass::Neutral);
            continue;
        }

        // Physical newline: emit Newline token only outside brackets on a logical code line.
        if cursor.at_newline() {
            let start = cursor.pos;
            let line = cursor.line;
            let col = cursor.col;
            cursor.bump_newline(LineClass::Neutral);
            if bracket_depth == 0 {
                if logical_line_has_code {
                    tokens.push(Token {
                        kind: TokenKind::Newline,
                        start,
                        end: cursor.pos,
                        line,
                        col,
                        end_line: cursor.line,
                        end_col: cursor.col,
                    });
                    logical_line_has_code = false;
                }
                at_line_start = true;
            }
            continue;
        }

        // Line comment (`# ...`).
        if b == b'#' {
            tokens.push(scan_python_comment(&mut cursor));
            continue;
        }

        // String / raw / byte / format literals with optional 1- or 2-char prefix.
        if let Some((prefix_len, kind, is_fstring)) = detect_string_prefix(cursor.src(), cursor.pos)
        {
            let tok = if is_fstring {
                scan_fstring(&mut cursor, prefix_len, kind, &mut diagnostics)
            } else {
                scan_python_string(&mut cursor, prefix_len, kind, &mut diagnostics)
            };
            tokens.push(tok);
            logical_line_has_code = true;
            continue;
        }

        // Numeric literals (including leading-dot floats like `.5`).
        if b.is_ascii_digit()
            || (b == b'.' && cursor.peek_at(1).is_some_and(|n| n.is_ascii_digit()))
        {
            tokens.push(scan_python_number(&mut cursor));
            logical_line_has_code = true;
            continue;
        }

        // Identifiers and keywords.
        if b.is_ascii_alphabetic() || b == b'_' {
            tokens.push(scan_python_ident_or_keyword(&mut cursor));
            logical_line_has_code = true;
            continue;
        }

        // ASCII punctuation and bracket depth tracking.
        if b.is_ascii_punctuation() {
            match b {
                b'(' | b'[' | b'{' => bracket_depth = bracket_depth.saturating_add(1),
                b')' | b']' | b'}' => bracket_depth = bracket_depth.saturating_sub(1),
                _ => {}
            }
            tokens.push(scan_python_punct(&mut cursor));
            logical_line_has_code = true;
            continue;
        }

        // Non-ASCII UTF-8 characters.
        if let Some((ch, _len)) = decode_utf8_len(cursor.src(), cursor.pos) {
            if ch.is_whitespace() {
                cursor.bump_char_or_byte();
                continue;
            }
            if is_ident_start_char(ch) {
                tokens.push(scan_python_ident_or_keyword(&mut cursor));
                logical_line_has_code = true;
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
            logical_line_has_code = true;
            continue;
        }

        // Invalid UTF-8 byte sequence: recover cleanly without panicking.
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
        logical_line_has_code = true;
    }

    // Terminate the final logical line before flushing Dedent tokens at EOF.
    if logical_line_has_code {
        tokens.push(Token {
            kind: TokenKind::Newline,
            start: cursor.pos,
            end: cursor.pos,
            line: cursor.line,
            col: cursor.col,
            end_line: cursor.line,
            end_col: cursor.col,
        });
    }

    // Flush remaining indentation levels back to column 0.
    while indent_stack.len() > 1 {
        indent_stack.pop();
        tokens.push(Token {
            kind: TokenKind::Dedent,
            start: cursor.pos,
            end: cursor.pos,
            line: cursor.line,
            col: cursor.col,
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

fn emit_indent_or_dedent(
    cursor: &ByteCursor<'_>,
    indent_stack: &mut Vec<usize>,
    indent_cols: usize,
    tokens: &mut Vec<Token>,
    diagnostics: &mut Vec<LexDiagnostic>,
) {
    let current = indent_stack.last().copied().unwrap_or(0);
    if indent_cols > current {
        indent_stack.push(indent_cols);
        tokens.push(Token {
            kind: TokenKind::Indent,
            start: cursor.pos,
            end: cursor.pos,
            line: cursor.line,
            col: cursor.col,
            end_line: cursor.line,
            end_col: cursor.col,
        });
    } else if indent_cols < current {
        while indent_stack.len() > 1 && indent_stack.last().copied().unwrap_or(0) > indent_cols {
            indent_stack.pop();
            tokens.push(Token {
                kind: TokenKind::Dedent,
                start: cursor.pos,
                end: cursor.pos,
                line: cursor.line,
                col: cursor.col,
                end_line: cursor.line,
                end_col: cursor.col,
            });
        }
        let landed = indent_stack.last().copied().unwrap_or(0);
        if landed != indent_cols {
            push_diagnostic(
                diagnostics,
                format!("inconsistent dedent level: got {indent_cols} columns, expected {landed}"),
                cursor.pos,
                cursor.line,
                cursor.col,
            );
        }
    }
}

fn scan_python_comment(cursor: &mut ByteCursor<'_>) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_comment();

    cursor.bump_ascii(1);
    while !cursor.is_eof() && !cursor.at_newline() {
        cursor.bump_char_or_byte();
    }

    Token {
        kind: TokenKind::Comment,
        start,
        end: cursor.pos,
        line,
        col,
        end_line: cursor.line,
        end_col: cursor.col,
    }
}

/// Detects optional Python string prefixes (`r`, `b`, `u`, `f`, `rb`, `br`, `rf`, `fr`),
/// returning `(prefix_len, TokenKind, is_fstring)` when immediately followed by `'` or `"`.
fn detect_string_prefix(src: &[u8], pos: usize) -> Option<(usize, TokenKind, bool)> {
    let b0 = *src.get(pos)?;
    if matches!(b0, b'\'' | b'"') {
        return Some((0, TokenKind::StringLit, false));
    }

    let c0 = b0.to_ascii_lowercase();
    let b1 = src.get(pos.saturating_add(1)).copied()?;
    if matches!(b1, b'\'' | b'"') {
        return match c0 {
            b'f' => Some((1, TokenKind::FormatStringLit, true)),
            b'b' => Some((1, TokenKind::ByteStringLit, false)),
            b'r' => Some((1, TokenKind::RawStringLit, false)),
            b'u' => Some((1, TokenKind::StringLit, false)),
            _ => None,
        };
    }

    let c1 = b1.to_ascii_lowercase();
    let b2 = src.get(pos.saturating_add(2)).copied()?;
    if matches!(b2, b'\'' | b'"') {
        return match (c0, c1) {
            (b'r', b'f') | (b'f', b'r') => Some((2, TokenKind::FormatStringLit, true)),
            (b'r', b'b') | (b'b', b'r') => Some((2, TokenKind::ByteStringLit, false)),
            _ => None,
        };
    }

    None
}

#[inline]
fn starts_triple_quote(cursor: &ByteCursor<'_>, quote: u8) -> bool {
    cursor.peek() == Some(quote)
        && cursor.peek_at(1) == Some(quote)
        && cursor.peek_at(2) == Some(quote)
}

fn scan_python_string(
    cursor: &mut ByteCursor<'_>,
    prefix_len: usize,
    kind: TokenKind,
    diagnostics: &mut Vec<LexDiagnostic>,
) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_code();

    cursor.bump_ascii(prefix_len);
    let quote = cursor.peek().unwrap_or(b'"');
    let is_triple = starts_triple_quote(cursor, quote);
    cursor.bump_ascii(if is_triple { 3 } else { 1 });

    let mut closed = false;
    while !cursor.is_eof() {
        if cursor.peek() == Some(b'\\') {
            cursor.bump_ascii(1);
            if cursor.at_newline() {
                cursor.bump_newline(LineClass::Code);
            } else if !cursor.is_eof() {
                cursor.bump_char_or_byte();
            }
            continue;
        }
        if is_triple {
            if starts_triple_quote(cursor, quote) {
                cursor.bump_ascii(3);
                closed = true;
                break;
            }
            if cursor.at_newline() {
                cursor.bump_newline(LineClass::Code);
                continue;
            }
            cursor.bump_char_or_byte();
        } else {
            if cursor.peek() == Some(quote) {
                cursor.bump_ascii(1);
                closed = true;
                break;
            }
            if cursor.at_newline() {
                // Do not swallow subsequent lines when a single-line quote is unclosed.
                break;
            }
            cursor.bump_char_or_byte();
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

/// Iteratively scans a Python f-string (including nested expressions, braces,
/// nested quotes, and nested f-strings) using an explicit heap stack.
fn scan_fstring(
    cursor: &mut ByteCursor<'_>,
    prefix_len: usize,
    kind: TokenKind,
    diagnostics: &mut Vec<LexDiagnostic>,
) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_code();

    cursor.bump_ascii(prefix_len);
    let root_quote = cursor.peek().unwrap_or(b'"');
    let root_triple = starts_triple_quote(cursor, root_quote);
    cursor.bump_ascii(if root_triple { 3 } else { 1 });

    let mut stack: Vec<FStringFrame> = vec![FStringFrame::String {
        quote: root_quote,
        is_triple: root_triple,
        is_fstring: true,
    }];
    let mut closed = false;

    while let Some(frame) = stack.last().copied() {
        if cursor.is_eof() {
            break;
        }
        match frame {
            FStringFrame::String {
                quote,
                is_triple,
                is_fstring,
            } => {
                if cursor.peek() == Some(b'\\') {
                    cursor.bump_ascii(1);
                    if cursor.at_newline() {
                        cursor.bump_newline(LineClass::Code);
                    } else if !cursor.is_eof() {
                        cursor.bump_char_or_byte();
                    }
                    continue;
                }
                if is_fstring && cursor.peek() == Some(b'{') {
                    if cursor.peek_at(1) == Some(b'{') {
                        cursor.bump_ascii(2);
                    } else {
                        cursor.bump_ascii(1);
                        stack.push(FStringFrame::Expr { brace_depth: 1 });
                    }
                    continue;
                }
                if is_fstring && cursor.peek() == Some(b'}') {
                    if cursor.peek_at(1) == Some(b'}') {
                        cursor.bump_ascii(2);
                    } else {
                        push_diagnostic(
                            diagnostics,
                            "single '}' is not allowed in f-string",
                            cursor.pos,
                            cursor.line,
                            cursor.col,
                        );
                        cursor.bump_ascii(1);
                    }
                    continue;
                }
                if is_triple {
                    if starts_triple_quote(cursor, quote) {
                        cursor.bump_ascii(3);
                        stack.pop();
                        if stack.is_empty() {
                            closed = true;
                            break;
                        }
                    } else if cursor.at_newline() {
                        cursor.bump_newline(LineClass::Code);
                    } else {
                        cursor.bump_char_or_byte();
                    }
                } else if cursor.peek() == Some(quote) {
                    cursor.bump_ascii(1);
                    stack.pop();
                    if stack.is_empty() {
                        closed = true;
                        break;
                    }
                } else if cursor.at_newline() {
                    break;
                } else {
                    cursor.bump_char_or_byte();
                }
            }
            FStringFrame::Expr { brace_depth } => {
                let Some(b) = cursor.peek() else {
                    break;
                };
                if b == b'{' {
                    if let Some(FStringFrame::Expr { brace_depth: depth }) = stack.last_mut() {
                        *depth = depth.saturating_add(1);
                    }
                    cursor.bump_ascii(1);
                    continue;
                }
                if b == b'}' {
                    if brace_depth <= 1 {
                        stack.pop();
                    } else if let Some(FStringFrame::Expr { brace_depth: depth }) = stack.last_mut()
                    {
                        *depth = depth.saturating_sub(1);
                    }
                    cursor.bump_ascii(1);
                    continue;
                }
                if b == b'#' {
                    // Python 3.12 permits comments inside multi-line f-string expressions.
                    while !cursor.is_eof() && !cursor.at_newline() {
                        cursor.bump_char_or_byte();
                    }
                    continue;
                }
                if let Some((nested_prefix, _nested_kind, nested_fstring)) =
                    detect_string_prefix(cursor.src(), cursor.pos)
                {
                    cursor.bump_ascii(nested_prefix);
                    let q = cursor.peek().unwrap_or(b'"');
                    let triple = starts_triple_quote(cursor, q);
                    cursor.bump_ascii(if triple { 3 } else { 1 });
                    stack.push(FStringFrame::String {
                        quote: q,
                        is_triple: triple,
                        is_fstring: nested_fstring,
                    });
                    continue;
                }
                if cursor.at_newline() {
                    if root_triple {
                        cursor.bump_newline(LineClass::Code);
                        continue;
                    }
                    break;
                }
                cursor.bump_char_or_byte();
            }
        }
    }

    if !closed {
        push_diagnostic(
            diagnostics,
            "unterminated f-string literal",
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

fn scan_python_number(cursor: &mut ByteCursor<'_>) -> Token {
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
        if cursor.peek() == Some(b'.') {
            is_float = true;
            cursor.bump_ascii(1);
        }
        while let Some(b) = cursor.peek() {
            if b.is_ascii_digit() || b == b'_' {
                cursor.bump_ascii(1);
            } else {
                break;
            }
        }
        if !is_float && cursor.peek() == Some(b'.') {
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
        if matches!(cursor.peek(), Some(b'e' | b'E')) {
            let next1 = cursor.peek_at(1);
            let next2 = cursor.peek_at(2);
            let has_exp = next1.is_some_and(|b| b.is_ascii_digit())
                || (matches!(next1, Some(b'+' | b'-'))
                    && next2.is_some_and(|b| b.is_ascii_digit()));
            if has_exp {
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
        if matches!(cursor.peek(), Some(b'j' | b'J')) {
            is_float = true;
            cursor.bump_ascii(1);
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

fn scan_python_ident_or_keyword(cursor: &mut ByteCursor<'_>) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_code();

    while let Some((ch, _len)) = decode_utf8_len(cursor.src(), cursor.pos) {
        if is_ident_continue_char(ch) {
            cursor.bump_char_or_byte();
        } else {
            break;
        }
    }

    let kind = if cursor
        .src()
        .get(start..cursor.pos)
        .is_some_and(is_python_keyword)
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

fn scan_python_punct(cursor: &mut ByteCursor<'_>) -> Token {
    let start = cursor.pos;
    let line = cursor.line;
    let col = cursor.col;
    cursor.mark_code();

    let rest = cursor.src().get(cursor.pos..).unwrap_or(&[]);
    let len = if rest.starts_with(b"**=")
        || rest.starts_with(b"//=")
        || rest.starts_with(b"<<=")
        || rest.starts_with(b">>=")
        || rest.starts_with(b"...")
    {
        3
    } else if rest.starts_with(b"==")
        || rest.starts_with(b"!=")
        || rest.starts_with(b"<=")
        || rest.starts_with(b">=")
        || rest.starts_with(b"//")
        || rest.starts_with(b"**")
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
        || rest.starts_with(b"@=")
        || rest.starts_with(b"->")
        || rest.starts_with(b":=")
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

/// Returns `true` for Python hard keywords and `match`/`case`.
#[inline]
fn is_python_keyword(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        b"def"
            | b"async"
            | b"await"
            | b"class"
            | b"import"
            | b"from"
            | b"as"
            | b"if"
            | b"elif"
            | b"else"
            | b"for"
            | b"while"
            | b"try"
            | b"except"
            | b"finally"
            | b"with"
            | b"return"
            | b"raise"
            | b"yield"
            | b"pass"
            | b"break"
            | b"continue"
            | b"lambda"
            | b"and"
            | b"or"
            | b"not"
            | b"in"
            | b"is"
            | b"None"
            | b"True"
            | b"False"
            | b"global"
            | b"nonlocal"
            | b"assert"
            | b"del"
            | b"match"
            | b"case"
    )
}
