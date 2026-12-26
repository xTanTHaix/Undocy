#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! Zero-copy, iterative, deterministic lexers for Rust and Python source files.
//!
//! Tokens store byte offsets into the caller's `&[u8]` buffer alongside exact
//! 1-indexed start and end line/column coordinates, eliminating per-token string
//! allocations while handling UTF-8 BOMs, CRLF/LF/CR endings, invalid UTF-8 bytes,
//! Rust lifetimes/apostrophes (`BUG-RS-004`), Python indentation stacks, and
//! arbitrarily nested f-strings in strictly O(N) time without recursion.

mod cursor;
mod python_lexer;
mod rust_lexer;

use std::borrow::Cow;

use ur_core::{Language, Span};

pub use crate::python_lexer::lex_python;
pub use crate::rust_lexer::lex_rust;

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Classification of a lexical token produced by [`lex_rust`] or [`lex_python`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TokenKind {
    Ident,
    Keyword,
    IntLit,
    FloatLit,
    StringLit,
    RawStringLit,
    FormatStringLit,
    ByteStringLit,
    CharLit,
    Comment,
    DocComment,
    Punct,
    Newline,
    Indent,
    Dedent,
    Unknown,
    Eof,
}

/// Zero-copy token referencing a byte range `[start, end)` in the source buffer.
///
/// Coordinates `line`, `col`, `end_line`, and `end_col` are 1-indexed with
/// exclusive end positions so [`Token::to_span`] runs in O(1) even for multi-line
/// strings and comments.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Token {
    pub kind: TokenKind,
    pub start: usize,
    pub end: usize,
    pub line: u32,
    pub col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

impl Token {
    /// Returns the raw byte slice referenced by this token, or `&[]` if out of bounds.
    #[inline]
    pub fn slice<'a>(&self, src: &'a [u8]) -> &'a [u8] {
        src.get(self.start..self.end).unwrap_or(&[])
    }

    /// Decodes this token's bytes as UTF-8, replacing any invalid sequences lossily.
    #[inline]
    pub fn text_lossy<'a>(&self, src: &'a [u8]) -> Cow<'a, str> {
        String::from_utf8_lossy(self.slice(src))
    }

    /// Builds a [`Span`] anchored at `file` using the token's precomputed coordinates.
    #[inline]
    pub fn to_span(&self, file: impl Into<String>) -> Span {
        Span {
            file: file.into(),
            start_byte: self.start,
            end_byte: self.end,
            start_line: self.line,
            start_col: self.col,
            end_line: self.end_line,
            end_col: self.end_col,
        }
    }
}

/// Non-fatal lexical diagnostic recorded during error-recovering tokenization.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct LexDiagnostic {
    pub message: String,
    pub offset: usize,
    pub line: u32,
    pub col: u32,
}

/// Complete output of lexing one source file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LexOutput {
    pub tokens: Vec<Token>,
    pub diagnostics: Vec<LexDiagnostic>,
    pub sloc: usize,
    pub blank_lines: usize,
    pub comment_lines: usize,
}

/// Dispatches tokenization to [`lex_rust`] or [`lex_python`] based on `language`.
pub fn lex(language: Language, src: &[u8]) -> LexOutput {
    match language {
        Language::Rust => lex_rust(src),
        Language::Python => lex_python(src),
    }
}

/// Converts `tok` into a [`Span`] for `file`.
///
/// Uses the precomputed coordinates stored on `tok` in O(1) when populated, and
/// falls back to scanning `src[tok.start..tok.end]` if `end_line` or `end_col`
/// were zeroed by a caller.
pub fn compute_span(file: &str, src: &[u8], tok: &Token) -> Span {
    if tok.line > 0 && tok.col > 0 && tok.end_line >= tok.line && tok.end_col > 0 {
        return tok.to_span(file);
    }
    let start_line = tok.line.max(1);
    let start_col = tok.col.max(1);
    let (end_line, end_col) =
        crate::cursor::advance_line_col(src, tok.start, tok.end, start_line, start_col);
    Span {
        file: file.to_string(),
        start_byte: tok.start,
        end_byte: tok.end,
        start_line,
        start_col,
        end_line,
        end_col,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_pairs(out: &LexOutput, src: &[u8]) -> Vec<(TokenKind, String)> {
        out.tokens
            .iter()
            .filter(|t| t.kind != TokenKind::Eof)
            .map(|t| (t.kind, t.text_lossy(src).into_owned()))
            .collect()
    }

    #[test]
    fn rust_lifetimes_and_loop_labels() {
        let src = b"pub fn version<'a, 'b: 'a>(x: &'static str) -> &'a str { 'outer: loop { break 'outer x; } }";
        let out = lex_rust(src);
        assert!(
            out.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            out.diagnostics
        );

        let pairs = token_pairs(&out, src);
        assert!(pairs.contains(&(TokenKind::Punct, "'".to_string())));
        assert!(pairs.contains(&(TokenKind::Ident, "a".to_string())));
        assert!(pairs.contains(&(TokenKind::Ident, "b".to_string())));
        assert!(pairs.contains(&(TokenKind::Keyword, "static".to_string())));
        assert!(pairs.contains(&(TokenKind::Ident, "outer".to_string())));
        assert!(!pairs.iter().any(|(k, _)| *k == TokenKind::CharLit));
    }

    #[test]
    fn rust_char_literals_and_unicode() {
        let src =
            "let c = ('a', '\\n', '\\'', '\\\\', '\\x41', '\\u{1F600}', 'ก', b'Z');".as_bytes();
        let out = lex_rust(src);
        assert!(
            out.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            out.diagnostics
        );

        let chars: Vec<String> = out
            .tokens
            .iter()
            .filter(|t| t.kind == TokenKind::CharLit)
            .map(|t| t.text_lossy(src).into_owned())
            .collect();
        assert_eq!(
            chars,
            vec![
                "'a'",
                "'\\n'",
                "'\\''",
                "'\\\\'",
                "'\\x41'",
                "'\\u{1F600}'",
                "'ก'",
                "b'Z'"
            ]
        );
    }

    #[test]
    fn rust_apostrophes_in_comments_bug_rs_004() {
        let src = b"// don't panic here\n/// it's a doc comment\n//! inner's doc\n/* outer's /* nested isn't broken */ still ok'd */\nfn ok() -> &'static str { \"it's fine\" }\n";
        let out = lex_rust(src);
        assert!(
            out.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            out.diagnostics
        );

        let comments: Vec<(TokenKind, String)> = out
            .tokens
            .iter()
            .filter(|t| matches!(t.kind, TokenKind::Comment | TokenKind::DocComment))
            .map(|t| (t.kind, t.text_lossy(src).into_owned()))
            .collect();
        assert_eq!(comments.len(), 4);
        assert_eq!(comments[0].0, TokenKind::Comment);
        assert_eq!(comments[1].0, TokenKind::DocComment);
        assert_eq!(comments[2].0, TokenKind::DocComment);
        assert_eq!(comments[3].0, TokenKind::Comment);
        assert_eq!(out.comment_lines, 4);
        assert_eq!(out.sloc, 1);
        assert_eq!(out.blank_lines, 0);
    }

    #[test]
    fn rust_raw_byte_and_c_strings_and_raw_ident() {
        let src = br####"let _ = (r"plain\", r#"a "b" c"#, r###"x "## y"###, br#"bytes"#, cr#"cstr"#, c"nul", b"ascii", r#match);"####;
        let out = lex_rust(src);
        assert!(
            out.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            out.diagnostics
        );

        let pairs = token_pairs(&out, src);
        assert!(pairs.contains(&(TokenKind::RawStringLit, r#"r"plain\""#.to_string())));
        assert!(pairs.contains(&(TokenKind::RawStringLit, r##"r#"a "b" c"#"##.to_string())));
        assert!(pairs.contains(&(
            TokenKind::RawStringLit,
            r####"r###"x "## y"###"####.to_string()
        )));
        assert!(pairs.contains(&(TokenKind::ByteStringLit, r##"br#"bytes"#"##.to_string())));
        assert!(pairs.contains(&(TokenKind::RawStringLit, r##"cr#"cstr"#"##.to_string())));
        assert!(pairs.contains(&(TokenKind::StringLit, r#"c"nul""#.to_string())));
        assert!(pairs.contains(&(TokenKind::ByteStringLit, r#"b"ascii""#.to_string())));
        assert!(pairs.contains(&(TokenKind::Ident, "r#match".to_string())));
    }

    #[test]
    fn rust_crlf_cr_lf_and_multiline_span() {
        let src = b"fn a() {\r\n    let s = r#\"l1\r\nl2\"#;\r}\n";
        let out = lex_rust(src);
        assert!(
            out.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            out.diagnostics
        );
        assert_eq!(out.sloc, 4);

        let raw = out
            .tokens
            .iter()
            .find(|t| t.kind == TokenKind::RawStringLit)
            .expect("raw string token must exist");
        let span = compute_span("lib.rs", src, raw);
        assert_eq!(span.start_line, 2);
        assert_eq!(span.start_col, 13);
        assert_eq!(span.end_line, 3);
        assert_eq!(span.end_col, 5);

        let close_brace = out
            .tokens
            .iter()
            .rev()
            .find(|t| t.slice(src) == b"}")
            .expect("closing brace must exist");
        assert_eq!(close_brace.line, 4);
        assert_eq!(close_brace.col, 1);
    }

    #[test]
    fn rust_ranges_floats_and_punctuators() {
        let src = b"let r = 0..=10; let f = 1.5e-2f64; let m = 1.abs(); a <<= 2; b >>= 1; c :: d -> e => f;";
        let out = lex_rust(src);
        assert!(
            out.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            out.diagnostics
        );
        let pairs = token_pairs(&out, src);
        assert!(pairs.contains(&(TokenKind::IntLit, "0".to_string())));
        assert!(pairs.contains(&(TokenKind::Punct, "..=".to_string())));
        assert!(pairs.contains(&(TokenKind::IntLit, "10".to_string())));
        assert!(pairs.contains(&(TokenKind::FloatLit, "1.5e-2f64".to_string())));
        assert!(pairs.contains(&(TokenKind::IntLit, "1".to_string())));
        assert!(pairs.contains(&(TokenKind::Punct, ".".to_string())));
        assert!(pairs.contains(&(TokenKind::Ident, "abs".to_string())));
        assert!(pairs.contains(&(TokenKind::Punct, "<<=".to_string())));
        assert!(pairs.contains(&(TokenKind::Punct, ">>=".to_string())));
        assert!(pairs.contains(&(TokenKind::Punct, "::".to_string())));
        assert!(pairs.contains(&(TokenKind::Punct, "->".to_string())));
        assert!(pairs.contains(&(TokenKind::Punct, "=>".to_string())));
    }

    #[test]
    fn python_indent_dedent_eof_flush_and_bracket_suppression() {
        let src = b"def f(x):\n    if x:\n        y = (\n            1 +\n            2\n        )\n        # comment's apostrophe\n\n        return y\n";
        let out = lex_python(src);
        assert!(
            out.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            out.diagnostics
        );

        let indents = out
            .tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Indent)
            .count();
        let dedents = out
            .tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Dedent)
            .count();
        let newlines = out
            .tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Newline)
            .count();
        assert_eq!(indents, 2);
        assert_eq!(dedents, 2);
        assert_eq!(newlines, 4);
        assert_eq!(out.sloc, 7);
        assert_eq!(out.comment_lines, 1);
        assert_eq!(out.blank_lines, 1);
    }

    #[test]
    fn python_inconsistent_dedent_recovers() {
        let src = b"if True:\n        a = 1\n    b = 2\nc = 3\n";
        let out = lex_python(src);
        assert_eq!(out.diagnostics.len(), 1);
        assert!(out.diagnostics[0].message.contains("inconsistent dedent"));
        assert!(token_pairs(&out, src).contains(&(TokenKind::Ident, "c".to_string())));
    }

    #[test]
    fn python_triple_strings_prefixes_and_nested_fstrings() {
        let src = br#"a = f"hello {d['k']} {{ok}} {f'{x}'}"
b = RF"""line1
line2 {m['a}b']}
\"\"\""""
c = br"raw\nbytes"
d = '''single
multi\'\'\'end'''
# don't break
"#;
        let out = lex_python(src);
        assert!(
            out.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            out.diagnostics
        );

        let pairs = token_pairs(&out, src);
        assert!(
            pairs
                .iter()
                .any(|(k, s)| *k == TokenKind::FormatStringLit && s.starts_with("f\"hello"))
        );
        assert!(
            pairs
                .iter()
                .any(|(k, s)| *k == TokenKind::FormatStringLit && s.starts_with("RF\"\"\"line1"))
        );
        assert!(pairs.contains(&(TokenKind::ByteStringLit, r#"br"raw\nbytes""#.to_string())));
        assert!(
            pairs
                .iter()
                .any(|(k, s)| *k == TokenKind::StringLit && s.starts_with("'''single"))
        );
    }

    #[test]
    fn python_tab_stops_expand_to_8() {
        let src = b"if a:\n\tb = 1\n        c = 2\n";
        let out = lex_python(src);
        assert!(
            out.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            out.diagnostics
        );
        assert_eq!(
            out.tokens
                .iter()
                .filter(|t| t.kind == TokenKind::Indent)
                .count(),
            1
        );
        assert_eq!(
            out.tokens
                .iter()
                .filter(|t| t.kind == TokenKind::Dedent)
                .count(),
            1
        );
    }

    #[test]
    fn bom_and_invalid_utf8_never_panic() {
        let mut rs = vec![0xEF, 0xBB, 0xBF];
        rs.extend_from_slice(b"fn f() {} ");
        rs.push(0xFF);
        rs.push(0xFE);
        let rs_out = lex(Language::Rust, &rs);
        assert_eq!(rs_out.tokens[0].start, 3);
        assert_eq!(rs_out.tokens[0].line, 1);
        assert_eq!(rs_out.tokens[0].col, 1);
        assert_eq!(rs_out.tokens[0].slice(&rs), b"fn");
        assert_eq!(
            rs_out
                .tokens
                .iter()
                .filter(|t| t.kind == TokenKind::Unknown)
                .count(),
            2
        );
        assert_eq!(rs_out.diagnostics.len(), 2);

        let mut py = vec![0xEF, 0xBB, 0xBF];
        py.extend_from_slice(b"def f():\n    x = ");
        py.push(0x80);
        let py_out = lex(Language::Python, &py);
        assert_eq!(py_out.tokens[0].start, 3);
        assert_eq!(py_out.tokens[0].col, 1);
        assert_eq!(
            py_out
                .tokens
                .iter()
                .filter(|t| t.kind == TokenKind::Unknown)
                .count(),
            1
        );
    }

    #[test]
    fn rust_5mb_single_line_and_unclosed_literals_linear() {
        // 5 MB single-line file of lifetimes/quotes must not exhibit quadratic rescanning.
        let pattern = b"'a 'static 'outer: ";
        let mut big = Vec::with_capacity(5 * 1024 * 1024 + 64);
        while big.len() < 5 * 1024 * 1024 {
            big.extend_from_slice(pattern);
        }
        let out = lex_rust(&big);
        assert!(out.diagnostics.is_empty());
        assert_eq!(out.sloc, 1);

        // Unclosed raw string with repeated fake closers must finish linearly in one pass.
        let mut unclosed = Vec::with_capacity(2 * 1024 * 1024 + 32);
        unclosed.extend_from_slice(b"let x = r###\"");
        while unclosed.len() < 2 * 1024 * 1024 {
            unclosed.extend_from_slice(b"\"##");
        }
        let out_raw = lex_rust(&unclosed);
        assert_eq!(out_raw.diagnostics.len(), 1);
        assert!(
            out_raw.diagnostics[0]
                .message
                .contains("unterminated raw string")
        );
    }

    #[test]
    fn compute_span_fallback_when_end_zeroed() {
        let src = b"\"line1\r\nline2\"";
        let tok = Token {
            kind: TokenKind::StringLit,
            start: 0,
            end: src.len(),
            line: 1,
            col: 1,
            end_line: 0,
            end_col: 0,
        };
        let span = compute_span("a.rs", src, &tok);
        assert_eq!(span.start_line, 1);
        assert_eq!(span.start_col, 1);
        assert_eq!(span.end_line, 2);
        assert_eq!(span.end_col, 7);
    }

    #[test]
    fn rust_doc_vs_plain_comments_and_unclosed_block_and_string() {
        let src = b"//// plain\n/// doc\n//! inner\n/**/ /* plain */ /** doc */ /*! inner */\n/* outer /* inner */\n";
        let out = lex_rust(src);
        assert_eq!(out.diagnostics.len(), 1);
        assert!(
            out.diagnostics[0]
                .message
                .contains("unterminated block comment")
        );

        let kinds: Vec<TokenKind> = out
            .tokens
            .iter()
            .filter(|t| matches!(t.kind, TokenKind::Comment | TokenKind::DocComment))
            .map(|t| t.kind)
            .collect();
        assert_eq!(
            kinds,
            vec![
                TokenKind::Comment,
                TokenKind::DocComment,
                TokenKind::DocComment,
                TokenKind::Comment,
                TokenKind::Comment,
                TokenKind::DocComment,
                TokenKind::DocComment,
                TokenKind::Comment,
            ]
        );

        let unclosed_str = b"let s = \"hello \\\"world\\\\";
        let s_out = lex_rust(unclosed_str);
        assert_eq!(s_out.diagnostics.len(), 1);
        assert!(s_out.diagnostics[0].message.contains("unterminated string"));
    }

    #[test]
    fn rust_radix_numbers_invalid_char_and_empty_char() {
        let src = b"let x = (0xFF_u8, 0o755, 0b1010_0101, 1., 1..2, '\\q', '');";
        let out = lex_rust(src);
        assert_eq!(out.diagnostics.len(), 2);

        let pairs = token_pairs(&out, src);
        assert!(pairs.contains(&(TokenKind::IntLit, "0xFF_u8".to_string())));
        assert!(pairs.contains(&(TokenKind::IntLit, "0o755".to_string())));
        assert!(pairs.contains(&(TokenKind::IntLit, "0b1010_0101".to_string())));
        assert!(pairs.contains(&(TokenKind::FloatLit, "1.".to_string())));
        assert!(pairs.contains(&(TokenKind::Punct, "..".to_string())));
    }

    #[test]
    fn python_multi_dedent_continuation_comments_and_unclosed_quote() {
        let src = b"async def g(v):\r\n    # misaligned comment ignored\r\n  # another comment\r\n    match v:\r\n        case 1:\r\n            x = .5 + 2j + \\\r\n                1\r\n            return x\r\ny = 'unclosed\nz = True\r";
        let out = lex_python(src);
        assert_eq!(out.diagnostics.len(), 1);
        assert!(out.diagnostics[0].message.contains("unterminated string"));

        let dedents = out
            .tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Dedent)
            .count();
        let indents = out
            .tokens
            .iter()
            .filter(|t| t.kind == TokenKind::Indent)
            .count();
        assert_eq!(indents, 3);
        assert_eq!(dedents, 3);

        let pairs = token_pairs(&out, src);
        assert!(pairs.contains(&(TokenKind::Keyword, "async".to_string())));
        assert!(pairs.contains(&(TokenKind::Keyword, "match".to_string())));
        assert!(pairs.contains(&(TokenKind::Keyword, "case".to_string())));
        assert!(pairs.contains(&(TokenKind::FloatLit, ".5".to_string())));
        assert!(pairs.contains(&(TokenKind::FloatLit, "2j".to_string())));
        assert!(pairs.contains(&(TokenKind::Ident, "z".to_string())));
        assert!(pairs.contains(&(TokenKind::Keyword, "True".to_string())));
    }

    #[test]
    fn python_fstring_escaped_braces_and_empty_inputs() {
        let src =
            b"s = f\"{{lit}} {{{val}}}\"\nm = f\"\"\"{\n    # inner comment\n    d['k']\n}\"\"\"\n";
        let out = lex_python(src);
        assert!(
            out.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            out.diagnostics
        );
        assert_eq!(
            out.tokens
                .iter()
                .filter(|t| t.kind == TokenKind::FormatStringLit)
                .count(),
            2
        );

        let empty = lex_rust(b"");
        assert_eq!(empty.sloc, 0);
        assert_eq!(empty.blank_lines, 0);
        assert_eq!(empty.comment_lines, 0);
        assert_eq!(empty.tokens.len(), 1);
        assert_eq!(empty.tokens[0].kind, TokenKind::Eof);

        let bom_only = lex_python(&[0xEF, 0xBB, 0xBF]);
        assert_eq!(bom_only.sloc, 0);
        assert_eq!(bom_only.blank_lines, 0);
        assert_eq!(bom_only.comment_lines, 0);
        assert_eq!(bom_only.tokens[0].start, 3);
        assert_eq!(bom_only.tokens[0].kind, TokenKind::Eof);

        let ws_only = lex_rust(b"   \t  ");
        assert_eq!(ws_only.sloc, 0);
        assert_eq!(ws_only.blank_lines, 1);
        assert_eq!(ws_only.comment_lines, 0);
    }
}
