//! Shared byte cursor, UTF-8 decoding, line/column accounting, and diagnostic bounds.

use crate::LexDiagnostic;

/// Maximum number of diagnostics recorded per file to bound memory on malformed inputs.
pub(crate) const MAX_DIAGNOSTICS: usize = 1024;

/// UTF-8 Byte Order Mark sequence.
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Line classification carried across multi-line tokens.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum LineClass {
    Neutral,
    Code,
    Comment,
}

/// Byte-slice cursor tracking 1-indexed line/column coordinates and line metrics.
pub(crate) struct ByteCursor<'a> {
    src: &'a [u8],
    pub(crate) pos: usize,
    pub(crate) line: u32,
    pub(crate) col: u32,
    line_has_code: bool,
    line_has_comment: bool,
    saw_content_since_newline: bool,
    pub(crate) sloc: usize,
    pub(crate) blank_lines: usize,
    pub(crate) comment_lines: usize,
}

impl<'a> ByteCursor<'a> {
    /// Creates a new cursor positioned past any leading UTF-8 BOM.
    pub(crate) fn new(src: &'a [u8]) -> Self {
        let pos = if src.starts_with(&UTF8_BOM) { 3 } else { 0 };
        Self {
            src,
            pos,
            line: 1,
            col: 1,
            line_has_code: false,
            line_has_comment: false,
            saw_content_since_newline: false,
            sloc: 0,
            blank_lines: 0,
            comment_lines: 0,
        }
    }

    /// Returns the underlying source buffer.
    #[inline]
    pub(crate) fn src(&self) -> &'a [u8] {
        self.src
    }

    /// Returns `true` when the cursor has reached end-of-file.
    #[inline]
    pub(crate) fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    /// Peeks the byte at `self.pos + offset` without advancing.
    #[inline]
    pub(crate) fn peek_at(&self, offset: usize) -> Option<u8> {
        self.pos
            .checked_add(offset)
            .and_then(|idx| self.src.get(idx).copied())
    }

    /// Peeks the current byte without advancing.
    #[inline]
    pub(crate) fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    /// Returns `true` when the remaining slice starts with `needle`.
    #[inline]
    pub(crate) fn starts_with(&self, needle: &[u8]) -> bool {
        self.src
            .get(self.pos..)
            .is_some_and(|rest| rest.starts_with(needle))
    }

    /// Marks the current physical line as containing executable/source code tokens.
    #[inline]
    pub(crate) fn mark_code(&mut self) {
        self.line_has_code = true;
        self.saw_content_since_newline = true;
    }

    /// Marks the current physical line as containing comment text.
    #[inline]
    pub(crate) fn mark_comment(&mut self) {
        self.line_has_comment = true;
        self.saw_content_since_newline = true;
    }

    /// Advances by `n` ASCII non-newline bytes and updates the column counter.
    #[inline]
    pub(crate) fn bump_ascii(&mut self, n: usize) {
        let clamped = n.min(self.src.len().saturating_sub(self.pos));
        self.pos = self.pos.saturating_add(clamped);
        let col_delta = u32::try_from(clamped).unwrap_or(u32::MAX);
        self.col = self.col.saturating_add(col_delta);
        if clamped > 0 {
            self.saw_content_since_newline = true;
        }
    }

    /// Advances past one non-newline byte or valid UTF-8 scalar value.
    ///
    /// Returns `true` if a valid UTF-8 scalar was consumed, or `false` if a
    /// single invalid UTF-8 byte was consumed (or EOF was already reached).
    pub(crate) fn bump_char_or_byte(&mut self) -> bool {
        let Some(b) = self.peek() else {
            return false;
        };
        if b < 0x80 {
            self.pos = self.pos.saturating_add(1);
            self.col = self.col.saturating_add(1);
            self.saw_content_since_newline = true;
            return true;
        }
        if let Some((_ch, len)) = decode_utf8_len(self.src, self.pos) {
            self.pos = self.pos.saturating_add(len);
            self.col = self.col.saturating_add(1);
            self.saw_content_since_newline = true;
            return true;
        }
        self.pos = self.pos.saturating_add(1);
        self.col = self.col.saturating_add(1);
        self.saw_content_since_newline = true;
        false
    }

    /// Returns `true` if the cursor sits at `\r\n`, `\n`, or standalone `\r`.
    #[inline]
    pub(crate) fn at_newline(&self) -> bool {
        matches!(self.peek(), Some(b'\n' | b'\r'))
    }

    /// Consumes one line terminator (`\r\n`, `\n`, or `\r`), updates line metrics,
    /// and applies `next_line_class` to the newly opened line.
    ///
    /// Returns `true` if a newline was consumed.
    pub(crate) fn bump_newline(&mut self, next_line_class: LineClass) -> bool {
        let consumed = match self.peek() {
            Some(b'\r') => {
                if self.peek_at(1) == Some(b'\n') {
                    2
                } else {
                    1
                }
            }
            Some(b'\n') => 1,
            _ => return false,
        };
        self.finish_line_metrics();
        self.pos = self.pos.saturating_add(consumed);
        self.line = self.line.saturating_add(1);
        self.col = 1;
        match next_line_class {
            LineClass::Neutral => {}
            LineClass::Code => self.mark_code(),
            LineClass::Comment => self.mark_comment(),
        }
        true
    }

    /// Finalizes line metrics for the trailing line at EOF if it had any content.
    pub(crate) fn finish_eof_metrics(&mut self) {
        if self.saw_content_since_newline || self.line_has_code || self.line_has_comment {
            self.finish_line_metrics();
        }
    }

    fn finish_line_metrics(&mut self) {
        if self.line_has_code {
            self.sloc = self.sloc.saturating_add(1);
        } else if self.line_has_comment {
            self.comment_lines = self.comment_lines.saturating_add(1);
        } else {
            self.blank_lines = self.blank_lines.saturating_add(1);
        }
        self.line_has_code = false;
        self.line_has_comment = false;
        self.saw_content_since_newline = false;
    }
}

/// Decodes one valid UTF-8 scalar value starting at `src[pos]`.
///
/// Inspects at most 4 bytes in O(1) without allocating or panicking.
pub(crate) fn decode_utf8_len(src: &[u8], pos: usize) -> Option<(char, usize)> {
    let first = *src.get(pos)?;
    if first < 0x80 {
        return Some((char::from(first), 1));
    }
    let expected_len = if (first & 0xE0) == 0xC0 {
        2
    } else if (first & 0xF0) == 0xE0 {
        3
    } else if (first & 0xF8) == 0xF0 {
        4
    } else {
        return None;
    };
    let end = pos.checked_add(expected_len)?;
    let slice = src.get(pos..end)?;
    let s = std::str::from_utf8(slice).ok()?;
    let ch = s.chars().next()?;
    Some((ch, ch.len_utf8()))
}

/// Advances `(line, col)` across `src[start..end]` using the exact cursor rules.
pub(crate) fn advance_line_col(
    src: &[u8],
    start: usize,
    end: usize,
    mut line: u32,
    mut col: u32,
) -> (u32, u32) {
    let mut pos = start.min(src.len());
    let limit = end.min(src.len());
    while pos < limit {
        let Some(&b) = src.get(pos) else {
            break;
        };
        if b == b'\r' {
            if pos.saturating_add(1) < limit && src.get(pos.saturating_add(1)) == Some(&b'\n') {
                pos = pos.saturating_add(2);
            } else {
                pos = pos.saturating_add(1);
            }
            line = line.saturating_add(1);
            col = 1;
        } else if b == b'\n' {
            pos = pos.saturating_add(1);
            line = line.saturating_add(1);
            col = 1;
        } else if b < 0x80 {
            pos = pos.saturating_add(1);
            col = col.saturating_add(1);
        } else if let Some((_ch, len)) = decode_utf8_len(src, pos) {
            pos = pos.saturating_add(len.min(limit.saturating_sub(pos)).max(1));
            col = col.saturating_add(1);
        } else {
            pos = pos.saturating_add(1);
            col = col.saturating_add(1);
        }
    }
    (line, col)
}

/// Appends a diagnostic while honoring [`MAX_DIAGNOSTICS`].
pub(crate) fn push_diagnostic(
    diagnostics: &mut Vec<LexDiagnostic>,
    message: impl Into<String>,
    offset: usize,
    line: u32,
    col: u32,
) {
    if diagnostics.len() < MAX_DIAGNOSTICS {
        diagnostics.push(LexDiagnostic {
            message: message.into(),
            offset,
            line,
            col,
        });
    } else if diagnostics.len() == MAX_DIAGNOSTICS {
        diagnostics.push(LexDiagnostic {
            message: "diagnostic limit reached; further diagnostics suppressed".to_string(),
            offset,
            line,
            col,
        });
    }
}

/// Returns `true` for ASCII or Unicode identifier-start characters.
#[inline]
pub(crate) fn is_ident_start_char(ch: char) -> bool {
    ch == '_' || ch.is_ascii_alphabetic() || (!ch.is_ascii() && ch.is_alphabetic())
}

/// Returns `true` for ASCII or Unicode identifier-continue characters.
#[inline]
pub(crate) fn is_ident_continue_char(ch: char) -> bool {
    ch == '_' || ch.is_ascii_alphanumeric() || (!ch.is_ascii() && ch.is_alphanumeric())
}
