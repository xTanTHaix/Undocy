//! Line-ending-accurate byte offset to 1-based `(line, col)` index.

/// Precomputed byte offsets supporting `LF`, `CRLF`, and standalone `CR` lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineIndex {
    /// Total length of the indexed byte slice.
    total_len: usize,
    /// Starting byte offset of each line slot (includes a trailing sentinel
    /// slot at `total_len` when the input ends with a line terminator so EOF
    /// maps to the start of the next line).
    line_starts: Vec<usize>,
    /// `(start, end)` content ranges excluding line terminators, one per line.
    line_ranges: Vec<(usize, usize)>,
}

impl LineIndex {
    /// Builds a `LineIndex` from raw bytes, recognizing `CRLF`, `LF`, and `CR`.
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        let total_len = bytes.len();
        if total_len == 0 {
            return Self {
                total_len: 0,
                line_starts: vec![0],
                line_ranges: Vec::new(),
            };
        }

        let mut line_starts = vec![0];
        let mut line_ranges = Vec::new();
        let mut line_start = 0usize;
        let mut idx = 0usize;

        while idx < total_len {
            match bytes[idx] {
                b'\r' => {
                    line_ranges.push((line_start, idx));
                    if idx + 1 < total_len && bytes[idx + 1] == b'\n' {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                    line_start = idx;
                    line_starts.push(line_start);
                }
                b'\n' => {
                    line_ranges.push((line_start, idx));
                    idx += 1;
                    line_start = idx;
                    line_starts.push(line_start);
                }
                _ => {
                    idx += 1;
                }
            }
        }

        if line_start < total_len {
            line_ranges.push((line_start, total_len));
        }

        Self {
            total_len,
            line_starts,
            line_ranges,
        }
    }

    /// Returns the number of content lines in the indexed buffer.
    ///
    /// A trailing line terminator does not create an extra empty line, matching
    /// [`split_lines_lossy`].
    #[must_use]
    pub fn line_count(&self) -> usize {
        self.line_ranges.len()
    }

    /// Maps a byte offset to a 1-based `(line, col)` pair.
    ///
    /// `byte_offset` is clamped to the indexed buffer length. `col` is the
    /// 1-based byte distance from the start of the resolved line.
    #[must_use]
    pub fn line_col(&self, byte_offset: usize) -> (u32, u32) {
        let clamped = byte_offset.min(self.total_len);
        let idx = self.line_starts.partition_point(|&start| start <= clamped);
        let line_idx = idx.saturating_sub(1);
        let line_start = self.line_starts.get(line_idx).copied().unwrap_or(0);
        let line_1based = u32::try_from(line_idx.saturating_add(1)).unwrap_or(u32::MAX);
        let col_1based =
            u32::try_from(clamped.saturating_sub(line_start).saturating_add(1)).unwrap_or(u32::MAX);
        (line_1based, col_1based)
    }

    /// Returns the byte range `(start, end)` of a 1-based line, excluding its
    /// line terminator (`\r\n`, `\n`, or `\r`).
    ///
    /// Returns `None` if `line_1based` is `0` or greater than [`Self::line_count`].
    #[must_use]
    pub fn line_byte_range(&self, line_1based: u32) -> Option<(usize, usize)> {
        let idx = usize::try_from(line_1based.checked_sub(1)?).ok()?;
        self.line_ranges.get(idx).copied()
    }

    /// Splits text into lines on `CRLF`, `LF`, or standalone `CR` without
    /// trailing terminators.
    ///
    /// Matches [`Self::line_count`] and [`Self::line_byte_range`] line-for-line.
    #[must_use]
    pub fn split_lines_lossy(text: &str) -> Vec<String> {
        let bytes = text.as_bytes();
        let index = Self::new(bytes);
        index
            .line_ranges
            .into_iter()
            .map(|(start, end)| {
                // `start` and `end` only split at ASCII `\r` or `\n`, so UTF-8
                // character boundaries are preserved for valid `str` inputs.
                match text.get(start..end) {
                    Some(slice) => slice.to_owned(),
                    None => String::from_utf8_lossy(&bytes[start..end]).into_owned(),
                }
            })
            .collect()
    }
}
