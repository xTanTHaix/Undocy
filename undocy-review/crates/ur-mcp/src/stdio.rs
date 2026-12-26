//! Dual-mode stdio JSON-RPC 2.0 framing (newline-delimited JSON and Content-Length).

use std::io::{self, BufRead, Write};

use crate::server::{McpServer, jsonrpc_error_raw};

/// Maximum permitted JSON-RPC message payload size in bytes (16 MiB).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum length of a single header line in Content-Length mode (8 KiB).
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;

/// Maximum number of headers allowed in a single Content-Length frame.
const MAX_HEADER_COUNT: usize = 64;

/// Wire framing mode detected from the first non-empty line on stdin.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FramingMode {
    /// Modern MCP stdio framing: one compact JSON object per line.
    Newline,
    /// LSP-style framing: `Content-Length: N\r\n\r\n` followed by `N` UTF-8 bytes.
    ContentLength,
}

/// Frame-level decoding error returned by [`read_frame`].
#[derive(Debug)]
pub enum FrameError {
    InvalidUtf8 { mode: FramingMode, message: String },
    TooLarge { mode: FramingMode, limit: usize },
    MalformedHeader { message: String },
    Io(io::Error),
}

impl From<io::Error> for FrameError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Reads the next complete JSON-RPC message frame from `reader`.
///
/// Auto-detects [`FramingMode`] from the first non-empty line and locks it for
/// subsequent frames unless `mode` is reset by the caller. Returns `Ok(None)`
/// on clean EOF.
pub fn read_frame<R: BufRead>(
    reader: &mut R,
    mode: &mut Option<FramingMode>,
) -> Result<Option<(FramingMode, String)>, FrameError> {
    loop {
        let mut line = Vec::new();
        let (bytes_read, exceeded, saw_newline) =
            read_line_bounded(reader, &mut line, MAX_MESSAGE_BYTES)?;
        if bytes_read == 0 {
            return Ok(None);
        }

        if exceeded {
            let detected = mode.unwrap_or(FramingMode::Newline);
            *mode = Some(detected);
            // Only drain when the oversized chunk had not yet reached its newline.
            if !saw_newline {
                drain_until_newline(reader)?;
            }
            return Err(FrameError::TooLarge {
                mode: detected,
                limit: MAX_MESSAGE_BYTES,
            });
        }

        let trimmed = trim_line_end(&line);
        if trimmed.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        let is_cl_header = parse_content_length_header(trimmed).is_some()
            || starts_with_ascii_icase(trimmed, b"content-length:");

        match *mode {
            None if is_cl_header => {
                *mode = Some(FramingMode::ContentLength);
                let body = read_content_length_body(reader, trimmed)?;
                return Ok(Some((FramingMode::ContentLength, body)));
            }
            Some(FramingMode::ContentLength) => {
                let body = read_content_length_body(reader, trimmed)?;
                return Ok(Some((FramingMode::ContentLength, body)));
            }
            None => {
                *mode = Some(FramingMode::Newline);
                let text = std::str::from_utf8(trimmed).map_err(|e| FrameError::InvalidUtf8 {
                    mode: FramingMode::Newline,
                    message: e.to_string(),
                })?;
                return Ok(Some((FramingMode::Newline, text.to_owned())));
            }
            Some(FramingMode::Newline) => {
                let text = std::str::from_utf8(trimmed).map_err(|e| FrameError::InvalidUtf8 {
                    mode: FramingMode::Newline,
                    message: e.to_string(),
                })?;
                return Ok(Some((FramingMode::Newline, text.to_owned())));
            }
        }
    }
}

/// Writes a single JSON-RPC response payload using `mode` and flushes `writer`.
pub fn write_frame<W: Write>(writer: &mut W, mode: FramingMode, payload: &str) -> io::Result<()> {
    match mode {
        FramingMode::Newline => {
            writer.write_all(payload.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        FramingMode::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n", payload.len())?;
            writer.write_all(payload.as_bytes())?;
        }
    }
    writer.flush()
}

/// Runs the synchronous MCP request/response loop over `reader` and `writer`.
///
/// Writes strictly JSON-RPC 2.0 responses to `writer`. All diagnostics are
/// written exclusively to `stderr` by the caller or loop error branches.
pub fn run_stdio_loop<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    server: &mut McpServer,
) -> io::Result<()> {
    let mut mode: Option<FramingMode> = None;

    loop {
        match read_frame(reader, &mut mode) {
            Ok(None) => return Ok(()),
            Ok(Some((frame_mode, body))) => {
                if let Some(reply) = server.handle_raw_message(&body) {
                    write_frame(writer, frame_mode, &reply)?;
                }
            }
            Err(FrameError::InvalidUtf8 {
                mode: err_mode,
                message,
            }) => {
                let reply =
                    jsonrpc_error_raw(-32700, &format!("Parse error: invalid UTF-8: {message}"));
                write_frame(writer, err_mode, &reply)?;
            }
            Err(FrameError::TooLarge {
                mode: err_mode,
                limit,
            }) => {
                let reply = jsonrpc_error_raw(
                    -32600,
                    &format!("Invalid Request: message exceeds maximum size of {limit} bytes"),
                );
                write_frame(writer, err_mode, &reply)?;
                if err_mode == FramingMode::ContentLength {
                    // Stop after oversized Content-Length frame to avoid stream desync or OOM.
                    let _ = writeln!(
                        io::stderr(),
                        "undocy-review-mcp: aborting session after oversized Content-Length frame"
                    );
                    return Ok(());
                }
            }
            Err(FrameError::MalformedHeader { message }) => {
                let reply = jsonrpc_error_raw(
                    -32700,
                    &format!("Parse error: malformed Content-Length header: {message}"),
                );
                let reply_mode = mode.unwrap_or(FramingMode::ContentLength);
                write_frame(writer, reply_mode, &reply)?;
                let _ = writeln!(
                    io::stderr(),
                    "undocy-review-mcp: aborting session after malformed frame header: {message}"
                );
                return Ok(());
            }
            Err(FrameError::Io(err)) => return Err(err),
        }
    }
}

fn read_content_length_body<R: BufRead>(
    reader: &mut R,
    first_line: &[u8],
) -> Result<String, FrameError> {
    if first_line.len() > MAX_HEADER_LINE_BYTES {
        return Err(FrameError::MalformedHeader {
            message: format!("header line exceeds {MAX_HEADER_LINE_BYTES} bytes"),
        });
    }

    let mut content_length: Option<usize> = parse_content_length_header(first_line)
        .transpose()
        .map_err(|message| FrameError::MalformedHeader { message })?;

    if content_length.is_none() && !is_valid_header_line(first_line) {
        return Err(FrameError::MalformedHeader {
            message: "expected 'Content-Length: <bytes>' header".to_owned(),
        });
    }

    let mut header_count: usize = 1;
    loop {
        let mut hdr_line = Vec::new();
        let (read, exceeded, saw_newline) =
            read_line_bounded(reader, &mut hdr_line, MAX_HEADER_LINE_BYTES)?;
        if read == 0 {
            return Err(FrameError::MalformedHeader {
                message: "unexpected EOF while reading message headers".to_owned(),
            });
        }
        if exceeded {
            if !saw_newline {
                drain_until_newline(reader)?;
            }
            return Err(FrameError::MalformedHeader {
                message: format!("header line exceeds {MAX_HEADER_LINE_BYTES} bytes"),
            });
        }

        let trimmed = trim_line_end(&hdr_line);
        if trimmed.is_empty() {
            break;
        }

        header_count += 1;
        if header_count > MAX_HEADER_COUNT {
            return Err(FrameError::MalformedHeader {
                message: format!("too many headers (limit {MAX_HEADER_COUNT})"),
            });
        }

        if let Some(parsed) = parse_content_length_header(trimmed) {
            let len = parsed.map_err(|message| FrameError::MalformedHeader { message })?;
            if let Some(prev) = content_length
                && prev != len
            {
                return Err(FrameError::MalformedHeader {
                    message: format!("conflicting Content-Length headers ({prev} vs {len})"),
                });
            }
            content_length = Some(len);
        } else if !is_valid_header_line(trimmed) {
            return Err(FrameError::MalformedHeader {
                message: "invalid header syntax".to_owned(),
            });
        }
    }

    let length = content_length.ok_or_else(|| FrameError::MalformedHeader {
        message: "missing Content-Length header".to_owned(),
    })?;
    if length > MAX_MESSAGE_BYTES {
        return Err(FrameError::TooLarge {
            mode: FramingMode::ContentLength,
            limit: MAX_MESSAGE_BYTES,
        });
    }

    let mut body = vec![0u8; length];
    if let Err(err) = reader.read_exact(&mut body) {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            return Err(FrameError::MalformedHeader {
                message: format!("unexpected EOF before reading {length} body bytes"),
            });
        }
        return Err(FrameError::Io(err));
    }

    String::from_utf8(body).map_err(|e| FrameError::InvalidUtf8 {
        mode: FramingMode::ContentLength,
        message: e.to_string(),
    })
}

fn parse_content_length_header(line: &[u8]) -> Option<Result<usize, String>> {
    if !starts_with_ascii_icase(line, b"content-length:") {
        return None;
    }
    let raw_val = &line[b"content-length:".len()..];
    let text = match std::str::from_utf8(raw_val) {
        Ok(s) => s.trim(),
        Err(_) => {
            return Some(Err(
                "Content-Length header value is not valid UTF-8".to_owned()
            ));
        }
    };
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Err(format!("invalid Content-Length value '{text}'")));
    }
    Some(
        text.parse::<usize>()
            .map_err(|_| format!("Content-Length value overflows usize: '{text}'")),
    )
}

fn is_valid_header_line(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    if colon == 0 {
        return false;
    }
    line[..colon]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

fn starts_with_ascii_icase(haystack: &[u8], prefix_lower: &[u8]) -> bool {
    if haystack.len() < prefix_lower.len() {
        return false;
    }
    haystack[..prefix_lower.len()]
        .iter()
        .zip(prefix_lower)
        .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

fn trim_line_end(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    if end > 0 && line[end - 1] == b'\n' {
        end -= 1;
    }
    if end > 0 && line[end - 1] == b'\r' {
        end -= 1;
    }
    &line[..end]
}

/// Reads bytes up to and including the next `\n`, capping buffered bytes at `max_bytes`.
///
/// Returns `(bytes_read, exceeded_limit, saw_newline)`.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<(usize, bool, bool)> {
    let mut total = 0usize;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok((total, false, false));
        }

        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let chunk_len = pos + 1;
            let remaining = max_bytes.saturating_sub(out.len());
            if chunk_len <= remaining {
                out.extend_from_slice(&buf[..chunk_len]);
                reader.consume(chunk_len);
                total = total.saturating_add(chunk_len);
                return Ok((total, false, true));
            }
            if pos <= remaining {
                out.extend_from_slice(&buf[..pos]);
                reader.consume(chunk_len);
                total = total.saturating_add(chunk_len);
                let trimmed_len = trim_line_end(out).len();
                return Ok((total, trimmed_len > max_bytes, true));
            }
            reader.consume(chunk_len);
            total = total.saturating_add(chunk_len);
            return Ok((total, true, true));
        }

        let buf_len = buf.len();
        if out.len().saturating_add(buf_len) > max_bytes {
            reader.consume(buf_len);
            total = total.saturating_add(buf_len);
            return Ok((total, true, false));
        }
        out.extend_from_slice(buf);
        reader.consume(buf_len);
        total = total.saturating_add(buf_len);
    }
}

fn drain_until_newline<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = buf.len();
        reader.consume(len);
    }
}
