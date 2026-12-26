//! Internal path normalization and git C-quoting helpers shared by diff parsers.

/// Unquotes a git C-quoted path token (`"..."`) with octal and escape decoding.
///
/// Leaves unquoted strings untouched.
pub(crate) fn unquote_git_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return raw.to_owned();
    }

    let inner = &bytes[1..bytes.len() - 1];
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;

    while i < inner.len() {
        let b = inner[i];
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }

        i += 1;
        let Some(&esc) = inner.get(i) else {
            out.push(b'\\');
            break;
        };

        match esc {
            b'\\' => out.push(b'\\'),
            b'"' => out.push(b'"'),
            b't' => out.push(b'\t'),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0C),
            b'v' => out.push(0x0B),
            b'0'..=b'7' => {
                if let (Some(&d2), Some(&d3)) = (inner.get(i + 1), inner.get(i + 2))
                    && (b'0'..=b'7').contains(&d2)
                    && (b'0'..=b'7').contains(&d3)
                {
                    let val = u16::from(esc - b'0') * 64
                        + u16::from(d2 - b'0') * 8
                        + u16::from(d3 - b'0');
                    if let Ok(byte) = u8::try_from(val) {
                        out.push(byte);
                        i += 3;
                        continue;
                    }
                }
                out.push(esc);
            }
            other => out.push(other),
        }
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

/// Normalizes directory separators to `/` and strips redundant leading `./` segments.
pub(crate) fn normalize_rel_path(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let mut s = normalized.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.to_owned()
}

/// Consumes one leading git C-quoted token (`"..."`), returning `(quoted_slice, remainder)`.
pub(crate) fn take_quoted_token(input: &str) -> Option<(&str, &str)> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if bytes[i] == b'"' {
            let end = i + 1;
            return Some((&input[..end], &input[end..]));
        }
        i += 1;
    }
    None
}
