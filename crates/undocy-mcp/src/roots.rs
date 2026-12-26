//! Turn-0 workspace root binding via MCP `roots/list` with `cwd_fallback` (Trap #17)
//! and Windows/POSIX `file://` URI decoding.

use std::path::PathBuf;

use serde_json::Value;
use undocy_discover::RootSource;

/// Decoded workspace binding state.
#[derive(Debug, Clone)]
pub struct WorkspaceBinding {
    /// Bound filesystem directory path.
    pub root: PathBuf,
    /// Origin (`RootsList` or `CwdFallback`).
    pub source: RootSource,
}

/// Decode a `file://` URI into a local [`PathBuf`] across POSIX and Windows (`file:///L:/...`).
#[must_use]
pub fn decode_file_uri(uri: &str) -> Option<PathBuf> {
    let stripped = uri.strip_prefix("file://")?;
    let raw_path = stripped.strip_prefix("localhost").unwrap_or(stripped);
    let decoded = percent_decode(raw_path)?;

    // Windows drive URI format: `/L:/foo/bar` -> strip leading `/` before drive letter.
    let normalized = if cfg!(windows)
        && decoded.len() >= 3
        && decoded.as_bytes()[0] == b'/'
        && decoded.as_bytes()[1].is_ascii_alphabetic()
        && decoded.as_bytes()[2] == b':'
    {
        &decoded[1..]
    } else {
        decoded.as_str()
    };

    if normalized.is_empty() {
        return None;
    }
    Some(PathBuf::from(normalized))
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extract the first valid directory root from an MCP `roots/list` result payload.
#[must_use]
pub fn parse_roots_list_result(result: &Value) -> Option<WorkspaceBinding> {
    let roots = result.get("roots")?.as_array()?;
    for entry in roots {
        if let Some(uri) = entry.get("uri").and_then(Value::as_str)
            && let Some(path) = decode_file_uri(uri)
            && path.is_dir()
        {
            return Some(WorkspaceBinding {
                root: path,
                source: RootSource::RootsList,
            });
        }
    }
    None
}

/// Resolve fallback binding to current working directory when client lacks `roots` capability.
#[must_use]
pub fn cwd_fallback_binding() -> WorkspaceBinding {
    let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    WorkspaceBinding {
        root,
        source: RootSource::CwdFallback,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_file_uris_with_spaces_and_windows_drive() {
        let p = decode_file_uri("file:///tmp/my%20repo").expect("posix decode");
        assert!(p.to_string_lossy().contains("my repo"));

        #[cfg(windows)]
        {
            let w = decode_file_uri("file:///L:/Tool/Undocy").expect("win decode");
            assert_eq!(w, PathBuf::from("L:/Tool/Undocy"));
        }
    }
}
