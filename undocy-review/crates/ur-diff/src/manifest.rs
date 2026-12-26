//! Deterministic SHA-256 repository manifest builder, JSON codec, and differ.
//!
//! Enables repeatable diff reviews in directories that lack a `.git` repository.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use ur_core::RedactionConfig;
use ur_core::json::{JsonValue, parse_json, to_json_pretty};
use ur_core::types::{DiffChange, DiffChangeKind, ManifestEntry, ReviewManifest};
use ur_fs::{
    DEFAULT_MAX_FILE_BYTES, FsError, WalkOptions, atomic_write_str, read_file_bounded,
    strip_utf8_bom, walk_repo,
};
use ur_redact::redact_path;
use ur_sha256::sha256_file;

/// Schema version tag emitted and validated by the manifest JSON codec.
pub const MANIFEST_SCHEMA_VERSION: &str = "1";

/// Walks `repo_root` deterministically and builds a SHA-256 [`ReviewManifest`].
///
/// Uses [`ur_fs::walk_repo`] for sandboxed traversal, [`ur_sha256::sha256_file`]
/// for streaming content digests, and a lightweight bounded SLOC counter that
/// counts non-blank lines after stripping an optional UTF-8 BOM on line 1.
///
/// # Errors
///
/// Returns [`FsError`] if directory traversal fails, a file cannot be opened or
/// read, or a file grows past `opts.max_file_bytes` before line counting.
pub fn build_manifest(repo_root: &Path, opts: &WalkOptions) -> Result<ReviewManifest, FsError> {
    let (walk_entries, _warnings) = walk_repo(repo_root, opts)?;
    let mut entries: BTreeMap<String, ManifestEntry> = BTreeMap::new();

    for walk_entry in walk_entries {
        let sha256 = sha256_file(&walk_entry.abs_path).map_err(|source| FsError::Io {
            path: walk_entry.abs_path.clone(),
            source,
        })?;
        let (sloc, size_bytes) = count_sloc_bounded(&walk_entry.abs_path, opts.max_file_bytes)?;
        entries.insert(
            walk_entry.rel_path.clone(),
            ManifestEntry {
                rel_path: walk_entry.rel_path,
                sha256,
                size_bytes,
                sloc,
            },
        );
    }

    Ok(ReviewManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_owned(),
        entries,
    })
}

/// Serializes `manifest` to deterministic pretty JSON using default redaction rules
/// and writes it atomically to `path`.
///
/// # Errors
///
/// Returns [`FsError`] if numeric metadata exceeds signed 64-bit JSON integer
/// range or if atomic file writing fails.
pub fn save_manifest(path: &Path, manifest: &ReviewManifest) -> Result<(), FsError> {
    save_manifest_redacted(path, manifest, &RedactionConfig::default())
}

/// Serializes `manifest` to deterministic pretty JSON with secret-bearing path segments
/// redacted via [`ur_redact::redact_path`] and writes it atomically to `path`.
///
/// Map keys and `rel_path` values are redacted identically so the `key == rel_path`
/// invariant required by [`load_manifest`] remains intact while secret filenames never
/// leak raw bytes into `review_manifest.json`.
///
/// # Errors
///
/// Returns [`FsError`] if numeric metadata exceeds signed 64-bit JSON integer
/// range or if atomic file writing fails.
pub fn save_manifest_redacted(
    path: &Path,
    manifest: &ReviewManifest,
    redact_cfg: &RedactionConfig,
) -> Result<(), FsError> {
    let mut entries_obj: BTreeMap<String, JsonValue> = BTreeMap::new();
    for (key, entry) in &manifest.entries {
        let safe_key = redact_path(key, redact_cfg);
        let safe_rel_path = redact_path(&entry.rel_path, redact_cfg);
        let size_i64 = i64::try_from(entry.size_bytes).map_err(|_| FsError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!("manifest entry '{safe_rel_path}' size_bytes exceeds i64::MAX"),
            ),
        })?;
        let sloc_i64 = i64::try_from(entry.sloc).map_err(|_| FsError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!("manifest entry '{safe_rel_path}' sloc exceeds i64::MAX"),
            ),
        })?;

        let mut entry_obj: BTreeMap<String, JsonValue> = BTreeMap::new();
        entry_obj.insert("rel_path".to_owned(), JsonValue::Str(safe_rel_path));
        entry_obj.insert("sha256".to_owned(), JsonValue::Str(entry.sha256.clone()));
        entry_obj.insert("size_bytes".to_owned(), JsonValue::Int(size_i64));
        entry_obj.insert("sloc".to_owned(), JsonValue::Int(sloc_i64));

        entries_obj.insert(safe_key, JsonValue::Object(entry_obj));
    }

    let mut root: BTreeMap<String, JsonValue> = BTreeMap::new();
    root.insert(
        "schema_version".to_owned(),
        JsonValue::Str(manifest.schema_version.clone()),
    );
    root.insert("entries".to_owned(), JsonValue::Object(entries_obj));

    let mut json = to_json_pretty(&JsonValue::Object(root));
    json.push('\n');
    atomic_write_str(path, &json)
}

/// Loads and validates a [`ReviewManifest`] JSON file from `path`.
///
/// # Errors
///
/// Returns a descriptive error string if reading fails, the file exceeds
/// [`DEFAULT_MAX_FILE_BYTES`], content is invalid UTF-8 or JSON, the schema
/// version does not match [`MANIFEST_SCHEMA_VERSION`], or any entry field is
/// missing, invalid, or inconsistent with its map key.
pub fn load_manifest(path: &Path) -> Result<ReviewManifest, String> {
    let raw = read_file_bounded(path, DEFAULT_MAX_FILE_BYTES).map_err(|err| err.to_string())?;
    let (body, _had_bom) = strip_utf8_bom(&raw);
    let text =
        std::str::from_utf8(body).map_err(|err| format!("manifest is not valid UTF-8: {err}"))?;
    let root = parse_json(text).map_err(|err| err.to_string())?;
    let root_obj = root
        .as_object()
        .ok_or_else(|| "manifest root must be a JSON object".to_owned())?;

    let schema_version = root_obj
        .get("schema_version")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "manifest missing string field 'schema_version'".to_owned())?;
    if schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "unsupported manifest schema_version '{schema_version}' (expected '{MANIFEST_SCHEMA_VERSION}')"
        ));
    }

    let entries_obj = root_obj
        .get("entries")
        .and_then(JsonValue::as_object)
        .ok_or_else(|| "manifest missing object field 'entries'".to_owned())?;

    let mut entries: BTreeMap<String, ManifestEntry> = BTreeMap::new();
    for (key, value) in entries_obj {
        let obj = value
            .as_object()
            .ok_or_else(|| format!("manifest entry '{key}' must be a JSON object"))?;

        let rel_path = obj
            .get("rel_path")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("manifest entry '{key}' missing string field 'rel_path'"))?;
        if rel_path.is_empty() || rel_path != key {
            return Err(format!(
                "manifest entry key '{key}' does not match rel_path '{rel_path}'"
            ));
        }

        let sha256 = obj
            .get("sha256")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("manifest entry '{key}' missing string field 'sha256'"))?;
        if sha256.is_empty() {
            return Err(format!("manifest entry '{key}' has empty 'sha256' digest"));
        }

        let size_bytes = obj
            .get("size_bytes")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| {
                format!("manifest entry '{key}' missing non-negative integer 'size_bytes'")
            })?;

        let sloc_u64 = obj
            .get("sloc")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| format!("manifest entry '{key}' missing non-negative integer 'sloc'"))?;
        let sloc = usize::try_from(sloc_u64).map_err(|_| {
            format!("manifest entry '{key}' sloc value {sloc_u64} exceeds platform usize")
        })?;

        entries.insert(
            key.clone(),
            ManifestEntry {
                rel_path: rel_path.to_owned(),
                sha256: sha256.to_owned(),
                size_bytes,
                sloc,
            },
        );
    }

    Ok(ReviewManifest {
        schema_version: schema_version.to_owned(),
        entries,
    })
}

/// Computes deterministic file-level differences between `base` and `head` manifests.
///
/// Entries are sorted ascending by relative path. Because manifests capture whole-file
/// SHA-256 digests rather than line contents, `changed_lines` is always empty.
#[must_use]
pub fn diff_manifests(base: &ReviewManifest, head: &ReviewManifest) -> Vec<DiffChange> {
    let all_paths: BTreeSet<&str> = base
        .entries
        .keys()
        .chain(head.entries.keys())
        .map(String::as_str)
        .collect();

    let mut changes = Vec::new();
    for path in all_paths {
        match (base.entries.get(path), head.entries.get(path)) {
            (None, Some(_)) => changes.push(DiffChange {
                path: path.to_owned(),
                kind: DiffChangeKind::Added,
                changed_lines: Vec::new(),
            }),
            (Some(_), None) => changes.push(DiffChange {
                path: path.to_owned(),
                kind: DiffChangeKind::Deleted,
                changed_lines: Vec::new(),
            }),
            (Some(b), Some(h)) => {
                if b.sha256 != h.sha256 || b.size_bytes != h.size_bytes {
                    changes.push(DiffChange {
                        path: path.to_owned(),
                        kind: DiffChangeKind::Modified,
                        changed_lines: Vec::new(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    changes
}

fn count_sloc_bounded(path: &Path, max_bytes: u64) -> Result<(usize, u64), FsError> {
    let file = File::open(path).map_err(|source| FsError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let limit = if max_bytes < u64::MAX {
        max_bytes + 1
    } else {
        u64::MAX
    };
    let mut reader = BufReader::new(file.take(limit));
    let mut buf = Vec::new();
    let mut sloc = 0usize;
    let mut total_bytes = 0u64;
    let mut is_first_line = true;

    loop {
        buf.clear();
        let bytes_read = reader
            .read_until(b'\n', &mut buf)
            .map_err(|source| FsError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if bytes_read == 0 {
            break;
        }

        total_bytes = total_bytes.saturating_add(u64::try_from(bytes_read).unwrap_or(u64::MAX));
        if total_bytes > max_bytes {
            return Err(FsError::FileTooLarge {
                path: path.to_path_buf(),
                size: total_bytes,
                limit: max_bytes,
            });
        }

        let slice = if is_first_line {
            is_first_line = false;
            strip_utf8_bom(&buf).0
        } else {
            buf.as_slice()
        };

        let is_non_blank = match std::str::from_utf8(slice) {
            Ok(text) => !text.trim().is_empty(),
            Err(_) => !String::from_utf8_lossy(slice).trim().is_empty(),
        };
        if is_non_blank {
            sloc = sloc.saturating_add(1);
        }
    }

    Ok((sloc, total_bytes))
}
