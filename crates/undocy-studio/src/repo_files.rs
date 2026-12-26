//! Safe, symlink-guarded local repository File Explorer helpers for Undocy Studio.
//!
//! Security invariants:
//! - Every path stays strictly inside `repo_dir` via [`validate_repo_rel_path`] + `canonicalize`
//!   containment checks; symlinks/junctions are skipped on list and rejected on read/write.
//! - Reads are bounded to [`MAX_READ_BYTES`] (`256 KiB`) for text with binary NUL detection,
//!   and [`MAX_IMAGE_BYTES`] (`2 MiB`) for magic-byte-verified raster image previews.
//! - Writes require `confirm == true`, reject binary/oversized payloads, and write atomically
//!   via sibling temp file + rename.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{StudioError, validate_repo_rel_path};

const MAX_READ_BYTES: usize = 256 * 1024;
const MAX_IMAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_WRITE_BYTES: usize = 256 * 1024;
const MAX_HISTORY_SNAPSHOTS: usize = 10;
const EDIT_HISTORY_DIR_NAME: &str = "edit_history";
const DEFAULT_MAX_ENTRIES: usize = 400;
const HARD_MAX_ENTRIES: usize = 1_000;

static FS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const DEFAULT_IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "target-linux",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".next",
    "dist",
    "build",
];

/// Single directory or file entry returned by [`list_repo_tree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoFsEntry {
    /// Entry basename.
    pub name: String,
    /// Normalized repo-relative POSIX path.
    pub rel_path: String,
    /// True for directories, false for regular files.
    pub is_dir: bool,
    /// File size in bytes (`0` for directories).
    pub size_bytes: u64,
    /// Lowercase extension without leading dot (empty if none/directory).
    pub ext: String,
    /// True when the directory is a noisy build/cache dir skipped by default.
    pub ignored: bool,
}

/// Directory listing payload returned by [`list_repo_tree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoFsListing {
    /// Normalized repo-relative directory path (`""` for repo root).
    pub rel_dir: String,
    /// Sorted entries (directories first, then files case-insensitively).
    pub entries: Vec<RepoFsEntry>,
    /// True when directory contained more entries than `max_entries`.
    pub truncated: bool,
}

/// Bounded file read payload returned by [`read_repo_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoFileContent {
    /// Normalized repo-relative POSIX path.
    pub rel_path: String,
    /// Entry basename.
    pub name: String,
    /// Lowercase extension without leading dot.
    pub ext: String,
    /// Full file size on disk in bytes.
    pub size_bytes: u64,
    /// True when file appears to be binary (contains NUL bytes or is an image preview).
    pub is_binary: bool,
    /// True when file is Markdown (`.md` or `.markdown`).
    pub is_markdown: bool,
    /// True when file is a supported raster image extension (`.png`, `.jpg`, `.webp`, etc.).
    #[serde(default)]
    pub is_image: bool,
    /// Verified image MIME type when magic bytes match a supported raster format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_mime: Option<String>,
    /// Base64 `data:<mime>;base64,...` URI for safe inline preview when `<= MAX_IMAGE_BYTES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_data_url: Option<String>,
    /// True when file exceeded its read cap (`256 KiB` text, `2 MiB` image).
    pub truncated: bool,
    /// BLAKE3 hex digest of the raw on-disk bytes (empty when truncated).
    #[serde(default)]
    pub content_hash: String,
    /// UTF-8 lossy decoded text content (empty when `is_binary == true`).
    pub content: String,
}

fn is_image_ext(ext: &str) -> bool {
    matches!(
        ext,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "ico" | "avif"
    )
}

/// Sniff raster image format from real magic bytes so spoofed extensions never render as images.
fn sniff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if bytes.starts_with(b"BM") {
        return Some("image/bmp");
    }
    if bytes.len() >= 4 && &bytes[0..4] == b"\x00\x00\x01\x00" {
        return Some("image/x-icon");
    }
    if bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && matches!(&bytes[8..12], b"avif" | b"avis" | b"mif1" | b"msf1")
    {
        return Some("image/avif");
    }
    None
}

/// Zero-dependency RFC 4648 base64 encoder for inline raster image previews.
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn ensure_contained_path_with_root(
    repo_dir: &Path,
    rel: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf), StudioError> {
    if !repo_dir.is_dir() {
        return Err(StudioError::NotGitRepo(
            repo_dir.to_string_lossy().replace('\\', "/"),
        ));
    }
    let clean = validate_repo_rel_path(rel)?;
    let canon_root = fs::canonicalize(repo_dir)?;
    let mut cursor = repo_dir.to_path_buf();
    let mut deepest_existing = repo_dir.to_path_buf();

    // Walk every component from `repo_dir` down so symlinks/NTFS junctions in intermediate
    // directories are rejected before `fs::create_dir_all` can ever touch outside the repo.
    for seg in clean.split('/') {
        cursor.push(seg);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(StudioError::InvalidInput(format!(
                        "refusing to traverse symlink or reparse point: {clean}"
                    )));
                }
                deepest_existing = cursor.clone();
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(StudioError::Io(err)),
        }
    }

    let canon_ancestor = fs::canonicalize(&deepest_existing)?;
    if !canon_ancestor.starts_with(&canon_root) {
        return Err(StudioError::InvalidInput(format!(
            "path escaped repository root: {clean}"
        )));
    }
    Ok((canon_root, repo_dir.join(&clean)))
}

fn ensure_contained_path(repo_dir: &Path, rel: &str) -> Result<std::path::PathBuf, StudioError> {
    let (_canon_root, candidate) = ensure_contained_path_with_root(repo_dir, rel)?;
    Ok(candidate)
}

fn blake3_file_hex(path: &Path) -> Result<String, StudioError> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn is_ignored_dir_name(name: &str) -> bool {
    DEFAULT_IGNORED_DIRS
        .iter()
        .any(|d| d.eq_ignore_ascii_case(name))
}

fn file_ext_lower(name: &str) -> String {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default()
}

/// List direct children of `rel_dir` inside `repo_dir` (Windows Explorer order: dirs first).
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] on traversal/symlink attempts, or I/O errors.
pub fn list_repo_tree(
    repo_dir: &Path,
    rel_dir: &str,
    show_ignored: bool,
    max_entries: usize,
) -> Result<RepoFsListing, StudioError> {
    let trimmed = rel_dir.trim().replace('\\', "/");
    let clean_dir = trimmed.trim_matches('/').to_owned();
    let target = if clean_dir.is_empty() {
        if !repo_dir.is_dir() {
            return Err(StudioError::NotGitRepo(
                repo_dir.to_string_lossy().replace('\\', "/"),
            ));
        }
        repo_dir.to_path_buf()
    } else {
        ensure_contained_path(repo_dir, &clean_dir)?
    };
    if !target.is_dir() {
        return Err(StudioError::InvalidInput(format!(
            "not a directory: {clean_dir}"
        )));
    }

    let cap = if max_entries == 0 {
        DEFAULT_MAX_ENTRIES
    } else {
        max_entries.min(HARD_MAX_ENTRIES)
    };
    let mut entries = Vec::new();
    let mut truncated = false;

    for raw in fs::read_dir(&target)? {
        let entry = match raw {
            Ok(e) => e,
            Err(_) => continue,
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_dir = ft.is_dir();
        let ignored = is_dir && is_ignored_dir_name(&name);
        if ignored && !show_ignored {
            continue;
        }
        let rel_path = if clean_dir.is_empty() {
            name.clone()
        } else {
            format!("{clean_dir}/{name}")
        };
        let size_bytes = if is_dir {
            0
        } else {
            entry.metadata().map(|m| m.len()).unwrap_or(0)
        };
        let ext = if is_dir {
            String::new()
        } else {
            file_ext_lower(&name)
        };
        entries.push(RepoFsEntry {
            name,
            rel_path,
            is_dir,
            size_bytes,
            ext,
            ignored,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
    if entries.len() > cap {
        entries.truncate(cap);
        truncated = true;
    }

    Ok(RepoFsListing {
        rel_dir: clean_dir,
        entries,
        truncated,
    })
}

/// Read up to [`MAX_READ_BYTES`] of a regular file inside `repo_dir`.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] on traversal, symlink, directory, or missing file.
pub fn read_repo_file(repo_dir: &Path, rel_path: &str) -> Result<RepoFileContent, StudioError> {
    let clean = validate_repo_rel_path(rel_path)?;
    let target = ensure_contained_path(repo_dir, &clean)?;
    let meta = fs::symlink_metadata(&target)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(StudioError::InvalidInput(format!(
            "not a readable regular file: {clean}"
        )));
    }
    let size_bytes = meta.len();
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| clean.clone());
    let ext = file_ext_lower(&name);
    let is_markdown = matches!(ext.as_str(), "md" | "markdown" | "mdx");
    let has_img_ext = is_image_ext(&ext);

    if has_img_ext && size_bytes > MAX_IMAGE_BYTES as u64 {
        return Ok(RepoFileContent {
            rel_path: clean,
            name,
            ext,
            size_bytes,
            is_binary: true,
            is_markdown: false,
            is_image: true,
            image_mime: None,
            image_data_url: None,
            truncated: true,
            content_hash: String::new(),
            content: String::new(),
        });
    }

    let read_cap = if has_img_ext {
        MAX_IMAGE_BYTES
    } else {
        MAX_READ_BYTES
    };
    let mut file = fs::File::open(&target)?;
    let mut buf = vec![0u8; read_cap + 1];
    let mut filled = 0usize;
    while filled < buf.len() {
        use std::io::Read;
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }

    if has_img_ext && filled <= MAX_IMAGE_BYTES {
        buf.truncate(filled);
        if let Some(mime) = sniff_image_mime(&buf) {
            let content_hash = blake3::hash(&buf).to_hex().to_string();
            let b64 = encode_base64(&buf);
            return Ok(RepoFileContent {
                rel_path: clean,
                name,
                ext,
                size_bytes,
                is_binary: true,
                is_markdown: false,
                is_image: true,
                image_mime: Some(mime.to_owned()),
                image_data_url: Some(format!("data:{mime};base64,{b64}")),
                truncated: false,
                content_hash,
                content: String::new(),
            });
        }
    }

    let truncated = filled > MAX_READ_BYTES;
    buf.truncate(filled.min(MAX_READ_BYTES));
    let content_hash = if truncated {
        String::new()
    } else {
        blake3::hash(&buf).to_hex().to_string()
    };

    let sample_len = buf.len().min(8 * 1024);
    let is_binary = buf[..sample_len].contains(&0u8);
    let content = if is_binary {
        String::new()
    } else {
        String::from_utf8_lossy(&buf).into_owned()
    };

    Ok(RepoFileContent {
        rel_path: clean,
        name,
        ext,
        size_bytes,
        is_binary,
        is_markdown,
        is_image: false,
        image_mime: None,
        image_data_url: None,
        truncated,
        content_hash,
        content,
    })
}

/// Validate a repository file write (confirmation, size/NUL guards, symlink/reparse containment,
/// and optimistic-concurrency `expected_hash`) without mutating disk or undo history.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] on any rejected check or hash conflict.
pub fn validate_repo_file_write(
    repo_dir: &Path,
    rel_path: &str,
    content: &str,
    confirm: bool,
    expected_hash: Option<&str>,
) -> Result<(std::path::PathBuf, std::path::PathBuf), StudioError> {
    if !confirm {
        return Err(StudioError::InvalidInput(
            "saving a repository file requires confirmation (confirm: true)".to_owned(),
        ));
    }
    if content.len() > MAX_WRITE_BYTES || content.contains('\0') {
        return Err(StudioError::InvalidInput(
            "file content must be <= 256 KiB UTF-8 text without NUL bytes".to_owned(),
        ));
    }
    let clean = validate_repo_rel_path(rel_path)?;
    let (canon_root, target) = ensure_contained_path_with_root(repo_dir, &clean)?;
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (is_symlink_or_reparse(&meta) || meta.is_dir())
    {
        return Err(StudioError::InvalidInput(format!(
            "cannot overwrite symlink, reparse point, or directory: {clean}"
        )));
    }
    if let Some(raw_expected) = expected_hash {
        let exp = raw_expected.trim().to_ascii_lowercase();
        if !exp.is_empty() {
            if !target.is_file() {
                return Err(StudioError::InvalidInput(format!(
                    "conflict: '{clean}' does not exist on disk (expected hash {exp})"
                )));
            }
            let actual = blake3_file_hex(&target)?;
            if actual != exp {
                return Err(StudioError::InvalidInput(format!(
                    "conflict: '{clean}' changed on disk (expected hash {exp}, actual hash {actual})"
                )));
            }
        }
    }
    Ok((canon_root, target))
}

/// Atomically save UTF-8 text into an existing or new regular file inside `repo_dir`.
///
/// When `expected_hash` is provided, verifies the current on-disk BLAKE3 hex digest matches
/// before modifying anything.
///
/// # Errors
/// Returns [`StudioError::InvalidInput`] if `confirm` is `false`, payload exceeds [`MAX_WRITE_BYTES`],
/// contains NUL bytes, targets a symlink/reparse point/directory, escapes `repo_dir`, or fails
/// the optimistic-concurrency `expected_hash` check.
pub fn write_repo_file(
    repo_dir: &Path,
    rel_path: &str,
    content: &str,
    confirm: bool,
    expected_hash: Option<&str>,
) -> Result<u64, StudioError> {
    let (canon_root, target) =
        validate_repo_file_write(repo_dir, rel_path, content, confirm, expected_hash)?;
    let Some(parent) = target.parent() else {
        return Err(StudioError::InvalidInput("missing parent path".to_owned()));
    };
    fs::create_dir_all(parent)?;
    let canon_parent = fs::canonicalize(parent)?;
    if !canon_parent.starts_with(&canon_root) {
        return Err(StudioError::InvalidInput(
            "parent path escaped repository root after directory creation".to_owned(),
        ));
    }

    let seq = FS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_owned());
    let tmp = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));
    {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    crate::replace_file_atomic(&tmp, &target)?;
    Ok(content.len() as u64)
}

/// One bounded pre-save revision stored strictly under `<hub>/<slug>/studio/edit_history/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditSnapshot {
    /// Deterministic snapshot id (`<ms>-<seq>`).
    pub id: String,
    /// Unix epoch timestamp in milliseconds when the snapshot was captured.
    pub saved_at_ms: u64,
    /// UTF-8 byte length of `content`.
    pub size_bytes: u64,
    /// Number of lines in `content`.
    pub line_count: usize,
    /// Previous UTF-8 file text prior to overwrite.
    pub content: String,
}

fn history_file_path(studio_dir: &Path, clean_rel: &str) -> std::path::PathBuf {
    let key = blake3::hash(clean_rel.as_bytes()).to_hex();
    studio_dir
        .join(EDIT_HISTORY_DIR_NAME)
        .join(format!("{key}.json"))
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Record the previous content of `rel_path` inside `<studio_dir>/edit_history/` (max 10 revisions).
///
/// Target repository files are never touched by snapshot storage.
///
/// # Errors
/// Returns [`StudioError`] on invalid paths or filesystem/JSON failures.
pub fn record_edit_snapshot(
    studio_dir: &Path,
    rel_path: &str,
    previous_content: &str,
) -> Result<Option<EditSnapshot>, StudioError> {
    if previous_content.len() > MAX_WRITE_BYTES || previous_content.contains('\0') {
        return Ok(None);
    }
    let clean = validate_repo_rel_path(rel_path)?;
    let path = history_file_path(studio_dir, &clean);
    let mut items = list_edit_snapshots(studio_dir, &clean).unwrap_or_default();
    if items
        .first()
        .is_some_and(|head| head.content == previous_content)
    {
        return Ok(None);
    }
    let saved_at_ms = now_unix_ms();
    let seq = FS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let snap = EditSnapshot {
        id: format!("{saved_at_ms}-{seq}"),
        saved_at_ms,
        size_bytes: previous_content.len() as u64,
        line_count: previous_content.lines().count().max(1),
        content: previous_content.to_owned(),
    };
    items.insert(0, snap.clone());
    items.truncate(MAX_HISTORY_SNAPSHOTS);

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec(&items)?;
    let pid = std::process::id();
    let tmp = path.with_extension(format!("json.{pid}.{seq}.tmp"));
    {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(&json)?;
        f.sync_all()?;
    }
    crate::replace_file_atomic(&tmp, &path)?;
    Ok(Some(snap))
}

/// Return recent pre-save snapshots (newest first, up to 10) for `rel_path`.
///
/// # Errors
/// Returns [`StudioError`] on invalid paths or unreadable JSON.
pub fn list_edit_snapshots(
    studio_dir: &Path,
    rel_path: &str,
) -> Result<Vec<EditSnapshot>, StudioError> {
    let clean = validate_repo_rel_path(rel_path)?;
    let path = history_file_path(studio_dir, &clean);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read(&path)?;
    let mut items: Vec<EditSnapshot> = serde_json::from_slice(&raw)?;
    items.truncate(MAX_HISTORY_SNAPSHOTS);
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_snapshots_dedup_and_cap_at_ten() {
        let studio = tempfile::tempdir().unwrap();
        for i in 0..13 {
            record_edit_snapshot(studio.path(), "docs/guide.md", &format!("v{i}\n")).unwrap();
        }
        // Duplicate of newest is ignored.
        assert!(
            record_edit_snapshot(studio.path(), "docs/guide.md", "v12\n")
                .unwrap()
                .is_none()
        );
        let list = list_edit_snapshots(studio.path(), "docs/guide.md").unwrap();
        assert_eq!(list.len(), MAX_HISTORY_SNAPSHOTS);
        assert_eq!(list[0].content, "v12\n");
        assert_eq!(list[9].content, "v3\n");
        assert!(
            list_edit_snapshots(studio.path(), "missing.md")
                .unwrap()
                .is_empty()
        );
        assert!(list_edit_snapshots(studio.path(), "../escape.md").is_err());
    }

    #[test]
    fn list_read_write_repo_files_enforce_containment_and_confirm() {
        let repo = tempfile::tempdir().unwrap();
        fs::create_dir_all(repo.path().join("docs")).unwrap();
        fs::create_dir_all(repo.path().join("node_modules/pkg")).unwrap();
        fs::write(repo.path().join("docs/README.md"), "# Hello\nWorld\n").unwrap();
        fs::write(repo.path().join("bin.dat"), [0u8, 1, 2, 3]).unwrap();

        let root = list_repo_tree(repo.path(), "", false, 100).unwrap();
        assert!(root.entries.iter().any(|e| e.name == "docs" && e.is_dir));
        assert!(!root.entries.iter().any(|e| e.name == "node_modules"));

        let root_all = list_repo_tree(repo.path(), "", true, 100).unwrap();
        assert!(root_all.entries.iter().any(|e| e.name == "node_modules"));

        let md = read_repo_file(repo.path(), "docs/README.md").unwrap();
        assert!(md.is_markdown);
        assert!(!md.is_binary);
        assert!(md.content.contains("# Hello"));

        let bin = read_repo_file(repo.path(), "bin.dat").unwrap();
        assert!(bin.is_binary);
        assert!(bin.content.is_empty());

        // Traversal rejected.
        assert!(list_repo_tree(repo.path(), "../", false, 10).is_err());
        assert!(read_repo_file(repo.path(), "../escape.txt").is_err());

        // Write requires confirm: true.
        assert!(write_repo_file(repo.path(), "docs/README.md", "# Blocked", false, None).is_err());
        let written =
            write_repo_file(repo.path(), "docs/README.md", "# Updated\n", true, None).unwrap();
        assert_eq!(written, 10);
        let updated = read_repo_file(repo.path(), "docs/README.md").unwrap();
        assert_eq!(updated.content, "# Updated\n");
        assert_eq!(
            updated.content_hash,
            blake3::hash(b"# Updated\n").to_hex().to_string()
        );

        // Optimistic-concurrency conflict detection (`H-14`).
        assert!(
            write_repo_file(
                repo.path(),
                "docs/README.md",
                "# Stale\n",
                true,
                Some("0000deadbeef")
            )
            .is_err()
        );
        assert_eq!(
            read_repo_file(repo.path(), "docs/README.md")
                .unwrap()
                .content,
            "# Updated\n"
        );
        write_repo_file(
            repo.path(),
            "docs/README.md",
            "# Matched\n",
            true,
            Some(&updated.content_hash),
        )
        .unwrap();
        assert_eq!(
            read_repo_file(repo.path(), "docs/README.md")
                .unwrap()
                .content,
            "# Matched\n"
        );
        assert!(
            write_repo_file(
                repo.path(),
                "docs/nonexistent.md",
                "new",
                true,
                Some(&updated.content_hash)
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_symlink_or_junction_ancestor_before_mkdir() {
        let outside = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        let link = repo.path().join("escape_link");

        #[cfg(windows)]
        let linked = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(outside.path())
            .status()
            .is_ok_and(|s| s.success());
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(outside.path(), &link).is_ok();

        if !linked {
            return;
        }
        let res = write_repo_file(repo.path(), "escape_link/nested/pwn.txt", "bad", true, None);
        assert!(res.is_err());
        assert!(!outside.path().join("nested").exists());
    }

    #[test]
    fn reads_png_image_as_data_url_and_caps_at_two_mib() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");

        let repo = tempfile::tempdir().unwrap();
        // Minimal valid 1x1 PNG bytes.
        let png_bytes: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
            0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        fs::write(repo.path().join("mini.png"), png_bytes).unwrap();
        let img = read_repo_file(repo.path(), "mini.png").unwrap();
        assert!(img.is_image);
        assert!(img.is_binary);
        assert!(!img.truncated);
        assert_eq!(img.image_mime.as_deref(), Some("image/png"));
        assert!(
            img.image_data_url
                .as_deref()
                .is_some_and(|u| u.starts_with("data:image/png;base64,iVBORw0KGgo"))
        );

        // Spoofed extension containing text falls back safely to plain text mode.
        fs::write(repo.path().join("fake.png"), "not a real png").unwrap();
        let fake = read_repo_file(repo.path(), "fake.png").unwrap();
        assert!(!fake.is_image);
        assert!(!fake.is_binary);
        assert!(fake.image_data_url.is_none());
        assert_eq!(fake.content, "not a real png");

        // Oversized raster image stops early without allocating the full file.
        let mut big = vec![0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        big.resize(MAX_IMAGE_BYTES + 16, 0u8);
        fs::write(repo.path().join("huge.png"), &big).unwrap();
        let huge = read_repo_file(repo.path(), "huge.png").unwrap();
        assert!(huge.is_image);
        assert!(huge.truncated);
        assert!(huge.image_data_url.is_none());
    }
}
