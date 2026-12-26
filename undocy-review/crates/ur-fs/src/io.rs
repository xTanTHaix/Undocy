//! UTF-8 BOM stripping, bounded file reads, and atomic writes with retry.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::FsError;

/// UTF-8 Byte Order Mark bytes (`U+FEFF`).
const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Maximum number of rename attempts on transient access/sharing errors.
const MAX_RENAME_ATTEMPTS: usize = 8;

/// Initial exponential backoff delay for Win32 sharing-violation retries.
const INITIAL_RETRY_BACKOFF_MS: u64 = 5;

/// Process-local monotonic counter ensuring unique temporary file names.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Strips a leading UTF-8 BOM (`0xEF 0xBB 0xBF`) if present.
///
/// Returns `(stripped_slice, had_bom)`.
#[must_use]
pub fn strip_utf8_bom(bytes: &[u8]) -> (&[u8], bool) {
    if let Some(rest) = bytes.strip_prefix(&UTF8_BOM) {
        (rest, true)
    } else {
        (bytes, false)
    }
}

/// Reads a file completely into memory while enforcing a hard byte limit.
///
/// Checks metadata size first to avoid unnecessary allocation, then reads via
/// a bounded reader so concurrent file growth cannot bypass `max_bytes`.
pub fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, FsError> {
    let file = File::open(path).map_err(|e| FsError::io(path, e))?;
    let meta = file.metadata().map_err(|e| FsError::io(path, e))?;
    let reported_size = meta.len();

    if reported_size > max_bytes {
        return Err(FsError::FileTooLarge {
            path: path.to_path_buf(),
            size: reported_size,
            limit: max_bytes,
        });
    }

    // Cap initial capacity to avoid trusting anomalous metadata sizes blindly.
    let initial_cap = usize::try_from(reported_size.min(16 * 1024 * 1024)).unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);

    if max_bytes < u64::MAX {
        let mut reader = file.take(max_bytes + 1);
        reader
            .read_to_end(&mut buf)
            .map_err(|e| FsError::io(path, e))?;
        let actual_size = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if actual_size > max_bytes {
            return Err(FsError::FileTooLarge {
                path: path.to_path_buf(),
                size: actual_size,
                limit: max_bytes,
            });
        }
    } else {
        let mut reader = file;
        reader
            .read_to_end(&mut buf)
            .map_err(|e| FsError::io(path, e))?;
    }

    Ok(buf)
}

/// Strips any UTF-8 BOM and decodes bytes to a `String`, replacing invalid
/// UTF-8 sequences with `U+FFFD`.
///
/// Returns `(decoded_text, had_bom, had_invalid_utf8)`.
#[must_use]
pub fn decode_utf8_lossy_stripped(bytes: &[u8]) -> (String, bool, bool) {
    let (body, had_bom) = strip_utf8_bom(bytes);
    match std::str::from_utf8(body) {
        Ok(valid) => (valid.to_owned(), had_bom, false),
        Err(_) => (String::from_utf8_lossy(body).into_owned(), had_bom, true),
    }
}

/// Atomically writes `data` to `target` using a unique sibling temporary file,
/// `sync_all`, and rename with Win32 sharing-violation exponential backoff.
///
/// Creates missing parent directories automatically and removes the temporary
/// file if any step fails.
pub fn atomic_write_bytes(target: &Path, data: &[u8]) -> Result<(), FsError> {
    let parent = match target.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };

    if !parent.as_os_str().is_empty() && parent != Path::new(".") {
        fs::create_dir_all(parent).map_err(|e| FsError::io(parent, e))?;
    }

    let (tmp_path, mut tmp_file) = create_unique_temp_file(parent, target)?;

    let write_result = (|| -> Result<(), FsError> {
        tmp_file
            .write_all(data)
            .map_err(|e| FsError::io(&tmp_path, e))?;
        tmp_file.sync_all().map_err(|e| FsError::io(&tmp_path, e))?;
        // Close the file handle before renaming; Windows forbids replacing or
        // moving files with open handles lacking FILE_SHARE_DELETE.
        drop(tmp_file);
        rename_with_retry(&tmp_path, target)
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }

    Ok(())
}

/// Atomically writes UTF-8 text to `target`.
pub fn atomic_write_str(target: &Path, data: &str) -> Result<(), FsError> {
    atomic_write_bytes(target, data.as_bytes())
}

fn create_unique_temp_file(parent: &Path, target: &Path) -> Result<(PathBuf, File), FsError> {
    let stem = target.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    for _ in 0..64 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{stem}.{pid}.{seq}.{nanos}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(FsError::io(candidate, e)),
        }
    }

    Err(FsError::io(
        target,
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file after 64 attempts",
        ),
    ))
}

fn rename_with_retry(src: &Path, dst: &Path) -> Result<(), FsError> {
    let mut backoff_ms = INITIAL_RETRY_BACKOFF_MS;

    for attempt in 0..MAX_RENAME_ATTEMPTS {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let retryable = is_retryable_rename_error(&err);
                if !retryable || attempt + 1 == MAX_RENAME_ATTEMPTS {
                    return Err(FsError::io(dst, err));
                }
                thread::sleep(Duration::from_millis(backoff_ms));
                backoff_ms = backoff_ms.saturating_mul(2);
            }
        }
    }

    Err(FsError::io(
        dst,
        io::Error::other("rename retry loop terminated unexpectedly"),
    ))
}

fn is_retryable_rename_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }
    // Win32 ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33).
    matches!(err.raw_os_error(), Some(5 | 32 | 33))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryable_error_classification_matches_win32_codes() {
        assert!(is_retryable_rename_error(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "denied"
        )));
        assert!(is_retryable_rename_error(&io::Error::from_raw_os_error(5)));
        assert!(is_retryable_rename_error(&io::Error::from_raw_os_error(32)));
        assert!(is_retryable_rename_error(&io::Error::from_raw_os_error(33)));
        assert!(!is_retryable_rename_error(&io::Error::new(
            io::ErrorKind::NotFound,
            "missing"
        )));
    }
}
