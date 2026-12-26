//! Error types for filesystem sandboxing and deterministic I/O.

use std::error::Error;
use std::fmt;
use std::io;
use std::path::PathBuf;

/// Errors returned by `ur-fs` operations.
#[derive(Debug)]
pub enum FsError {
    /// A path violated jail containment, symlink safety, or Windows path rules.
    PathViolation(String),
    /// An underlying operating system I/O error occurred.
    Io {
        /// Path associated with the failed I/O operation.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: io::Error,
    },
    /// A file exceeded the configured maximum byte limit.
    FileTooLarge {
        /// Path of the oversized file.
        path: PathBuf,
        /// Observed byte size of the file.
        size: u64,
        /// Configured maximum byte limit.
        limit: u64,
    },
}

impl FsError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathViolation(msg) => write!(f, "path violation: {msg}"),
            Self::Io { path, source } => {
                write!(f, "I/O error at '{}': {source}", path.display())
            }
            Self::FileTooLarge { path, size, limit } => write!(
                f,
                "file '{}' exceeds size limit ({size} bytes > {limit} bytes)",
                path.display()
            ),
        }
    }
}

impl Error for FsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::PathViolation(_) | Self::FileTooLarge { .. } => None,
        }
    }
}
