//! Canonical path sandboxing and Windows path hazard enforcement.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

use crate::error::FsError;

/// Maximum symlink expansions allowed while resolving a single path.
const MAX_SYMLINK_HOPS: usize = 40;

/// Checks whether a raw path string violates Windows safety constraints.
///
/// Rejects NUL bytes, UNC paths (`\\server\share`, `//server/share`,
/// `\\?\UNC\...`), Windows device/verbatim prefixes (`\\.\...`, `\\?\...`),
/// drive-relative paths (`C:foo`), NTFS alternate data streams (any `:` beyond
/// an optional leading `X:\` or `X:/` drive prefix), `.git/hooks` segments
/// (case-insensitive, including trailing dot/space trimming and lexical `..`
/// resolution), and reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`,
/// `COM1`..`COM9`, `LPT1`..`LPT9`).
///
/// Returns `Some(reason)` when forbidden, or `None` when allowed.
#[must_use]
pub fn is_forbidden_windows_path(raw: &str) -> Option<&'static str> {
    if raw.contains('\0') {
        return Some("path contains NUL byte");
    }

    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && is_sep(bytes[0]) && is_sep(bytes[1]) {
        return Some(classify_double_slash_prefix(&bytes[2..]));
    }

    let has_leading_drive = is_absolute_drive_prefix(raw);
    let mut normalized_segments: Vec<&str> = Vec::new();

    for (idx, seg) in raw.split(['/', '\\']).enumerate() {
        if idx == 0 && has_leading_drive {
            continue;
        }
        if seg.contains(':') {
            return Some("NTFS alternate data stream or colon in path component is forbidden");
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        if is_reserved_windows_device_name(seg) {
            return Some("Windows reserved device name is forbidden");
        }
        if seg == ".." {
            let _ = normalized_segments.pop();
            continue;
        }
        if let Some(prev) = normalized_segments.last() {
            if is_git_hooks_pair(prev, seg) {
                return Some(".git/hooks path is forbidden");
            }
        }
        normalized_segments.push(seg);
    }

    None
}

/// Canonical directory jail enforcing containment and cross-platform path rules.
#[derive(Debug, Clone)]
pub struct PathJail {
    root: PathBuf,
    root_comps: Vec<NormComp>,
}

impl PathJail {
    /// Creates a new `PathJail` rooted at `root`.
    ///
    /// Canonicalizes `root`, verifies it is a directory, and strips any local
    /// drive verbatim prefix (`\\?\C:\...`) on Windows for clean comparisons
    /// and returned paths.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, FsError> {
        let root_ref = root.as_ref();
        if let Some(s) = root_ref.to_str() {
            if s.is_empty() {
                return Err(FsError::PathViolation("jail root path is empty".to_owned()));
            }
            if s.contains('\0') {
                return Err(FsError::PathViolation(
                    "jail root path contains NUL byte".to_owned(),
                ));
            }
        }

        let canonical = fs::canonicalize(root_ref).map_err(|e| FsError::io(root_ref, e))?;
        let cleaned = strip_verbatim_drive(canonical);
        let meta = fs::metadata(&cleaned).map_err(|e| FsError::io(&cleaned, e))?;
        if !meta.is_dir() {
            return Err(FsError::PathViolation(format!(
                "jail root '{}' is not a directory",
                cleaned.display()
            )));
        }

        let root_comps = normalize_components(&cleaned);
        Ok(Self {
            root: cleaned,
            root_comps,
        })
    }

    /// Returns the canonical root directory of this jail.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Validates a relative path strictly inside this jail.
    ///
    /// Blocks empty strings, NUL bytes, UNC/device prefixes, any `:` (NTFS ADS
    /// or drive letters), `.git/hooks` (case-insensitive), absolute/rooted
    /// paths, `..` escaping root, symlink escapes, and symlink loops. For
    /// non-existing target paths, resolves existing ancestors and validates
    /// containment and remaining component cleanliness.
    pub fn validate_relative(&self, rel: &str) -> Result<PathBuf, FsError> {
        if rel.is_empty() {
            return Err(FsError::PathViolation("empty relative path".to_owned()));
        }
        if let Some(reason) = is_forbidden_windows_path(rel) {
            return Err(FsError::PathViolation(format!("{reason}: '{rel}'")));
        }
        if starts_with_sep(rel) {
            return Err(FsError::PathViolation(format!(
                "absolute or rooted path is forbidden in validate_relative: '{rel}'"
            )));
        }
        if has_leading_drive_letter(rel) {
            return Err(FsError::PathViolation(format!(
                "drive-prefixed path is forbidden in validate_relative: '{rel}'"
            )));
        }
        let rel_path = Path::new(rel);
        if rel_path.is_absolute() || rel_path.has_root() {
            return Err(FsError::PathViolation(format!(
                "absolute or rooted path is forbidden in validate_relative: '{rel}'"
            )));
        }
        if rel.contains(':') {
            return Err(FsError::PathViolation(format!(
                "colon is forbidden in relative path: '{rel}'"
            )));
        }

        let mut remaining: VecDeque<String> = VecDeque::new();
        for seg in rel.split(['/', '\\']) {
            if !seg.is_empty() {
                remaining.push_back(seg.to_owned());
            }
        }

        self.resolve_and_verify(self.root.clone(), remaining)
    }

    /// Validates a relative or absolute path against this jail.
    ///
    /// Allows valid absolute Windows drive paths (`C:\...`) and POSIX paths
    /// (`/abs/...`) that resolve strictly inside the jail root, while still
    /// blocking UNC paths, device/verbatim prefixes, NTFS ADS beyond the
    /// leading drive colon, `.git/hooks`, escapes, and symlink loops.
    pub fn validate_path(&self, path: impl AsRef<Path>) -> Result<PathBuf, FsError> {
        let path_ref = path.as_ref();
        let raw = path_ref
            .to_str()
            .ok_or_else(|| FsError::PathViolation("path is not valid UTF-8".to_owned()))?;
        if raw.is_empty() {
            return Err(FsError::PathViolation("empty path".to_owned()));
        }
        if let Some(reason) = is_forbidden_windows_path(raw) {
            return Err(FsError::PathViolation(format!("{reason}: '{raw}'")));
        }

        if is_absolute_drive_prefix(raw) {
            #[cfg(windows)]
            {
                let drive = char::from(raw.as_bytes()[0].to_ascii_uppercase());
                let anchor = PathBuf::from(format!("{drive}:\\"));
                let mut remaining: VecDeque<String> = VecDeque::new();
                for seg in raw[3..].split(['/', '\\']) {
                    if !seg.is_empty() {
                        remaining.push_back(seg.to_owned());
                    }
                }
                return self.resolve_and_verify(anchor, remaining);
            }
            #[cfg(not(windows))]
            {
                return Err(FsError::PathViolation(format!(
                    "Windows drive path is not valid on this platform: '{raw}'"
                )));
            }
        }

        if starts_with_sep(raw) {
            #[cfg(windows)]
            {
                return Err(FsError::PathViolation(format!(
                    "drive-relative rooted path is forbidden: '{raw}'"
                )));
            }
            #[cfg(not(windows))]
            {
                if raw.starts_with('\\') {
                    return Err(FsError::PathViolation(format!(
                        "backslash-rooted path is forbidden: '{raw}'"
                    )));
                }
                let anchor = PathBuf::from("/");
                let mut remaining: VecDeque<String> = VecDeque::new();
                for seg in raw[1..].split(['/', '\\']) {
                    if !seg.is_empty() {
                        remaining.push_back(seg.to_owned());
                    }
                }
                return self.resolve_and_verify(anchor, remaining);
            }
        }

        self.validate_relative(raw)
    }

    /// Validates `path` inside this jail and returns its jail-relative POSIX
    /// path using `/` separators.
    ///
    /// Accepts local verbatim drive prefixes (`\\?\C:\...`) produced by
    /// `std::fs::canonicalize` before delegating to [`Self::validate_path`].
    pub fn relative_posix(&self, path: &Path) -> Result<String, FsError> {
        let stripped = strip_verbatim_drive_ref(path);
        let resolved = self.validate_path(&stripped)?;
        self.relative_posix_resolved(&resolved)
    }

    pub(crate) fn relative_posix_resolved(&self, resolved: &Path) -> Result<String, FsError> {
        let cand_comps = normalize_components(resolved);
        if !comps_start_with(&cand_comps, &self.root_comps) {
            return Err(FsError::PathViolation(format!(
                "path '{}' escapes jail root '{}'",
                resolved.display(),
                self.root.display()
            )));
        }

        let raw_comps: Vec<Component<'_>> = resolved.components().collect();
        if raw_comps.len() < self.root_comps.len() {
            return Err(FsError::PathViolation(format!(
                "path '{}' escapes jail root '{}'",
                resolved.display(),
                self.root.display()
            )));
        }

        let mut parts: Vec<String> = Vec::with_capacity(raw_comps.len() - self.root_comps.len());
        for comp in &raw_comps[self.root_comps.len()..] {
            match comp {
                Component::Normal(os) => {
                    let s = os.to_str().ok_or_else(|| {
                        FsError::PathViolation(format!(
                            "non-UTF-8 component in path '{}'",
                            resolved.display()
                        ))
                    })?;
                    parts.push(s.to_owned());
                }
                _ => {
                    return Err(FsError::PathViolation(format!(
                        "unexpected non-normal suffix component in '{}'",
                        resolved.display()
                    )));
                }
            }
        }

        Ok(parts.join("/"))
    }

    fn resolve_and_verify(
        &self,
        mut current: PathBuf,
        mut remaining: VecDeque<String>,
    ) -> Result<PathBuf, FsError> {
        let mut symlink_hops: usize = 0;

        while let Some(seg) = remaining.pop_front() {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                let _ = current.pop();
                continue;
            }
            validate_single_component(&seg)?;

            let next = current.join(&seg);
            match fs::symlink_metadata(&next) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        symlink_hops += 1;
                        if symlink_hops > MAX_SYMLINK_HOPS {
                            return Err(FsError::PathViolation(format!(
                                "symlink loop detected while resolving '{}'",
                                next.display()
                            )));
                        }
                        let target = fs::read_link(&next).map_err(|e| FsError::io(&next, e))?;
                        apply_symlink_target(&mut current, &mut remaining, &target)?;
                    } else {
                        let canon = fs::canonicalize(&next).map_err(|e| FsError::io(&next, e))?;
                        current = strip_verbatim_drive(canon);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    current = next;
                }
                Err(err) => {
                    return Err(FsError::io(&next, err));
                }
            }
        }

        let cand_comps = normalize_components(&current);
        if !comps_start_with(&cand_comps, &self.root_comps) {
            return Err(FsError::PathViolation(format!(
                "path '{}' escapes jail root '{}'",
                current.display(),
                self.root.display()
            )));
        }

        if has_git_hooks_in_suffix(&current, self.root_comps.len()) {
            return Err(FsError::PathViolation(format!(
                ".git/hooks path is forbidden: '{}'",
                current.display()
            )));
        }

        Ok(current)
    }
}

/// Returns a deterministic comparison key for a canonical path, applying case
/// folding on Windows and stripping local `\\?\` verbatim drive prefixes.
pub(crate) fn normalize_compare_key(path: &Path) -> String {
    let cleaned = strip_verbatim_drive_ref(path);
    let comps = normalize_components(&cleaned);
    let mut key = String::new();
    for (idx, comp) in comps.iter().enumerate() {
        if idx > 0 {
            key.push('/');
        }
        match comp {
            NormComp::Prefix(p) => key.push_str(p),
            NormComp::RootDir => key.push('/'),
            NormComp::Normal(os) => key.push_str(&os.to_string_lossy()),
        }
    }
    key
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NormComp {
    Prefix(String),
    RootDir,
    Normal(OsString),
}

fn normalize_components(path: &Path) -> Vec<NormComp> {
    let mut out = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => {
                out.push(NormComp::Prefix(normalize_prefix(prefix.kind())))
            }
            Component::RootDir => out.push(NormComp::RootDir),
            Component::CurDir | Component::ParentDir => {}
            Component::Normal(os) => {
                #[cfg(windows)]
                {
                    let norm = match os.to_str() {
                        Some(s) => OsString::from(s.to_lowercase()),
                        None => os.to_os_string(),
                    };
                    out.push(NormComp::Normal(norm));
                }
                #[cfg(not(windows))]
                {
                    out.push(NormComp::Normal(os.to_os_string()));
                }
            }
        }
    }
    out
}

fn normalize_prefix(kind: Prefix<'_>) -> String {
    match kind {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
            format!("disk:{}", char::from(drive.to_ascii_lowercase()))
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => format!(
            "unc:{}:{}",
            server.to_string_lossy().to_lowercase(),
            share.to_string_lossy().to_lowercase()
        ),
        Prefix::Verbatim(name) => format!("verb:{}", name.to_string_lossy().to_lowercase()),
        Prefix::DeviceNS(name) => format!("dev:{}", name.to_string_lossy().to_lowercase()),
    }
}

fn comps_start_with(candidate: &[NormComp], root: &[NormComp]) -> bool {
    candidate.len() >= root.len() && candidate[..root.len()] == *root
}

fn has_git_hooks_in_suffix(resolved: &Path, root_comp_len: usize) -> bool {
    let comps: Vec<Component<'_>> = resolved.components().collect();
    if comps.len() <= root_comp_len {
        return false;
    }

    let mut prev: Option<String> = None;
    for comp in &comps[root_comp_len..] {
        if let Component::Normal(os) = comp {
            let cur = os.to_string_lossy().into_owned();
            if let Some(ref p) = prev {
                if is_git_hooks_pair(p, &cur) {
                    return true;
                }
            }
            prev = Some(cur);
        }
    }
    false
}

fn validate_single_component(seg: &str) -> Result<(), FsError> {
    if seg.contains('\0') {
        return Err(FsError::PathViolation(
            "path component contains NUL byte".to_owned(),
        ));
    }
    if seg.contains(':') {
        return Err(FsError::PathViolation(format!(
            "NTFS alternate data stream or colon in path component is forbidden: '{seg}'"
        )));
    }
    if is_reserved_windows_device_name(seg) {
        return Err(FsError::PathViolation(format!(
            "Windows reserved device name is forbidden: '{seg}'"
        )));
    }
    Ok(())
}

fn apply_symlink_target(
    current: &mut PathBuf,
    remaining: &mut VecDeque<String>,
    target: &Path,
) -> Result<(), FsError> {
    let raw_owned = target
        .to_str()
        .ok_or_else(|| FsError::PathViolation("symlink target is not valid UTF-8".to_owned()))?
        .to_owned();
    if raw_owned.contains('\0') {
        return Err(FsError::PathViolation(
            "symlink target contains NUL byte".to_owned(),
        ));
    }

    // Windows directory junctions return verbatim `\\?\C:\...` targets from
    // `read_link`; strip local drive verbatim prefix while still rejecting
    // `\\?\UNC\...`, `\\.\...`, and plain UNC targets.
    let raw = strip_verbatim_drive_str(&raw_owned);
    if let Some(reason) = is_forbidden_windows_path(raw) {
        return Err(FsError::PathViolation(format!(
            "symlink target rejected ({reason}): '{raw}'"
        )));
    }

    let tail: &str;
    if is_absolute_drive_prefix(raw) {
        #[cfg(windows)]
        {
            let drive = char::from(raw.as_bytes()[0].to_ascii_uppercase());
            *current = PathBuf::from(format!("{drive}:\\"));
            tail = &raw[3..];
        }
        #[cfg(not(windows))]
        {
            return Err(FsError::PathViolation(format!(
                "symlink target uses Windows drive prefix on non-Windows platform: '{raw}'"
            )));
        }
    } else if starts_with_sep(raw) {
        #[cfg(windows)]
        {
            let root_prefix = current
                .components()
                .next()
                .and_then(|comp| match comp {
                    Component::Prefix(p) => match p.kind() {
                        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => Some(PathBuf::from(format!(
                            "{}:\\",
                            char::from(d.to_ascii_uppercase())
                        ))),
                        _ => None,
                    },
                    _ => None,
                })
                .ok_or_else(|| {
                    FsError::PathViolation(format!(
                        "rooted symlink target lacks drive context: '{raw}'"
                    ))
                })?;
            *current = root_prefix;
            tail = &raw[1..];
        }
        #[cfg(not(windows))]
        {
            if raw.starts_with('\\') {
                return Err(FsError::PathViolation(format!(
                    "backslash-rooted symlink target is forbidden: '{raw}'"
                )));
            }
            *current = PathBuf::from("/");
            tail = &raw[1..];
        }
    } else {
        tail = raw;
    }

    let segments: Vec<&str> = tail
        .split(['/', '\\'])
        .filter(|seg| !seg.is_empty())
        .collect();
    for seg in segments.into_iter().rev() {
        remaining.push_front(seg.to_owned());
    }

    Ok(())
}

fn strip_verbatim_drive(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            let stripped = strip_verbatim_drive_str(s);
            if stripped.len() != s.len() {
                return PathBuf::from(stripped);
            }
        }
    }
    path
}

fn strip_verbatim_drive_ref(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            let stripped = strip_verbatim_drive_str(s);
            if stripped.len() != s.len() {
                return PathBuf::from(stripped);
            }
        }
    }
    path.to_path_buf()
}

fn strip_verbatim_drive_str(raw: &str) -> &str {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if is_absolute_drive_prefix(rest) {
            return rest;
        }
    }
    raw
}

fn classify_double_slash_prefix(rest: &[u8]) -> &'static str {
    if rest.len() >= 2 && rest[0] == b'?' && is_sep(rest[1]) {
        let after_q = &rest[2..];
        if after_q.len() >= 3
            && after_q[..3].eq_ignore_ascii_case(b"unc")
            && (after_q.len() == 3 || is_sep(after_q[3]))
        {
            return "extended UNC path is forbidden";
        }
        return "Windows extended-length/device prefix is forbidden";
    }
    if (rest.len() >= 2 && rest[0] == b'.' && is_sep(rest[1]))
        || (rest.len() == 1 && rest[0] == b'.')
    {
        return "Windows device namespace path is forbidden";
    }
    "UNC path is forbidden"
}

fn is_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

fn starts_with_sep(raw: &str) -> bool {
    matches!(raw.as_bytes().first().copied(), Some(b'/' | b'\\'))
}

fn has_leading_drive_letter(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn is_absolute_drive_prefix(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && is_sep(b[2])
}

fn is_git_hooks_pair(prev: &str, current: &str) -> bool {
    let prev_norm = prev.trim_end_matches(['.', ' ']);
    let cur_norm = current.trim_end_matches(['.', ' ']);
    prev_norm.eq_ignore_ascii_case(".git") && cur_norm.eq_ignore_ascii_case("hooks")
}

fn is_reserved_windows_device_name(seg: &str) -> bool {
    let trimmed = seg.trim_end_matches(['.', ' ']);
    let stem = match trimmed.split_once('.') {
        Some((prefix, _)) => prefix,
        None => trimmed,
    }
    .trim_end_matches(' ');

    if stem.len() == 3 {
        return stem.eq_ignore_ascii_case("CON")
            || stem.eq_ignore_ascii_case("PRN")
            || stem.eq_ignore_ascii_case("AUX")
            || stem.eq_ignore_ascii_case("NUL");
    }
    if stem.len() == 4 {
        let bytes = stem.as_bytes();
        let digit = bytes[3];
        if (b'1'..=b'9').contains(&digit) {
            return bytes[..3].eq_ignore_ascii_case(b"COM")
                || bytes[..3].eq_ignore_ascii_case(b"LPT");
        }
    }
    false
}
