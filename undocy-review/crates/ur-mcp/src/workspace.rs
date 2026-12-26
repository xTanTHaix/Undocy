//! Strictly read-only workspace resolution and bounded artifact loading.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use ur_core::{Finding, HotspotEntry, JsonValue, parse_json};
use ur_fs::{PathJail, decode_utf8_lossy_stripped, is_forbidden_windows_path, read_file_bounded};

use crate::codec::{
    GraphDoc, SnapshotMeta, VerdictDoc, parse_finding, parse_graph_doc, parse_hotspots,
    parse_snapshot_meta, parse_verdict_doc,
};

/// Maximum size in bytes permitted for any single review artifact file (64 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;

/// Artifact filenames read by MCP tools.
pub(crate) const FILE_VERDICT: &str = "review_verdict.json";
pub(crate) const FILE_THREADS: &str = "review_threads.jsonl";
pub(crate) const FILE_GRAPH: &str = "review_graph.json";
pub(crate) const FILE_HOTSPOTS: &str = "review_hotspots.json";
pub(crate) const FILE_META: &str = "review_meta.json";

/// Error returned when resolving a workspace or reading/parsing review artifacts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum WorkspaceError {
    NotFound(String),
    Invalid(String),
}

impl fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) | Self::Invalid(msg) => f.write_str(msg),
        }
    }
}

/// Resolves the review directory containing `required_file` without modifying disk.
///
/// Resolution order:
/// - If `explicit` is `Some(path)`, checks `<path>/<required_file>` first, then
///   `<path>/review/<required_file>` (supporting both direct review directories
///   and Hub project roots).
/// - If `explicit` is `None`, checks `default_home` (sourced from
///   `UNDOCY_WORKSPACE_HOME`), inspecting `<home>/review/<required_file>` first,
///   then `<home>/<required_file>`.
pub(crate) fn resolve_review_dir(
    explicit: Option<&str>,
    default_home: Option<&Path>,
    required_file: &str,
) -> Result<PathBuf, WorkspaceError> {
    if let Some(raw) = explicit {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(WorkspaceError::Invalid(
                "workspace path must not be empty".to_owned(),
            ));
        }
        if let Some(reason) = is_forbidden_windows_path(trimmed) {
            return Err(WorkspaceError::Invalid(format!(
                "invalid workspace path ({reason})"
            )));
        }

        let base = PathBuf::from(trimmed);
        let candidates = [base.clone(), base.join("review")];
        if let Some(found) = first_dir_containing(&candidates, required_file) {
            return Ok(found);
        }

        return Err(WorkspaceError::NotFound(format!(
            "Review artifact '{required_file}' not found under '{}' or '{}'. Run `undocy-review scan` to generate review artifacts.",
            candidates[0].display(),
            candidates[1].display()
        )));
    }

    let Some(home) = default_home else {
        return Err(WorkspaceError::NotFound(
            "No 'workspace' argument provided and UNDOCY_WORKSPACE_HOME is not set. Pass 'workspace' or set UNDOCY_WORKSPACE_HOME, and run `undocy-review scan` to generate review artifacts.".to_owned(),
        ));
    };

    if let Some(home_str) = home.to_str()
        && let Some(reason) = is_forbidden_windows_path(home_str)
    {
        return Err(WorkspaceError::Invalid(format!(
            "invalid UNDOCY_WORKSPACE_HOME path ({reason})"
        )));
    }

    let candidates = [home.join("review"), home.to_path_buf()];
    if let Some(found) = first_dir_containing(&candidates, required_file) {
        return Ok(found);
    }

    Err(WorkspaceError::NotFound(format!(
        "Review artifact '{required_file}' not found under '{}' or '{}'. Run `undocy-review scan` to generate review artifacts.",
        candidates[0].display(),
        candidates[1].display()
    )))
}

/// Reads and parses `review_verdict.json` from `review_dir`.
pub(crate) fn load_verdict(review_dir: &Path) -> Result<VerdictDoc, WorkspaceError> {
    let val = read_json_artifact(review_dir, FILE_VERDICT)?;
    parse_verdict_doc(&val).map_err(WorkspaceError::Invalid)
}

/// Reads and parses `review_hotspots.json` if present; returns `Ok(Vec::new())` if absent.
pub(crate) fn load_hotspots_optional(
    review_dir: &Path,
) -> Result<Vec<HotspotEntry>, WorkspaceError> {
    let Some(val) = read_optional_json_artifact(review_dir, FILE_HOTSPOTS)? else {
        return Ok(Vec::new());
    };
    parse_hotspots(&val).map_err(WorkspaceError::Invalid)
}

/// Reads and parses `review_threads.jsonl` from `review_dir`.
pub(crate) fn load_findings(review_dir: &Path) -> Result<Vec<Finding>, WorkspaceError> {
    let text = read_text_artifact(review_dir, FILE_THREADS)?;
    let mut findings = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let val = parse_json(line)
            .map_err(|e| WorkspaceError::Invalid(format!("{FILE_THREADS} line {line_no}: {e}")))?;
        let finding = parse_finding(&val)
            .map_err(|e| WorkspaceError::Invalid(format!("{FILE_THREADS} line {line_no}: {e}")))?;
        findings.push(finding);
    }
    Ok(findings)
}

/// Reads and parses `review_graph.json` from `review_dir`.
pub(crate) fn load_graph(review_dir: &Path) -> Result<GraphDoc, WorkspaceError> {
    let val = read_json_artifact(review_dir, FILE_GRAPH)?;
    parse_graph_doc(&val).map_err(WorkspaceError::Invalid)
}

/// Loads optional test/assertion counts and suppressions from `review_meta.json`
/// and `review_verdict.json`, gracefully defaulting missing fields to `None`.
pub(crate) fn load_optional_meta(review_dir: &Path) -> Result<SnapshotMeta, WorkspaceError> {
    let meta_val = read_optional_json_artifact(review_dir, FILE_META)?;
    let verdict_val = read_optional_json_artifact(review_dir, FILE_VERDICT)?;

    let meta = meta_val
        .as_ref()
        .map(parse_snapshot_meta)
        .unwrap_or_default();
    let verdict_meta = verdict_val
        .as_ref()
        .map(parse_snapshot_meta)
        .unwrap_or_default();

    Ok(SnapshotMeta {
        test_count: meta.test_count.or(verdict_meta.test_count),
        assert_count: meta.assert_count.or(verdict_meta.assert_count),
        suppressions: meta.suppressions.or(verdict_meta.suppressions),
    })
}

fn first_dir_containing(candidates: &[PathBuf; 2], required_file: &str) -> Option<PathBuf> {
    for dir in candidates {
        let Ok(jail) = PathJail::new(dir) else {
            continue;
        };
        let Ok(target) = jail.validate_relative(required_file) else {
            continue;
        };
        if target.is_file() {
            return Some(jail.root().to_path_buf());
        }
    }
    None
}

fn read_json_artifact(review_dir: &Path, filename: &str) -> Result<JsonValue, WorkspaceError> {
    let text = read_text_artifact(review_dir, filename)?;
    parse_json(&text).map_err(|e| WorkspaceError::Invalid(format!("{filename}: {e}")))
}

fn read_optional_json_artifact(
    review_dir: &Path,
    filename: &str,
) -> Result<Option<JsonValue>, WorkspaceError> {
    let jail = PathJail::new(review_dir).map_err(|e| WorkspaceError::Invalid(e.to_string()))?;
    let target = jail
        .validate_relative(filename)
        .map_err(|e| WorkspaceError::Invalid(e.to_string()))?;

    match std::fs::metadata(&target) {
        Ok(meta) if meta.is_file() => {
            let bytes = read_file_bounded(&target, MAX_ARTIFACT_BYTES)
                .map_err(|e| WorkspaceError::Invalid(e.to_string()))?;
            let (text, _, _) = decode_utf8_lossy_stripped(&bytes);
            let parsed = parse_json(&text)
                .map_err(|e| WorkspaceError::Invalid(format!("{filename}: {e}")))?;
            Ok(Some(parsed))
        }
        Ok(_) => Err(WorkspaceError::Invalid(format!(
            "artifact '{filename}' is not a regular file"
        ))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(WorkspaceError::Invalid(format!(
            "failed to inspect '{filename}': {err}"
        ))),
    }
}

fn read_text_artifact(review_dir: &Path, filename: &str) -> Result<String, WorkspaceError> {
    let jail = PathJail::new(review_dir).map_err(|e| WorkspaceError::Invalid(e.to_string()))?;
    let target = jail
        .validate_relative(filename)
        .map_err(|e| WorkspaceError::Invalid(e.to_string()))?;

    if !target.is_file() {
        return Err(WorkspaceError::NotFound(format!(
            "Review artifact '{filename}' not found in '{}'. Run `undocy-review scan` to generate review artifacts.",
            jail.root().display()
        )));
    }

    let bytes = read_file_bounded(&target, MAX_ARTIFACT_BYTES)
        .map_err(|e| WorkspaceError::Invalid(e.to_string()))?;
    let (text, _, _) = decode_utf8_lossy_stripped(&bytes);
    Ok(text)
}
