//! Deterministic, fail-closed redacted artifact exporters for `undocy-review`.
//!
//! All seven review artifacts pass every untrusted text field through
//! [`ur_redact::redact_text`] before rendering and are written atomically via
//! [`ur_fs::atomic_write_str`]:
//! 1. `review_verdict.json`
//! 2. `review_threads.jsonl`
//! 3. `review_graph.json` (with embedded `clones`)
//! 4. `review_hotspots.json`
//! 5. `review.sarif` (SARIF 2.1.0)
//! 6. `review_report.md`
//! 7. `review_report.html` (offline single-file XSS-safe, size-bounded)

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

mod html;
mod json_artifacts;
mod markdown;
mod redact_view;
mod sarif;

use std::path::{Path, PathBuf};

use ur_core::{CloneCluster, Finding, GraphSummary, HotspotEntry, RedactionConfig, Verdict};

pub use html::escape_html;

/// Returns the crate version string.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default byte budget for offline single-file HTML exports (150 KiB).
pub const DEFAULT_MAX_HTML_BYTES: usize = 153_600;

/// Canonical output filename for the review verdict artifact.
pub const FILE_VERDICT_JSON: &str = "review_verdict.json";
/// Canonical output filename for the redacted findings JSONL stream.
pub const FILE_THREADS_JSONL: &str = "review_threads.jsonl";
/// Canonical output filename for the dependency graph + clone clusters artifact.
pub const FILE_GRAPH_JSON: &str = "review_graph.json";
/// Canonical output filename for the hotspots artifact.
pub const FILE_HOTSPOTS_JSON: &str = "review_hotspots.json";
/// Canonical output filename for the SARIF 2.1.0 artifact.
pub const FILE_SARIF: &str = "review.sarif";
/// Canonical output filename for the Markdown report artifact.
pub const FILE_MARKDOWN: &str = "review_report.md";
/// Canonical output filename for the offline single-file HTML report artifact.
pub const FILE_HTML: &str = "review_report.html";

/// Selects which artifact subset [`export_all`] emits.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ExportFormat {
    /// Emits `review_verdict.json`, `review_threads.jsonl`, `review_graph.json`, and `review_hotspots.json`.
    Json,
    /// Emits `review_report.md`.
    Md,
    /// Emits `review.sarif`.
    Sarif,
    /// Emits `review_report.html`.
    Html,
    /// Emits all seven artifacts.
    All,
}

impl ExportFormat {
    /// Parses an export format name case-insensitively.
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" | "jsonl" => Some(Self::Json),
            "md" | "markdown" => Some(Self::Md),
            "sarif" => Some(Self::Sarif),
            "html" | "htm" => Some(Self::Html),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

/// Borrowed bundle of analysis results and safety settings for export.
#[derive(Clone, Debug)]
pub struct ExportBundle<'a> {
    pub verdict: &'a Verdict,
    pub findings: &'a [Finding],
    pub graph: &'a GraphSummary,
    pub hotspots: &'a [HotspotEntry],
    pub clones: &'a [CloneCluster],
    pub redact_cfg: &'a RedactionConfig,
    pub max_html_bytes: usize,
}

/// Renders `review_verdict.json` deterministically after passing all text through redaction.
#[must_use]
pub fn render_verdict_json(verdict: &Verdict, redact_cfg: &RedactionConfig) -> String {
    let redacted = redact_view::RedactedVerdict::from_raw(verdict, redact_cfg);
    json_artifacts::render_verdict_from_redacted(&redacted)
}

/// Atomically writes `review_verdict.json` to `path`.
pub fn write_verdict_json(
    path: &Path,
    verdict: &Verdict,
    redact_cfg: &RedactionConfig,
) -> Result<(), String> {
    let content = render_verdict_json(verdict, redact_cfg);
    write_atomic(path, &content)
}

/// Renders `review_threads.jsonl` as one compact redacted JSON object per line.
#[must_use]
pub fn render_threads_jsonl(findings: &[Finding], redact_cfg: &RedactionConfig) -> String {
    let redacted = redact_view::redact_and_sort_findings(findings, redact_cfg);
    json_artifacts::render_threads_from_redacted(&redacted)
}

/// Atomically writes `review_threads.jsonl` to `path`.
pub fn write_threads_jsonl(
    path: &Path,
    findings: &[Finding],
    redact_cfg: &RedactionConfig,
) -> Result<(), String> {
    let content = render_threads_jsonl(findings, redact_cfg);
    write_atomic(path, &content)
}

/// Renders `review_graph.json` including dependency graph data and clone clusters.
#[must_use]
pub fn render_graph_json(
    graph: &GraphSummary,
    clones: &[CloneCluster],
    redact_cfg: &RedactionConfig,
) -> String {
    let redacted_graph = redact_view::RedactedGraph::from_raw(graph, redact_cfg);
    let redacted_clones = redact_view::redact_and_sort_clones(clones, redact_cfg);
    json_artifacts::render_graph_from_redacted(&redacted_graph, &redacted_clones)
}

/// Atomically writes `review_graph.json` to `path`.
pub fn write_graph_json(
    path: &Path,
    graph: &GraphSummary,
    clones: &[CloneCluster],
    redact_cfg: &RedactionConfig,
) -> Result<(), String> {
    let content = render_graph_json(graph, clones, redact_cfg);
    write_atomic(path, &content)
}

/// Renders `review_hotspots.json` with redacted hotspot records and degraded notes.
#[must_use]
pub fn render_hotspots_json(
    hotspots: &[HotspotEntry],
    degraded_notes: &[String],
    redact_cfg: &RedactionConfig,
) -> String {
    let redacted_hotspots = redact_view::redact_and_sort_hotspots(hotspots, redact_cfg);
    let redacted_notes = redact_view::redact_str_slice(degraded_notes, redact_cfg);
    json_artifacts::render_hotspots_from_redacted(&redacted_hotspots, &redacted_notes)
}

/// Atomically writes `review_hotspots.json` to `path`.
pub fn write_hotspots_json(
    path: &Path,
    hotspots: &[HotspotEntry],
    degraded_notes: &[String],
    redact_cfg: &RedactionConfig,
) -> Result<(), String> {
    let content = render_hotspots_json(hotspots, degraded_notes, redact_cfg);
    write_atomic(path, &content)
}

/// Renders strict SARIF 2.1.0 output with redacted diagnostics and dossier help text.
#[must_use]
pub fn render_sarif(
    verdict: &Verdict,
    findings: &[Finding],
    redact_cfg: &RedactionConfig,
) -> String {
    let redacted_verdict = redact_view::RedactedVerdict::from_raw(verdict, redact_cfg);
    let redacted_findings = redact_view::redact_and_sort_findings(findings, redact_cfg);
    sarif::render_sarif_from_redacted(&redacted_verdict, &redacted_findings)
}

/// Atomically writes `review.sarif` to `path`.
pub fn write_sarif(
    path: &Path,
    verdict: &Verdict,
    findings: &[Finding],
    redact_cfg: &RedactionConfig,
) -> Result<(), String> {
    let content = render_sarif(verdict, findings, redact_cfg);
    write_atomic(path, &content)
}

/// Renders the human-readable Markdown report from `bundle`.
#[must_use]
pub fn render_markdown(bundle: &ExportBundle<'_>) -> String {
    let redacted = redact_view::RedactedBundle::from_bundle(bundle);
    markdown::render_markdown_from_redacted(&redacted)
}

/// Atomically writes `review_report.md` to `path`.
pub fn write_markdown(path: &Path, bundle: &ExportBundle<'_>) -> Result<(), String> {
    let content = render_markdown(bundle);
    write_atomic(path, &content)
}

/// Renders the offline single-file XSS-safe HTML report strictly within `bundle.max_html_bytes`.
#[must_use]
pub fn render_html(bundle: &ExportBundle<'_>) -> String {
    let redacted = redact_view::RedactedBundle::from_bundle(bundle);
    html::render_html_from_redacted(&redacted)
}

/// Atomically writes `review_report.html` to `path`.
pub fn write_html(path: &Path, bundle: &ExportBundle<'_>) -> Result<(), String> {
    let content = render_html(bundle);
    write_atomic(path, &content)
}

/// Exports the requested artifact set into `out_dir` atomically after a single
/// fail-closed redaction pass across the entire [`ExportBundle`].
///
/// Returns the written file paths in deterministic order.
pub fn export_all(
    out_dir: &Path,
    bundle: &ExportBundle<'_>,
    format: ExportFormat,
) -> Result<Vec<PathBuf>, String> {
    let redacted = redact_view::RedactedBundle::from_bundle(bundle);
    let mut written = Vec::new();

    if matches!(format, ExportFormat::Json | ExportFormat::All) {
        let verdict_path = out_dir.join(FILE_VERDICT_JSON);
        write_atomic(
            &verdict_path,
            &json_artifacts::render_verdict_from_redacted(&redacted.verdict),
        )?;
        written.push(verdict_path);

        let threads_path = out_dir.join(FILE_THREADS_JSONL);
        write_atomic(
            &threads_path,
            &json_artifacts::render_threads_from_redacted(&redacted.findings),
        )?;
        written.push(threads_path);

        let graph_path = out_dir.join(FILE_GRAPH_JSON);
        write_atomic(
            &graph_path,
            &json_artifacts::render_graph_from_redacted(&redacted.graph, &redacted.clones),
        )?;
        written.push(graph_path);

        let hotspots_path = out_dir.join(FILE_HOTSPOTS_JSON);
        write_atomic(
            &hotspots_path,
            &json_artifacts::render_hotspots_from_redacted(
                &redacted.hotspots,
                &redacted.verdict.degraded_notes,
            ),
        )?;
        written.push(hotspots_path);
    }

    if matches!(format, ExportFormat::Sarif | ExportFormat::All) {
        let sarif_path = out_dir.join(FILE_SARIF);
        write_atomic(
            &sarif_path,
            &sarif::render_sarif_from_redacted(&redacted.verdict, &redacted.findings),
        )?;
        written.push(sarif_path);
    }

    if matches!(format, ExportFormat::Md | ExportFormat::All) {
        let md_path = out_dir.join(FILE_MARKDOWN);
        write_atomic(
            &md_path,
            &markdown::render_markdown_from_redacted(&redacted),
        )?;
        written.push(md_path);
    }

    if matches!(format, ExportFormat::Html | ExportFormat::All) {
        let html_path = out_dir.join(FILE_HTML);
        write_atomic(&html_path, &html::render_html_from_redacted(&redacted))?;
        written.push(html_path);
    }

    Ok(written)
}

fn write_atomic(path: &Path, content: &str) -> Result<(), String> {
    ur_fs::atomic_write_str(path, content).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests;
