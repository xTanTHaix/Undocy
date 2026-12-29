//! MCP Apps (SEP-1865) UI resource & app-only backend handlers for Undocy Hub.
//!
//! Serves a single self-contained HTML bundle (`ui://undocy/hub.html`) usable in
//! Google Antigravity's right-side panel (`aux_pane`), left sidebar full-page
//! (`global`), and any other MCP Apps-capable host.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use undocy_discover::{
    AnalysisLogEntry, ArchaeologyManifest, GRAPH_IR_SCHEMA_VERSION, ProjectGraphIR,
    ProjectWorkspace, RootSource, UiPrefs, WorkspaceHub, WorkspaceScanner, rfc3339_now_utc,
};

use crate::session_store::SessionStore;

/// MCP App resource URI served to Antigravity and other SEP-1865 hosts.
pub const HUB_APP_URI: &str = "ui://undocy/hub.html";

/// Required MIME type for MCP App HTML documents.
pub const HUB_APP_MIME: &str = "text/html;profile=mcp-app";

/// Optional env var pointing to a local built HTML file for instant UI iteration without rebuilding Rust.
pub const APP_HTML_ENV: &str = "UNDOCY_APP_HTML";

/// Maximum HTML size allowed by the MCP Apps host (10 MiB).
const MAX_APP_HTML_BYTES: u64 = 10 * 1024 * 1024;

/// Maximum report file preview bytes read by the app.
const MAX_REPORT_READ_BYTES: u64 = 512 * 1024;

/// Redaction marker enforced on every secret finding returned to the UI.
const REDACTED: &str = "[REDACTED]";

/// Default embedded self-contained UI bundle built from `mcp_app/dist/hub.html`.
const EMBEDDED_HUB_HTML: &str = include_str!("../../../mcp_app/dist/hub.html");

/// Read the active MCP App HTML (honoring `UNDOCY_APP_HTML` when set and valid).
#[must_use]
pub fn read_hub_app_html() -> String {
    if let Ok(override_path) = std::env::var(APP_HTML_ENV) {
        let path = PathBuf::from(override_path.trim());
        if let Ok(meta) = fs::metadata(&path)
            && meta.is_file()
            && meta.len() > 0
            && meta.len() <= MAX_APP_HTML_BYTES
            && let Ok(text) = fs::read_to_string(&path)
            && !text.is_empty()
        {
            return text;
        }
    }
    EMBEDDED_HUB_HTML.to_owned()
}

/// Build the `resources/read` response for `ui://undocy/hub.html`.
#[must_use]
pub fn hub_app_resource_response() -> Value {
    json!({
        "contents": [{
            "uri": HUB_APP_URI,
            "mimeType": HUB_APP_MIME,
            "text": read_hub_app_html(),
            "_meta": {
                "ui": {
                    "prefersBorder": false,
                    "csp": {
                        "frameDomains": ["https://w.soundcloud.com"],
                        "resourceDomains": ["https://w.soundcloud.com"],
                    }
                }
            }
        }]
    })
}

/// Validate a workspace hub project slug (single lowercase ASCII segment).
#[must_use]
pub fn is_safe_app_slug(slug: &str) -> bool {
    if slug.is_empty() || slug.len() > 56 {
        return false;
    }
    if matches!(
        slug,
        "." | ".."
            | "registry.json"
            | "registry.json.corrupt"
            | "ui_prefs.json"
            | "ui_prefs.json.corrupt"
            | "index.md"
            | "INDEX.md"
    ) {
        return false;
    }
    let lower = slug.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    ) {
        return false;
    }
    !slug.starts_with('-')
        && !slug.ends_with('-')
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn slug_base(slug: &str) -> String {
    if let Some((head, tail)) = slug.rsplit_once('-')
        && !head.is_empty()
        && !tail.is_empty()
        && tail.bytes().all(|b| b.is_ascii_digit())
    {
        return head.to_owned();
    }
    slug.to_owned()
}

pub(crate) fn contained_project_dir(hub: &WorkspaceHub, slug: &str) -> Result<PathBuf, String> {
    if !is_safe_app_slug(slug) {
        return Err(format!("unsafe project slug: '{slug}'"));
    }
    let hub_canon = hub
        .root()
        .canonicalize()
        .map_err(|e| format!("hub root inaccessible: {e}"))?;
    let candidate = hub.root().join(slug);
    let cand_canon = candidate
        .canonicalize()
        .map_err(|_| format!("project not found: '{slug}'"))?;
    if !cand_canon.starts_with(&hub_canon) || !cand_canon.is_dir() {
        return Err(format!("project escapes hub root: '{slug}'"));
    }
    Ok(cand_canon)
}

pub(crate) fn read_json_value(path: &Path) -> Option<Value> {
    let raw = fs::read(path).ok()?;
    let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
    serde_json::from_slice(slice).ok()
}

/// Load a project's graph IR, preferring whichever valid file is newer between
/// `reports/project_graph_ir.json` (exported report) and `cache/last_ir.json` (fresh scan cache).
pub(crate) fn read_project_ir(project_dir: &Path) -> Option<Value> {
    let report_path = project_dir.join("reports").join("project_graph_ir.json");
    let cache_path = project_dir.join("cache").join("last_ir.json");
    let mtime = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).ok();
    let ordered = match (mtime(&report_path), mtime(&cache_path)) {
        (Some(rt), Some(ct)) if ct >= rt => [cache_path, report_path],
        _ => [report_path, cache_path],
    };
    for candidate in ordered {
        if let Some(val) = read_json_value(&candidate) {
            return Some(val);
        }
    }
    None
}

fn array_len(val: &Value, key: &str) -> usize {
    val.get(key)
        .and_then(Value::as_array)
        .map_or(0, std::vec::Vec::len)
}

fn lang_stats_from_ir(ir: &Value) -> (Vec<Value>, usize) {
    let mut totals: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut total_loc: usize = 0;
    if let Some(nodes) = ir.get("nodes").and_then(Value::as_array) {
        for node in nodes {
            if node.get("kind").and_then(Value::as_str) != Some("file") {
                continue;
            }
            let lang = node
                .get("language")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if lang.is_empty() || matches!(lang.as_str(), "external" | "unknown" | "pyo3") {
                continue;
            }
            let loc = node
                .get("loc")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0);
            let entry = totals.entry(lang).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(loc);
            total_loc = total_loc.saturating_add(loc);
        }
    }
    let mut rows: Vec<(String, usize, usize)> = totals
        .into_iter()
        .map(|(lang, (files, loc))| (lang, files, loc))
        .collect();
    rows.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    let out = rows
        .into_iter()
        .map(|(language, files, loc)| {
            json!({
                "language": language,
                "files": files,
                "loc": loc,
            })
        })
        .collect();
    (out, total_loc)
}

fn counts_from_ir(ir: &Value) -> Value {
    json!({
        "nodes": array_len(ir, "nodes"),
        "edges": array_len(ir, "edges"),
        "cycles": array_len(ir, "cycles"),
        "orphans": array_len(ir, "orphans"),
        "dead_exports": array_len(ir, "dead_exports"),
        "test_only": array_len(ir, "test_only"),
        "possible_dynamic": array_len(ir, "possible_dynamic"),
        "god_files": array_len(ir, "god_files"),
        "code_smells": array_len(ir, "code_smells"),
        "secret_findings": array_len(ir, "secret_findings"),
        "untested_hotspots": array_len(ir, "untested_hotspots"),
        "unused_imports": array_len(ir, "unused_imports"),
        "duplicate_blocks": array_len(ir, "duplicate_blocks"),
        "entities": array_len(ir, "entities"),
        "routes": array_len(ir, "routes"),
        "config_keys": array_len(ir, "config_keys"),
        "state_models": array_len(ir, "state_models"),
        "layer_violations": array_len(ir, "layer_violations"),
        "external_systems": array_len(ir, "external_systems"),
    })
}

/// Allowlisted UI view identifiers accepted by `undocy_open_hub`.
pub const ALLOWED_HUB_VIEWS: &[&str] = &[
    "home",
    "overview",
    "wiring",
    "audit",
    "contracts",
    "reports",
    "studio",
];

/// Return true if `view` matches one of the known Undocy Hub view identifiers.
#[must_use]
pub fn is_allowed_hub_view(view: &str) -> bool {
    ALLOWED_HUB_VIEWS.contains(&view)
}

/// Build the compact Hub overview payload returned by `undocy_open_hub` and `undocy_app_hub_status`.
#[must_use]
pub fn hub_status_payload(
    hub: &WorkspaceHub,
    active_slug: Option<&str>,
    initial_view: Option<&str>,
) -> Value {
    let registry = hub.load_registry();
    let mut base_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut raw_items: Vec<(String, String, Value)> = Vec::new();

    for entry in registry.projects.values() {
        let slug = entry.slug.clone();
        let base = slug_base(&slug);
        *base_counts.entry(base.clone()).or_insert(0) += 1;

        let mut files_scanned = 0_usize;
        let mut health_score = entry.health_score;
        let mut health = json!({});
        let mut counts = json!({});
        let mut lang_stats: Vec<Value> = Vec::new();
        let mut total_loc: usize = 0;
        let mut issues: Vec<String> = Vec::new();
        let mut languages = entry.languages.clone();
        let mut original_path = entry.original_path.clone();
        let mut has_logs = false;
        let mut has_review = false;
        let mut review_score: Option<u8> = None;
        let mut review_verdict: Option<String> = None;
        let mut review_mode: Option<String> = None;

        if !is_safe_app_slug(&slug) {
            issues.push("slug_unsafe".to_owned());
        } else {
            match contained_project_dir(hub, &slug) {
                Ok(dir) => {
                    has_logs = dir.join("logs").join("analysis.jsonl").is_file();
                    let verdict_path = dir.join("review").join("review_verdict.json");
                    if let Some(rv) = read_json_value(&verdict_path) {
                        has_review = true;
                        review_score = rv
                            .get("final_score")
                            .and_then(Value::as_u64)
                            .and_then(|n| u8::try_from(n.min(100)).ok());
                        review_verdict =
                            rv.get("verdict").and_then(Value::as_str).map(str::to_owned);
                        review_mode = rv.get("mode").and_then(Value::as_str).map(str::to_owned);
                    }
                    if review_mode.is_none()
                        && let Some(rm) =
                            read_json_value(&dir.join("review").join(REVIEW_RUN_META_FILE))
                    {
                        review_mode = rm.get("mode").and_then(Value::as_str).map(str::to_owned);
                    }
                    let meta_path = dir.join("meta.json");
                    if let Some(meta) = read_json_value(&meta_path) {
                        if let Some(fs_count) = meta.get("files_scanned").and_then(Value::as_u64) {
                            files_scanned = usize::try_from(fs_count).unwrap_or(0);
                        }
                        if let Some(score) = meta.get("health_score").and_then(Value::as_u64) {
                            health_score = u8::try_from(score.min(100)).unwrap_or(health_score);
                        }
                        if original_path.is_empty()
                            && let Some(op) = meta.get("original_path").and_then(Value::as_str)
                        {
                            original_path = op.to_owned();
                        }
                        if languages.is_empty()
                            && let Some(arr) = meta.get("languages").and_then(Value::as_array)
                        {
                            languages = arr
                                .iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect();
                        }
                    } else {
                        issues.push("meta_missing".to_owned());
                    }

                    if let Some(ir) = read_project_ir(&dir) {
                        counts = counts_from_ir(&ir);
                        let (stats, loc_sum) = lang_stats_from_ir(&ir);
                        lang_stats = stats;
                        total_loc = loc_sum;
                        if let Some(h) = ir.get("health") {
                            health = h.clone();
                            if let Some(ov) = h.get("overall_score").and_then(Value::as_u64) {
                                health_score = u8::try_from(ov.min(100)).unwrap_or(health_score);
                            }
                        }
                    } else {
                        issues.push("ir_missing".to_owned());
                    }
                }
                Err(_) => issues.push("project_missing".to_owned()),
            }
        }

        let analyzer_score = health_score;
        let combined_score = if has_review && let Some(rs) = review_score {
            // Option A: 50% Analyzer + 50% Deep Review (round half up).
            u8::try_from((u16::from(analyzer_score) + u16::from(rs)).div_ceil(2))
                .unwrap_or(health_score)
        } else {
            analyzer_score
        };

        let item = json!({
            "slug": slug,
            "slug_base": base,
            "original_path": original_path,
            "languages": languages,
            "health_score": combined_score,
            "analyzer_score": analyzer_score,
            "health_delta": entry.health_delta,
            "last_analyzed_at": entry.last_analyzed_at,
            "files_scanned": files_scanned,
            "has_logs": has_logs,
            "has_review": has_review,
            "review_score": review_score,
            "review_verdict": review_verdict,
            "review_mode": review_mode,
            "issues": issues,
            "counts": counts,
            "health": health,
            "lang_stats": lang_stats,
            "total_loc": total_loc,
        });
        raw_items.push((base, slug, item));
    }

    raw_items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let projects: Vec<Value> = raw_items
        .into_iter()
        .map(|(base, _slug, mut item)| {
            let siblings = base_counts.get(&base).copied().unwrap_or(1);
            if let Some(obj) = item.as_object_mut() {
                obj.insert("duplicate_group".to_owned(), Value::Bool(siblings > 1));
                obj.insert("sibling_count".to_owned(), json!(siblings));
            }
            item
        })
        .collect();

    let mut payload = json!({
        "ok": true,
        "hub_root": hub.root().to_string_lossy().replace('\\', "/"),
        "hub_fallback": hub.is_fallback(),
        "app_version": env!("CARGO_PKG_VERSION"),
        "schema_version": GRAPH_IR_SCHEMA_VERSION,
        "project_count": projects.len(),
        "projects": projects,
        "ui_prefs": hub.load_ui_prefs(),
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(s) = active_slug.map(str::trim).filter(|s| !s.is_empty())
            && is_safe_app_slug(s)
        {
            obj.insert("active_slug".to_owned(), json!(s));
        }
        if let Some(v) = initial_view.map(str::trim).filter(|v| !v.is_empty())
            && is_allowed_hub_view(v)
        {
            obj.insert("initial_view".to_owned(), json!(v));
        }
    }
    payload
}

/// Read bounded, secret-redacted project data for one MCP App section.
///
/// # Errors
/// Returns a concise error string if the slug is unsafe, missing, or unreadable.
#[allow(clippy::too_many_arguments)]
pub fn app_project_data(
    hub: &WorkspaceHub,
    slug: &str,
    section: &str,
    category: Option<&str>,
    query: Option<&str>,
    status: Option<&str>,
    language: Option<&str>,
    page: usize,
    page_size: usize,
) -> Result<Value, String> {
    let dir = contained_project_dir(hub, slug)?;
    if section == "reports" {
        return Ok(list_reports_payload(&dir, slug));
    }
    let ir = read_project_ir(&dir).ok_or_else(|| format!("IR not found for '{slug}'"))?;

    match section {
        "overview" => Ok(json!({
            "ok": true,
            "slug": slug,
            "languages": ir.get("languages").cloned().unwrap_or_else(|| json!([])),
            "health": ir.get("health").cloned().unwrap_or_else(|| json!({})),
            "counts": counts_from_ir(&ir),
            "hotspots": ir.get("hotspots").cloned().unwrap_or_else(|| json!([])),
            "external_systems": ir.get("external_systems").cloned().unwrap_or_else(|| json!([])),
        })),
        "graph" => Ok(build_graph_payload(
            &ir,
            slug,
            status,
            language,
            page,
            page_size.clamp(1, 600),
        )),
        "audit" => Ok(build_audit_payload(
            &ir,
            slug,
            category.unwrap_or("code_smells"),
            query.unwrap_or(""),
            page,
            page_size.clamp(1, 100),
        )),
        "contracts" => Ok(build_contracts_payload(
            &ir,
            slug,
            category.unwrap_or("entities"),
            query.unwrap_or(""),
            page,
            page_size.clamp(1, 100),
        )),
        other => Err(format!("unsupported app section: '{other}'")),
    }
}

fn normalize_graph_file_key(raw: &str) -> String {
    let slash = raw.trim().replace('\\', "/");
    slash.trim_start_matches("./").to_owned()
}

fn node_has_dead_export(
    node: &Value,
    dead_export_files: &std::collections::BTreeSet<String>,
) -> bool {
    let st = node
        .get("wiring_status")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if st == "dead_export" {
        return true;
    }
    let kind = node.get("kind").and_then(Value::as_str).unwrap_or("");
    if matches!(kind, "file" | "") {
        let file_norm =
            normalize_graph_file_key(node.get("file").and_then(Value::as_str).unwrap_or(""));
        if !file_norm.is_empty() && dead_export_files.contains(&file_norm) {
            return true;
        }
    }
    false
}

fn build_graph_payload(
    ir: &Value,
    slug: &str,
    status_filter: Option<&str>,
    language_filter: Option<&str>,
    page: usize,
    node_limit: usize,
) -> Value {
    let raw_nodes = ir.get("nodes").and_then(Value::as_array);
    let raw_edges = ir.get("edges").and_then(Value::as_array);
    let raw_cycles = ir.get("cycles").and_then(Value::as_array);
    let total_nodes = raw_nodes.map_or(0, std::vec::Vec::len);
    let total_edges = raw_edges.map_or(0, std::vec::Vec::len);

    // Precompute cycle membership before filtering so `status = "cycle"` works across all nodes.
    let mut cycle_node_ids = std::collections::BTreeSet::new();
    if let Some(rings) = raw_cycles {
        for ring in rings {
            if let Some(arr) = ring.as_array() {
                for id in arr.iter().filter_map(Value::as_str) {
                    cycle_node_ids.insert(id.to_owned());
                }
            }
        }
    }
    if let Some(edges) = raw_edges {
        for e in edges {
            if e.get("in_cycle").and_then(Value::as_bool) == Some(true) {
                if let Some(f) = e.get("from").and_then(Value::as_str) {
                    cycle_node_ids.insert(f.to_owned());
                }
                if let Some(t) = e.get("to").and_then(Value::as_str) {
                    cycle_node_ids.insert(t.to_owned());
                }
            }
        }
    }

    // Real IRs emit only `file` / `external_system` nodes, so dead exports live in `ir.dead_exports`
    // as `<rel_path>:<symbol>`. Map those back to owning file paths without mutating `wiring_status`.
    let mut dead_export_files = std::collections::BTreeSet::new();
    if let Some(dead) = ir.get("dead_exports").and_then(Value::as_array) {
        for entry in dead.iter().filter_map(Value::as_str) {
            let file_part = entry.rsplit_once(':').map_or(entry, |(file, _sym)| file);
            let norm = normalize_graph_file_key(file_part);
            if !norm.is_empty() {
                dead_export_files.insert(norm);
            }
        }
    }

    // Compute unfiltered status counts across the full graph so filtered cold reloads stay accurate.
    let mut raw_wired = 0usize;
    let mut raw_cycle = 0usize;
    let mut raw_orphan_file = 0usize;
    let mut raw_dead_export = 0usize;
    let mut raw_test_only = 0usize;
    if let Some(nodes) = raw_nodes {
        for n in nodes {
            let id = n.get("id").and_then(Value::as_str).unwrap_or("");
            let st = n
                .get("wiring_status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            match st.as_str() {
                "wired" => raw_wired += 1,
                "orphan_file" => raw_orphan_file += 1,
                "test_only" => raw_test_only += 1,
                _ => {}
            }
            if cycle_node_ids.contains(id) {
                raw_cycle += 1;
            }
            if node_has_dead_export(n, &dead_export_files) {
                raw_dead_export += 1;
            }
        }
    }

    let raw_status = status_filter.unwrap_or("").trim().to_ascii_lowercase();
    let status_needle = if raw_status == "all" {
        ""
    } else {
        raw_status.as_str()
    };
    let raw_lang = language_filter.unwrap_or("").trim().to_ascii_lowercase();
    let lang_needle = if raw_lang == "all" {
        ""
    } else {
        raw_lang.as_str()
    };

    // Filter before degree ranking/truncation so low-degree nodes (e.g. orphans) are never dropped.
    let mut ranked: Vec<&Value> = raw_nodes
        .map_or_else(Vec::new, |a| a.iter().collect())
        .into_iter()
        .filter(|n| {
            if !lang_needle.is_empty() {
                let lang = n
                    .get("language")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if lang != lang_needle {
                    return false;
                }
            }
            if !status_needle.is_empty() {
                if status_needle == "cycle" {
                    let id = n.get("id").and_then(Value::as_str).unwrap_or("");
                    if !cycle_node_ids.contains(id) {
                        return false;
                    }
                } else if status_needle == "dead_export" {
                    if !node_has_dead_export(n, &dead_export_files) {
                        return false;
                    }
                } else {
                    let st = n
                        .get("wiring_status")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if st != status_needle {
                        return false;
                    }
                }
            }
            true
        })
        .collect();
    ranked.sort_by(|a, b| {
        let deg_a = a.get("fan_in").and_then(Value::as_u64).unwrap_or(0)
            + a.get("fan_out").and_then(Value::as_u64).unwrap_or(0);
        let deg_b = b.get("fan_in").and_then(Value::as_u64).unwrap_or(0)
            + b.get("fan_out").and_then(Value::as_u64).unwrap_or(0);
        deg_b.cmp(&deg_a).then_with(|| {
            a.get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .cmp(b.get("id").and_then(Value::as_str).unwrap_or(""))
        })
    });

    let filtered_nodes = ranked.len();
    let limit = node_limit.max(1);
    let pages = filtered_nodes.div_ceil(limit).max(1);
    let cur_page = page.clamp(1, pages);
    let start = (cur_page - 1) * limit;
    let truncated = filtered_nodes > limit;
    let page_nodes = ranked.into_iter().skip(start).take(limit);

    let mut kept_ids = std::collections::BTreeSet::new();
    let nodes: Vec<Value> = page_nodes
        .map(|n| {
            let id = n.get("id").and_then(Value::as_str).unwrap_or("");
            kept_ids.insert(id.to_owned());
            json!({
                "id": id,
                "label": n.get("label").and_then(Value::as_str).unwrap_or(id),
                "kind": n.get("kind").and_then(Value::as_str).unwrap_or(""),
                "language": n.get("language").and_then(Value::as_str).unwrap_or(""),
                "file": n.get("file").and_then(Value::as_str).unwrap_or(""),
                "line": n.get("line").and_then(Value::as_u64).unwrap_or(0),
                "wiring_status": n.get("wiring_status").and_then(Value::as_str).unwrap_or(""),
                "fan_in": n.get("fan_in").and_then(Value::as_u64).unwrap_or(0),
                "fan_out": n.get("fan_out").and_then(Value::as_u64).unwrap_or(0),
                "complexity": n.get("complexity").and_then(Value::as_u64).unwrap_or(0),
                "runtime_verified": n.get("runtime_verified").and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect();

    let edges: Vec<Value> = raw_edges
        .into_iter()
        .flatten()
        .filter(|e| {
            let f = e.get("from").and_then(Value::as_str).unwrap_or("");
            let t = e.get("to").and_then(Value::as_str).unwrap_or("");
            kept_ids.contains(f) && kept_ids.contains(t)
        })
        .map(|e| {
            json!({
                "from": e.get("from").and_then(Value::as_str).unwrap_or(""),
                "to": e.get("to").and_then(Value::as_str).unwrap_or(""),
                "kind": e.get("kind").and_then(Value::as_str).unwrap_or(""),
                "in_cycle": e.get("in_cycle").and_then(Value::as_bool).unwrap_or(false),
                "runtime_verified": e.get("runtime_verified").and_then(Value::as_bool).unwrap_or(false),
                "layer_violation": e.get("layer_violation").and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect();

    // Scope emitted cycles to rings intersecting the loaded/filtered page nodes.
    let scoped_cycles: Vec<Value> = raw_cycles
        .into_iter()
        .flatten()
        .filter(|ring| {
            ring.as_array().is_some_and(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .any(|id| kept_ids.contains(id))
            })
        })
        .cloned()
        .collect();

    json!({
        "ok": true,
        "slug": slug,
        "project_root": ir.get("project_root").and_then(Value::as_str).unwrap_or(""),
        "analyzed_at": ir.get("analyzed_at").and_then(Value::as_str).unwrap_or(""),
        "languages": ir.get("languages").cloned().unwrap_or_else(|| json!([])),
        "nodes": nodes,
        "edges": edges,
        "total_nodes": total_nodes,
        "filtered_nodes": filtered_nodes,
        "total_edges": total_edges,
        "page": cur_page,
        "pages": pages,
        "page_size": limit,
        "truncated": truncated,
        "raw_status_counts": {
            "wired": raw_wired,
            "cycle": raw_cycle,
            "orphan_file": raw_orphan_file,
            "dead_export": raw_dead_export,
            "test_only": raw_test_only,
        },
        "cycle_count": raw_cycle,
        "cycles": scoped_cycles,
        "orphans": ir.get("orphans").cloned().unwrap_or_else(|| json!([])),
        "dead_exports": ir.get("dead_exports").cloned().unwrap_or_else(|| json!([])),
    })
}

/// Match query text against string field values only (never JSON keys or punctuation).
fn value_matches_needle(val: &Value, needle: &str) -> bool {
    match val {
        Value::String(s) => s.to_ascii_lowercase().contains(needle),
        Value::Array(arr) => arr.iter().any(|item| value_matches_needle(item, needle)),
        Value::Object(map) => map.values().any(|v| value_matches_needle(v, needle)),
        _ => false,
    }
}

/// Strictly allowlist secret finding fields and force `masked_hint: "[REDACTED]"`.
fn project_secret_finding(raw: &Value) -> Value {
    json!({
        "rule_id": raw.get("rule_id").and_then(Value::as_str).unwrap_or(""),
        "file": raw.get("file").and_then(Value::as_str).unwrap_or(""),
        "line": raw.get("line").and_then(Value::as_u64).unwrap_or(0),
        "variable_name": raw.get("variable_name").and_then(Value::as_str).unwrap_or(""),
        "length": raw.get("length").and_then(Value::as_u64).unwrap_or(0),
        "masked_hint": REDACTED,
    })
}

fn build_audit_payload(
    ir: &Value,
    slug: &str,
    category: &str,
    query: &str,
    page: usize,
    page_size: usize,
) -> Value {
    let counts = json!({
        "code_smells": array_len(ir, "code_smells"),
        "orphans": array_len(ir, "orphans"),
        "dead_exports": array_len(ir, "dead_exports"),
        "cycles": array_len(ir, "cycles"),
        "layer_violations": array_len(ir, "layer_violations"),
        "god_files": array_len(ir, "god_files"),
        "untested_hotspots": array_len(ir, "untested_hotspots"),
        "unused_imports": array_len(ir, "unused_imports"),
        "duplicate_blocks": array_len(ir, "duplicate_blocks"),
        "secret_findings": array_len(ir, "secret_findings"),
    });

    let mut rows: Vec<Value> = match category {
        "secret_findings" => ir
            .get("secret_findings")
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |arr| {
                arr.iter().map(project_secret_finding).collect()
            }),
        "orphans" => ir
            .get("orphans")
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |arr| {
                arr.iter()
                    .map(|f| json!({ "file": f.as_str().unwrap_or("") }))
                    .collect()
            }),
        "dead_exports" => ir
            .get("dead_exports")
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |arr| {
                arr.iter()
                    .map(|s| json!({ "export": s.as_str().unwrap_or("") }))
                    .collect()
            }),
        "cycles" => ir
            .get("cycles")
            .and_then(Value::as_array)
            .map_or_else(Vec::new, |arr| {
                arr.iter()
                    .enumerate()
                    .map(|(i, c)| json!({ "index": i, "cycle": c }))
                    .collect()
            }),
        "duplicate_blocks" => {
            let mut flat = Vec::new();
            if let Some(groups) = ir.get("duplicate_blocks").and_then(Value::as_array) {
                for g in groups {
                    let hash = g.get("hash").and_then(Value::as_str).unwrap_or("");
                    let short = &hash[..hash.len().min(12)];
                    let tokens = g.get("token_count").and_then(Value::as_u64).unwrap_or(0);
                    if let Some(occs) = g.get("occurrences").and_then(Value::as_array) {
                        for occ in occs {
                            flat.push(json!({
                                "hash": short,
                                "tokens": tokens,
                                "file": occ.get("file").and_then(Value::as_str).unwrap_or(""),
                                "symbol": occ.get("symbol").and_then(Value::as_str).unwrap_or(""),
                                "line": occ.get("line").and_then(Value::as_u64).unwrap_or(0),
                            }));
                        }
                    }
                }
            }
            flat
        }
        "layer_violations" | "god_files" | "untested_hotspots" | "unused_imports" => ir
            .get(category)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => ir
            .get("code_smells")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
    };

    let needle = query.trim().to_ascii_lowercase();
    if !needle.is_empty() {
        rows.retain(|row| value_matches_needle(row, &needle));
    }

    paginate_json(slug, category, counts, rows, page, page_size, None)
}

fn build_contracts_payload(
    ir: &Value,
    slug: &str,
    category: &str,
    query: &str,
    page: usize,
    page_size: usize,
) -> Value {
    let entities_len = array_len(ir, "entities");
    let routes_len = array_len(ir, "routes");
    let config_keys_len = array_len(ir, "config_keys");
    let external_systems_len = array_len(ir, "external_systems");
    let counts = json!({
        "all": entities_len + routes_len + config_keys_len + external_systems_len,
        "entities": entities_len,
        "routes": routes_len,
        "config_keys": config_keys_len,
        "external_systems": external_systems_len,
    });
    let cat_norm = category.trim().to_ascii_lowercase();
    let needle = query.trim().to_ascii_lowercase();
    let (out_category, rows) = if cat_norm == "all" {
        let mut combined = Vec::new();
        for kind_key in ["entities", "routes", "config_keys", "external_systems"] {
            if let Some(arr) = ir.get(kind_key).and_then(Value::as_array) {
                for item in arr {
                    // Match against original contract values before tagging `contract_kind`
                    // so searching `"routes"` never matches the synthetic kind label.
                    if !needle.is_empty() && !value_matches_needle(item, &needle) {
                        continue;
                    }
                    let mut tagged = item.clone();
                    if let Some(obj) = tagged.as_object_mut() {
                        obj.insert("contract_kind".to_owned(), json!(kind_key));
                    } else {
                        tagged = json!({ "contract_kind": kind_key, "value": item });
                    }
                    combined.push(tagged);
                }
            }
        }
        ("all", combined)
    } else {
        let key = match cat_norm.as_str() {
            "routes" | "config_keys" | "external_systems" => cat_norm.as_str(),
            _ => "entities",
        };
        let mut filtered = ir
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if !needle.is_empty() {
            filtered.retain(|row| value_matches_needle(row, &needle));
        }
        (key, filtered)
    };
    let drift = ir.get("config_drift").cloned().unwrap_or_else(|| json!({}));
    paginate_json(
        slug,
        out_category,
        counts,
        rows,
        page,
        page_size,
        Some(drift),
    )
}

fn paginate_json(
    slug: &str,
    category: &str,
    counts: Value,
    rows: Vec<Value>,
    page: usize,
    page_size: usize,
    config_drift: Option<Value>,
) -> Value {
    let size = page_size.max(1);
    let total = rows.len();
    let pages = total.div_ceil(size).max(1);
    let cur = page.clamp(1, pages);
    let start = (cur - 1) * size;
    let items: Vec<Value> = rows.into_iter().skip(start).take(size).collect();
    let mut out = json!({
        "ok": true,
        "slug": slug,
        "category": category,
        "counts": counts,
        "items": items,
        "page": cur,
        "pages": pages,
        "page_size": size,
        "total": total,
    });
    if let Some(d) = config_drift
        && let Some(obj) = out.as_object_mut()
    {
        obj.insert("config_drift".to_owned(), d);
    }
    out
}

fn list_reports_payload(project_dir: &Path, slug: &str) -> Value {
    let reports_dir = project_dir.join("reports");
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(&reports_dir) {
        for item in rd.flatten() {
            let path = item.path();
            if !path.is_file() {
                continue;
            }
            let name = item.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            let kind = if lower.ends_with(".md") || lower.ends_with(".txt") {
                "doc"
            } else if name == "index.html" {
                "html"
            } else {
                continue;
            };
            let size = path.metadata().map_or(0, |m| m.len());
            entries.push(json!({ "name": name, "size": size, "kind": kind }));
        }
    }
    entries.sort_by(|a, b| {
        a.get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .cmp(b.get("name").and_then(Value::as_str).unwrap_or(""))
    });
    json!({ "ok": true, "slug": slug, "reports": entries })
}

/// Read one `.md` or `.txt` report strictly contained inside `<hub>/<slug>/reports/`.
///
/// # Errors
/// Returns an error string on unsafe names, traversal attempts, or unreadable files.
pub fn app_read_report(hub: &WorkspaceHub, slug: &str, name: &str) -> Result<Value, String> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return Err(format!("invalid report name: '{name}'"));
    }
    let lower = name.to_ascii_lowercase();
    if !(lower.ends_with(".md") || lower.ends_with(".txt")) {
        return Err("only .md and .txt reports are readable".to_owned());
    }
    let dir = contained_project_dir(hub, slug)?;
    let reports_canon = dir
        .join("reports")
        .canonicalize()
        .map_err(|_| format!("reports directory missing for '{slug}'"))?;
    let target = reports_canon
        .join(name)
        .canonicalize()
        .map_err(|_| format!("report not found: '{name}'"))?;
    if !target.starts_with(&reports_canon) || !target.is_file() {
        return Err(format!("report escapes reports dir: '{name}'"));
    }
    let size = target.metadata().map_or(0, |m| m.len());
    let raw = fs::read(&target).map_err(|e| format!("failed reading report: {e}"))?;
    let limit = usize::try_from(MAX_REPORT_READ_BYTES).unwrap_or(524_288);
    let truncated = raw.len() > limit;
    let slice = if truncated { &raw[..limit] } else { &raw[..] };
    let text = String::from_utf8_lossy(slice).into_owned();
    Ok(json!({
        "ok": true,
        "slug": slug,
        "name": name,
        "size": size,
        "truncated": truncated,
        "text": text,
    }))
}

/// Read paginated, newest-first structured analysis log entries for one workspace project.
///
/// # Errors
/// Returns a concise error string if the slug is unsafe or escapes the hub root.
pub fn app_read_logs(
    hub: &WorkspaceHub,
    slug: &str,
    query: Option<&str>,
    status: Option<&str>,
    language: Option<&str>,
    page: usize,
    page_size: usize,
) -> Result<Value, String> {
    if !is_safe_app_slug(slug) {
        return Err(format!("unsafe project slug: '{slug}'"));
    }
    let size = page_size.clamp(1, 200);
    let (log_path, exists, items, total) = hub
        .read_logs_filtered(
            slug,
            query.unwrap_or(""),
            status.unwrap_or(""),
            language.unwrap_or(""),
            page,
            size,
        )
        .map_err(|e| e.to_string())?;
    let pages = total.div_ceil(size).max(1);
    let cur = page.clamp(1, pages);
    Ok(json!({
        "ok": true,
        "slug": slug,
        "log_path": log_path.to_string_lossy().replace('\\', "/"),
        "exists": exists,
        "items": items,
        "page": cur,
        "pages": pages,
        "page_size": size,
        "total": total,
    }))
}

/// Register a local repository directory under the centralized Hub and optionally run an initial scan.
///
/// Creates `<hub>/<slug>/{cache,reports,history,logs}/meta.json` and updates `registry.json` +
/// `INDEX.md` without modifying the target repository.
///
/// Scanned project bundle returned internally so `EngineContext` stays synchronized after UI scans.
pub(crate) struct ScannedContextUpdate {
    pub ws: ProjectWorkspace,
    pub manifest: ArchaeologyManifest,
    pub ir: Option<ProjectGraphIR>,
}

struct RescanStats {
    files_scanned: usize,
    health_score: u8,
    languages: Vec<String>,
    warnings: Vec<String>,
    update: Option<ScannedContextUpdate>,
}

/// Perform a full static rescan of `canonical_root` into `ws`, updating `cache/last_ir.json`,
/// `meta.json`, `registry.json`, `INDEX.md`, and `logs/analysis.jsonl`.
///
/// Always strips Windows verbatim prefixes (`\\?\`) before scanning, preserves delta when
/// `load_prev_ir` is true, and clears stale `cache/last_ir.json` when zero source files remain.
fn rescan_project_workspace(
    hub: &WorkspaceHub,
    ws: &mut ProjectWorkspace,
    canonical_root: &Path,
    tool_label: &str,
    load_prev_ir: bool,
) -> Result<RescanStats, String> {
    let scan_root = strip_windows_verbatim(canonical_root);
    let mut scanner = WorkspaceScanner::new(scan_root, RootSource::Explicit)
        .map_err(|e| format!("failed to initialize scanner: {e}"))?;
    scanner.set_hub_identity(
        ws.slug.clone(),
        ws.project_dir.to_string_lossy().replace('\\', "/"),
        hub.is_fallback(),
    );
    let sessions = SessionStore::new_in_dir(ws.cache_dir.clone());
    let prev_ir = if load_prev_ir {
        sessions.load_last_ir()
    } else {
        None
    };

    let mut files_scanned = ws.meta.files_scanned;
    let mut health_score = ws.meta.health_score;
    let mut languages = ws.meta.languages.clone();
    let mut warnings: Vec<String> = Vec::new();
    let mut update: Option<ScannedContextUpdate> = None;

    match scanner.scan_full() {
        Ok(manifest) => {
            files_scanned = manifest.files_scanned;
            languages = manifest.languages.clone();
            if manifest.files_scanned > 0
                && let Some(mut ir) = scanner.cached_ir().cloned()
            {
                if let Some(prev) = prev_ir.as_ref() {
                    ir.delta = Some(undocy_discover::compute_project_delta(Some(prev), &ir));
                }
                if let Err(err) = sessions.save_last_ir(&ir) {
                    warnings.push(format!("failed saving cache/last_ir.json: {err}"));
                }
                let health_delta = ir.delta.as_ref().and_then(|d| {
                    if d.baseline_only {
                        None
                    } else {
                        Some(d.health_delta)
                    }
                });
                health_score = ir.health.overall_score;
                if let Err(err) = hub.record_analysis(
                    ws,
                    manifest.languages.clone(),
                    ir.health.overall_score,
                    health_delta,
                    manifest.files_scanned,
                ) {
                    warnings.push(format!("failed updating hub metadata: {err}"));
                }
                let warn_count = manifest.parse_warnings.len();
                let status = if warn_count > 0 { "warn" } else { "ok" };
                let _ = hub.append_log(
                    ws,
                    &AnalysisLogEntry {
                        ts: rfc3339_now_utc(),
                        event: "scan_completed".to_owned(),
                        tool: tool_label.to_owned(),
                        status: status.to_owned(),
                        duration_ms: manifest.scan_duration_ms,
                        files_scanned: manifest.files_scanned,
                        languages: manifest.languages.clone(),
                        health_score: ir.health.overall_score,
                        health_delta,
                        nodes: ir.nodes.len(),
                        edges: ir.edges.len(),
                        secrets_count: ir.secret_findings.len(),
                        reports_written: 0,
                        message: format!(
                            "{} files, {} nodes, {} edges, {} secret(s) redacted",
                            manifest.files_scanned,
                            ir.nodes.len(),
                            ir.edges.len(),
                            ir.secret_findings.len(),
                        ),
                    },
                );
                update = Some(ScannedContextUpdate {
                    ws: ws.clone(),
                    manifest,
                    ir: Some(ir),
                });
            } else {
                // Remove stale IR snapshot when a previously populated repo now has zero source files.
                let stale_cache = ws.cache_dir.join("last_ir.json");
                if stale_cache.is_file() {
                    let _ = fs::remove_file(&stale_cache);
                }
                health_score = 0;
                languages = Vec::new();
                if let Err(err) = hub.record_analysis(ws, Vec::new(), 0, None, 0) {
                    warnings.push(format!("failed updating hub metadata: {err}"));
                }
                warnings.push(
                    "no supported source files found yet; project registered without IR".to_owned(),
                );
                update = Some(ScannedContextUpdate {
                    ws: ws.clone(),
                    manifest,
                    ir: None,
                });
            }
        }
        Err(err) => {
            warnings.push(format!("scan failed: {err}"));
        }
    }

    Ok(RescanStats {
        files_scanned,
        health_score,
        languages,
        warnings,
        update,
    })
}

/// Register (or reuse) a local repository in the centralized Hub and optionally scan it immediately.
///
/// # Errors
/// Returns a concise error string if the path is empty, invalid, missing, not a directory, or if
/// workspace persistence fails.
#[cfg(test)]
pub fn app_add_project(
    hub: &WorkspaceHub,
    raw_path: &str,
    run_scan: bool,
) -> Result<Value, String> {
    app_add_project_with_ctx(hub, raw_path, run_scan).map(|(val, _)| val)
}

/// Variant of `app_add_project` that also returns scanned context for live `EngineContext` sync (`BUG-002`).
pub(crate) fn app_add_project_with_ctx(
    hub: &WorkspaceHub,
    raw_path: &str,
    run_scan: bool,
) -> Result<(Value, Option<ScannedContextUpdate>), String> {
    let trimmed = raw_path.trim();
    let unquoted = if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    };
    if unquoted.is_empty() {
        return Err("project path cannot be empty".to_owned());
    }
    if unquoted.chars().any(char::is_control) {
        return Err("project path contains invalid control characters".to_owned());
    }
    let input_path = PathBuf::from(unquoted);
    if !input_path.exists() {
        return Err(format!("folder not found: '{unquoted}'"));
    }
    if !input_path.is_dir() {
        return Err(format!("path is not a directory: '{unquoted}'"));
    }
    let canonical = strip_windows_verbatim(
        &fs::canonicalize(&input_path)
            .map_err(|e| format!("cannot access folder '{unquoted}': {e}"))?,
    );
    let already_exists = hub.contains_project(&canonical).is_some();
    let mut ws = hub
        .resolve_project(&canonical)
        .map_err(|e| format!("failed to create workspace for '{unquoted}': {e}"))?;

    let mut files_scanned = ws.meta.files_scanned;
    let mut health_score = ws.meta.health_score;
    let mut languages = ws.meta.languages.clone();
    let mut warnings: Vec<String> = Vec::new();
    let mut update: Option<ScannedContextUpdate> = None;

    if run_scan {
        let stats = rescan_project_workspace(
            hub,
            &mut ws,
            &canonical,
            "undocy_app_add_project",
            already_exists,
        )?;
        files_scanned = stats.files_scanned;
        health_score = stats.health_score;
        languages = stats.languages;
        warnings = stats.warnings;
        update = stats.update;
    }

    Ok((
        json!({
            "ok": true,
            "slug": ws.slug,
            "already_exists": already_exists,
            "files_scanned": files_scanned,
            "health_score": health_score,
            "languages": languages,
            "original_path": ws.meta.original_path,
            "warnings": warnings,
            "hub": hub_status_payload(hub, Some(&ws.slug), None),
        }),
        update,
    ))
}

/// Force a fresh static rescan of one tracked Hub project by `slug` (`BUG-001`).
///
/// Always returns a `(rescan_summary, optional_ctx_update)` tuple so `undocy_app_hub_status`
/// can report a clean per-project failure without breaking Hub rendering.
pub(crate) fn app_rescan_project_with_ctx(
    hub: &WorkspaceHub,
    slug: &str,
) -> (Value, Option<ScannedContextUpdate>) {
    if !is_safe_app_slug(slug) {
        return (
            json!({ "ok": false, "slug": slug, "error": format!("unsafe project slug: '{slug}'") }),
            None,
        );
    }
    let project_dir = match contained_project_dir(hub, slug) {
        Ok(dir) => dir,
        Err(err) => return (json!({ "ok": false, "slug": slug, "error": err }), None),
    };
    let registry = hub.load_registry();
    let mut original_path = registry
        .projects
        .values()
        .find(|e| e.slug == slug)
        .map(|e| e.original_path.clone())
        .unwrap_or_default();
    if original_path.is_empty()
        && let Some(meta) = read_json_value(&project_dir.join("meta.json"))
        && let Some(op) = meta.get("original_path").and_then(Value::as_str)
    {
        original_path = op.to_owned();
    }
    let target = strip_windows_verbatim(&PathBuf::from(&original_path));
    if original_path.is_empty() || !target.is_dir() {
        return (
            json!({
                "ok": false,
                "slug": slug,
                "error": format!("original source path unavailable for '{slug}': '{original_path}'"),
            }),
            None,
        );
    }
    let canonical =
        strip_windows_verbatim(&fs::canonicalize(&target).unwrap_or_else(|_| target.clone()));
    let mut ws = match hub.resolve_project(&canonical) {
        Ok(w) => w,
        Err(err) => {
            return (
                json!({ "ok": false, "slug": slug, "error": err.to_string() }),
                None,
            );
        }
    };
    match rescan_project_workspace(hub, &mut ws, &canonical, "undocy_app_refresh", true) {
        Ok(stats) => {
            let summary = json!({
                "ok": true,
                "slug": ws.slug,
                "files_scanned": stats.files_scanned,
                "health_score": stats.health_score,
                "languages": stats.languages,
                "warnings": stats.warnings,
            });
            (summary, stats.update)
        }
        Err(err) => (json!({ "ok": false, "slug": slug, "error": err }), None),
    }
}

/// Open a native Windows folder selection dialog using a static zero-interpolation script.
///
/// # Errors
/// Returns a concise error string on unsupported OSes or if PowerShell cannot launch.
pub fn app_pick_folder() -> Result<Value, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const SCRIPT: &str = concat!(
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); ",
            "Add-Type -AssemblyName System.Windows.Forms; ",
            "$owner = New-Object System.Windows.Forms.Form; ",
            "$owner.TopMost = $true; ",
            "$owner.ShowInTaskbar = $false; ",
            "$owner.StartPosition = 'CenterScreen'; ",
            "$owner.Width = 1; $owner.Height = 1; $owner.Opacity = 0; ",
            "$owner.Show(); $owner.Activate(); ",
            "$dlg = New-Object System.Windows.Forms.FolderBrowserDialog; ",
            "$dlg.Description = 'Select a local repository folder to load into Undocy Hub'; ",
            "$dlg.ShowNewFolderButton = $false; ",
            "try { ",
            "  if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { ",
            "    [Console]::Out.Write($dlg.SelectedPath) ",
            "  } ",
            "} finally { $owner.Close(); $owner.Dispose(); $dlg.Dispose() }"
        );
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", SCRIPT])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("failed to launch folder picker: {e}"))?;
        if !output.status.success() {
            let err = sanitize_stderr_tail(&String::from_utf8_lossy(&output.stderr));
            return Err(if err.is_empty() {
                "folder picker exited unexpectedly; please paste the folder path".to_owned()
            } else {
                format!("folder picker failed: {err}")
            });
        }
        let chosen = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if chosen.is_empty() {
            return Ok(json!({ "ok": true, "cancelled": true, "path": "" }));
        }
        Ok(json!({ "ok": true, "cancelled": false, "path": chosen }))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(
            "native folder picker is only available on Windows; please paste the folder path"
                .to_owned(),
        )
    }
}

/// Safely delete one analyzed project workspace directory (including its logs) and refresh hub status.
///
/// # Errors
/// Returns a concise error string when `confirm` is false, the slug is unsafe, or removal fails.
pub fn app_delete_project(hub: &WorkspaceHub, slug: &str, confirm: bool) -> Result<Value, String> {
    if !confirm {
        return Err("deletion aborted: confirm must be true".to_owned());
    }
    if !is_safe_app_slug(slug) {
        return Err(format!("unsafe project slug: '{slug}'"));
    }
    if slug.eq_ignore_ascii_case("undocy") {
        return Err("project 'undocy' is locked and cannot be deleted from Undocy Hub".to_owned());
    }
    let deleted = hub.delete_project(slug).map_err(|e| e.to_string())?;
    Ok(json!({
        "ok": true,
        "deleted_slug": deleted.slug,
        "removed_dir": deleted.removed_dir,
        "removed_registry_entries": deleted.removed_registry_entries,
        "original_path": deleted.original_path,
        "hub": hub_status_payload(hub, None, None),
    }))
}

/// Sanitize and atomically persist MCP App UI profile preferences into `<hub>/ui_prefs.json`.
///
/// # Errors
/// Returns a concise error string if filesystem persistence fails.
pub fn app_save_prefs(hub: &WorkspaceHub, prefs: &UiPrefs) -> Result<Value, String> {
    let saved = hub.save_ui_prefs(prefs).map_err(|e| e.to_string())?;
    Ok(json!({
        "ok": true,
        "ui_prefs": saved,
    }))
}

/// Optional env var overriding the `undocy-review` CLI binary path.
pub const REVIEW_BIN_ENV: &str = "UNDOCY_REVIEW_BIN";

pub(crate) const REVIEW_RUN_META_FILE: &str = "review_run_meta.json";
const MAX_STDERR_TAIL_LINES: usize = 12;
const MAX_STDERR_TAIL_BYTES: usize = 1024;
const REVIEW_ARTIFACT_FILES: &[&str] = &[
    "review_verdict.json",
    "review_threads.jsonl",
    "review_graph.json",
    "review_hotspots.json",
    "review.sarif",
    "review_report.md",
    "review_report.html",
];

/// Strip control characters, redact potential secret literals, and cap stderr tails cleanly.
pub(crate) fn sanitize_stderr_tail(stderr: &str) -> String {
    let normalized = stderr.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<String> = normalized
        .lines()
        .map(|raw| {
            let cleaned: String = raw
                .chars()
                .filter(|c| !c.is_control() || *c == '\t')
                .collect();
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                String::new()
            } else {
                undocy_studio::redact_diff_text(trimmed).0
            }
        })
        .filter(|l| !l.is_empty())
        .collect();
    let tail_slice = if lines.len() > MAX_STDERR_TAIL_LINES {
        &lines[lines.len() - MAX_STDERR_TAIL_LINES..]
    } else {
        &lines[..]
    };
    let joined = tail_slice.join("\n");
    if joined.len() <= MAX_STDERR_TAIL_BYTES {
        return joined;
    }
    let mut start = joined.len() - MAX_STDERR_TAIL_BYTES;
    while !joined.is_char_boundary(start) {
        start += 1;
    }
    format!("...{}", &joined[start..])
}

/// Extract `(verdict_label, final_score)` from an `app_run_review` JSON payload.
fn extract_review_verdict_and_score(review_res: &Value) -> (&str, Option<u8>) {
    let verdict_obj = review_res.get("verdict");
    let label = verdict_obj
        .and_then(|v| v.get("verdict"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("REVIEWED");
    let score = verdict_obj
        .and_then(|v| v.get("final_score"))
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n.min(100)).ok());
    (label, score)
}

fn count_review_artifacts(review_dir: &Path) -> usize {
    REVIEW_ARTIFACT_FILES
        .iter()
        .filter(|name| review_dir.join(name).is_file())
        .count()
}

fn count_review_secrets(review_dir: &Path) -> usize {
    let Ok(raw) = fs::read_to_string(review_dir.join("review_threads.jsonl")) else {
        return 0;
    };
    raw.lines()
        .filter_map(|l| {
            let trimmed = l.trim();
            if trimmed.is_empty() {
                return None;
            }
            serde_json::from_str::<Value>(trimmed).ok()
        })
        .filter(|item| {
            item.get("rule_id")
                .and_then(Value::as_str)
                .is_some_and(|id| id.starts_with("SEC-SECRET"))
        })
        .count()
}

fn resolve_review_cli_bin() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var(REVIEW_BIN_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let bin_name = if cfg!(windows) {
        "undocy-review.exe"
    } else {
        "undocy-review"
    };
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Some(sibling);
        }
        // Typical repo layout: <root>/target/release/undocy-mcp.exe
        //                    + <root>/undocy-review/target/release/undocy-review.exe
        if let Some(root) = dir.parent().and_then(Path::parent) {
            for profile in ["release", "debug"] {
                let candidate = root
                    .join("undocy-review")
                    .join("target")
                    .join(profile)
                    .join(bin_name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Strip Windows verbatim drive prefix (`\\?\C:\...` -> `C:\...`) for child CLI tools
/// whose `PathJail` rejects extended-length device prefixes. Never strips `\\?\UNC\...`.
pub(crate) fn strip_windows_verbatim(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Execute `undocy-review scan` on a tracked project's `original_path` and write artifacts into
/// `<hub>/<slug>/review/` (zero writes inside the target repository).
///
/// # Errors
/// Returns a concise error string if the slug is invalid, source path is missing, or CLI is absent/fails to spawn.
pub fn app_run_review(hub: &WorkspaceHub, slug: &str, mode: &str) -> Result<Value, String> {
    if !is_safe_app_slug(slug) {
        return Err(format!("unsafe project slug: '{slug}'"));
    }
    if !matches!(mode, "deep" | "pr") {
        return Err(format!("unsupported review mode: '{mode}'"));
    }
    let project_dir = contained_project_dir(hub, slug)?;
    let registry = hub.load_registry();
    let mut original_path = registry
        .projects
        .values()
        .find(|e| e.slug == slug)
        .map(|e| e.original_path.clone())
        .unwrap_or_default();
    if original_path.is_empty()
        && let Some(meta) = read_json_value(&project_dir.join("meta.json"))
        && let Some(op) = meta.get("original_path").and_then(Value::as_str)
    {
        original_path = op.to_owned();
    }
    let target = strip_windows_verbatim(&PathBuf::from(&original_path));
    if original_path.is_empty() || !target.is_dir() {
        return Err(format!(
            "original source path unavailable for '{slug}': '{original_path}'"
        ));
    }
    let bin = resolve_review_cli_bin().ok_or_else(|| {
        format!("undocy-review binary not found; build undocy-review or set {REVIEW_BIN_ENV}")
    })?;
    let review_dir = strip_windows_verbatim(&project_dir.join("review"));
    fs::create_dir_all(&review_dir).map_err(|e| format!("failed creating review dir: {e}"))?;

    let started = std::time::Instant::now();
    let output = std::process::Command::new(&bin)
        .arg("scan")
        .arg(&target)
        .arg("--mode")
        .arg(mode)
        .arg("--out")
        .arg(&review_dir)
        .arg("--format")
        .arg("all")
        .output()
        .map_err(|e| format!("failed executing undocy-review: {e}"))?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let exit_code = output.status.code().unwrap_or(-1);
    let stderr_tail = sanitize_stderr_tail(&String::from_utf8_lossy(&output.stderr));

    // Exit codes 0 (approve), 1 (request changes), and 2 (block) are valid review outcomes;
    // negative codes or >= 3 indicate CLI crash/error and must NOT reuse stale verdict files.
    if !(0..=2).contains(&exit_code) {
        let err_detail = if stderr_tail.is_empty() {
            format!("undocy-review (mode={mode}) exited with code {exit_code} (no stderr output)")
        } else {
            format!("undocy-review (mode={mode}) exited with code {exit_code}: {stderr_tail}")
        };
        let entry = AnalysisLogEntry {
            ts: rfc3339_now_utc(),
            event: "review_failed".to_owned(),
            tool: "undocy_app_run_review".to_owned(),
            status: "error".to_owned(),
            duration_ms,
            files_scanned: 0,
            languages: Vec::new(),
            health_score: 0,
            health_delta: None,
            nodes: 0,
            edges: 0,
            secrets_count: 0,
            reports_written: 0,
            message: err_detail.clone(),
        };
        if let Ok(ws) = hub.resolve_project_lazy(&target)
            && ws.slug == slug
            && let Err(err) = hub.append_log(&ws, &entry)
        {
            tracing::warn!(slug = %slug, error = %err, "failed appending review failure log");
        }
        return Err(err_detail);
    }

    let verdict = read_json_value(&review_dir.join("review_verdict.json"));
    let reports_written = count_review_artifacts(&review_dir);
    let secrets_count = count_review_secrets(&review_dir);
    let score_u8 = verdict
        .as_ref()
        .and_then(|v| v.get("final_score"))
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n.min(100)).ok())
        .unwrap_or(0);
    let files_scanned = verdict
        .as_ref()
        .and_then(|v| v.get("files_scanned"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);
    let findings_count = verdict
        .as_ref()
        .and_then(|v| v.get("findings_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let verdict_label = verdict
        .as_ref()
        .and_then(|v| v.get("verdict"))
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN");
    let ran_at = rfc3339_now_utc();
    let run_meta = json!({
        "mode": mode,
        "exit_code": exit_code,
        "reports_written": reports_written,
        "secrets_count": secrets_count,
        "ran_at": ran_at,
    });
    if let Err(err) =
        undocy_studio::write_json_atomic(&review_dir.join(REVIEW_RUN_META_FILE), &run_meta)
    {
        tracing::warn!(slug = %slug, error = %err, "failed writing review_run_meta.json");
    }

    let status = match exit_code {
        0 => "ok",
        1 | 2 => "warn",
        _ => "error",
    };
    let entry = AnalysisLogEntry {
        ts: ran_at,
        event: "review_completed".to_owned(),
        tool: "undocy_app_run_review".to_owned(),
        status: status.to_owned(),
        duration_ms,
        files_scanned,
        languages: Vec::new(),
        health_score: score_u8,
        health_delta: None,
        nodes: 0,
        edges: 0,
        secrets_count,
        reports_written,
        message: format!(
            "mode={mode} exit={exit_code} verdict={verdict_label} score={score_u8}/100 findings={findings_count} secrets={secrets_count} reports={reports_written}"
        ),
    };
    if let Ok(ws) = hub.resolve_project_lazy(&target)
        && ws.slug == slug
        && let Err(err) = hub.append_log(&ws, &entry)
    {
        tracing::warn!(slug = %slug, error = %err, "failed appending review log");
    }

    Ok(json!({
        "ok": true,
        "slug": slug,
        "mode": mode,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "reports_written": reports_written,
        "secrets_count": secrets_count,
        "review_dir": review_dir.to_string_lossy().replace('\\', "/"),
        "verdict": verdict,
        "stderr_tail": stderr_tail,
        "hub": hub_status_payload(hub, None, None),
    }))
}

/// Read bounded, redacted `undocy-review` artifacts from `<hub>/<slug>/review/`.
///
/// # Errors
/// Returns a concise error string if the slug is unsafe, missing, or section is invalid.
pub fn app_review_data(
    hub: &WorkspaceHub,
    slug: &str,
    section: &str,
    query: Option<&str>,
    severity: Option<&str>,
    page: usize,
    page_size: usize,
) -> Result<Value, String> {
    let dir = contained_project_dir(hub, slug)?;
    let review_dir = strip_windows_verbatim(&dir.join("review"));
    let review_dir_str = review_dir.to_string_lossy().replace('\\', "/");
    if !review_dir.is_dir() {
        return Ok(json!({
            "ok": true,
            "slug": slug,
            "exists": false,
            "review_dir": review_dir_str,
            "section": section,
            "items": [],
            "total": 0,
            "page": 1,
            "pages": 1,
        }));
    }

    match section {
        "summary" => {
            let verdict = read_json_value(&review_dir.join("review_verdict.json"));
            let run_meta = read_json_value(&review_dir.join(REVIEW_RUN_META_FILE));
            let mode = run_meta
                .as_ref()
                .and_then(|m| m.get("mode"))
                .and_then(Value::as_str)
                .or_else(|| {
                    verdict
                        .as_ref()
                        .and_then(|v| v.get("mode"))
                        .and_then(Value::as_str)
                });
            let hotspots = read_json_value(&review_dir.join("review_hotspots.json"));
            Ok(json!({
                "ok": true,
                "slug": slug,
                "exists": verdict.is_some(),
                "review_dir": review_dir_str,
                "section": "summary",
                "mode": mode,
                "run_meta": run_meta,
                "verdict": verdict,
                "hotspots": hotspots
                    .as_ref()
                    .and_then(|h| h.get("hotspots"))
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().take(12).cloned().collect::<Vec<_>>())
                    .unwrap_or_default(),
            }))
        }
        "threads" => {
            let path = review_dir.join("review_threads.jsonl");
            let raw = match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(_) => {
                    return Ok(json!({
                        "ok": true,
                        "slug": slug,
                        "exists": false,
                        "review_dir": review_dir_str,
                        "section": "threads",
                        "items": [],
                        "total": 0,
                        "page": 1,
                        "pages": 1,
                    }));
                }
            };
            let q = query.unwrap_or("").trim().to_ascii_lowercase();
            let sev_filter = severity.unwrap_or("").trim().to_ascii_uppercase();
            let mut matched: Vec<Value> = Vec::new();
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(item) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                if !sev_filter.is_empty() && sev_filter != "ALL" {
                    let s = item
                        .get("severity")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_uppercase();
                    if s != sev_filter {
                        continue;
                    }
                }
                if !q.is_empty() && !value_matches_needle(&item, &q) {
                    continue;
                }
                matched.push(item);
            }
            let size = page_size.clamp(1, 200);
            let total = matched.len();
            let pages = total.div_ceil(size).max(1);
            let cur = page.clamp(1, pages);
            let start = (cur - 1) * size;
            let items: Vec<Value> = matched.into_iter().skip(start).take(size).collect();
            Ok(json!({
                "ok": true,
                "slug": slug,
                "exists": true,
                "review_dir": review_dir_str,
                "section": "threads",
                "items": items,
                "total": total,
                "page": cur,
                "pages": pages,
                "page_size": size,
            }))
        }
        "grouped" => {
            let path = review_dir.join("review_threads.jsonl");
            let raw = match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(_) => {
                    return Ok(json!({
                        "ok": true,
                        "slug": slug,
                        "exists": false,
                        "review_dir": review_dir_str,
                        "section": "grouped",
                        "total_findings": 0,
                        "raw_all_total": 0,
                        "unique_rules": 0,
                        "dedup_pct": 0,
                        "severity_counts": { "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0 },
                        "raw_severity_counts": { "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0 },
                        "groups": [],
                    }));
                }
            };
            Ok(build_grouped_review_payload(
                slug,
                &review_dir_str,
                &raw,
                query.unwrap_or(""),
                severity.unwrap_or(""),
            ))
        }
        "hotspots" => {
            let doc = read_json_value(&review_dir.join("review_hotspots.json"));
            let items = doc
                .as_ref()
                .and_then(|v| v.get("hotspots"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let total = items.len();
            let size = page_size.clamp(1, 200);
            let pages = total.div_ceil(size).max(1);
            let cur = page.clamp(1, pages);
            let start = (cur - 1) * size;
            let page_items: Vec<Value> = items.into_iter().skip(start).take(size).collect();
            Ok(json!({
                "ok": true,
                "slug": slug,
                "exists": doc.is_some(),
                "review_dir": review_dir_str,
                "section": "hotspots",
                "items": page_items,
                "total": total,
                "page": cur,
                "pages": pages,
                "page_size": size,
            }))
        }
        "graph" => {
            let doc = read_json_value(&review_dir.join("review_graph.json"));
            Ok(json!({
                "ok": true,
                "slug": slug,
                "exists": doc.is_some(),
                "review_dir": review_dir_str,
                "section": "graph",
                "graph": doc,
            }))
        }
        other => Err(format!("unsupported review section: '{other}'")),
    }
}

fn review_severity_rank(sev: &str) -> u8 {
    match sev {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        "INFO" => 4,
        _ => 5,
    }
}

fn extract_review_kv(text: &str, key: &str, max_len: usize) -> Option<String> {
    let idx = text.find(key)?;
    let rest = &text[idx + key.len()..];
    let val: String = rest
        .chars()
        .take(max_len)
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    if val.len() >= 2 { Some(val) } else { None }
}

fn detect_pinned_reason(msg_lower: &str) -> Option<&'static str> {
    if msg_lower.contains("private key") || msg_lower.contains("pem") {
        return Some("private key");
    }
    if msg_lower.contains("prefix '") || msg_lower.contains("prefix \"") {
        return Some("prefix match");
    }
    if msg_lower.contains("password") || msg_lower.contains("passwd") {
        return Some("credential");
    }
    if msg_lower.contains("bearer") || msg_lower.contains("authorization") {
        return Some("token header");
    }
    if msg_lower.contains("aws") || msg_lower.contains("ghp_") || msg_lower.contains("glpat") {
        return Some("cloud/git key");
    }
    None
}

const MAX_GROUP_SAMPLE_MESSAGES: usize = 5;

fn compact_rule_summary(msg: &str) -> String {
    let trimmed = msg.trim();
    let short = trimmed.split(';').next().unwrap_or(trimmed).trim();
    let redacted = undocy_studio::redact_diff_text(short).0;
    let chars: Vec<char> = redacted.chars().collect();
    if chars.len() > 140 {
        let head: String = chars[..137].iter().collect();
        format!("{head}...")
    } else {
        redacted
    }
}

/// Group all redacted findings in `review_threads.jsonl` by `rule_id` for low-token inspection.
fn build_grouped_review_payload(
    slug: &str,
    review_dir_str: &str,
    raw: &str,
    query: &str,
    severity: &str,
) -> Value {
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct FpCluster {
        fp: String,
        count: usize,
        lines: Vec<String>,
        entropy: Option<String>,
    }

    struct RuleBucket {
        rule_id: String,
        severity: String,
        count: usize,
        summary: String,
        sample_messages: Vec<String>,
        pinned: Vec<Value>,
        clusters: BTreeMap<String, FpCluster>,
        samples: Vec<Value>,
    }

    let q = query.trim().to_ascii_lowercase();
    let sev_filter = severity.trim().to_ascii_uppercase();
    let mut sev_counts = [0usize; 5];
    let mut raw_all_total = 0usize;
    let mut buckets: BTreeMap<String, RuleBucket> = BTreeMap::new();
    let mut total_findings = 0usize;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(item) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if !q.is_empty() && !value_matches_needle(&item, &q) {
            continue;
        }
        let sev_raw = item
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("INFO")
            .to_ascii_uppercase();
        let rank = review_severity_rank(&sev_raw);
        if rank < 5 {
            sev_counts[rank as usize] += 1;
        }
        raw_all_total += 1;
        if !sev_filter.is_empty() && sev_filter != "ALL" && sev_raw != sev_filter {
            continue;
        }
        total_findings += 1;

        let rule_id = item
            .get("rule_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("UNCLASSIFIED")
            .to_owned();
        let message = item
            .get("message")
            .or_else(|| item.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let compact_msg = compact_rule_summary(&message);
        let span = item.get("span");
        let file = span
            .and_then(|s| s.get("file"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let start_line = span
            .and_then(|s| s.get("start_line"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let loc = if file.is_empty() {
            String::new()
        } else {
            format!("{file}:{start_line}")
        };
        let combined = format!("{loc} {message}");
        let msg_lower = message.to_ascii_lowercase();
        let fp = extract_review_kv(&combined, "fp=", 24);
        let entropy = extract_review_kv(&message, "entropy=", 8).map(|v| format!("H={v}"));

        let bucket = buckets
            .entry(rule_id.clone())
            .or_insert_with(|| RuleBucket {
                rule_id,
                severity: sev_raw.clone(),
                count: 0,
                summary: compact_msg.clone(),
                sample_messages: Vec::new(),
                pinned: Vec::new(),
                clusters: BTreeMap::new(),
                samples: Vec::new(),
            });
        bucket.count += 1;
        if review_severity_rank(&sev_raw) < review_severity_rank(&bucket.severity) {
            bucket.severity = sev_raw;
        }
        if bucket.summary.is_empty() && !compact_msg.is_empty() {
            bucket.summary = compact_msg.clone();
        }
        if !compact_msg.is_empty()
            && bucket.sample_messages.len() < MAX_GROUP_SAMPLE_MESSAGES
            && !bucket.sample_messages.contains(&compact_msg)
        {
            bucket.sample_messages.push(compact_msg);
        }

        if let Some(reason) = detect_pinned_reason(&msg_lower) {
            if bucket.pinned.len() < 12 {
                bucket.pinned.push(json!({
                    "loc": loc,
                    "tag": reason,
                    "entropy": entropy,
                }));
            }
        } else if let Some(fp_val) = fp {
            let entry = bucket
                .clusters
                .entry(fp_val.clone())
                .or_insert_with(|| FpCluster {
                    fp: fp_val,
                    count: 0,
                    lines: Vec::new(),
                    entropy: entropy.clone(),
                });
            entry.count += 1;
            if entry.lines.len() < 12 {
                let tag = if start_line > 0 {
                    format!("L{start_line}")
                } else {
                    loc.clone()
                };
                if !tag.is_empty() && !entry.lines.contains(&tag) {
                    entry.lines.push(tag);
                }
            }
        } else if bucket.samples.len() < 24 && !loc.is_empty() {
            bucket.samples.push(json!({
                "loc": loc,
                "entropy": entropy,
            }));
        }
    }

    let mut list: Vec<RuleBucket> = buckets.into_values().collect();
    list.sort_by(|a, b| {
        review_severity_rank(&a.severity)
            .cmp(&review_severity_rank(&b.severity))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let unique_rules = list.len();
    let dedup_pct = total_findings
        .saturating_sub(unique_rules)
        .saturating_mul(100)
        .checked_div(total_findings)
        .unwrap_or(0);

    let groups: Vec<Value> = list
        .into_iter()
        .map(|b| {
            let mut clusters: Vec<FpCluster> = b.clusters.into_values().collect();
            clusters.sort_by(|a, b2| b2.count.cmp(&a.count).then_with(|| a.fp.cmp(&b2.fp)));
            let cluster_total: usize = clusters.iter().map(|c| c.count).sum();
            let cluster_json: Vec<Value> = clusters
                .into_iter()
                .take(24)
                .map(|c| {
                    json!({
                        "fp": c.fp,
                        "count": c.count,
                        "lines": c.lines,
                        "entropy": c.entropy,
                    })
                })
                .collect();
            let shown_hits = b.pinned.len() + cluster_total + b.samples.len();
            let remaining = b.count.saturating_sub(shown_hits);
            json!({
                "rule_id": b.rule_id,
                "severity": b.severity,
                "count": b.count,
                "summary": b.summary,
                "sample_messages": b.sample_messages,
                "pinned": b.pinned,
                "clusters": cluster_json,
                "cluster_total_hits": cluster_total,
                "samples": b.samples,
                "remaining_count": remaining,
            })
        })
        .collect();

    json!({
        "ok": true,
        "slug": slug,
        "exists": true,
        "review_dir": review_dir_str,
        "section": "grouped",
        "total_findings": total_findings,
        "raw_all_total": raw_all_total,
        "unique_rules": unique_rules,
        "dedup_pct": dedup_pct,
        "severity_counts": {
            "CRITICAL": sev_counts[0],
            "HIGH": sev_counts[1],
            "MEDIUM": sev_counts[2],
            "LOW": sev_counts[3],
            "INFO": sev_counts[4],
        },
        "raw_severity_counts": {
            "CRITICAL": sev_counts[0],
            "HIGH": sev_counts[1],
            "MEDIUM": sev_counts[2],
            "LOW": sev_counts[3],
            "INFO": sev_counts[4],
        },
        "groups": groups,
    })
}

/// Resolve `(original_repo_path, isolated_studio_dir)` for a tracked Hub slug.
fn resolve_repo_and_studio(hub: &WorkspaceHub, slug: &str) -> Result<(PathBuf, PathBuf), String> {
    if !is_safe_app_slug(slug) {
        return Err(format!("unsafe project slug: '{slug}'"));
    }
    let project_dir = contained_project_dir(hub, slug)?;
    let registry = hub.load_registry();
    let mut original_path = registry
        .projects
        .values()
        .find(|e| e.slug == slug)
        .map(|e| e.original_path.clone())
        .unwrap_or_default();
    if original_path.is_empty()
        && let Some(meta) = read_json_value(&project_dir.join("meta.json"))
        && let Some(op) = meta.get("original_path").and_then(Value::as_str)
    {
        original_path = op.to_owned();
    }
    let repo_dir = strip_windows_verbatim(&PathBuf::from(&original_path));
    let studio_dir =
        undocy_studio::studio_dir_for_project_dir(&strip_windows_verbatim(&project_dir));
    fs::create_dir_all(&studio_dir).map_err(|e| format!("failed creating studio dir: {e}"))?;
    Ok((repo_dir, studio_dir))
}

struct StudioMemCache {
    head_by_slug: std::collections::HashMap<String, String>,
    commits_lru: undocy_studio::BoundedLru<String, Value>,
    day_commits_lru: undocy_studio::BoundedLru<String, Value>,
    commit_diff_lru: undocy_studio::BoundedLru<String, Value>,
}

impl StudioMemCache {
    fn new() -> Self {
        Self {
            head_by_slug: std::collections::HashMap::new(),
            commits_lru: undocy_studio::BoundedLru::new(32, 6 * 1024 * 1024),
            day_commits_lru: undocy_studio::BoundedLru::new(64, 4 * 1024 * 1024),
            commit_diff_lru: undocy_studio::BoundedLru::new(24, 6 * 1024 * 1024),
        }
    }

    fn aggregate_stats(&self) -> undocy_studio::LruStats {
        self.commits_lru
            .stats()
            .merge(self.day_commits_lru.stats())
            .merge(self.commit_diff_lru.stats())
    }

    fn invalidate_slug(&mut self, slug: &str) -> (usize, usize) {
        let prefix = format!("{slug}\x1f");
        self.head_by_slug.remove(slug);
        let (c_n, c_b) = self.commits_lru.retain_not(|k| k.starts_with(&prefix));
        let (d_n, d_b) = self.day_commits_lru.retain_not(|k| k.starts_with(&prefix));
        let (f_n, f_b) = self.commit_diff_lru.retain_not(|k| k.starts_with(&prefix));
        (c_n + d_n + f_n, c_b + d_b + f_b)
    }
}

static STUDIO_MEM_CACHE: std::sync::LazyLock<std::sync::Mutex<StudioMemCache>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(StudioMemCache::new()));

fn mem_cache_invalidate(slug: &str) -> (usize, usize) {
    match STUDIO_MEM_CACHE.lock() {
        Ok(mut guard) => guard.invalidate_slug(slug),
        Err(poison) => poison.into_inner().invalidate_slug(slug),
    }
}

fn mem_cache_stats() -> undocy_studio::LruStats {
    match STUDIO_MEM_CACHE.lock() {
        Ok(guard) => guard.aggregate_stats(),
        Err(poison) => poison.into_inner().aggregate_stats(),
    }
}

fn mem_cache_set_head(slug: &str, head_sha: &str) {
    if head_sha.is_empty() {
        return;
    }
    let mut guard = match STUDIO_MEM_CACHE.lock() {
        Ok(g) => g,
        Err(poison) => poison.into_inner(),
    };
    let changed = guard
        .head_by_slug
        .get(slug)
        .is_some_and(|prev| prev != head_sha);
    if changed {
        let _ = guard.invalidate_slug(slug);
    }
    guard
        .head_by_slug
        .insert(slug.to_owned(), head_sha.to_owned());
}

fn estimate_json_bytes(val: &Value) -> usize {
    serde_json::to_string(val).map_or(0, |s| s.len())
}

/// Return Studio repository overview, cached 365-day commit heatmap, and local PR count.
///
/// # Errors
/// Returns a concise error string if the slug is unsafe or missing from the Hub.
pub fn app_studio_overview(hub: &WorkspaceHub, slug: &str) -> Result<Value, String> {
    let (repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let overview = undocy_studio::inspect_repo(&repo_dir);
    mem_cache_set_head(slug, &overview.head_sha);
    let heatmap = if overview.is_git_repo && overview.git_available {
        let hm =
            undocy_studio::compute_heatmap_365(&repo_dir, &studio_dir, &overview.head_sha).ok();
        if hm.as_ref().is_some_and(|h| !h.cached) {
            let _ = undocy_studio::enforce_hub_disk_lru(
                hub.root(),
                undocy_studio::DEFAULT_HUB_LRU_MAX_REPOS,
                undocy_studio::DEFAULT_HUB_LRU_MAX_BYTES,
                Some(slug),
            );
        }
        hm
    } else {
        None
    };
    let pr_count = undocy_studio::list_local_prs(&studio_dir)
        .map(|s| s.prs.len())
        .unwrap_or(0);
    let (venv_source, venv_ready) = undocy_studio::detect_venv_quick(&repo_dir, &studio_dir);
    Ok(json!({
        "ok": true,
        "slug": slug,
        "studio_dir": studio_dir.to_string_lossy().replace('\\', "/"),
        "overview": overview,
        "heatmap": heatmap,
        "pr_count": pr_count,
        "venv_source": venv_source,
        "venv_ready": venv_ready,
    }))
}

/// Return one paginated commit log slice with DAG lane assignments.
///
/// # Errors
/// Returns a concise error string if the slug/branch is unsafe or git fails.
pub fn app_studio_commits(
    hub: &WorkspaceHub,
    slug: &str,
    branch: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<Value, String> {
    let (repo_dir, _studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let clean_branch = branch.map(str::trim).filter(|b| !b.is_empty());
    let clamped = limit.clamp(1, 200);
    let cache_key = {
        let mut guard = match STUDIO_MEM_CACHE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let key = guard.head_by_slug.get(slug).map(|head| {
            format!(
                "{slug}\x1f{head}\x1f{}\x1f{clamped}\x1f{offset}",
                clean_branch.unwrap_or("")
            )
        });
        if let Some(ref k) = key
            && let Some(hit) = guard.commits_lru.get(k)
        {
            return Ok(hit.clone());
        }
        key
    };
    let page = undocy_studio::read_commit_log(&repo_dir, clean_branch, clamped, offset)
        .map_err(|e| e.to_string())?;
    let payload = json!({ "ok": true, "page": page });
    if let Some(k) = cache_key {
        let bytes = estimate_json_bytes(&payload);
        let mut guard = match STUDIO_MEM_CACHE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.commits_lru.insert(k, payload.clone(), bytes);
    }
    Ok(payload)
}

/// Return a bounded, secret-redacted diff payload (`unstaged`, `staged`, or `commit`).
///
/// # Errors
/// Returns a concise error string if inputs are invalid or git fails.
pub fn app_studio_diff(
    hub: &WorkspaceHub,
    slug: &str,
    mode: &str,
    sha_a: Option<&str>,
    sha_b: Option<&str>,
    file_filter: Option<&str>,
) -> Result<Value, String> {
    let (repo_dir, _studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let filter = file_filter.map(str::trim).filter(|f| !f.is_empty());
    if mode == "commit" {
        let a = sha_a
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "sha_a is required when mode is 'commit'".to_owned())?;
        let b = sha_b.map(str::trim).filter(|s| !s.is_empty());
        let key = format!(
            "{slug}\x1f{a}\x1f{}\x1f{}",
            b.unwrap_or(""),
            filter.unwrap_or("")
        );
        {
            let mut guard = match STUDIO_MEM_CACHE.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if let Some(hit) = guard.commit_diff_lru.get(&key) {
                return Ok(hit.clone());
            }
        }
        let diff =
            undocy_studio::read_commit_diff(&repo_dir, a, b, filter).map_err(|e| e.to_string())?;
        let payload = json!({ "ok": true, "diff": diff });
        let bytes = estimate_json_bytes(&payload);
        let mut guard = match STUDIO_MEM_CACHE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.commit_diff_lru.insert(key, payload.clone(), bytes);
        return Ok(payload);
    }
    let diff = match mode {
        "unstaged" => undocy_studio::read_working_diff(&repo_dir, false, filter),
        "staged" => undocy_studio::read_working_diff(&repo_dir, true, filter),
        other => return Err(format!("unsupported diff mode: '{other}'")),
    }
    .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "diff": diff }))
}

/// List all offline local PRs stored inside `<hub>/<slug>/studio/prs.json`.
///
/// # Errors
/// Returns a concise error string if the slug is unsafe or reading fails.
pub fn app_studio_pr_list(hub: &WorkspaceHub, slug: &str) -> Result<Value, String> {
    let (_repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let store = undocy_studio::list_local_prs(&studio_dir).map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "prs": store.prs }))
}

/// Create a new offline local PR and attach a bounded diff snapshot when branches differ.
///
/// # Errors
/// Returns a concise error string on invalid inputs or storage errors.
pub fn app_studio_pr_create(
    hub: &WorkspaceHub,
    slug: &str,
    title: &str,
    description: &str,
    base_branch: &str,
    head_branch: &str,
) -> Result<Value, String> {
    let (repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let snapshot = undocy_studio::read_pr_diff(&repo_dir, base_branch, head_branch, None).ok();
    let pr = undocy_studio::create_local_pr(
        &studio_dir,
        title,
        description,
        base_branch,
        head_branch,
        snapshot,
    )
    .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "pr": pr }))
}

/// Transition an offline local PR across the validated lifecycle state machine.
///
/// # Errors
/// Returns a concise error string on illegal transitions or missing PR.
pub fn app_studio_pr_transition(
    hub: &WorkspaceHub,
    slug: &str,
    pr_id: &str,
    next_state: undocy_studio::PrState,
) -> Result<Value, String> {
    let (_repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let pr = undocy_studio::transition_local_pr(&studio_dir, pr_id, next_state)
        .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "pr": pr }))
}

/// Append a comment (optionally pinned to file/line) to a local PR and return the updated PR.
///
/// # Errors
/// Returns a concise error string on missing PR, unsafe path, or invalid body.
pub fn app_studio_pr_comment(
    hub: &WorkspaceHub,
    slug: &str,
    pr_id: &str,
    file: Option<&str>,
    line: Option<u32>,
    body: &str,
    author: Option<&str>,
) -> Result<Value, String> {
    let (_repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let clean_file = file.map(str::trim).filter(|f| !f.is_empty());
    let clean_author = author
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .unwrap_or("local-dev");
    undocy_studio::add_pr_comment(&studio_dir, pr_id, clean_file, line, clean_author, body)
        .map_err(|e| e.to_string())?;
    let store = undocy_studio::list_local_prs(&studio_dir).map_err(|e| e.to_string())?;
    let pr = store
        .prs
        .into_iter()
        .find(|p| p.id == pr_id)
        .ok_or_else(|| format!("PR disappeared after comment: {pr_id}"))?;
    Ok(json!({ "ok": true, "pr": pr }))
}

/// Toggle resolved state on one local PR review comment and return the updated PR.
///
/// # Errors
/// Returns a concise error string when PR or comment is missing.
pub fn app_studio_pr_resolve_comment(
    hub: &WorkspaceHub,
    slug: &str,
    pr_id: &str,
    comment_id: &str,
    resolved: bool,
) -> Result<Value, String> {
    let (_repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    undocy_studio::resolve_pr_comment(&studio_dir, pr_id, comment_id, resolved)
        .map_err(|e| e.to_string())?;
    let store = undocy_studio::list_local_prs(&studio_dir).map_err(|e| e.to_string())?;
    let pr = store
        .prs
        .into_iter()
        .find(|p| p.id == pr_id)
        .ok_or_else(|| format!("PR disappeared after resolve: {pr_id}"))?;
    Ok(json!({ "ok": true, "pr": pr }))
}

/// Run `undocy-review` PR gate against the tracked repo and pin its verdict onto a local PR.
///
/// # Errors
/// Returns a concise error string if the review CLI fails or the PR is missing.
pub fn app_studio_pr_attach_review(
    hub: &WorkspaceHub,
    slug: &str,
    pr_id: &str,
) -> Result<Value, String> {
    let (_repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let review_res = app_run_review(hub, slug, "pr")?;
    let (verdict, score) = extract_review_verdict_and_score(&review_res);
    let pr = undocy_studio::attach_pr_review_verdict(&studio_dir, pr_id, verdict, score)
        .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "pr": pr }))
}

/// Generate a factual daily standup entry (optionally updating `manual_note` first without clobbering).
///
/// # Errors
/// Returns a concise error string on invalid date or storage errors.
pub fn app_studio_standup(
    hub: &WorkspaceHub,
    slug: &str,
    date: Option<&str>,
    lang: Option<&str>,
    manual_note: Option<&str>,
) -> Result<Value, String> {
    let (repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let clean_date = date.map(str::trim).filter(|d| !d.is_empty());
    let clean_lang = match lang.map(str::trim) {
        Some("th") => "th",
        _ => "en",
    };
    if let Some(note) = manual_note {
        let day = match clean_date {
            Some(d) => d.to_owned(),
            None => {
                undocy_studio::get_or_generate_standup(&repo_dir, &studio_dir, None, clean_lang)
                    .map_err(|e| e.to_string())?
                    .date
            }
        };
        undocy_studio::save_manual_standup_note(&studio_dir, &day, note)
            .map_err(|e| e.to_string())?;
    }
    let entry =
        undocy_studio::get_or_generate_standup(&repo_dir, &studio_dir, clean_date, clean_lang)
            .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "entry": entry }))
}

/// Run the bounded 64 KiB streaming `git log -p` secret-history scanner (redacted previews only).
///
/// # Errors
/// Returns a concise error string on unsafe slug or git errors.
pub fn app_studio_secret_scan(
    hub: &WorkspaceHub,
    slug: &str,
    max_bytes: usize,
) -> Result<Value, String> {
    let (repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let budget = if max_bytes == 0 {
        undocy_studio::DEFAULT_MAX_SCAN_BYTES
    } else {
        max_bytes.min(64 * 1024 * 1024)
    };
    let report = undocy_studio::scan_git_history_secrets(&repo_dir, &studio_dir, budget)
        .map_err(|e| e.to_string())?;
    let _ = undocy_studio::enforce_hub_disk_lru(
        hub.root(),
        undocy_studio::DEFAULT_HUB_LRU_MAX_REPOS,
        undocy_studio::DEFAULT_HUB_LRU_MAX_BYTES,
        Some(slug),
    );
    Ok(json!({ "ok": true, "report": report }))
}

/// Execute one strictly allowlisted safe preset command inside the tracked repo directory.
///
/// # Errors
/// Returns a concise error string if the slug is unsafe or process execution fails.
pub fn app_studio_run_cmd(
    hub: &WorkspaceHub,
    slug: &str,
    preset: undocy_studio::CommandPresetId,
) -> Result<Value, String> {
    let (repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let record = undocy_studio::run_safe_command(&repo_dir, &studio_dir, preset)
        .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "record": record }))
}

/// List newest-first safe command runner executions persisted in `command_runs.jsonl`.
///
/// # Errors
/// Returns a concise error string if the slug is unsafe.
pub fn app_studio_run_history(
    hub: &WorkspaceHub,
    slug: &str,
    limit: usize,
) -> Result<Value, String> {
    let (_repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let runs = undocy_studio::list_command_runs(&studio_dir, limit.clamp(1, 200));
    Ok(json!({ "ok": true, "runs": runs }))
}

/// Inspect system Python and isolated Studio/repository `.venv` readiness for `pytest`.
///
/// # Errors
/// Returns a concise error string if the slug is unsafe or missing from the Hub.
pub fn app_studio_venv_status(hub: &WorkspaceHub, slug: &str) -> Result<Value, String> {
    let (repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let status = undocy_studio::inspect_venv(&repo_dir, &studio_dir);
    Ok(json!({ "ok": true, "status": status }))
}

/// Create isolated `<hub>/<slug>/studio/venv/` and install strictly `pytest`.
///
/// # Errors
/// Returns a concise error string if confirmation is missing, Python is absent, or pip fails.
pub fn app_studio_venv_setup(
    hub: &WorkspaceHub,
    slug: &str,
    confirm: bool,
) -> Result<Value, String> {
    let (repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let result = undocy_studio::setup_studio_venv(&repo_dir, &studio_dir, confirm)
        .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "result": result }))
}

/// Safely delete isolated `<hub>/<slug>/studio/venv/` without touching the user repository.
///
/// # Errors
/// Returns a concise error string if confirmation is missing or removal fails.
pub fn app_studio_venv_delete(
    hub: &WorkspaceHub,
    slug: &str,
    confirm: bool,
) -> Result<Value, String> {
    let (repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let status = undocy_studio::delete_studio_venv(&repo_dir, &studio_dir, confirm)
        .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "status": status }))
}

/// Return all commits authored on one exact `YYYY-MM-DD` heatmap calendar day.
///
/// # Errors
/// Returns a concise error string if the slug or date is invalid or git fails.
pub fn app_studio_day_commits(
    hub: &WorkspaceHub,
    slug: &str,
    date: &str,
    limit: usize,
) -> Result<Value, String> {
    let (repo_dir, _studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let clean_date = date.trim();
    let clamped = limit.clamp(1, 200);
    let cache_key = {
        let mut guard = match STUDIO_MEM_CACHE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let key = guard
            .head_by_slug
            .get(slug)
            .map(|head| format!("{slug}\x1f{head}\x1f{clean_date}\x1f{clamped}"));
        if let Some(ref k) = key
            && let Some(hit) = guard.day_commits_lru.get(k)
        {
            return Ok(hit.clone());
        }
        key
    };
    let commits = undocy_studio::read_commits_for_date(&repo_dir, clean_date, clamped)
        .map_err(|e| e.to_string())?;
    let payload = json!({ "ok": true, "date": clean_date, "commits": commits });
    if let Some(k) = cache_key {
        let bytes = estimate_json_bytes(&payload);
        let mut guard = match STUDIO_MEM_CACHE.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.day_commits_lru.insert(k, payload.clone(), bytes);
    }
    Ok(payload)
}

/// Initialize a local Git repository (`git init -b <branch>`) inside the tracked repo folder.
///
/// # Errors
/// Returns a concise error string if confirmation is missing, `.git` already exists, or git fails.
pub fn app_studio_git_init(
    hub: &WorkspaceHub,
    slug: &str,
    branch: Option<&str>,
    confirm: bool,
) -> Result<Value, String> {
    let (repo_dir, _studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let result =
        undocy_studio::init_git_repo(&repo_dir, branch, confirm).map_err(|e| e.to_string())?;
    let _ = mem_cache_invalidate(slug);
    Ok(json!({ "ok": true, "result": result }))
}

/// Stage or unstage validated repo-relative paths inside the tracked Git repository.
///
/// # Errors
/// Returns a concise error string for unsafe paths or git errors.
pub fn app_studio_git_stage(
    hub: &WorkspaceHub,
    slug: &str,
    paths: &[String],
    all: bool,
    unstage: bool,
) -> Result<Value, String> {
    let (repo_dir, _studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let count = if unstage {
        undocy_studio::unstage_paths(&repo_dir, paths, all)
    } else {
        undocy_studio::stage_paths(&repo_dir, paths, all)
    }
    .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "count": count, "unstage": unstage }))
}

/// Create a local Git commit (secret-checked, confirm-gated) and optionally trigger `undocy-review`
/// attached to active Local PRs matching the current branch.
///
/// # Errors
/// Returns a concise error string if confirmation is missing, staged set is empty, or git fails.
pub fn app_studio_git_commit(
    hub: &WorkspaceHub,
    slug: &str,
    message: &str,
    confirm: bool,
    allow_secrets: bool,
    auto_review_override: Option<bool>,
) -> Result<Value, String> {
    let (repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let result = undocy_studio::create_commit(&repo_dir, message, confirm, allow_secrets)
        .map_err(|e| e.to_string())?;
    if result.committed {
        let _ = mem_cache_invalidate(slug);
    }

    let should_review =
        auto_review_override.unwrap_or_else(|| hub.load_ui_prefs().studio_auto_review);
    let auto_review = if result.committed && should_review {
        match app_run_review(hub, slug, "pr") {
            Ok(review_res) => {
                let (verdict, score) = extract_review_verdict_and_score(&review_res);
                let updated_prs = match result.branch.as_deref() {
                    Some(br) => {
                        undocy_studio::attach_review_to_branch_prs(&studio_dir, br, verdict, score)
                            .unwrap_or_default()
                    }
                    None => Vec::new(),
                };
                let pr_numbers: Vec<u32> = updated_prs.iter().map(|p| p.number).collect();
                json!({
                    "ran": true,
                    "ok": true,
                    "verdict": verdict,
                    "score": score,
                    "updated_pr_numbers": pr_numbers,
                    "error": Value::Null,
                })
            }
            Err(err) => json!({
                "ran": true,
                "ok": false,
                "verdict": Value::Null,
                "score": Value::Null,
                "updated_pr_numbers": [],
                "error": err,
            }),
        }
    } else {
        json!({
            "ran": false,
            "ok": false,
            "verdict": Value::Null,
            "score": Value::Null,
            "updated_pr_numbers": [],
            "error": Value::Null,
        })
    };

    Ok(json!({
        "ok": true,
        "result": result,
        "auto_review": auto_review,
    }))
}

/// Create a new local Git branch (optionally checking it out).
///
/// # Errors
/// Returns a concise error string if the ref is invalid or git fails.
pub fn app_studio_git_branch_create(
    hub: &WorkspaceHub,
    slug: &str,
    name: &str,
    checkout: bool,
) -> Result<Value, String> {
    let (repo_dir, _studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let result =
        undocy_studio::create_branch(&repo_dir, name, checkout).map_err(|e| e.to_string())?;
    let _ = mem_cache_invalidate(slug);
    Ok(json!({ "ok": true, "result": result }))
}

/// Switch HEAD safely to an existing local branch (never forces).
///
/// # Errors
/// Returns a concise error string if confirmation is missing, ref is invalid, or git fails.
pub fn app_studio_git_branch_switch(
    hub: &WorkspaceHub,
    slug: &str,
    name: &str,
    confirm: bool,
) -> Result<Value, String> {
    let (repo_dir, _studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let result =
        undocy_studio::switch_branch(&repo_dir, name, confirm).map_err(|e| e.to_string())?;
    let _ = mem_cache_invalidate(slug);
    Ok(json!({ "ok": true, "result": result }))
}

/// Inspect exact file locations, byte sizes, RAM LRU stats, and Hub-wide Disk LRU usage.
///
/// # Errors
/// Returns a concise error string if the slug is unsafe or missing from the Hub.
pub fn app_studio_cache_info(hub: &WorkspaceHub, slug: &str) -> Result<Value, String> {
    let (_repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let report = undocy_studio::inspect_studio_cache(&studio_dir);
    let mem_lru = mem_cache_stats();
    let hub_disk = undocy_studio::inspect_hub_disk_cache(hub.root());
    Ok(json!({
        "ok": true,
        "report": report,
        "mem_lru": mem_lru,
        "hub_disk": hub_disk,
    }))
}

/// Delete selected regenerable Studio cache files, flush RAM LRU entries, and optionally sweep Hub Disk LRU.
///
/// # Errors
/// Returns a concise error string if confirmation is missing or deletion fails.
#[allow(clippy::too_many_arguments)]
pub fn app_studio_cache_clear(
    hub: &WorkspaceHub,
    slug: &str,
    clear_heatmap: bool,
    clear_secrets: bool,
    clear_runs: bool,
    clear_mem_cache: bool,
    sweep_hub_lru: bool,
    confirm: bool,
) -> Result<Value, String> {
    let (_repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let result = undocy_studio::clear_studio_cache(
        &studio_dir,
        clear_heatmap,
        clear_secrets,
        clear_runs,
        confirm,
    )
    .map_err(|e| e.to_string())?;
    let (mem_removed_entries, mem_freed_bytes) = if clear_mem_cache {
        mem_cache_invalidate(slug)
    } else {
        (0, 0)
    };
    let hub_sweep = if sweep_hub_lru {
        Some(
            undocy_studio::enforce_hub_disk_lru(
                hub.root(),
                undocy_studio::DEFAULT_HUB_LRU_MAX_REPOS,
                undocy_studio::DEFAULT_HUB_LRU_MAX_BYTES,
                Some(slug),
            )
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    let mem_lru = mem_cache_stats();
    let hub_disk = undocy_studio::inspect_hub_disk_cache(hub.root());
    Ok(json!({
        "ok": true,
        "result": result,
        "mem_removed_entries": mem_removed_entries,
        "mem_freed_bytes": mem_freed_bytes,
        "mem_lru": mem_lru,
        "hub_sweep": hub_sweep,
        "hub_disk": hub_disk,
    }))
}

/// List direct children inside `rel_dir` of a tracked repository (symlink-safe).
///
/// # Errors
/// Returns a concise error string if the path escapes `repo_dir` or is unreadable.
pub fn app_studio_fs_tree(
    hub: &WorkspaceHub,
    slug: &str,
    rel_dir: &str,
    show_ignored: bool,
    max_entries: usize,
) -> Result<Value, String> {
    let (repo_dir, _studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let listing = undocy_studio::list_repo_tree(&repo_dir, rel_dir, show_ignored, max_entries)
        .map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "listing": listing }))
}

/// Read up to 256 KiB of a regular file inside a tracked repository.
///
/// # Errors
/// Returns a concise error string if the path escapes `repo_dir` or is unreadable.
pub fn app_studio_fs_read(hub: &WorkspaceHub, slug: &str, rel_path: &str) -> Result<Value, String> {
    let (repo_dir, _studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let file = undocy_studio::read_repo_file(&repo_dir, rel_path).map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "file": file }))
}

/// Atomically save UTF-8 text into a regular file inside a tracked repository,
/// validating inputs and optimistic-concurrency `expected_hash` before archiving
/// the prior version in `<hub>/<slug>/studio/edit_history/` (max 10 revisions).
///
/// # Errors
/// Returns a concise error string if confirmation is missing, path is unsafe,
/// `expected_hash` conflicts with disk, or I/O fails.
pub fn app_studio_fs_write(
    hub: &WorkspaceHub,
    slug: &str,
    rel_path: &str,
    content: &str,
    confirm: bool,
    expected_hash: Option<&str>,
) -> Result<Value, String> {
    let (repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    // Validate confirmation, payload bounds, path containment, and optimistic hash BEFORE
    // capturing any undo snapshot (`BUG-CORE-006`).
    undocy_studio::validate_repo_file_write(&repo_dir, rel_path, content, confirm, expected_hash)
        .map_err(|e| e.to_string())?;
    if let Ok(prev) = undocy_studio::read_repo_file(&repo_dir, rel_path)
        && !prev.is_binary
        && !prev.truncated
        && prev.content != content
    {
        let _ = undocy_studio::record_edit_snapshot(&studio_dir, rel_path, &prev.content);
    }
    let bytes_written =
        undocy_studio::write_repo_file(&repo_dir, rel_path, content, confirm, expected_hash)
            .map_err(|e| e.to_string())?;
    let content_hash = blake3::hash(content.as_bytes()).to_hex().to_string();
    let history_count = undocy_studio::list_edit_snapshots(&studio_dir, rel_path)
        .map(|items| items.len())
        .unwrap_or(0);
    Ok(json!({
        "ok": true,
        "rel_path": rel_path,
        "bytes_written": bytes_written,
        "content_hash": content_hash,
        "history_count": history_count
    }))
}

/// List recent pre-save edit snapshots stored strictly under `<hub>/<slug>/studio/edit_history/`.
///
/// # Errors
/// Returns a concise error string if slug or path is unsafe or snapshots are unreadable.
pub fn app_studio_fs_history(
    hub: &WorkspaceHub,
    slug: &str,
    rel_path: &str,
) -> Result<Value, String> {
    let (_repo_dir, studio_dir) = resolve_repo_and_studio(hub, slug)?;
    let snapshots =
        undocy_studio::list_edit_snapshots(&studio_dir, rel_path).map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "rel_path": rel_path, "snapshots": snapshots }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_slugs_and_redacts_secrets() {
        assert!(is_safe_app_slug("my-app-2"));
        assert!(!is_safe_app_slug("../escape"));
        assert!(!is_safe_app_slug("CON"));
        assert!(!is_safe_app_slug("-bad"));

        let hint_prefix = ["ghp", "_"].concat();
        let dummy_hint = format!("{hint_prefix}SHOULD_NOT_LEAK");
        let raw = json!({
            "rule_id": "github_token",
            "file": "app.py",
            "line": 12,
            "variable_name": "TOKEN",
            "length": 40,
            "masked_hint": dummy_hint,
            "raw_value": "secret123"
        });
        let projected = project_secret_finding(&raw);
        let serialized = projected.to_string();
        assert!(!serialized.contains(&hint_prefix));
        assert!(!serialized.contains("secret123"));
        assert_eq!(projected["masked_hint"], REDACTED);
    }

    #[test]
    fn embedded_hub_html_is_non_empty_and_under_10_mib() {
        let html = read_hub_app_html();
        assert!(html.contains("Undocy Hub"));
        assert!(html.len() < 10 * 1024 * 1024);
        let resp = hub_app_resource_response();
        let frame_domains = &resp["contents"][0]["_meta"]["ui"]["csp"]["frameDomains"];
        assert_eq!(frame_domains, &json!(["https://w.soundcloud.com"]));
    }

    #[test]
    fn app_logs_and_delete_require_confirm_and_clean_hub() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let repo = tmp.path().join("sample-repo");
        fs::create_dir_all(&repo).expect("mkdir repo");
        let ws = hub.resolve_project(&repo).expect("resolve");

        let logs = app_read_logs(&hub, &ws.slug, None, None, None, 1, 25).expect("read logs");
        assert_eq!(logs["ok"], true);
        assert_eq!(logs["exists"], true);
        assert_eq!(logs["total"], 1);
        assert_eq!(logs["items"][0]["event"], "workspace_created");

        let no_err_logs = app_read_logs(
            &hub,
            &ws.slug,
            None,
            Some("error"),
            Some("nonexistent_lang"),
            1,
            25,
        )
        .expect("filtered empty logs");
        assert_eq!(no_err_logs["total"], 0);
        assert!(no_err_logs["items"].as_array().unwrap().is_empty());

        // Reject unconfirmed delete and unsafe slug.
        assert!(app_delete_project(&hub, &ws.slug, false).is_err());
        assert!(app_delete_project(&hub, "../escape", true).is_err());
        assert!(app_delete_project(&hub, "undocy", true).is_err());
        assert!(app_delete_project(&hub, "UNDOCY", true).is_err());
        assert!(ws.project_dir.exists());

        let del = app_delete_project(&hub, &ws.slug, true).expect("delete confirmed");
        assert_eq!(del["ok"], true);
        assert_eq!(del["removed_dir"], true);
        assert_eq!(del["hub"]["project_count"], 0);
        assert!(!ws.project_dir.exists());
        assert!(repo.is_dir());
    }

    #[test]
    fn app_review_data_handles_missing_and_populated_artifacts() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let repo = tmp.path().join("demo");
        fs::create_dir_all(&repo).expect("mkdir repo");
        let ws = hub.resolve_project(&repo).expect("resolve");

        let empty = app_review_data(&hub, &ws.slug, "summary", None, None, 1, 20).expect("empty");
        assert_eq!(empty["ok"], true);
        assert_eq!(empty["exists"], false);

        let rev_dir = ws.project_dir.join("review");
        fs::create_dir_all(&rev_dir).expect("mkdir review");
        fs::write(
            rev_dir.join("review_verdict.json"),
            r#"{"final_score":82,"verdict":"APPROVE_WITH_NOTES","findings_count":2}"#,
        )
        .expect("write verdict");
        fs::write(
            rev_dir.join("review_threads.jsonl"),
            "{\"severity\":\"HIGH\",\"rule_id\":\"CONC-001\",\"message\":\"lock order\"}\n\
             {\"severity\":\"LOW\",\"rule_id\":\"SLOP-001\",\"message\":\"unused\"}\n",
        )
        .expect("write threads");

        let status = hub_status_payload(&hub, None, None);
        assert_eq!(status["projects"][0]["has_review"], true);
        assert_eq!(status["projects"][0]["analyzer_score"], 0);
        assert_eq!(status["projects"][0]["review_score"], 82);
        assert_eq!(status["projects"][0]["health_score"], 41);
        assert_eq!(
            status["projects"][0]["review_verdict"],
            "APPROVE_WITH_NOTES"
        );

        let threads =
            app_review_data(&hub, &ws.slug, "threads", None, Some("HIGH"), 1, 20).expect("threads");
        assert_eq!(threads["total"], 1);
        assert_eq!(threads["items"][0]["rule_id"], "CONC-001");

        // Grouped deduplication pins high-signal secrets and clusters repeated fingerprints.
        fs::write(
            rev_dir.join("review_threads.jsonl"),
            "{\"severity\":\"CRITICAL\",\"rule_id\":\"SEC-SECRET-001\",\"span\":{\"file\":\"a.py\",\"start_line\":24},\"message\":\"Potential hardcoded credential matching prefix 'sk-'\"}\n\
             {\"severity\":\"CRITICAL\",\"rule_id\":\"SEC-SECRET-001\",\"span\":{\"file\":\"[REDACTED:fp=abc12345]\",\"start_line\":17},\"message\":\"High entropy (entropy=4.21, fp=abc12345)\"}\n\
             {\"severity\":\"CRITICAL\",\"rule_id\":\"SEC-SECRET-001\",\"span\":{\"file\":\"[REDACTED:fp=abc12345]\",\"start_line\":88},\"message\":\"High entropy (entropy=4.21, fp=abc12345)\"}\n\
             {\"severity\":\"LOW\",\"rule_id\":\"HYG-001\",\"span\":{\"file\":\"b.py\",\"start_line\":9},\"message\":\"Unused import\"}\n",
        )
        .expect("write grouped threads");
        let grouped =
            app_review_data(&hub, &ws.slug, "grouped", None, None, 1, 20).expect("grouped");
        assert_eq!(grouped["total_findings"], 4);
        assert_eq!(grouped["unique_rules"], 2);
        assert_eq!(grouped["severity_counts"]["CRITICAL"], 3);
        assert_eq!(grouped["groups"][0]["rule_id"], "SEC-SECRET-001");
        assert_eq!(grouped["groups"][0]["pinned"].as_array().unwrap().len(), 1);
        assert_eq!(grouped["groups"][0]["clusters"][0]["fp"], "abc12345");
        assert_eq!(grouped["groups"][0]["clusters"][0]["count"], 2);
    }

    #[test]
    fn read_project_ir_falls_back_to_cache_last_ir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let repo = tmp.path().join("cached_repo");
        fs::create_dir_all(&repo).expect("mkdir repo");
        let ws = hub.resolve_project(&repo).expect("resolve");
        let cache_dir = ws.project_dir.join("cache");
        fs::create_dir_all(&cache_dir).expect("mkdir cache");
        fs::write(
            cache_dir.join("last_ir.json"),
            r#"{"languages":["rust"],"health":{"overall_score":74,"wiring_score":80},"nodes":[{"id":"src/lib.rs","label":"lib.rs","kind":"file","language":"rust","file":"src/lib.rs","line":1,"wiring_status":"wired","fan_in":0,"fan_out":0,"complexity":2,"runtime_verified":false}],"edges":[],"cycles":[],"orphans":[],"dead_exports":[]}"#,
        )
        .expect("write last_ir");

        let ov = app_project_data(&hub, &ws.slug, "overview", None, None, None, None, 1, 20)
            .expect("overview");
        assert_eq!(ov["ok"], true);
        assert_eq!(ov["health"]["overall_score"], 74);

        let gr = app_project_data(&hub, &ws.slug, "graph", None, None, None, None, 1, 50)
            .expect("graph");
        assert_eq!(gr["ok"], true);
        assert_eq!(gr["total_nodes"], 1);

        let status = hub_status_payload(&hub, None, None);
        assert_eq!(status["projects"][0]["lang_stats"][0]["language"], "rust");
    }

    #[test]
    fn lang_stats_from_ir_aggregates_file_nodes_and_filters_external() {
        let ir = json!({
            "nodes": [
                { "kind": "file", "language": "rust", "loc": 400 },
                { "kind": "file", "language": "Python", "loc": 900 },
                { "kind": "file", "language": "python", "loc": 100 },
                { "kind": "function", "language": "python", "loc": 500 },
                { "kind": "file", "language": "external", "loc": 50 },
                { "kind": "file", "language": "typescript", "loc": 250 }
            ]
        });
        let (stats, total_loc) = lang_stats_from_ir(&ir);
        assert_eq!(total_loc, 1650);
        assert_eq!(stats.len(), 3);
        assert_eq!(stats[0]["language"], "python");
        assert_eq!(stats[0]["files"], 2);
        assert_eq!(stats[0]["loc"], 1000);
        assert_eq!(stats[1]["language"], "rust");
        assert_eq!(stats[1]["files"], 1);
        assert_eq!(stats[1]["loc"], 400);
        assert_eq!(stats[2]["language"], "typescript");
        assert_eq!(stats[2]["files"], 1);
        assert_eq!(stats[2]["loc"], 250);
    }

    #[test]
    fn strip_windows_verbatim_removes_drive_prefix_but_keeps_unc() {
        assert_eq!(
            strip_windows_verbatim(Path::new(
                r"\\?\L:\Tool\Undocy\workspaces\tauhaulity\review"
            )),
            PathBuf::from(r"L:\Tool\Undocy\workspaces\tauhaulity\review")
        );
        assert_eq!(
            strip_windows_verbatim(Path::new(r"\\?\UNC\server\share\repo")),
            PathBuf::from(r"\\?\UNC\server\share\repo")
        );
        assert_eq!(
            strip_windows_verbatim(Path::new(r"L:\Tool\Undocy")),
            PathBuf::from(r"L:\Tool\Undocy")
        );
    }

    #[test]
    fn studio_data_is_isolated_under_hub_and_deleted_with_project() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let repo = tmp.path().join("demo");
        fs::create_dir_all(&repo).expect("mkdir repo");
        let mut ws = hub.resolve_project(&repo).expect("resolve");
        hub.record_analysis(&mut ws, vec!["rust".to_owned()], 50, None, 1)
            .expect("record");

        let ov = app_studio_overview(&hub, &ws.slug).expect("overview");
        assert_eq!(ov["ok"], true);
        assert_eq!(ov["overview"]["is_git_repo"], false);
        let created = app_studio_pr_create(&hub, &ws.slug, "Local PR", "notes", "main", "feat/x")
            .expect("create pr");
        let pr_id = created["pr"]["id"].as_str().expect("pr id").to_owned();
        let commented = app_studio_pr_comment(
            &hub,
            &ws.slug,
            &pr_id,
            Some("src/lib.rs"),
            Some(3),
            "LGTM",
            None,
        )
        .expect("comment");
        assert_eq!(commented["pr"]["comments"].as_array().unwrap().len(), 1);
        let studio_path = ws.project_dir.join("studio");
        assert!(studio_path.join("prs.json").is_file());
        assert!(!repo.join(".undocy").exists());

        app_delete_project(&hub, &ws.slug, true).expect("delete");
        assert!(!studio_path.exists());
    }

    #[test]
    fn extract_review_verdict_reads_verdict_key_not_summary() {
        let payload = json!({
            "ok": true,
            "mode": "pr",
            "verdict": {
                "verdict": "REQUEST_CHANGES",
                "final_score": 68,
            }
        });
        assert_eq!(
            extract_review_verdict_and_score(&payload),
            ("REQUEST_CHANGES", Some(68))
        );

        let clamped = json!({
            "verdict": {
                "verdict": "APPROVE",
                "final_score": 140,
            }
        });
        assert_eq!(
            extract_review_verdict_and_score(&clamped),
            ("APPROVE", Some(100))
        );

        let missing = json!({ "verdict": Value::Null });
        assert_eq!(
            extract_review_verdict_and_score(&missing),
            ("REVIEWED", None)
        );
    }

    #[test]
    fn sanitize_stderr_redacts_secrets_and_counts_review_artifacts() {
        let fake_key = ["s", "k", "-", "9A8B7C6D5E4F3G2H1J0K9L8M"].concat();
        let cleaned = sanitize_stderr_tail(&format!("boom\x07\napi_key = \"{fake_key}\"\n"));
        assert!(!cleaned.contains(&fake_key));
        assert!(!cleaned.contains('\x07'));
        assert!(cleaned.contains("[REDACTED]"));

        let tmp = tempfile::tempdir().expect("tempdir");
        fs::write(tmp.path().join("review_verdict.json"), "{}").expect("write verdict");
        fs::write(
            tmp.path().join("review_threads.jsonl"),
            "{\"rule_id\":\"SEC-SECRET-001\"}\n{\"rule_id\":\"CONC-001\"}\n{\"rule_id\":\"SEC-SECRET-002\"}\n",
        )
        .expect("write threads");
        assert_eq!(count_review_artifacts(tmp.path()), 2);
        assert_eq!(count_review_secrets(tmp.path()), 2);
    }

    #[test]
    fn graph_payload_filters_before_truncation_paginates_and_scopes_cycles() {
        let mut nodes = Vec::new();
        for i in 0..420 {
            nodes.push(json!({
                "id": format!("file:rs/n{i:03}.rs"),
                "label": format!("n{i:03}.rs"),
                "kind": "file",
                "language": "rust",
                "file": format!("rs/n{i:03}.rs"),
                "line": 1,
                "wiring_status": "wired",
                "fan_in": 10,
                "fan_out": 10,
                "complexity": 2,
                "runtime_verified": false,
            }));
        }
        for i in 0..3 {
            nodes.push(json!({
                "id": format!("file:py/orphan_{i}.py"),
                "label": format!("orphan_{i}.py"),
                "kind": "file",
                "language": "python",
                "file": format!("py/orphan_{i}.py"),
                "line": 1,
                "wiring_status": "orphan_file",
                "fan_in": 0,
                "fan_out": 0,
                "complexity": 1,
                "runtime_verified": false,
            }));
        }
        let ir = json!({
            "project_root": "L:/demo",
            "analyzed_at": "2026-12-26T00:00:00Z",
            "languages": ["rust", "python"],
            "nodes": nodes,
            "edges": [],
            "cycles": [["file:rs/n000.rs", "file:rs/n001.rs"]],
            "orphans": ["py/orphan_0.py", "py/orphan_1.py", "py/orphan_2.py"],
            "dead_exports": [],
        });

        let orphans = build_graph_payload(&ir, "demo", Some("orphan_file"), Some("python"), 1, 10);
        assert_eq!(orphans["total_nodes"], 423);
        assert_eq!(orphans["filtered_nodes"], 3);
        assert_eq!(orphans["nodes"].as_array().unwrap().len(), 3);
        assert_eq!(orphans["cycles"].as_array().unwrap().len(), 0);
        assert_eq!(orphans["truncated"], false);

        let page2 = build_graph_payload(&ir, "demo", None, Some("rust"), 2, 200);
        assert_eq!(page2["total_nodes"], 423);
        assert_eq!(page2["filtered_nodes"], 420);
        assert_eq!(page2["page"], 2);
        assert_eq!(page2["pages"], 3);
        assert_eq!(page2["nodes"].as_array().unwrap().len(), 200);
        assert_eq!(page2["cycles"].as_array().unwrap().len(), 0);

        let cycle_only = build_graph_payload(&ir, "demo", Some("cycle"), None, 1, 20);
        assert_eq!(cycle_only["filtered_nodes"], 2);
        assert_eq!(cycle_only["cycles"].as_array().unwrap().len(), 1);
        assert_eq!(cycle_only["cycle_count"], 2);
        assert_eq!(cycle_only["raw_status_counts"]["cycle"], 2);
        assert_eq!(cycle_only["raw_status_counts"]["orphan_file"], 3);
        assert_eq!(cycle_only["raw_status_counts"]["wired"], 420);
        assert_eq!(cycle_only["raw_status_counts"]["dead_export"], 0);

        let all_filter = build_graph_payload(&ir, "demo", Some("ALL"), Some("All"), 1, 500);
        assert_eq!(all_filter["filtered_nodes"], 423);
        assert_eq!(all_filter["nodes"].as_array().unwrap().len(), 423);
    }

    #[test]
    fn graph_dead_export_filter_matches_ir_dead_exports_without_mutating_status() {
        let ir = json!({
            "project_root": "L:/demo",
            "analyzed_at": "2026-12-26T00:00:00Z",
            "languages": ["python"],
            "nodes": [
                {
                    "id": "file:src/svc.py",
                    "label": "svc.py",
                    "kind": "file",
                    "language": "python",
                    "file": "src/svc.py",
                    "line": 1,
                    "wiring_status": "wired",
                    "fan_in": 1,
                    "fan_out": 0,
                    "complexity": 2,
                    "runtime_verified": false
                },
                {
                    "id": "file:src/used.py",
                    "label": "used.py",
                    "kind": "file",
                    "language": "python",
                    "file": "src/used.py",
                    "line": 1,
                    "wiring_status": "wired",
                    "fan_in": 2,
                    "fan_out": 1,
                    "complexity": 1,
                    "runtime_verified": false
                }
            ],
            "edges": [],
            "cycles": [],
            "orphans": [],
            "dead_exports": ["src/svc.py:unused_a", "src/svc.py:unused_b"],
        });

        let dead = build_graph_payload(&ir, "demo", Some("dead_export"), None, 1, 50);
        assert_eq!(dead["filtered_nodes"], 1);
        assert_eq!(dead["nodes"][0]["id"], "file:src/svc.py");
        assert_eq!(dead["raw_status_counts"]["dead_export"], 1);
        assert_eq!(dead["raw_status_counts"]["wired"], 2);
    }

    #[test]
    fn contracts_all_category_combines_tags_and_keeps_value_only_search() {
        let ir = json!({
            "entities": [{ "name": "User", "file": "models.py" }],
            "routes": [{ "method": "GET", "path": "/health" }],
            "config_keys": [{ "key": "APP_MODE" }],
            "external_systems": [{ "name": "sqlite" }],
        });
        let all_res = build_contracts_payload(&ir, "demo", "ALL", "", 1, 2);
        assert_eq!(all_res["category"], "all");
        assert_eq!(all_res["total"], 4);
        assert_eq!(all_res["counts"]["all"], 4);
        assert_eq!(all_res["pages"], 2);
        assert_eq!(all_res["items"][0]["contract_kind"], "entities");
        assert_eq!(all_res["items"][1]["contract_kind"], "routes");

        let noise = build_contracts_payload(&ir, "demo", "all", "routes", 1, 10);
        assert_eq!(noise["total"], 0);
        let hit = build_contracts_payload(&ir, "demo", "all", "health", 1, 10);
        assert_eq!(hit["total"], 1);
        assert_eq!(hit["items"][0]["contract_kind"], "routes");
    }

    #[test]
    fn review_search_matches_values_only_and_grouped_keeps_raw_totals_and_variants() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let repo = tmp.path().join("revdemo");
        fs::create_dir_all(&repo).expect("mkdir repo");
        let ws = hub.resolve_project(&repo).expect("resolve");
        let rev_dir = ws.project_dir.join("review");
        fs::create_dir_all(&rev_dir).expect("mkdir review");
        let p_sk = ["s", "k", "-"].concat();
        let p_gh = ["ghp", "_"].concat();
        fs::write(
            rev_dir.join("review_threads.jsonl"),
            format!(
                "{{\"severity\":\"CRITICAL\",\"rule_id\":\"SEC-SECRET-001\",\"span\":{{\"file\":\"a.py\",\"start_line\":1}},\"message\":\"prefix '{p_sk}'\"}}\n\
                 {{\"severity\":\"CRITICAL\",\"rule_id\":\"SEC-SECRET-001\",\"span\":{{\"file\":\"a.py\",\"start_line\":2}},\"message\":\"prefix '{p_gh}'\"}}\n\
                 {{\"severity\":\"HIGH\",\"rule_id\":\"CONC-001\",\"span\":{{\"file\":\"b.rs\",\"start_line\":9}},\"message\":\"lock order inversion\"}}\n"
            ),
        )
        .expect("write threads");

        for noise in ["file", "severity", "span", "\"severity\"", ":", "{"] {
            let th = app_review_data(&hub, &ws.slug, "threads", Some(noise), None, 1, 20)
                .expect("threads");
            assert_eq!(th["total"], 0, "threads noise '{noise}' matched");
            let gr = app_review_data(&hub, &ws.slug, "grouped", Some(noise), None, 1, 20)
                .expect("grouped");
            assert_eq!(gr["raw_all_total"], 0, "grouped noise '{noise}' matched");
        }

        let filtered = app_review_data(&hub, &ws.slug, "grouped", None, Some("CRITICAL"), 1, 20)
            .expect("grouped critical");
        assert_eq!(filtered["total_findings"], 2);
        assert_eq!(filtered["raw_all_total"], 3);
        assert_eq!(filtered["raw_severity_counts"]["CRITICAL"], 2);
        assert_eq!(filtered["raw_severity_counts"]["HIGH"], 1);
        let variants = filtered["groups"][0]["sample_messages"]
            .as_array()
            .expect("sample_messages");
        assert_eq!(variants.len(), 2);
        assert!(
            variants
                .iter()
                .any(|v| v.as_str().unwrap_or("").contains(&p_sk))
        );
        assert!(
            variants
                .iter()
                .any(|v| v.as_str().unwrap_or("").contains(&p_gh))
        );
    }

    #[test]
    fn hub_status_payload_omits_unsafe_slug_and_unknown_view() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let bad = hub_status_payload(&hub, Some("../../etc"), Some("bogus_view"));
        assert!(bad.get("active_slug").is_none());
        assert!(bad.get("initial_view").is_none());
        let good = hub_status_payload(&hub, Some("demo-app"), Some("wiring"));
        assert_eq!(good["active_slug"], "demo-app");
        assert_eq!(good["initial_view"], "wiring");
    }

    #[test]
    fn audit_and_contracts_search_string_values_only() {
        let ir = json!({
            "code_smells": [
                { "rule_id": "COMPLEXITY_HIGH", "file": "src/engine.rs", "message": "deep nesting" }
            ],
            "entities": [
                { "name": "OrderRecord", "file": "src/models.rs", "fields": ["order_id"] }
            ],
        });

        // Must NOT match JSON keys or syntax punctuation.
        for noise in ["rule_id", "message", "{", "\":", "}"] {
            let res = build_audit_payload(&ir, "demo", "code_smells", noise, 1, 25);
            assert_eq!(
                res["total"], 0,
                "audit noise query '{noise}' must not match"
            );
        }
        let hit = build_audit_payload(&ir, "demo", "code_smells", "engine.rs", 1, 25);
        assert_eq!(hit["total"], 1);

        for noise in ["fields", "{", "\":"] {
            let res = build_contracts_payload(&ir, "demo", "entities", noise, 1, 25);
            assert_eq!(
                res["total"], 0,
                "contracts noise query '{noise}' must not match"
            );
        }
        let contract_hit = build_contracts_payload(&ir, "demo", "entities", "order_id", 1, 25);
        assert_eq!(contract_hit["total"], 1);
    }

    #[test]
    fn fs_write_validates_before_recording_undo_snapshot() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).expect("mkdir repo");
        fs::write(repo.join("notes.txt"), "v1\n").expect("seed notes");
        let ws = hub.resolve_project(&repo).expect("resolve");
        let studio_dir = undocy_studio::studio_dir_for_project_dir(&ws.project_dir);

        // Unconfirmed write must fail AND leave edit_history empty.
        assert!(app_studio_fs_write(&hub, &ws.slug, "notes.txt", "v2\n", false, None).is_err());
        assert!(
            undocy_studio::list_edit_snapshots(&studio_dir, "notes.txt")
                .expect("history")
                .is_empty()
        );

        // Hash mismatch must fail AND leave edit_history empty.
        assert!(
            app_studio_fs_write(&hub, &ws.slug, "notes.txt", "v2\n", true, Some("badhash"))
                .is_err()
        );
        assert!(
            undocy_studio::list_edit_snapshots(&studio_dir, "notes.txt")
                .expect("history")
                .is_empty()
        );

        // Valid write with matching hash saves v2 and records exactly 1 snapshot of v1.
        let read_v1 = app_studio_fs_read(&hub, &ws.slug, "notes.txt").expect("read v1");
        let h1 = read_v1["file"]["content_hash"]
            .as_str()
            .expect("hash")
            .to_owned();
        let saved = app_studio_fs_write(&hub, &ws.slug, "notes.txt", "v2\n", true, Some(&h1))
            .expect("write v2");
        assert_eq!(saved["history_count"], 1);
        assert_eq!(
            saved["content_hash"],
            blake3::hash(b"v2\n").to_hex().as_str()
        );
    }

    #[test]
    fn rescan_and_delete_readd_reflect_latest_files_and_empty_repo_clears_stale_ir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let repo = tmp.path().join("demo-live");
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(repo.join("src/a.py"), "def one():\n    return 1\n").expect("write a.py");

        // 1. Initial Add scans 1 file.
        let added = app_add_project(&hub, &repo.to_string_lossy(), true).expect("add v1");
        let slug = added["slug"].as_str().expect("slug").to_owned();
        assert_eq!(added["files_scanned"], 1);
        assert_eq!(added["hub"]["projects"][0]["files_scanned"], 1);

        // 2. Add a second source file -> rescan updates immediately (BUG-001).
        fs::write(repo.join("src/b.py"), "def two():\n    return 2\n").expect("write b.py");
        let (rescan_summary, upd) = app_rescan_project_with_ctx(&hub, &slug);
        assert_eq!(rescan_summary["ok"], true);
        assert_eq!(rescan_summary["files_scanned"], 2);
        assert!(upd.is_some());
        let status_after = hub_status_payload(&hub, None, None);
        assert_eq!(status_after["projects"][0]["files_scanned"], 2);

        // 3. Delete project, add a third file, re-add -> reflects 3 files immediately (BUG-002).
        app_delete_project(&hub, &slug, true).expect("delete");
        assert_eq!(hub_status_payload(&hub, None, None)["project_count"], 0);
        fs::write(repo.join("src/c.py"), "def three():\n    return 3\n").expect("write c.py");
        let readded = app_add_project(&hub, &repo.to_string_lossy(), true).expect("readd v3");
        assert_eq!(readded["files_scanned"], 3);
        assert_eq!(readded["already_exists"], false);
        assert_eq!(readded["hub"]["projects"][0]["files_scanned"], 3);

        // 4. Remove all source files -> rescan clears stale last_ir.json & records 0 files.
        fs::remove_dir_all(repo.join("src")).expect("remove src");
        let (empty_rescan, _) =
            app_rescan_project_with_ctx(&hub, readded["slug"].as_str().expect("slug"));
        assert_eq!(empty_rescan["ok"], true);
        assert_eq!(empty_rescan["files_scanned"], 0);
        let project_dir = hub.root().join(readded["slug"].as_str().expect("slug"));
        assert!(!project_dir.join("cache").join("last_ir.json").exists());
    }

    #[test]
    fn read_project_ir_prefers_cache_last_ir_on_equal_mtime() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pdir = tmp.path().join("proj");
        fs::create_dir_all(pdir.join("reports")).expect("mkdir reports");
        fs::create_dir_all(pdir.join("cache")).expect("mkdir cache");
        let stale = r#"{"health":{"overall_score":11},"nodes":[]}"#;
        let fresh = r#"{"health":{"overall_score":88},"nodes":[]}"#;
        fs::write(pdir.join("reports/project_graph_ir.json"), stale).expect("write stale");
        // Write cache immediately after (equal or newer mtime tick must always win over stale report).
        fs::write(pdir.join("cache/last_ir.json"), fresh).expect("write fresh");
        let chosen = read_project_ir(&pdir).expect("read ir");
        assert_eq!(chosen["health"]["overall_score"], 88);
    }
}
