//! Zero-I/O standalone offline HTML interactive viewer for [`ProjectGraphIR`].
//!
//! Produces a single self-contained `index.html` containing:
//! - A deterministic layered DAG inline SVG computed in Rust (capped at top-150 nodes by degree
//!   on large graphs while retaining full node/edge metadata in the embedded JSON payload).
//! - Embedded vanilla CSS and JS (dark-first with light toggle, zoom/pan, search, 13 filter chips,
//!   6 inspection tabs, node side-drawer with validated `file:///` links, Shift-click shortest-path
//!   BFS highlighter, SVG export, Mermaid copy with offline fallback, and keyboard shortcuts).
//! - Zero external CDN assets, zero `http://`/`https://` literals in the template, strict HTML
//!   escaping, safe JSON script-tag embedding, and enforced `"[REDACTED]"` secret hints.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use serde::Serialize;

use crate::graph_ir::{
    CodeSmell, ConfigDriftSummary, ConfigKeyContract, ContractEntity, DuplicateGroup, EdgeKind,
    ExternalSystem, GodFileFinding, GraphNode, HealthBreakdown, LayerViolation, NodeKind,
    ProjectDelta, ProjectGraphIR, RouteContract, StateModelSummary, UntestedHotspot, UnusedImport,
    WiringStatus,
};
use crate::manifest::{SideEffectHint, SideEffectKind};

/// Maximum `File`/`ExternalSystem` nodes rendered directly into the default inline SVG.
const MAX_RENDERED_NODES: usize = 150;

/// Maximum nodes placed on one horizontal row before wrapping a wide layer into sub-rows.
const MAX_NODES_PER_ROW: usize = 12;

/// SVG node card width in viewBox user units.
const NODE_W: f64 = 198.0;

/// SVG node card height in viewBox user units.
const NODE_H: f64 = 46.0;

/// Horizontal spacing between adjacent node cards in the same row.
const H_GAP: f64 = 34.0;

/// Vertical spacing between distinct DAG layers.
const V_GAP: f64 = 66.0;

/// Vertical spacing between wrapped sub-rows belonging to the same DAG layer.
const SUB_ROW_GAP: f64 = 20.0;

/// Outer horizontal canvas padding.
const PAD_X: f64 = 48.0;

/// Outer vertical canvas padding.
const PAD_Y: f64 = 48.0;

/// Maximum Unicode scalar characters for primary node labels inside the SVG box.
const MAX_LABEL_CHARS: usize = 24;

/// Maximum Unicode scalar characters for secondary node subtitle lines inside the SVG box.
const MAX_SUBLABEL_CHARS: usize = 28;

/// Render a 100% standalone offline interactive HTML viewer for `ir` and `mermaid_source`.
///
/// The output performs zero network requests, contains zero external `<script>`, `<link>`,
/// `@import`, or `<img>` references, strictly HTML-escapes all dynamic text, neutralizes
/// script-breaking sequences in the embedded JSON payload, and always masks secret hints to
/// `"[REDACTED]"`.
#[must_use]
pub fn render_offline_html(ir: &ProjectGraphIR, mermaid_source: &str) -> String {
    let flags = NodeFeatureFlags::from_ir(ir);
    let selection = select_layout_nodes(ir);
    let svg_edges = aggregate_svg_edges(ir, &selection.displayed_ids);
    let layout = compute_dag_layout(&selection.displayed_nodes, &svg_edges);
    let svg_markup = render_svg(&selection.displayed_nodes, &svg_edges, &layout, &flags);

    let payload = build_viewer_payload(ir, mermaid_source, &selection, &flags);
    let raw_json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_owned());
    let safe_json = escape_json_for_script_tag(&raw_json);

    let title_slug = if ir.project_slug.is_empty() {
        "undocy-project"
    } else {
        ir.project_slug.as_str()
    };
    let esc_slug = escape_html(title_slug);
    let esc_root = escape_html(&ir.project_root);
    let esc_schema = escape_html(&ir.schema_version);
    let esc_analyzed = escape_html(&ir.analyzed_at);
    let esc_mermaid = escape_html(mermaid_source);
    let overall_score = ir.health.overall_score;
    let health_class = score_tier_class(overall_score);

    let file_node_count = ir.nodes.iter().filter(|n| n.kind == NodeKind::File).count();
    let verified_count = ir.nodes.iter().filter(|n| n.runtime_verified).count();

    let mut out = String::with_capacity(
        svg_markup.len() + safe_json.len() + VIEWER_CSS.len() + VIEWER_JS.len() + 4096,
    );
    let _ = write!(
        out,
        r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data: blob:;">
<title>Undocy — {esc_slug}</title>
<style>
{VIEWER_CSS}
</style>
</head>
<body>
<div class="app-shell">
  <header class="topbar">
    <div class="brand-group">
      <div class="brand-mark" aria-hidden="true">U</div>
      <div>
        <div class="title-row">
          <h1 class="project-title">{esc_slug}</h1>
          <span class="chip-badge mono">IR {esc_schema}</span>
          <span class="chip-badge offline-badge">OFFLINE</span>
        </div>
        <div class="subtitle mono" title="{esc_root}">{esc_root} · {esc_analyzed}</div>
      </div>
    </div>
    <div class="topbar-actions">
      <div class="health-pill {health_class}" title="Overall project health score">
        <span class="health-label">Health</span>
        <span class="health-val">{overall_score}</span>
      </div>
      <button type="button" id="btn-theme" class="btn btn-ghost" title="Toggle dark/light theme (D)">Light</button>
    </div>
  </header>

  <nav class="tab-bar" role="tablist" aria-label="Viewer sections">
    <button type="button" class="tab-btn active" role="tab" aria-selected="true" data-tab="wiring">Wiring Graph</button>
    <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="health">Health &amp; Audit</button>
    <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="quality">Quality &amp; Smells</button>
    <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="delta">Delta</button>
    <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="contracts">Contracts</button>
    <button type="button" class="tab-btn" role="tab" aria-selected="false" data-tab="states">State Models</button>
  </nav>

  <main class="main-content">
    <section id="panel-wiring" class="tab-panel active" role="tabpanel">
      <div class="kpi-strip">
        <div class="kpi-card"><span class="kpi-k">Files</span><span class="kpi-v">{file_node_count}</span></div>
        <div class="kpi-card"><span class="kpi-k">Edges</span><span class="kpi-v">{edges_len}</span></div>
        <div class="kpi-card"><span class="kpi-k">Cycles</span><span class="kpi-v {cyc_cls}">{cycles_len}</span></div>
        <div class="kpi-card"><span class="kpi-k">Orphans</span><span class="kpi-v {orp_cls}">{orphans_len}</span></div>
        <div class="kpi-card"><span class="kpi-k">Runtime Verified</span><span class="kpi-v ok-text">{verified_count}</span></div>
        <div class="kpi-card"><span class="kpi-k">Secrets</span><span class="kpi-v {sec_cls}">{secrets_len}</span></div>
      </div>"##,
        edges_len = ir.edges.len(),
        cycles_len = ir.cycles.len(),
        orphans_len = ir.orphans.len(),
        secrets_len = ir.secret_findings.len(),
        cyc_cls = if ir.cycles.is_empty() { "" } else { "err-text" },
        orp_cls = if ir.orphans.is_empty() {
            ""
        } else {
            "warn-text"
        },
        sec_cls = if ir.secret_findings.is_empty() {
            ""
        } else {
            "err-text"
        },
    );

    if selection.truncated {
        let _ = write!(
            out,
            r##"
      <div class="truncation-banner" role="status">
        Showing top {displayed} of {total_candidates} File/ExternalSystem nodes by degree to keep interaction at 60 FPS. All {total_nodes} nodes remain searchable above and inspectable in the side-drawer and tabs.
      </div>"##,
            displayed = selection.displayed_nodes.len(),
            total_candidates = selection.total_candidates,
            total_nodes = ir.nodes.len(),
        );
    }

    let _ = write!(
        out,
        r##"
      <div class="toolbar">
        <div class="search-wrap">
          <input id="search-input" type="search" placeholder="Search path, language, or ID… ( / )" autocomplete="off" aria-label="Search graph nodes">
          <div id="search-results" class="search-results hidden" role="listbox"></div>
        </div>
        <div class="tool-buttons">
          <button type="button" id="btn-zoom-out" class="btn btn-icon" title="Zoom out">−</button>
          <button type="button" id="btn-zoom-in" class="btn btn-icon" title="Zoom in">+</button>
          <button type="button" id="btn-zoom-reset" class="btn btn-ghost" title="Reset view (R)">Reset</button>
          <button type="button" id="btn-export-svg" class="btn btn-accent" title="Download inline SVG">Export SVG</button>
          <button type="button" id="btn-copy-mermaid" class="btn btn-ghost" title="Copy Mermaid diagram source">Copy Mermaid</button>
        </div>
      </div>

      <div class="filter-bar" role="group" aria-label="Filter graph nodes">
        <button type="button" class="filter-chip active" data-filter="All">All</button>
        <button type="button" class="filter-chip" data-filter="Python">Python</button>
        <button type="button" class="filter-chip" data-filter="Rust">Rust</button>
        <button type="button" class="filter-chip" data-filter="JS/TS">JS/TS</button>
        <button type="button" class="filter-chip" data-filter="PyO3">PyO3</button>
        <button type="button" class="filter-chip" data-filter="HTTP">HTTP</button>
        <button type="button" class="filter-chip" data-filter="Orphan">Orphan</button>
        <button type="button" class="filter-chip" data-filter="Cycle">Cycle</button>
        <button type="button" class="filter-chip" data-filter="Runtime Verified">Runtime Verified</button>
        <button type="button" class="filter-chip" data-filter="GodFile">GodFile</button>
        <button type="button" class="filter-chip" data-filter="Untested">Untested</button>
        <button type="button" class="filter-chip" data-filter="Duplicate">Duplicate</button>
        <button type="button" class="filter-chip" data-filter="SecretRisk">SecretRisk</button>
        <span id="filter-status" class="filter-status mono"></span>
      </div>

      <div class="canvas-frame">
        <div class="canvas-hint">Click node to inspect · Shift-click second node for shortest path · Wheel zoom · Drag pan · / search · R reset · D theme · Esc clear</div>
        {svg_markup}
      </div>

      <div class="legend-bar">
        <span class="legend-item"><i class="sw sw-wired"></i>Wired</span>
        <span class="legend-item"><i class="sw sw-verified"></i>Runtime Verified</span>
        <span class="legend-item"><i class="sw sw-orphan"></i>Orphan</span>
        <span class="legend-item"><i class="sw sw-dynamic"></i>Possible Dynamic</span>
        <span class="legend-item"><i class="sw sw-test"></i>Test Only</span>
        <span class="legend-item"><i class="sw sw-external"></i>External</span>
        <span class="legend-sep"></span>
        <span class="legend-item"><i class="ln ln-cycle"></i>Cycle</span>
        <span class="legend-item"><i class="ln ln-violation"></i>Layer Violation</span>
        <span class="legend-item"><i class="ln ln-verified"></i>Verified Edge</span>
        <span class="legend-item"><i class="ln ln-bridge"></i>PyO3 / HTTP Bridge</span>
        <span class="legend-sep"></span>
        <span class="legend-item"><i class="ln ln-hover-out"></i>Hover: Calls out (&rarr;)</span>
        <span class="legend-item"><i class="ln ln-hover-in"></i>Called by (&larr;)</span>
        <span class="legend-item"><i class="ln ln-hover-mutual"></i>Mutual / Cycle (&harr;)</span>
      </div>

      <details class="mermaid-drawer">
        <summary>Mermaid Source</summary>
        <pre id="mermaid-source" class="code-box">{esc_mermaid}</pre>
      </details>
    </section>

    <section id="panel-health" class="tab-panel" role="tabpanel"></section>
    <section id="panel-quality" class="tab-panel" role="tabpanel"></section>
    <section id="panel-delta" class="tab-panel" role="tabpanel"></section>
    <section id="panel-contracts" class="tab-panel" role="tabpanel"></section>
    <section id="panel-states" class="tab-panel" role="tabpanel"></section>
  </main>
</div>

<aside id="node-drawer" class="drawer hidden" aria-label="Node details">
  <div class="drawer-header">
    <div class="drawer-title-wrap">
      <div id="drawer-kind" class="drawer-eyebrow mono"></div>
      <h2 id="drawer-title" class="drawer-title mono"></h2>
    </div>
    <button type="button" id="btn-drawer-close" class="btn btn-icon" aria-label="Close drawer">×</button>
  </div>
  <div id="drawer-body" class="drawer-body"></div>
</aside>

<div id="toast" class="toast hidden" role="status" aria-live="polite"></div>
<script id="undocy-data" type="application/json">{safe_json}</script>
<script>
{VIEWER_JS}
</script>
</body>
</html>
"##
    );

    out
}

/// Precomputed per-file and per-node feature flags used for SVG badges and filter chips.
struct NodeFeatureFlags {
    cycle_nodes: BTreeSet<String>,
    pyo3_nodes: BTreeSet<String>,
    http_nodes: BTreeSet<String>,
    god_files: BTreeSet<String>,
    untested_files: BTreeSet<String>,
    dup_files: BTreeSet<String>,
    secret_files: BTreeSet<String>,
    route_files: BTreeSet<String>,
}

impl NodeFeatureFlags {
    fn from_ir(ir: &ProjectGraphIR) -> Self {
        let mut cycle_nodes = BTreeSet::new();
        for cycle in &ir.cycles {
            for id in cycle {
                cycle_nodes.insert(id.clone());
            }
        }
        let mut pyo3_nodes = BTreeSet::new();
        let mut http_nodes = BTreeSet::new();
        for edge in &ir.edges {
            if edge.in_cycle {
                cycle_nodes.insert(edge.from.clone());
                cycle_nodes.insert(edge.to.clone());
            }
            if edge.kind == EdgeKind::PyO3Link {
                pyo3_nodes.insert(edge.from.clone());
                pyo3_nodes.insert(edge.to.clone());
            }
            if matches!(edge.kind, EdgeKind::HttpBridge | EdgeKind::HttpRoute) {
                http_nodes.insert(edge.from.clone());
                http_nodes.insert(edge.to.clone());
            }
        }
        let god_files: BTreeSet<String> = ir.god_files.iter().map(|g| g.file.clone()).collect();
        let untested_files: BTreeSet<String> = ir
            .untested_hotspots
            .iter()
            .map(|u| u.file.clone())
            .collect();
        let mut dup_files = BTreeSet::new();
        for group in &ir.duplicate_blocks {
            for occ in &group.occurrences {
                dup_files.insert(occ.file.clone());
            }
        }
        let secret_files: BTreeSet<String> =
            ir.secret_findings.iter().map(|s| s.file.clone()).collect();
        let route_files: BTreeSet<String> = ir.routes.iter().map(|r| r.file.clone()).collect();

        Self {
            cycle_nodes,
            pyo3_nodes,
            http_nodes,
            god_files,
            untested_files,
            dup_files,
            secret_files,
            route_files,
        }
    }

    fn in_cycle(&self, node: &GraphNode) -> bool {
        self.cycle_nodes.contains(&node.id)
            || (!node.file.is_empty() && self.cycle_nodes.contains(&node.file))
    }

    fn has_pyo3(&self, node: &GraphNode) -> bool {
        self.pyo3_nodes.contains(&node.id) || node.language.eq_ignore_ascii_case("pyo3")
    }

    fn has_http(&self, node: &GraphNode) -> bool {
        self.http_nodes.contains(&node.id)
            || (!node.file.is_empty() && self.route_files.contains(&node.file))
    }

    fn is_god(&self, node: &GraphNode) -> bool {
        !node.file.is_empty() && self.god_files.contains(&node.file)
    }

    fn is_untested(&self, node: &GraphNode) -> bool {
        (!node.file.is_empty() && self.untested_files.contains(&node.file))
            || (node.kind == NodeKind::File && !node.has_tests)
    }

    fn is_dup(&self, node: &GraphNode) -> bool {
        !node.file.is_empty() && self.dup_files.contains(&node.file)
    }

    fn is_secret(&self, node: &GraphNode) -> bool {
        !node.file.is_empty() && self.secret_files.contains(&node.file)
    }
}

struct NodeSelection<'a> {
    displayed_nodes: Vec<&'a GraphNode>,
    displayed_ids: BTreeSet<&'a str>,
    total_candidates: usize,
    truncated: bool,
}

fn select_layout_nodes(ir: &ProjectGraphIR) -> NodeSelection<'_> {
    let mut candidates: Vec<&GraphNode> = ir
        .nodes
        .iter()
        .filter(|n| matches!(n.kind, NodeKind::File | NodeKind::ExternalSystem))
        .collect();
    candidates.sort_by(|a, b| a.id.cmp(&b.id));

    let total_candidates = candidates.len();
    let truncated = total_candidates > MAX_RENDERED_NODES;

    if truncated {
        let candidate_ids: BTreeSet<&str> = candidates.iter().map(|n| n.id.as_str()).collect();
        let mut incident_degree: BTreeMap<&str, usize> = BTreeMap::new();
        for edge in &ir.edges {
            if candidate_ids.contains(edge.from.as_str())
                && candidate_ids.contains(edge.to.as_str())
            {
                *incident_degree.entry(edge.from.as_str()).or_insert(0) += 1;
                *incident_degree.entry(edge.to.as_str()).or_insert(0) += 1;
            }
        }
        candidates.sort_by(|a, b| {
            let deg_a = incident_degree.get(a.id.as_str()).copied().unwrap_or(0);
            let deg_b = incident_degree.get(b.id.as_str()).copied().unwrap_or(0);
            let meta_a = a.fan_in.saturating_add(a.fan_out);
            let meta_b = b.fan_in.saturating_add(b.fan_out);
            deg_b
                .cmp(&deg_a)
                .then_with(|| meta_b.cmp(&meta_a))
                .then_with(|| a.id.cmp(&b.id))
        });
        candidates.truncate(MAX_RENDERED_NODES);
        candidates.sort_by(|a, b| a.id.cmp(&b.id));
    }

    let displayed_ids: BTreeSet<&str> = candidates.iter().map(|n| n.id.as_str()).collect();
    NodeSelection {
        displayed_nodes: candidates,
        displayed_ids,
        total_candidates,
        truncated,
    }
}

/// Deduplicated visual edge drawn in the inline SVG.
#[derive(Debug, Clone)]
struct SvgEdge<'a> {
    from: &'a str,
    to: &'a str,
    kind: EdgeKind,
    in_cycle: bool,
    layer_violation: bool,
    runtime_verified: bool,
}

fn aggregate_svg_edges<'a>(
    ir: &'a ProjectGraphIR,
    displayed_ids: &BTreeSet<&'a str>,
) -> Vec<SvgEdge<'a>> {
    let mut map: BTreeMap<(&'a str, &'a str, EdgeKind), SvgEdge<'a>> = BTreeMap::new();
    for edge in &ir.edges {
        if !displayed_ids.contains(edge.from.as_str()) || !displayed_ids.contains(edge.to.as_str())
        {
            continue;
        }
        let key = (edge.from.as_str(), edge.to.as_str(), edge.kind);
        let entry = map.entry(key).or_insert(SvgEdge {
            from: edge.from.as_str(),
            to: edge.to.as_str(),
            kind: edge.kind,
            in_cycle: false,
            layer_violation: false,
            runtime_verified: false,
        });
        entry.in_cycle |= edge.in_cycle;
        entry.layer_violation |= edge.layer_violation;
        entry.runtime_verified |= edge.runtime_verified;
    }
    map.into_values().collect()
}

struct DagLayout {
    coords: Vec<(f64, f64)>,
    index_by_id: BTreeMap<String, usize>,
    width: f64,
    height: f64,
}

fn compute_dag_layout(nodes: &[&GraphNode], edges: &[SvgEdge<'_>]) -> DagLayout {
    if nodes.is_empty() {
        return DagLayout {
            coords: Vec::new(),
            index_by_id: BTreeMap::new(),
            width: 640.0,
            height: 200.0,
        };
    }

    let n = nodes.len();
    let mut index_by_id = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        index_by_id.insert(node.id.clone(), idx);
    }

    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut rev: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut indeg: Vec<usize> = vec![0; n];

    for edge in edges {
        let Some(&u) = index_by_id.get(edge.from) else {
            continue;
        };
        let Some(&v) = index_by_id.get(edge.to) else {
            continue;
        };
        if u == v {
            continue;
        }
        if adj[u].insert(v) {
            rev[v].insert(u);
            indeg[v] += 1;
        }
    }

    let raw_layers = assign_layers(nodes, &adj, &indeg);
    let mut layer_map: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, &layer) in raw_layers.iter().enumerate() {
        layer_map.entry(layer).or_default().push(idx);
    }
    let mut layers: Vec<Vec<usize>> = layer_map.into_values().collect();
    order_layers_barycenter(nodes, &mut layers, &adj, &rev);

    let mut coords = vec![(PAD_X, PAD_Y); n];
    let mut rows: Vec<(Vec<usize>, bool)> = Vec::new();
    let mut max_row_len = 1_usize;

    for (layer_idx, layer_nodes) in layers.iter().enumerate() {
        for (chunk_idx, chunk) in layer_nodes.chunks(MAX_NODES_PER_ROW).enumerate() {
            max_row_len = max_row_len.max(chunk.len());
            let is_new_layer = layer_idx > 0 && chunk_idx == 0;
            rows.push((chunk.to_vec(), is_new_layer));
        }
    }

    let content_width =
        (max_row_len as f64) * NODE_W + (max_row_len.saturating_sub(1) as f64) * H_GAP;
    let width = (content_width + PAD_X * 2.0).max(640.0);

    let mut cur_y = PAD_Y;
    for (row_idx, (row_nodes, is_new_layer)) in rows.iter().enumerate() {
        if row_idx > 0 {
            cur_y += NODE_H + if *is_new_layer { V_GAP } else { SUB_ROW_GAP };
        }
        let row_width =
            (row_nodes.len() as f64) * NODE_W + (row_nodes.len().saturating_sub(1) as f64) * H_GAP;
        let start_x = PAD_X + (content_width - row_width) * 0.5;
        for (col_idx, &node_idx) in row_nodes.iter().enumerate() {
            let x = start_x + (col_idx as f64) * (NODE_W + H_GAP);
            coords[node_idx] = (x, cur_y);
        }
    }

    let height = (cur_y + NODE_H + PAD_Y).max(240.0);
    DagLayout {
        coords,
        index_by_id,
        width,
        height,
    }
}

fn is_entrypoint_hint(node: &GraphNode) -> bool {
    if node.kind != NodeKind::File {
        return false;
    }
    let lower = node.file.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(
        base,
        "main.rs"
            | "lib.rs"
            | "main.py"
            | "app.py"
            | "server.py"
            | "cli.py"
            | "__init__.py"
            | "__main__.py"
            | "index.ts"
            | "index.tsx"
            | "index.js"
            | "index.jsx"
            | "main.ts"
            | "main.tsx"
            | "main.js"
            | "app.ts"
            | "app.tsx"
            | "server.ts"
            | "server.js"
    )
}

fn assign_layers(nodes: &[&GraphNode], adj: &[BTreeSet<usize>], indeg: &[usize]) -> Vec<usize> {
    let n = nodes.len();
    let mut layer = vec![0_usize; n];
    let mut visited = vec![false; n];
    let mut queue = VecDeque::new();

    // Seed BFS with entrypoint zero-indegree file nodes first, then remaining zero-indegree nodes.
    let mut roots: Vec<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
    roots.sort_by(|&a, &b| {
        let ep_a = !is_entrypoint_hint(nodes[a]);
        let ep_b = !is_entrypoint_hint(nodes[b]);
        let ext_a = nodes[a].kind == NodeKind::ExternalSystem;
        let ext_b = nodes[b].kind == NodeKind::ExternalSystem;
        ep_a.cmp(&ep_b)
            .then_with(|| ext_a.cmp(&ext_b))
            .then_with(|| nodes[a].id.cmp(&nodes[b].id))
    });

    for root in roots {
        visited[root] = true;
        layer[root] = 0;
        queue.push_back(root);
    }

    run_layer_bfs(adj, &mut visited, &mut layer, &mut queue);

    // Handle pure-cycle components with zero root nodes in deterministic order.
    loop {
        let next_unvisited = (0..n).filter(|&i| !visited[i]).min_by(|&a, &b| {
            let ext_a = nodes[a].kind == NodeKind::ExternalSystem;
            let ext_b = nodes[b].kind == NodeKind::ExternalSystem;
            ext_a
                .cmp(&ext_b)
                .then_with(|| nodes[a].id.cmp(&nodes[b].id))
        });
        let Some(seed) = next_unvisited else {
            break;
        };
        visited[seed] = true;
        layer[seed] = 0;
        queue.push_back(seed);
        run_layer_bfs(adj, &mut visited, &mut layer, &mut queue);
    }

    // Pin external systems to a dedicated C4 bottom tier when internal file nodes exist.
    let max_file_layer = (0..n)
        .filter(|&i| nodes[i].kind == NodeKind::File)
        .map(|i| layer[i])
        .max();
    if let Some(max_fl) = max_file_layer {
        for (i, node) in nodes.iter().enumerate() {
            if node.kind == NodeKind::ExternalSystem {
                layer[i] = max_fl + 1;
            }
        }
    }

    layer
}

fn run_layer_bfs(
    adj: &[BTreeSet<usize>],
    visited: &mut [bool],
    layer: &mut [usize],
    queue: &mut VecDeque<usize>,
) {
    while let Some(u) = queue.pop_front() {
        let next_layer = layer[u].saturating_add(1);
        for &v in &adj[u] {
            if !visited[v] {
                visited[v] = true;
                layer[v] = next_layer;
                queue.push_back(v);
            }
        }
    }
}

fn order_layers_barycenter(
    nodes: &[&GraphNode],
    layers: &mut [Vec<usize>],
    adj: &[BTreeSet<usize>],
    rev: &[BTreeSet<usize>],
) {
    for layer in layers.iter_mut() {
        layer.sort_by(|&a, &b| nodes[a].id.cmp(&nodes[b].id));
    }
    if layers.len() <= 1 {
        return;
    }

    let n = nodes.len();
    let mut node_layer = vec![0_usize; n];
    let mut pos = vec![0_usize; n];
    refresh_positions(layers, &mut node_layer, &mut pos);

    // Two deterministic barycenter passes (downward then upward per pass) with exact rational compare.
    for _pass in 0..2 {
        for (l, layer) in layers.iter_mut().enumerate().skip(1) {
            sort_layer_by_barycenter(nodes, layer, rev, &node_layer, &pos, l, true);
            refresh_single_layer(layer, &mut pos);
        }
        for l in (0..layers.len() - 1).rev() {
            sort_layer_by_barycenter(nodes, &mut layers[l], adj, &node_layer, &pos, l, false);
            refresh_single_layer(&layers[l], &mut pos);
        }
    }
}

fn refresh_positions(layers: &[Vec<usize>], node_layer: &mut [usize], pos: &mut [usize]) {
    for (l_idx, layer) in layers.iter().enumerate() {
        for (p_idx, &node_idx) in layer.iter().enumerate() {
            node_layer[node_idx] = l_idx;
            pos[node_idx] = p_idx;
        }
    }
}

fn refresh_single_layer(layer: &[usize], pos: &mut [usize]) {
    for (p_idx, &node_idx) in layer.iter().enumerate() {
        pos[node_idx] = p_idx;
    }
}

fn sort_layer_by_barycenter(
    nodes: &[&GraphNode],
    layer_nodes: &mut [usize],
    neighbors: &[BTreeSet<usize>],
    node_layer: &[usize],
    pos: &[usize],
    current_layer: usize,
    use_earlier: bool,
) {
    let mut keyed: Vec<(usize, u64, u64)> = Vec::with_capacity(layer_nodes.len());
    for &node_idx in layer_nodes.iter() {
        let mut sum = 0_u64;
        let mut count = 0_u64;
        for &nb in &neighbors[node_idx] {
            let valid_side = if use_earlier {
                node_layer[nb] < current_layer
            } else {
                node_layer[nb] > current_layer
            };
            if valid_side {
                sum = sum.saturating_add(pos[nb] as u64);
                count = count.saturating_add(1);
            }
        }
        if count == 0 {
            sum = pos[node_idx] as u64;
            count = 1;
        }
        keyed.push((node_idx, sum, count));
    }

    keyed.sort_by(|&(idx_a, sum_a, cnt_a), &(idx_b, sum_b, cnt_b)| {
        let lhs = sum_a.saturating_mul(cnt_b);
        let rhs = sum_b.saturating_mul(cnt_a);
        lhs.cmp(&rhs)
            .then_with(|| nodes[idx_a].id.cmp(&nodes[idx_b].id))
    });

    for (slot, (node_idx, _, _)) in layer_nodes.iter_mut().zip(keyed) {
        *slot = node_idx;
    }
}

fn render_svg(
    nodes: &[&GraphNode],
    edges: &[SvgEdge<'_>],
    layout: &DagLayout,
    flags: &NodeFeatureFlags,
) -> String {
    let mut svg = String::with_capacity(nodes.len() * 512 + edges.len() * 256 + 1024);
    let _ = write!(
        svg,
        r##"<svg id="graph-svg" viewBox="0 0 {w:.1} {h:.1}" width="100%" height="100%" role="img" aria-label="Interactive project wiring graph">
<defs>
  <pattern id="dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">
    <circle cx="1.5" cy="1.5" r="1" class="grid-dot"/>
  </pattern>
  <marker id="arrow-normal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" class="mk-normal"/>
  </marker>
  <marker id="arrow-cycle" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" class="mk-cycle"/>
  </marker>
  <marker id="arrow-violation" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" class="mk-violation"/>
  </marker>
  <marker id="arrow-verified" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" class="mk-verified"/>
  </marker>
  <marker id="arrow-bridge" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" class="mk-bridge"/>
  </marker>
  <marker id="arrow-path" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7.5" markerHeight="7.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" class="mk-path"/>
  </marker>
  <marker id="arrow-hover-out" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" class="mk-hover-out"/>
  </marker>
  <marker id="arrow-hover-in" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" class="mk-hover-in"/>
  </marker>
  <marker id="arrow-hover-mutual" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" class="mk-hover-mutual"/>
  </marker>
</defs>
<rect x="0" y="0" width="{w:.1}" height="{h:.1}" fill="url(#dot-grid)"/>
"##,
        w = layout.width,
        h = layout.height,
    );

    if nodes.is_empty() {
        let _ = write!(
            svg,
            r##"<text x="{cx:.1}" y="{cy:.1}" text-anchor="middle" class="empty-svg-text">No file or external system nodes discovered</text>
</svg>"##,
            cx = layout.width * 0.5,
            cy = layout.height * 0.5,
        );
        return svg;
    }

    // Track parallel edges between identical node pairs so overlapping Bezier curves fan apart.
    let mut pair_totals: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for edge in edges {
        *pair_totals.entry((edge.from, edge.to)).or_insert(0) += 1;
    }
    let mut pair_seen: BTreeMap<(&str, &str), usize> = BTreeMap::new();

    svg.push_str("<g id=\"edges-layer\">\n");
    for edge in edges {
        let (Some(&u), Some(&v)) = (
            layout.index_by_id.get(edge.from),
            layout.index_by_id.get(edge.to),
        ) else {
            continue;
        };
        let (x1, y1) = layout.coords[u];
        let (x2, y2) = layout.coords[v];
        let total = pair_totals.get(&(edge.from, edge.to)).copied().unwrap_or(1);
        let ordinal = pair_seen.entry((edge.from, edge.to)).or_insert(0);
        let offset = (*ordinal as f64 - (total as f64 - 1.0) * 0.5) * 18.0;
        *ordinal += 1;

        let path_d = build_edge_path(x1, y1, x2, y2, u == v, offset);
        let (style_class, marker_id) = edge_visual_style(edge);
        let kind_tag = edge_kind_tag(edge.kind);
        let esc_from = escape_html(edge.from);
        let esc_to = escape_html(edge.to);

        let _ = writeln!(
            svg,
            r##"  <path class="graph-edge {style_class}" d="{path_d}" marker-end="url(#{marker_id})" data-from="{esc_from}" data-to="{esc_to}" data-kind="{kind_tag}" data-cycle="{cyc}" data-violation="{vio}" data-verified="{ver}"><title>{esc_from} -&gt; {esc_to} ({kind_tag})</title></path>"##,
            cyc = if edge.in_cycle { "1" } else { "0" },
            vio = if edge.layer_violation { "1" } else { "0" },
            ver = if edge.runtime_verified { "1" } else { "0" },
        );
    }
    svg.push_str("</g>\n<g id=\"nodes-layer\">\n");

    for (idx, node) in nodes.iter().enumerate() {
        let (x, y) = layout.coords[idx];
        let status_class = node_status_class(node);
        let lang_norm = normalize_lang(&node.language);
        let status_tag = wiring_status_tag(node.wiring_status);
        let kind_tag = node_kind_tag(node.kind);

        let primary_raw = if !node.label.is_empty() {
            node.label.as_str()
        } else if !node.file.is_empty() {
            node.file.as_str()
        } else {
            node.id.as_str()
        };
        let primary_label = truncate_middle_chars(primary_raw, MAX_LABEL_CHARS);
        let sub_raw = if node.kind == NodeKind::ExternalSystem {
            "external system".to_owned()
        } else {
            let rt = if node.runtime_verified { " · RT" } else { "" };
            format!(
                "{lang_norm} · {}L · fi:{} fo:{}{rt}",
                node.loc, node.fan_in, node.fan_out
            )
        };
        let sub_label = truncate_middle_chars(&sub_raw, MAX_SUBLABEL_CHARS);

        let badge = node_badge_text(node, flags);
        let search_blob =
            format!("{} {} {} {}", node.id, node.label, node.file, node.language).to_lowercase();

        let esc_id = escape_html(&node.id);
        let esc_label = escape_html(&primary_label);
        let esc_sub = escape_html(&sub_label);
        let esc_lang = escape_html(&lang_norm);
        let esc_search = escape_html(&search_blob);
        let esc_title = escape_html(&format!(
            "{} | {} | {} | loc={} cplx={} fi={} fo={}",
            node.id,
            node.language,
            status_tag,
            node.loc,
            node.complexity,
            node.fan_in,
            node.fan_out
        ));

        let _ = write!(
            svg,
            r##"  <g class="graph-node {status_class}" transform="translate({x:.1},{y:.1})" tabindex="0" role="button" aria-label="{esc_id}" data-id="{esc_id}" data-lang="{esc_lang}" data-status="{status_tag}" data-kind="{kind_tag}" data-verified="{ver}" data-cycle="{cyc}" data-pyo3="{pyo3}" data-http="{http}" data-god="{god}" data-untested="{unt}" data-dup="{dup}" data-secret="{sec}" data-search="{esc_search}">
    <title>{esc_title}</title>
    <rect class="node-rect" width="{NODE_W:.1}" height="{NODE_H:.1}" rx="8" ry="8"/>
    <rect class="node-accent" x="0" y="6" width="4" height="{acc_h:.1}" rx="2" ry="2"/>
    <text class="node-title" x="12" y="19">{esc_label}</text>
    <text class="node-sub" x="12" y="36">{esc_sub}</text>
"##,
            acc_h = NODE_H - 12.0,
            ver = if node.runtime_verified { "1" } else { "0" },
            cyc = if flags.in_cycle(node) { "1" } else { "0" },
            pyo3 = if flags.has_pyo3(node) { "1" } else { "0" },
            http = if flags.has_http(node) { "1" } else { "0" },
            god = if flags.is_god(node) { "1" } else { "0" },
            unt = if flags.is_untested(node) { "1" } else { "0" },
            dup = if flags.is_dup(node) { "1" } else { "0" },
            sec = if flags.is_secret(node) { "1" } else { "0" },
        );

        if let Some((badge_text, badge_cls)) = badge {
            let bw = (badge_text.len() as f64) * 6.0 + 10.0;
            let bx = NODE_W - bw - 6.0;
            let _ = write!(
                svg,
                r##"    <rect class="node-badge-bg {badge_cls}" x="{bx:.1}" y="6" width="{bw:.1}" height="14" rx="4" ry="4"/>
    <text class="node-badge-text" x="{tx:.1}" y="16" text-anchor="middle">{badge_text}</text>
"##,
                tx = bx + bw * 0.5,
            );
        }

        svg.push_str("  </g>\n");
    }

    svg.push_str("</g>\n</svg>");
    svg
}

fn build_edge_path(x1: f64, y1: f64, x2: f64, y2: f64, is_self: bool, offset: f64) -> String {
    if is_self {
        let sx = x1 + NODE_W;
        let sy = y1 + NODE_H * 0.35;
        let ex = x1 + NODE_W;
        let ey = y1 + NODE_H * 0.72;
        return format!(
            "M {sx:.1} {sy:.1} C {c1x:.1} {c1y:.1}, {c2x:.1} {c2y:.1}, {ex:.1} {ey:.1}",
            c1x = sx + 40.0 + offset.abs(),
            c1y = sy - 20.0,
            c2x = ex + 40.0 + offset.abs(),
            c2y = ey + 20.0,
        );
    }

    let cx1 = x1 + NODE_W * 0.5;
    let cx2 = x2 + NODE_W * 0.5;

    if y2 > y1 + 1.0 {
        let sy = y1 + NODE_H;
        let ey = y2;
        let dy = ((ey - sy) * 0.48).clamp(24.0, 120.0);
        return format!(
            "M {sx:.1} {sy:.1} C {c1x:.1} {c1y:.1}, {c2x:.1} {c2y:.1}, {ex:.1} {ey:.1}",
            sx = cx1 + offset * 0.35,
            ex = cx2 + offset * 0.35,
            c1x = cx1 + offset,
            c1y = sy + dy,
            c2x = cx2 + offset,
            c2y = ey - dy,
        );
    }

    if y2 < y1 - 1.0 {
        let sy = y1;
        let ey = y2 + NODE_H;
        let dy = ((sy - ey) * 0.45).clamp(28.0, 110.0);
        let bow = if cx2 >= cx1 { 34.0 } else { -34.0 } + offset;
        return format!(
            "M {sx:.1} {sy:.1} C {c1x:.1} {c1y:.1}, {c2x:.1} {c2y:.1}, {ex:.1} {ey:.1}",
            sx = cx1 + offset * 0.25,
            ex = cx2 + offset * 0.25,
            c1x = cx1 + bow,
            c1y = sy - dy,
            c2x = cx2 + bow,
            c2y = ey + dy,
        );
    }

    // Same-row arc routed cleanly over or under node cards.
    let dir_above = cx2 > cx1;
    let sy = if dir_above { y1 } else { y1 + NODE_H };
    let ey = sy;
    let arc = ((cx2 - cx1).abs() * 0.22).clamp(26.0, 68.0) + offset.abs() * 0.5;
    let cy = if dir_above { sy - arc } else { sy + arc };
    format!(
        "M {cx1:.1} {sy:.1} C {c1x:.1} {cy:.1}, {c2x:.1} {cy:.1}, {cx2:.1} {ey:.1}",
        c1x = cx1 + (cx2 - cx1) * 0.25,
        c2x = cx1 + (cx2 - cx1) * 0.75,
    )
}

fn node_status_class(node: &GraphNode) -> &'static str {
    if node.kind == NodeKind::ExternalSystem {
        return "status-external";
    }
    match node.wiring_status {
        WiringStatus::OrphanFile => "status-orphan",
        WiringStatus::PossibleDynamic => "status-dynamic",
        WiringStatus::TestOnly => "status-test-only",
        WiringStatus::Wired | WiringStatus::DeadExport => {
            if node.runtime_verified {
                "status-verified"
            } else if node.wiring_status == WiringStatus::DeadExport {
                "status-dead"
            } else {
                "status-wired"
            }
        }
    }
}

fn node_badge_text(
    node: &GraphNode,
    flags: &NodeFeatureFlags,
) -> Option<(&'static str, &'static str)> {
    if node.kind == NodeKind::ExternalSystem {
        return Some(("EXT", "badge-blue"));
    }
    if flags.is_secret(node) {
        return Some(("SEC", "badge-red"));
    }
    if flags.in_cycle(node) {
        return Some(("CYC", "badge-red"));
    }
    if node.wiring_status == WiringStatus::OrphanFile {
        return Some(("ORPH", "badge-red"));
    }
    if flags.is_god(node) {
        return Some(("GOD", "badge-amber"));
    }
    if node.runtime_verified {
        return Some(("RT", "badge-green"));
    }
    None
}

fn edge_visual_style(edge: &SvgEdge<'_>) -> (&'static str, &'static str) {
    if edge.in_cycle {
        ("edge-cycle", "arrow-cycle")
    } else if edge.layer_violation {
        ("edge-violation", "arrow-violation")
    } else if edge.runtime_verified {
        ("edge-verified", "arrow-verified")
    } else if matches!(edge.kind, EdgeKind::PyO3Link | EdgeKind::HttpBridge) {
        ("edge-bridge", "arrow-bridge")
    } else {
        ("edge-normal", "arrow-normal")
    }
}

fn score_tier_class(score: u8) -> &'static str {
    if score >= 80 {
        "tier-good"
    } else if score >= 55 {
        "tier-warn"
    } else {
        "tier-bad"
    }
}

fn normalize_lang(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        "unknown".to_owned()
    } else {
        lower
    }
}

fn node_kind_tag(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Crate => "crate",
        NodeKind::Package => "package",
        NodeKind::Module => "module",
        NodeKind::File => "file",
        NodeKind::Class => "class",
        NodeKind::Struct => "struct",
        NodeKind::Enum => "enum",
        NodeKind::Interface => "interface",
        NodeKind::TypeAlias => "type_alias",
        NodeKind::Function => "function",
        NodeKind::Component => "component",
        NodeKind::Route => "route",
        NodeKind::McpTool => "mcp_tool",
        NodeKind::PyO3Bridge => "pyo3_bridge",
        NodeKind::ExternalSystem => "external_system",
    }
}

fn edge_kind_tag(kind: EdgeKind) -> &'static str {
    match kind {
        EdgeKind::Import => "import",
        EdgeKind::ModDecl => "mod_decl",
        EdgeKind::Call => "call",
        EdgeKind::CargoDep => "cargo_dep",
        EdgeKind::PkgDep => "pkg_dep",
        EdgeKind::PyO3Link => "pyo3_link",
        EdgeKind::HttpBridge => "http_bridge",
        EdgeKind::HttpRoute => "http_route",
        EdgeKind::ExternalUse => "external_use",
        EdgeKind::StateTransition => "state_transition",
        EdgeKind::Contains => "contains",
    }
}

fn wiring_status_tag(status: WiringStatus) -> &'static str {
    match status {
        WiringStatus::Wired => "wired",
        WiringStatus::OrphanFile => "orphan_file",
        WiringStatus::DeadExport => "dead_export",
        WiringStatus::TestOnly => "test_only",
        WiringStatus::PossibleDynamic => "possible_dynamic",
    }
}

fn side_effect_kind_tag(kind: SideEffectKind) -> &'static str {
    match kind {
        SideEffectKind::FilesystemWrite => "filesystem_write",
        SideEffectKind::NetworkEgress => "network_egress",
        SideEffectKind::SubprocessExec => "subprocess_exec",
        SideEffectKind::EnvRead => "env_read",
        SideEffectKind::NativeFfi => "native_ffi",
        SideEffectKind::GlobalMutation => "global_mutation",
    }
}

/// Strictly redacted copy of [`crate::graph_ir::SecretFinding`] embedded in viewer JSON.
#[derive(Serialize)]
struct ViewerSecret<'a> {
    rule_id: &'a str,
    file: &'a str,
    line: u32,
    variable_name: &'a str,
    length: usize,
    masked_hint: &'static str,
}

#[derive(Serialize)]
struct ViewerSideEffect<'a> {
    kind: &'static str,
    file: &'a str,
    line: u32,
    detail: &'a str,
}

#[derive(Serialize)]
struct ViewerNode<'a> {
    id: &'a str,
    label: &'a str,
    kind: &'static str,
    language: String,
    file: &'a str,
    line: u32,
    loc: usize,
    wiring_status: &'static str,
    exported: bool,
    has_docs: bool,
    has_tests: bool,
    complexity: u32,
    max_nesting: u32,
    fan_in: usize,
    fan_out: usize,
    runtime_verified: bool,
    covered_by_sessions: &'a [String],
    file_url: Option<String>,
    in_svg: bool,
    in_cycle: bool,
    has_pyo3: bool,
    has_http: bool,
    is_god: bool,
    is_untested: bool,
    is_dup: bool,
    is_secret: bool,
}

#[derive(Serialize)]
struct ViewerEdge<'a> {
    from: &'a str,
    to: &'a str,
    kind: &'static str,
    file: &'a str,
    line: u32,
    in_cycle: bool,
    layer_violation: bool,
    runtime_verified: bool,
}

#[derive(Serialize)]
struct ViewerPayload<'a> {
    schema_version: &'a str,
    project_slug: &'a str,
    project_root: &'a str,
    analyzed_at: &'a str,
    workspace_digest: &'a str,
    languages: &'a [String],
    truncated: bool,
    displayed_svg_count: usize,
    total_layout_candidates: usize,
    mermaid: &'a str,
    nodes: Vec<ViewerNode<'a>>,
    edges: Vec<ViewerEdge<'a>>,
    cycles: &'a [Vec<String>],
    orphans: &'a [String],
    dead_exports: &'a [String],
    test_only: &'a [String],
    possible_dynamic: &'a [String],
    layer_violations: &'a [LayerViolation],
    hotspots: &'a [String],
    untested_hotspots: &'a [UntestedHotspot],
    god_files: &'a [GodFileFinding],
    code_smells: &'a [CodeSmell],
    unused_imports: &'a [UnusedImport],
    duplicate_blocks: &'a [DuplicateGroup],
    secret_findings: Vec<ViewerSecret<'a>>,
    config_drift: &'a ConfigDriftSummary,
    env_reads: &'a [String],
    side_effects: Vec<ViewerSideEffect<'a>>,
    entities: &'a [ContractEntity],
    routes: &'a [RouteContract],
    config_keys: &'a [ConfigKeyContract],
    external_systems: &'a [ExternalSystem],
    health: &'a HealthBreakdown,
    delta: Option<&'a ProjectDelta>,
    state_models: &'a [StateModelSummary],
}

fn build_viewer_payload<'a>(
    ir: &'a ProjectGraphIR,
    mermaid_source: &'a str,
    selection: &NodeSelection<'a>,
    flags: &NodeFeatureFlags,
) -> ViewerPayload<'a> {
    let nodes = ir
        .nodes
        .iter()
        .map(|node| ViewerNode {
            id: &node.id,
            label: &node.label,
            kind: node_kind_tag(node.kind),
            language: normalize_lang(&node.language),
            file: &node.file,
            line: node.line,
            loc: node.loc,
            wiring_status: wiring_status_tag(node.wiring_status),
            exported: node.exported,
            has_docs: node.has_docs,
            has_tests: node.has_tests,
            complexity: node.complexity,
            max_nesting: node.max_nesting,
            fan_in: node.fan_in,
            fan_out: node.fan_out,
            runtime_verified: node.runtime_verified,
            covered_by_sessions: &node.covered_by_sessions,
            file_url: if node.file.is_empty() {
                None
            } else {
                build_file_url(&ir.project_root, &node.file, node.line)
            },
            in_svg: selection.displayed_ids.contains(node.id.as_str()),
            in_cycle: flags.in_cycle(node),
            has_pyo3: flags.has_pyo3(node),
            has_http: flags.has_http(node),
            is_god: flags.is_god(node),
            is_untested: flags.is_untested(node),
            is_dup: flags.is_dup(node),
            is_secret: flags.is_secret(node),
        })
        .collect();

    let edges = ir
        .edges
        .iter()
        .map(|edge| ViewerEdge {
            from: &edge.from,
            to: &edge.to,
            kind: edge_kind_tag(edge.kind),
            file: &edge.file,
            line: edge.line,
            in_cycle: edge.in_cycle,
            layer_violation: edge.layer_violation,
            runtime_verified: edge.runtime_verified,
        })
        .collect();

    // Always enforce literal "[REDACTED]" regardless of upstream input value.
    let secret_findings = ir
        .secret_findings
        .iter()
        .map(|sf| ViewerSecret {
            rule_id: &sf.rule_id,
            file: &sf.file,
            line: sf.line,
            variable_name: &sf.variable_name,
            length: sf.length,
            masked_hint: "[REDACTED]",
        })
        .collect();

    let side_effects = ir
        .side_effects
        .iter()
        .map(|se: &SideEffectHint| ViewerSideEffect {
            kind: side_effect_kind_tag(se.kind),
            file: &se.file,
            line: se.line,
            detail: &se.detail,
        })
        .collect();

    ViewerPayload {
        schema_version: &ir.schema_version,
        project_slug: &ir.project_slug,
        project_root: &ir.project_root,
        analyzed_at: &ir.analyzed_at,
        workspace_digest: &ir.workspace_digest,
        languages: &ir.languages,
        truncated: selection.truncated,
        displayed_svg_count: selection.displayed_nodes.len(),
        total_layout_candidates: selection.total_candidates,
        mermaid: mermaid_source,
        nodes,
        edges,
        cycles: &ir.cycles,
        orphans: &ir.orphans,
        dead_exports: &ir.dead_exports,
        test_only: &ir.test_only,
        possible_dynamic: &ir.possible_dynamic,
        layer_violations: &ir.layer_violations,
        hotspots: &ir.hotspots,
        untested_hotspots: &ir.untested_hotspots,
        god_files: &ir.god_files,
        code_smells: &ir.code_smells,
        unused_imports: &ir.unused_imports,
        duplicate_blocks: &ir.duplicate_blocks,
        secret_findings,
        config_drift: &ir.config_drift,
        env_reads: &ir.env_reads,
        side_effects,
        entities: &ir.entities,
        routes: &ir.routes,
        config_keys: &ir.config_keys,
        external_systems: &ir.external_systems,
        health: &ir.health,
        delta: ir.delta.as_ref(),
        state_models: &ir.state_models,
    }
}

/// Escape `&`, `<`, `>`, `"`, and `'` for safe interpolation into HTML/SVG text and attributes.
fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Neutralize sequences that could break out of `<script type="application/json">` while keeping
/// the payload strictly valid RFC 8259 JSON so browser `JSON.parse` round-trips identically.
fn escape_json_for_script_tag(json: &str) -> String {
    let mut out = String::with_capacity(json.len() + 16);
    let mut rest = json;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("</") {
            out.push_str(r"<\/");
            rest = after;
        } else if let Some(after) = rest.strip_prefix("<!--") {
            out.push_str(r"\u003c!--");
            rest = after;
        } else if let Some(after) = rest.strip_prefix("-->") {
            out.push_str(r"--\u003e");
            rest = after;
        } else if let Some(after) = rest.strip_prefix('<') {
            out.push_str(r"\u003c");
            rest = after;
        } else if let Some(after) = rest.strip_prefix('\u{2028}') {
            out.push_str(r"\u2028");
            rest = after;
        } else if let Some(after) = rest.strip_prefix('\u{2029}') {
            out.push_str(r"\u2029");
            rest = after;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    out
}

/// Truncate text safely on Unicode scalar boundaries, keeping path filename tails legible.
fn truncate_middle_chars(input: &str, max_chars: usize) -> String {
    let count = input.chars().count();
    if count <= max_chars {
        return input.to_owned();
    }
    if max_chars <= 3 {
        return input.chars().take(max_chars).collect();
    }

    if let Some((dir, file)) = input.rsplit_once('/') {
        let file_len = file.chars().count();
        if !dir.is_empty() && file_len > 0 && file_len + 5 <= max_chars {
            let dir_keep = max_chars - file_len - 2;
            let prefix: String = dir.chars().take(dir_keep).collect();
            return format!("{prefix}…/{file}");
        }
    }

    let head = (max_chars - 1) / 2;
    let tail = max_chars - 1 - head;
    let start: String = input.chars().take(head).collect();
    let end: String = input.chars().skip(count.saturating_sub(tail)).collect();
    format!("{start}…{end}")
}

/// Build a percent-encoded local `file:///` URI or return `None` for unsafe/non-local inputs.
fn build_file_url(project_root: &str, rel_file: &str, line: u32) -> Option<String> {
    let root_norm = project_root.trim().replace('\\', "/");
    let root_clean = root_norm.strip_prefix("//?/").unwrap_or(&root_norm);
    if root_clean.is_empty() || root_clean.starts_with("//") {
        return None;
    }
    if root_clean.chars().any(|c| c.is_control()) {
        return None;
    }

    let is_windows_drive = is_windows_drive_path(root_clean);
    let is_posix_abs = root_clean.starts_with('/');
    if !is_windows_drive && !is_posix_abs {
        // Reject URL schemes (`http://`, `https://`, `javascript:`, `data:`, etc.) and relative roots.
        return None;
    }

    let rel_norm = rel_file.trim().replace('\\', "/");
    if rel_norm.is_empty() || rel_norm.starts_with('/') || rel_norm.chars().any(|c| c.is_control())
    {
        return None;
    }
    if is_windows_drive_path(&rel_norm) {
        return None;
    }

    let mut encoded_parts: Vec<String> = Vec::new();
    for (idx, seg) in root_clean.trim_matches('/').split('/').enumerate() {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        if idx == 0 && is_windows_drive && seg.len() == 2 && seg.ends_with(':') {
            encoded_parts.push(seg.to_owned());
        } else {
            encoded_parts.push(percent_encode_segment(seg));
        }
    }

    for seg in rel_norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        encoded_parts.push(percent_encode_segment(seg));
    }

    if encoded_parts.is_empty() {
        return None;
    }

    let mut url = String::from("file:///");
    url.push_str(&encoded_parts.join("/"));
    if line > 0 {
        let _ = write!(url, "#L{line}");
    }
    if url.starts_with("file:///") {
        Some(url)
    } else {
        None
    }
}

fn is_windows_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/')
}

fn percent_encode_segment(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());
    for &byte in segment.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

const VIEWER_CSS: &str = r##"
:root,
[data-theme="dark"] {
  --bg: #0b1019;
  --surface: #121a28;
  --surface-2: #182235;
  --surface-hover: #1e2b42;
  --border: #25334a;
  --border-strong: #374a69;
  --text: #e6edf7;
  --text-muted: #93a4be;
  --text-dim: #64748b;
  --accent: #06b6d4;
  --accent-soft: rgba(6, 182, 212, 0.16);
  --ok: #22c55e;
  --ok-soft: rgba(34, 197, 94, 0.15);
  --warn: #f59e0b;
  --warn-soft: rgba(245, 158, 11, 0.16);
  --err: #ef4444;
  --err-soft: rgba(239, 68, 68, 0.16);
  --blue: #3b82f6;
  --slate: #94a3b8;
  --orange: #fb923c;
  --grid-dot: rgba(148, 163, 184, 0.14);
  --node-fill: #141e2e;
  --node-title: #f1f5f9;
  --node-sub: #8fa3bf;
  --shadow: 0 18px 42px rgba(2, 6, 23, 0.55);
}

[data-theme="light"] {
  --bg: #f1f5f9;
  --surface: #ffffff;
  --surface-2: #f8fafc;
  --surface-hover: #eef2f6;
  --border: #cbd5e1;
  --border-strong: #94a3b8;
  --text: #0f172a;
  --text-muted: #475569;
  --text-dim: #64748b;
  --accent: #0284c7;
  --accent-soft: rgba(2, 132, 199, 0.12);
  --ok: #16a34a;
  --ok-soft: rgba(22, 163, 74, 0.12);
  --warn: #d97706;
  --warn-soft: rgba(217, 119, 6, 0.12);
  --err: #dc2626;
  --err-soft: rgba(220, 38, 38, 0.12);
  --blue: #2563eb;
  --slate: #64748b;
  --orange: #ea580c;
  --grid-dot: rgba(15, 23, 42, 0.12);
  --node-fill: #ffffff;
  --node-title: #0f172a;
  --node-sub: #475569;
  --shadow: 0 14px 30px rgba(15, 23, 42, 0.14);
}

* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  max-width: 100%;
  overflow-x: hidden;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  font-size: 14px;
  line-height: 1.45;
}
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
.hidden { display: none !important; }

.app-shell {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
}

.topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 16px;
  padding: 12px 20px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  position: sticky;
  top: 0;
  z-index: 30;
}
.brand-group { display: flex; align-items: center; gap: 12px; min-width: 0; }
.brand-mark {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  display: grid;
  place-items: center;
  background: linear-gradient(135deg, var(--accent), var(--blue));
  color: #fff;
  font-weight: 800;
  font-size: 16px;
  flex-shrink: 0;
}
.title-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.project-title { margin: 0; font-size: 17px; font-weight: 700; letter-spacing: -0.01em; }
.subtitle {
  font-size: 11px;
  color: var(--text-muted);
  max-width: 58vw;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.chip-badge {
  font-size: 10px;
  padding: 2px 7px;
  border-radius: 999px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text-muted);
}
.offline-badge { color: var(--ok); border-color: var(--ok); background: var(--ok-soft); }

.topbar-actions { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
.health-pill {
  display: flex;
  align-items: baseline;
  gap: 6px;
  padding: 4px 12px;
  border-radius: 999px;
  border: 1px solid var(--border);
  font-weight: 700;
}
.health-label { font-size: 11px; color: var(--text-muted); font-weight: 500; }
.health-val { font-size: 16px; font-variant-numeric: tabular-nums; }
.tier-good { border-color: var(--ok); background: var(--ok-soft); color: var(--ok); }
.tier-warn { border-color: var(--warn); background: var(--warn-soft); color: var(--warn); }
.tier-bad { border-color: var(--err); background: var(--err-soft); color: var(--err); }

.btn {
  appearance: none;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--text);
  border-radius: 8px;
  padding: 6px 12px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.12s ease, border-color 0.12s ease;
}
.btn:hover { background: var(--surface-hover); border-color: var(--border-strong); }
.btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
.btn-ghost { background: transparent; }
.btn-accent { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); }
.btn-icon { width: 32px; padding: 6px 0; text-align: center; font-size: 15px; line-height: 1; }

.tab-bar {
  display: flex;
  gap: 2px;
  padding: 0 20px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  overflow-x: auto;
}
.tab-btn {
  appearance: none;
  border: none;
  background: transparent;
  color: var(--text-muted);
  font-size: 13px;
  font-weight: 600;
  padding: 10px 14px;
  border-bottom: 2px solid transparent;
  cursor: pointer;
  white-space: nowrap;
}
.tab-btn:hover { color: var(--text); }
.tab-btn.active { color: var(--accent); border-bottom-color: var(--accent); }

.main-content { flex: 1; padding: 16px 20px 28px; display: flex; flex-direction: column; gap: 12px; }
.tab-panel { display: none; flex-direction: column; gap: 12px; }
.tab-panel.active { display: flex; }

.kpi-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
  gap: 10px;
}
.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px 14px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.kpi-k { font-size: 11px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; }
.kpi-v { font-size: 20px; font-weight: 700; font-variant-numeric: tabular-nums; }
.ok-text { color: var(--ok); }
.warn-text { color: var(--warn); }
.err-text { color: var(--err); }

.truncation-banner {
  padding: 9px 14px;
  border-radius: 9px;
  border: 1px solid var(--warn);
  background: var(--warn-soft);
  color: var(--text);
  font-size: 12px;
  font-weight: 500;
}

.toolbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
}
.search-wrap { position: relative; flex: 1; min-width: 240px; max-width: 460px; }
#search-input {
  width: 100%;
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 7px 12px;
  font-size: 13px;
}
#search-input:focus { outline: none; border-color: var(--accent); box-shadow: 0 0 0 2px var(--accent-soft); }
.search-results {
  position: absolute;
  top: calc(100% + 4px);
  left: 0;
  right: 0;
  max-height: 260px;
  overflow-y: auto;
  background: var(--surface);
  border: 1px solid var(--border-strong);
  border-radius: 9px;
  box-shadow: var(--shadow);
  z-index: 40;
}
.search-hit {
  display: flex;
  justify-content: space-between;
  gap: 10px;
  width: 100%;
  border: none;
  background: transparent;
  color: var(--text);
  text-align: left;
  padding: 7px 11px;
  font-size: 12px;
  cursor: pointer;
  border-bottom: 1px solid var(--border);
}
.search-hit:last-child { border-bottom: none; }
.search-hit:hover { background: var(--surface-hover); }
.search-hit-meta { color: var(--text-muted); font-size: 11px; white-space: nowrap; }
.tool-buttons { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }

.filter-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.filter-chip {
  appearance: none;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text-muted);
  border-radius: 999px;
  padding: 4px 10px;
  font-size: 11px;
  font-weight: 600;
  cursor: pointer;
}
.filter-chip:hover { color: var(--text); border-color: var(--border-strong); }
.filter-chip.active { background: var(--accent-soft); color: var(--accent); border-color: var(--accent); }
.filter-status { font-size: 11px; color: var(--text-muted); margin-left: auto; }

.canvas-frame {
  position: relative;
  height: 62vh;
  min-height: 400px;
  border: 1px solid var(--border);
  border-radius: 12px;
  background: var(--surface-2);
  overflow: hidden;
  user-select: none;
  touch-action: none;
}
.canvas-hint {
  position: absolute;
  top: 8px;
  left: 12px;
  font-size: 11px;
  color: var(--text-muted);
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 2px 8px;
  opacity: 0.9;
  pointer-events: none;
  z-index: 5;
}
#graph-svg { width: 100%; height: 100%; display: block; cursor: grab; }
#graph-svg.dragging { cursor: grabbing; }

.grid-dot { fill: var(--grid-dot); }
.empty-svg-text { fill: var(--text-muted); font-size: 14px; }

.mk-normal { fill: #64748b; }
.mk-cycle { fill: #ef4444; }
.mk-violation { fill: #f59e0b; }
.mk-verified { fill: #22c55e; }
.mk-bridge { fill: #06b6d4; }
.mk-path { fill: #f59e0b; }
.mk-hover-out { fill: #fbbf24; }
.mk-hover-in { fill: #38bdf8; }
.mk-hover-mutual { fill: #fb7185; }

.graph-edge { fill: none; stroke-width: 1.5; opacity: 0.72; transition: opacity 0.14s ease, stroke-width 0.14s ease; }
.edge-normal { stroke: #64748b; }
.edge-cycle { stroke: #ef4444; stroke-dasharray: 6 4; stroke-width: 2; opacity: 0.95; }
.edge-violation { stroke: #f59e0b; stroke-dasharray: 4 3; stroke-width: 1.9; opacity: 0.92; }
.edge-verified { stroke: #22c55e; stroke-width: 2.6; opacity: 0.95; }
.edge-bridge { stroke: #06b6d4; stroke-width: 2.2; opacity: 0.95; }
.graph-edge.dimmed { opacity: 0.06 !important; }
.graph-edge.path-active {
  stroke: #f59e0b !important;
  stroke-width: 3.4 !important;
  stroke-dasharray: none !important;
  opacity: 1 !important;
}
.graph-edge.hover-out {
  stroke: #fbbf24 !important;
  stroke-width: 3.2 !important;
  stroke-dasharray: 12 8 !important;
  opacity: 1 !important;
  filter: drop-shadow(0 0 4px rgba(251, 191, 36, 0.85));
  animation: edge-flow-forward 0.9s linear infinite;
}
.graph-edge.hover-in {
  stroke: #38bdf8 !important;
  stroke-width: 3.2 !important;
  stroke-dasharray: 12 8 !important;
  opacity: 1 !important;
  filter: drop-shadow(0 0 4px rgba(56, 189, 248, 0.85));
  animation: edge-flow-forward 0.9s linear infinite;
}
.graph-edge.hover-mutual {
  stroke: #fb7185 !important;
  stroke-width: 3.4 !important;
  stroke-dasharray: 10 6 !important;
  opacity: 1 !important;
  filter: drop-shadow(0 0 5px rgba(251, 113, 133, 0.9));
  animation: edge-flow-forward 0.65s linear infinite;
}
@keyframes edge-flow-forward {
  from { stroke-dashoffset: 40; }
  to { stroke-dashoffset: 0; }
}
@media (prefers-reduced-motion: reduce) {
  .graph-edge.hover-out,
  .graph-edge.hover-in,
  .graph-edge.hover-mutual {
    animation: none !important;
  }
}

.graph-node { cursor: pointer; transition: opacity 0.14s ease; }
.graph-node:focus { outline: none; }
.node-rect { fill: var(--node-fill); stroke-width: 1.6; stroke: var(--border-strong); }
.node-accent { fill: var(--border-strong); }
.node-title { fill: var(--node-title); font-size: 11.5px; font-weight: 600; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.node-sub { fill: var(--node-sub); font-size: 9.5px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.node-badge-text { fill: #fff; font-size: 8.5px; font-weight: 700; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.badge-red { fill: #dc2626; }
.badge-amber { fill: #d97706; }
.badge-green { fill: #16a34a; }
.badge-blue { fill: #2563eb; }

.status-wired .node-rect { stroke: #475569; }
.status-wired .node-accent { fill: #06b6d4; }
.status-verified .node-rect { stroke: #22c55e; stroke-width: 2; }
.status-verified .node-accent { fill: #22c55e; }
.status-orphan .node-rect { stroke: #ef4444; stroke-width: 2; }
.status-orphan .node-accent { fill: #ef4444; }
.status-dynamic .node-rect { stroke: #f59e0b; stroke-dasharray: 5 3; stroke-width: 2; }
.status-dynamic .node-accent { fill: #f59e0b; }
.status-test-only .node-rect { stroke: #94a3b8; }
.status-test-only .node-accent { fill: #94a3b8; }
.status-dead .node-rect { stroke: #fb923c; }
.status-dead .node-accent { fill: #fb923c; }
.status-external .node-rect { stroke: #3b82f6; stroke-width: 2; }
.status-external .node-accent { fill: #3b82f6; }

.graph-node:hover .node-rect,
.graph-node:focus-visible .node-rect { stroke: var(--accent); stroke-width: 2.5; }
.graph-node.selected .node-rect { stroke: #06b6d4 !important; stroke-width: 3 !important; stroke-dasharray: none !important; }
.graph-node.hover-focus .node-rect { stroke: #fef08a !important; stroke-width: 3.2 !important; stroke-dasharray: none !important; }
.graph-node.hover-peer-out .node-rect { stroke: #fbbf24 !important; stroke-width: 2.6 !important; stroke-dasharray: none !important; }
.graph-node.hover-peer-in .node-rect { stroke: #38bdf8 !important; stroke-width: 2.6 !important; stroke-dasharray: none !important; }
.graph-node.hover-peer-mutual .node-rect { stroke: #fb7185 !important; stroke-width: 2.8 !important; stroke-dasharray: none !important; }
.graph-node.path-node .node-rect { stroke: #f59e0b !important; stroke-width: 3 !important; stroke-dasharray: none !important; }
.graph-node.dimmed { opacity: 0.14 !important; }

.legend-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
  font-size: 11px;
  color: var(--text-muted);
  padding: 6px 2px;
}
.legend-item { display: inline-flex; align-items: center; gap: 5px; }
.legend-sep { width: 1px; height: 14px; background: var(--border); }
.sw { display: inline-block; width: 12px; height: 10px; border-radius: 3px; border: 2px solid var(--border-strong); background: var(--node-fill); }
.sw-wired { border-color: #475569; }
.sw-verified { border-color: #22c55e; }
.sw-orphan { border-color: #ef4444; }
.sw-dynamic { border-color: #f59e0b; border-style: dashed; }
.sw-test { border-color: #94a3b8; }
.sw-external { border-color: #3b82f6; }
.ln { display: inline-block; width: 18px; height: 0; border-top: 2.5px solid #64748b; }
.ln-cycle { border-top-color: #ef4444; border-top-style: dashed; }
.ln-violation { border-top-color: #f59e0b; border-top-style: dashed; }
.ln-verified { border-top-color: #22c55e; }
.ln-bridge { border-top-color: #06b6d4; }
.ln-hover-out { border-top-color: #fbbf24; border-top-style: dashed; }
.ln-hover-in { border-top-color: #38bdf8; border-top-style: dashed; }
.ln-hover-mutual { border-top-color: #fb7185; border-top-style: dashed; }

.mermaid-drawer {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 8px 14px;
}
.mermaid-drawer summary { cursor: pointer; font-weight: 600; font-size: 12px; color: var(--text-muted); }
.code-box {
  margin: 10px 0 4px;
  padding: 12px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 8px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-word;
  overflow-x: auto;
  max-height: 360px;
}

.section-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 14px 16px;
}
.section-card h3 { margin: 0 0 10px; font-size: 14px; display: flex; align-items: center; gap: 8px; }
.count-pill {
  font-size: 11px;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text-muted);
  font-weight: 600;
}
.empty-note { color: var(--text-muted); font-size: 12px; margin: 4px 0; }
.score-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
.score-row { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 9px 12px; }
.score-top { display: flex; justify-content: space-between; font-size: 12px; font-weight: 600; margin-bottom: 6px; }
.bar-track { height: 7px; border-radius: 999px; background: var(--border); overflow: hidden; }
.bar-fill { height: 100%; border-radius: 999px; }

.data-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.data-table th, .data-table td {
  text-align: left;
  padding: 7px 9px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
.data-table th { color: var(--text-muted); font-weight: 600; background: var(--surface-2); }
.table-scroll { overflow-x: auto; }
.tag-list { display: flex; flex-wrap: wrap; gap: 6px; }
.tag-item {
  font-size: 11px;
  padding: 3px 8px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
.tag-err { border-color: var(--err); color: var(--err); background: var(--err-soft); }
.tag-warn { border-color: var(--warn); color: var(--warn); background: var(--warn-soft); }
.tag-ok { border-color: var(--ok); color: var(--ok); background: var(--ok-soft); }

.drawer {
  position: fixed;
  top: 0;
  right: 0;
  width: min(440px, 100%);
  max-width: 100%;
  height: 100%;
  box-sizing: border-box;
  background: var(--surface);
  border-left: 1px solid var(--border-strong);
  box-shadow: var(--shadow);
  z-index: 50;
  display: flex;
  flex-direction: column;
}
.drawer-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 10px;
  padding: 14px 16px;
  border-bottom: 1px solid var(--border);
}
.drawer-title-wrap { min-width: 0; }
.drawer-eyebrow { font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--accent); }
.drawer-title { margin: 2px 0 0; font-size: 14px; overflow-wrap: anywhere; word-break: normal; }
.drawer-body { flex: 1; overflow-y: auto; overflow-x: hidden; padding: 14px 16px; display: flex; flex-direction: column; gap: 14px; }
.kv-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
.kv-box { min-width: 0; background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 7px 9px; }
.kv-k { font-size: 10px; color: var(--text-muted); text-transform: uppercase; }
.kv-v { font-size: 12px; font-weight: 600; overflow-wrap: anywhere; word-break: normal; }
.drawer-section h4 { margin: 0 0 6px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); }
.link-btn {
  appearance: none;
  border: 1px solid var(--border);
  background: var(--surface-2);
  color: var(--accent);
  border-radius: 6px;
  padding: 4px 8px;
  font-size: 11px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  cursor: pointer;
  text-align: left;
  max-width: 100%;
  overflow-wrap: anywhere;
  word-break: normal;
}
.link-btn:hover { background: var(--surface-hover); border-color: var(--accent); }
.file-link {
  display: inline-block;
  color: var(--accent);
  font-size: 12px;
  word-break: break-all;
  text-decoration: none;
  border-bottom: 1px dashed var(--accent);
}
.file-link:hover { opacity: 0.85; }
.path-chain { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
.path-arrow { color: var(--warn); font-weight: 700; }

.toast {
  position: fixed;
  bottom: 18px;
  left: 50%;
  transform: translateX(-50%);
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--accent);
  border-radius: 999px;
  padding: 7px 16px;
  font-size: 12px;
  font-weight: 600;
  box-shadow: var(--shadow);
  z-index: 60;
}

.contract-card {
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: 9px;
  padding: 10px 12px;
  margin-bottom: 8px;
}
.contract-head { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; margin-bottom: 6px; }
.delta-pos { color: var(--ok); }
.delta-neg { color: var(--err); }
"##;

const VIEWER_JS: &str = r##"
(() => {
  "use strict";

  const dataEl = document.getElementById("undocy-data");
  if (!dataEl) return;
  let DATA;
  try {
    DATA = JSON.parse(dataEl.textContent || "{}");
  } catch (_err) {
    return;
  }

  const nodes = Array.isArray(DATA.nodes) ? DATA.nodes : [];
  const edges = Array.isArray(DATA.edges) ? DATA.edges : [];
  const nodeById = new Map();
  for (const n of nodes) nodeById.set(n.id, n);

  const outAdj = new Map();
  const inAdj = new Map();
  const undirAdj = new Map();
  function pushAdj(map, k, v) {
    let arr = map.get(k);
    if (!arr) { arr = []; map.set(k, arr); }
    arr.push(v);
  }
  for (const e of edges) {
    pushAdj(outAdj, e.from, e);
    pushAdj(inAdj, e.to, e);
    pushAdj(undirAdj, e.from, e.to);
    pushAdj(undirAdj, e.to, e.from);
  }

  const svg = document.getElementById("graph-svg");
  const baseVbAttr = svg ? (svg.getAttribute("viewBox") || "0 0 640 200") : "0 0 640 200";
  const baseVbParts = baseVbAttr.trim().split(/\s+/).map(Number);
  const baseVb = {
    x: Number.isFinite(baseVbParts[0]) ? baseVbParts[0] : 0,
    y: Number.isFinite(baseVbParts[1]) ? baseVbParts[1] : 0,
    w: Number.isFinite(baseVbParts[2]) && baseVbParts[2] > 0 ? baseVbParts[2] : 640,
    h: Number.isFinite(baseVbParts[3]) && baseVbParts[3] > 0 ? baseVbParts[3] : 200,
  };
  let vb = { x: baseVb.x, y: baseVb.y, w: baseVb.w, h: baseVb.h };

  const svgNodes = svg ? Array.from(svg.querySelectorAll(".graph-node")) : [];
  const svgEdges = svg ? Array.from(svg.querySelectorAll(".graph-edge")) : [];
  const edgesLayer = svg ? svg.querySelector("#edges-layer") : null;
  const directedPairs = new Set();
  for (const ep of svgEdges) {
    ep.setAttribute("data-base-marker", ep.getAttribute("marker-end") || "");
    directedPairs.add(ep.getAttribute("data-from") + "\0" + ep.getAttribute("data-to"));
  }
  const svgNodeById = new Map();
  for (const g of svgNodes) svgNodeById.set(g.getAttribute("data-id"), g);

  const searchInput = document.getElementById("search-input");
  const searchResults = document.getElementById("search-results");
  const filterStatus = document.getElementById("filter-status");
  const drawer = document.getElementById("node-drawer");
  const drawerKind = document.getElementById("drawer-kind");
  const drawerTitle = document.getElementById("drawer-title");
  const drawerBody = document.getElementById("drawer-body");
  const toastEl = document.getElementById("toast");
  const themeBtn = document.getElementById("btn-theme");

  let activeFilter = "All";
  let searchQuery = "";
  let selectedNodeId = null;
  let hoveredNodeId = null;
  let activePath = null;
  let toastTimer = null;

  function esc(val) {
    return String(val == null ? "" : val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function isSafeFileUrl(url) {
    return typeof url === "string" && url.startsWith("file:///") && !/[\s<>"']/.test(url);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showToast(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add("hidden"), 2200);
  }

  function applyViewBox() {
    if (!svg) return;
    svg.setAttribute("viewBox", vb.x.toFixed(1) + " " + vb.y.toFixed(1) + " " + vb.w.toFixed(1) + " " + vb.h.toFixed(1));
  }

  function resetViewBox() {
    vb = { x: baseVb.x, y: baseVb.y, w: baseVb.w, h: baseVb.h };
    applyViewBox();
  }

  function zoomAt(factor, clientX, clientY) {
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    const rx = rect.width > 0 ? Math.min(1, Math.max(0, (clientX - rect.left) / rect.width)) : 0.5;
    const ry = rect.height > 0 ? Math.min(1, Math.max(0, (clientY - rect.top) / rect.height)) : 0.5;
    const minW = Math.max(120, baseVb.w * 0.08);
    const maxW = baseVb.w * 4.0;
    const newW = Math.min(maxW, Math.max(minW, vb.w * factor));
    const scale = newW / vb.w;
    const newH = vb.h * scale;
    vb.x += (vb.w - newW) * rx;
    vb.y += (vb.h - newH) * ry;
    vb.w = newW;
    vb.h = newH;
    applyViewBox();
  }

  if (svg) {
    let dragging = false;
    let moved = false;
    let suppressClick = false;
    let startX = 0;
    let startY = 0;
    let startVbX = 0;
    let startVbY = 0;

    svg.addEventListener("wheel", (e) => {
      e.preventDefault();
      const factor = e.deltaY < 0 ? 0.85 : 1.18;
      zoomAt(factor, e.clientX, e.clientY);
    }, { passive: false });

    svg.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      dragging = true;
      moved = false;
      startX = e.clientX;
      startY = e.clientY;
      startVbX = vb.x;
      startVbY = vb.y;
    });

    window.addEventListener("pointermove", (e) => {
      if (!dragging) return;
      const dx = e.clientX - startX;
      const dy = e.clientY - startY;
      if (!moved && Math.hypot(dx, dy) > 4) {
        moved = true;
        svg.classList.add("dragging");
      }
      if (moved) {
        const rect = svg.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) {
          vb.x = startVbX - dx * (vb.w / rect.width);
          vb.y = startVbY - dy * (vb.h / rect.height);
          applyViewBox();
        }
      }
    });

    window.addEventListener("pointerup", () => {
      if (!dragging) return;
      dragging = false;
      if (moved) {
        suppressClick = true;
        svg.classList.remove("dragging");
        setTimeout(() => { suppressClick = false; }, 0);
      }
    });

    svg.addEventListener("click", (e) => {
      if (suppressClick) return;
      const target = e.target.closest(".graph-node");
      if (!target) return;
      const id = target.getAttribute("data-id");
      if (id) handleNodeActivation(id, e.shiftKey);
    });

    svg.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const target = e.target.closest(".graph-node");
      if (!target) return;
      e.preventDefault();
      const id = target.getAttribute("data-id");
      if (id) handleNodeActivation(id, e.shiftKey);
    });

    svg.addEventListener("pointerover", (e) => {
      const target = e.target.closest(".graph-node");
      if (!target) return;
      const id = target.getAttribute("data-id");
      if (id && id !== hoveredNodeId) {
        hoveredNodeId = id;
        applyHighlights();
      }
    });

    svg.addEventListener("pointerout", (e) => {
      const fromNode = e.target.closest(".graph-node");
      if (!fromNode) return;
      const toNode = e.relatedTarget && e.relatedTarget.closest ? e.relatedTarget.closest(".graph-node") : null;
      if (toNode === fromNode) return;
      if (hoveredNodeId !== null && !toNode) {
        hoveredNodeId = null;
        applyHighlights();
      }
    });

    svg.addEventListener("pointerleave", () => {
      if (hoveredNodeId !== null) {
        hoveredNodeId = null;
        applyHighlights();
      }
    });
  }

  function matchesFilter(node, filter) {
    if (!node || filter === "All") return true;
    const lang = String(node.language || "").toLowerCase();
    switch (filter) {
      case "Python": return lang === "python";
      case "Rust": return lang === "rust";
      case "JS/TS": return lang === "javascript" || lang === "typescript" || lang === "js" || lang === "ts" || lang === "jsx" || lang === "tsx";
      case "PyO3": return Boolean(node.has_pyo3) || lang === "pyo3";
      case "HTTP": return Boolean(node.has_http);
      case "Orphan": return node.wiring_status === "orphan_file";
      case "Cycle": return Boolean(node.in_cycle);
      case "Runtime Verified": return Boolean(node.runtime_verified);
      case "GodFile": return Boolean(node.is_god);
      case "Untested": return Boolean(node.is_untested);
      case "Duplicate": return Boolean(node.is_dup);
      case "SecretRisk": return Boolean(node.is_secret);
      default: return true;
    }
  }

  function matchesSearch(node, q) {
    if (!q) return true;
    const hay = (String(node.id) + " " + String(node.label) + " " + String(node.file) + " " + String(node.language)).toLowerCase();
    return hay.includes(q);
  }

  function applyHighlights() {
    const q = searchQuery.trim().toLowerCase();
    const hasFilter = activeFilter !== "All" || q.length > 0;

    if (activePath && activePath.hops.length > 0) {
      const pathSet = new Set(activePath.hops);
      const edgePairs = new Set();
      for (let i = 0; i < activePath.hops.length - 1; i++) {
        edgePairs.add(JSON.stringify([activePath.hops[i], activePath.hops[i + 1]]));
        if (activePath.undirected) {
          edgePairs.add(JSON.stringify([activePath.hops[i + 1], activePath.hops[i]]));
        }
      }
      for (const g of svgNodes) {
        const id = g.getAttribute("data-id");
        const onPath = pathSet.has(id);
        g.classList.toggle("path-node", onPath);
        g.classList.toggle("selected", id === selectedNodeId);
        g.classList.toggle("dimmed", !onPath);
      }
      for (const ep of svgEdges) {
        const key = JSON.stringify([ep.getAttribute("data-from"), ep.getAttribute("data-to")]);
        const onPath = edgePairs.has(key);
        ep.classList.toggle("path-active", onPath);
        ep.classList.toggle("dimmed", !onPath);
      }
      if (filterStatus) {
        const mode = activePath.undirected ? " (undirected)" : "";
        filterStatus.textContent = "Shortest path: " + (activePath.hops.length - 1) + " hops" + mode;
      }
      return;
    }

    const focusId = hoveredNodeId || selectedNodeId;
    if (focusId) {
      const outPeers = new Set();
      const inPeers = new Set();
      const mutualPeers = new Set();
      const activeEdgeEls = [];
      let outCount = 0;
      let inCount = 0;

      for (const ep of svgEdges) {
        ep.classList.remove("path-active", "hover-out", "hover-in", "hover-mutual");
        const from = ep.getAttribute("data-from");
        const to = ep.getAttribute("data-to");
        const baseMarker = ep.getAttribute("data-base-marker") || "";
        const touchesOut = from === focusId;
        const touchesIn = to === focusId;
        if (!touchesOut && !touchesIn) {
          ep.classList.add("dimmed");
          if (baseMarker) ep.setAttribute("marker-end", baseMarker);
          continue;
        }
        ep.classList.remove("dimmed");
        const isMutual =
          ep.getAttribute("data-cycle") === "1" ||
          (touchesOut && touchesIn) ||
          directedPairs.has(to + "\0" + from);
        if (isMutual) {
          ep.classList.add("hover-mutual");
          ep.setAttribute("marker-end", "url(#arrow-hover-mutual)");
          if (touchesOut) { mutualPeers.add(to); outCount++; }
          if (touchesIn) { mutualPeers.add(from); inCount++; }
        } else if (touchesOut) {
          ep.classList.add("hover-out");
          ep.setAttribute("marker-end", "url(#arrow-hover-out)");
          outPeers.add(to);
          outCount++;
        } else {
          ep.classList.add("hover-in");
          ep.setAttribute("marker-end", "url(#arrow-hover-in)");
          inPeers.add(from);
          inCount++;
        }
        activeEdgeEls.push(ep);
      }

      // Render glowing animated edges on top of faded background lines.
      if (edgesLayer) {
        for (const ep of activeEdgeEls) edgesLayer.appendChild(ep);
      }

      for (const g of svgNodes) {
        const id = g.getAttribute("data-id");
        const isFocus = id === focusId;
        const isMutual = !isFocus && mutualPeers.has(id);
        const isOut = !isFocus && !isMutual && outPeers.has(id);
        const isIn = !isFocus && !isMutual && inPeers.has(id);
        g.classList.remove("path-node");
        g.classList.toggle("selected", id === selectedNodeId);
        g.classList.toggle("hover-focus", isFocus);
        g.classList.toggle("hover-peer-mutual", isMutual);
        g.classList.toggle("hover-peer-out", isOut);
        g.classList.toggle("hover-peer-in", isIn);
        g.classList.toggle("dimmed", !isFocus && !isMutual && !isOut && !isIn);
      }

      if (filterStatus) {
        filterStatus.textContent = "Tracing: " + outCount + " out · " + inCount + " in";
      }
      return;
    }

    const matchedIds = new Set();
    for (const g of svgNodes) {
      const id = g.getAttribute("data-id");
      const n = nodeById.get(id);
      const ok = !hasFilter || (matchesFilter(n, activeFilter) && matchesSearch(n, q));
      if (ok) matchedIds.add(id);
      g.classList.remove("path-node", "hover-focus", "hover-peer-out", "hover-peer-in", "hover-peer-mutual");
      g.classList.toggle("selected", id === selectedNodeId);
      g.classList.toggle("dimmed", !ok);
    }
    for (const ep of svgEdges) {
      ep.classList.remove("path-active", "hover-out", "hover-in", "hover-mutual");
      const baseMarker = ep.getAttribute("data-base-marker") || "";
      if (baseMarker) ep.setAttribute("marker-end", baseMarker);
      if (!hasFilter) {
        ep.classList.remove("dimmed");
        continue;
      }
      const from = ep.getAttribute("data-from");
      const to = ep.getAttribute("data-to");
      let ok = matchedIds.has(from) && matchedIds.has(to);
      if (ok && activeFilter === "Cycle") ok = ep.getAttribute("data-cycle") === "1";
      if (ok && activeFilter === "Runtime Verified") ok = ep.getAttribute("data-verified") === "1";
      ep.classList.toggle("dimmed", !ok);
    }
    if (filterStatus) {
      filterStatus.textContent = hasFilter
        ? matchedIds.size + " / " + svgNodes.length + " SVG nodes"
        : svgNodes.length + " SVG nodes";
    }
  }

  function findShortestPathBfs(startId, endId) {
    if (startId === endId) return { hops: [startId], undirected: false };

    function bfs(adjMap, neighborFn) {
      const visited = new Set([startId]);
      const prev = new Map();
      const queue = [startId];
      while (queue.length > 0) {
        const cur = queue.shift();
        const items = adjMap.get(cur) || [];
        const nexts = items.map(neighborFn).sort();
        for (const nxt of nexts) {
          if (visited.has(nxt)) continue;
          visited.add(nxt);
          prev.set(nxt, cur);
          if (nxt === endId) {
            const chain = [endId];
            let step = cur;
            while (step !== undefined) {
              chain.push(step);
              step = prev.get(step);
            }
            chain.reverse();
            return chain;
          }
          queue.push(nxt);
        }
      }
      return null;
    }

    const directed = bfs(outAdj, (edge) => edge.to);
    if (directed) return { hops: directed, undirected: false };
    const undirected = bfs(undirAdj, (id) => id);
    if (undirected) return { hops: undirected, undirected: true };
    return null;
  }

  function highlightShortestPath(startId, endId) {
    const result = findShortestPathBfs(startId, endId);
    if (!result) {
      activePath = null;
      applyHighlights();
      openDrawer(endId, { noPathFrom: startId });
      showToast("No connecting path found between nodes");
      return;
    }
    activePath = { start: startId, end: endId, hops: result.hops, undirected: result.undirected };
    applyHighlights();
    openDrawer(endId, activePath);
    const hopCount = result.hops.length - 1;
    showToast("Path highlighted: " + hopCount + " hop" + (hopCount === 1 ? "" : "s"));
  }

  function handleNodeActivation(id, isShift) {
    if (isShift && selectedNodeId && selectedNodeId !== id) {
      highlightShortestPath(selectedNodeId, id);
      return;
    }
    activePath = null;
    selectedNodeId = id;
    applyHighlights();
    openDrawer(id, null);
  }

  function clearSelection() {
    selectedNodeId = null;
    activePath = null;
    if (drawer) drawer.classList.add("hidden");
    if (searchResults) searchResults.classList.add("hidden");
    applyHighlights();
  }

  function makeKv(k, v) {
    const box = el("div", "kv-box");
    box.appendChild(el("div", "kv-k", k));
    box.appendChild(el("div", "kv-v mono", v));
    return box;
  }

  function makeSection(title) {
    const sec = el("div", "drawer-section");
    sec.appendChild(el("h4", "", title));
    return sec;
  }

  function openDrawer(id, pathInfo) {
    const node = nodeById.get(id);
    if (!node || !drawer || !drawerBody || !drawerTitle || !drawerKind) return;
    drawerKind.textContent = node.kind + " · " + node.language + (node.in_svg ? "" : " · outside top-150 SVG");
    drawerTitle.textContent = node.id;
    clearEl(drawerBody);

    if (pathInfo && Array.isArray(pathInfo.hops)) {
      const sec = makeSection("Shortest Path (" + (pathInfo.hops.length - 1) + " hops" + (pathInfo.undirected ? ", undirected" : "") + ")");
      const chain = el("div", "path-chain");
      pathInfo.hops.forEach((hopId, idx) => {
        if (idx > 0) chain.appendChild(el("span", "path-arrow", "→"));
        const b = el("button", "link-btn", hopId);
        b.type = "button";
        b.addEventListener("click", () => handleNodeActivation(hopId, false));
        chain.appendChild(b);
      });
      sec.appendChild(chain);
      drawerBody.appendChild(sec);
    } else if (pathInfo && pathInfo.noPathFrom) {
      const sec = makeSection("Shortest Path");
      sec.appendChild(el("p", "empty-note", "No path connects " + pathInfo.noPathFrom + " and " + id + "."));
      drawerBody.appendChild(sec);
    } else {
      drawerBody.appendChild(el("p", "empty-note", "Tip: Shift-click another node to highlight the shortest hop chain."));
    }

    const locText = node.file ? (node.file + (node.line > 0 ? ":" + node.line : "")) : "(no file)";
    const kv = el("div", "kv-grid");
    kv.appendChild(makeKv("Location", locText));
    kv.appendChild(makeKv("Status", node.wiring_status));
    kv.appendChild(makeKv("LOC", node.loc));
    kv.appendChild(makeKv("Complexity", node.complexity + " (nest " + node.max_nesting + ")"));
    kv.appendChild(makeKv("Fan-in / Fan-out", node.fan_in + " / " + node.fan_out));
    kv.appendChild(makeKv("Tests / Docs", (node.has_tests ? "tested" : "untested") + " / " + (node.has_docs ? "docs" : "no docs")));
    kv.appendChild(makeKv("Exported", node.exported ? "yes" : "no"));
    kv.appendChild(makeKv("Runtime Verified", node.runtime_verified ? "yes" : "no"));
    drawerBody.appendChild(kv);

    if (isSafeFileUrl(node.file_url)) {
      const sec = makeSection("Local File");
      const a = el("a", "file-link mono", node.file_url);
      a.setAttribute("href", node.file_url);
      a.setAttribute("rel", "noreferrer noopener");
      sec.appendChild(a);
      drawerBody.appendChild(sec);
    }

    if (Array.isArray(node.covered_by_sessions) && node.covered_by_sessions.length > 0) {
      const sec = makeSection("Runtime Verified Sessions");
      const wrap = el("div", "tag-list");
      for (const s of node.covered_by_sessions) wrap.appendChild(el("span", "tag-item tag-ok", s));
      sec.appendChild(wrap);
      drawerBody.appendChild(sec);
    }

    const callers = inAdj.get(id) || [];
    const callersSec = makeSection("Callers (" + callers.length + ")");
    if (callers.length === 0) {
      callersSec.appendChild(el("p", "empty-note", "None"));
    } else {
      const wrap = el("div", "tag-list");
      for (const edge of callers.slice(0, 40)) {
        const b = el("button", "link-btn", edge.from + " [" + edge.kind + "]");
        b.type = "button";
        b.addEventListener("click", () => handleNodeActivation(edge.from, false));
        wrap.appendChild(b);
      }
      callersSec.appendChild(wrap);
    }
    drawerBody.appendChild(callersSec);

    const callees = outAdj.get(id) || [];
    const calleesSec = makeSection("Callees (" + callees.length + ")");
    if (callees.length === 0) {
      calleesSec.appendChild(el("p", "empty-note", "None"));
    } else {
      const wrap = el("div", "tag-list");
      for (const edge of callees.slice(0, 40)) {
        const b = el("button", "link-btn", edge.to + " [" + edge.kind + "]");
        b.type = "button";
        b.addEventListener("click", () => handleNodeActivation(edge.to, false));
        wrap.appendChild(b);
      }
      calleesSec.appendChild(wrap);
    }
    drawerBody.appendChild(calleesSec);

    if (node.file) {
      const smells = (DATA.code_smells || []).filter((s) => s.file === node.file);
      if (smells.length > 0) {
        const sec = makeSection("Code Smells (" + smells.length + ")");
        for (const s of smells) {
          sec.appendChild(el("div", "tag-item tag-warn", "L" + s.line + " " + s.rule_id + " (" + s.severity + "): " + s.message));
        }
        drawerBody.appendChild(sec);
      }

      const secrets = (DATA.secret_findings || []).filter((s) => s.file === node.file);
      if (secrets.length > 0) {
        const sec = makeSection("Secret Findings (" + secrets.length + ")");
        for (const s of secrets) {
          sec.appendChild(el("div", "tag-item tag-err", "L" + s.line + " " + s.variable_name + " (" + s.rule_id + ", len=" + s.length + ") [REDACTED]"));
        }
        drawerBody.appendChild(sec);
      }
    }

    drawer.classList.remove("hidden");
  }

  function updateSearchDropdown() {
    if (!searchResults) return;
    const q = searchQuery.trim().toLowerCase();
    clearEl(searchResults);
    if (!q) {
      searchResults.classList.add("hidden");
      return;
    }
    const hits = nodes.filter((n) => matchesSearch(n, q)).slice(0, 25);
    if (hits.length === 0) {
      searchResults.appendChild(el("div", "search-hit", "No matching nodes"));
    } else {
      for (const n of hits) {
        const btn = el("button", "search-hit");
        btn.type = "button";
        btn.appendChild(el("span", "mono", n.id));
        const suffix = n.in_svg ? n.language : n.language + " · JSON";
        btn.appendChild(el("span", "search-hit-meta", suffix));
        btn.addEventListener("click", () => {
          searchResults.classList.add("hidden");
          handleNodeActivation(n.id, false);
        });
        searchResults.appendChild(btn);
      }
    }
    searchResults.classList.remove("hidden");
  }

  if (searchInput) {
    searchInput.addEventListener("input", () => {
      searchQuery = searchInput.value;
      activePath = null;
      applyHighlights();
      updateSearchDropdown();
    });
    searchInput.addEventListener("focus", () => {
      if (searchQuery.trim()) updateSearchDropdown();
    });
  }

  document.addEventListener("click", (e) => {
    if (searchResults && searchInput && !searchResults.contains(e.target) && e.target !== searchInput) {
      searchResults.classList.add("hidden");
    }
  });

  const filterButtons = Array.from(document.querySelectorAll(".filter-chip"));
  for (const btn of filterButtons) {
    btn.addEventListener("click", () => {
      activeFilter = btn.getAttribute("data-filter") || "All";
      activePath = null;
      for (const b of filterButtons) b.classList.toggle("active", b === btn);
      applyHighlights();
    });
  }

  const closeDrawerBtn = document.getElementById("btn-drawer-close");
  if (closeDrawerBtn) closeDrawerBtn.addEventListener("click", () => { if (drawer) drawer.classList.add("hidden"); });

  const zoomInBtn = document.getElementById("btn-zoom-in");
  const zoomOutBtn = document.getElementById("btn-zoom-out");
  const zoomResetBtn = document.getElementById("btn-zoom-reset");
  if (zoomInBtn) zoomInBtn.addEventListener("click", () => {
    const r = svg ? svg.getBoundingClientRect() : { left: 0, top: 0, width: 0, height: 0 };
    zoomAt(0.8, r.left + r.width * 0.5, r.top + r.height * 0.5);
  });
  if (zoomOutBtn) zoomOutBtn.addEventListener("click", () => {
    const r = svg ? svg.getBoundingClientRect() : { left: 0, top: 0, width: 0, height: 0 };
    zoomAt(1.25, r.left + r.width * 0.5, r.top + r.height * 0.5);
  });
  if (zoomResetBtn) zoomResetBtn.addEventListener("click", resetViewBox);

  function toggleTheme() {
    const root = document.documentElement;
    const next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    if (themeBtn) themeBtn.textContent = next === "light" ? "Dark" : "Light";
  }
  if (themeBtn) themeBtn.addEventListener("click", toggleTheme);

  function exportSvg() {
    if (!svg) return;
    const clone = svg.cloneNode(true);
    const svgNs = ["http:", "", "www.w3.org", "2000", "svg"].join("/");
    if (!clone.getAttribute("xmlns")) clone.setAttribute("xmlns", svgNs);
    clone.setAttribute("viewBox", baseVbAttr);
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    const styleEl = document.createElementNS(svgNs, "style");
    styleEl.textContent =
      ".grid-dot{fill:" + (isLight ? "rgba(15,23,42,0.12)" : "rgba(148,163,184,0.14)") + "}" +
      ".node-rect{fill:" + (isLight ? "#ffffff" : "#141e2e") + ";stroke:" + (isLight ? "#64748b" : "#475569") + ";stroke-width:1.6}" +
      ".node-title{fill:" + (isLight ? "#0f172a" : "#f1f5f9") + ";font:600 11.5px ui-monospace,monospace}" +
      ".node-sub{fill:" + (isLight ? "#475569" : "#8fa3bf") + ";font:400 9.5px ui-monospace,monospace}" +
      ".node-badge-text{fill:#fff;font:700 8.5px ui-monospace,monospace}" +
      ".badge-red{fill:#dc2626}.badge-amber{fill:#d97706}.badge-green{fill:#16a34a}.badge-blue{fill:#2563eb}" +
      ".graph-edge{fill:none;stroke-width:1.5}.edge-normal{stroke:#64748b}.edge-cycle{stroke:#ef4444;stroke-dasharray:6 4;stroke-width:2}" +
      ".edge-violation{stroke:#f59e0b;stroke-dasharray:4 3;stroke-width:1.9}.edge-verified{stroke:#22c55e;stroke-width:2.6}.edge-bridge{stroke:#06b6d4;stroke-width:2.2}" +
      ".status-orphan .node-rect{stroke:#ef4444}.status-dynamic .node-rect{stroke:#f59e0b;stroke-dasharray:5 3}" +
      ".status-verified .node-rect{stroke:#22c55e}.status-external .node-rect{stroke:#3b82f6}.status-test-only .node-rect{stroke:#94a3b8}" +
      ".mk-normal{fill:#64748b}.mk-cycle{fill:#ef4444}.mk-violation{fill:#f59e0b}.mk-verified{fill:#22c55e}.mk-bridge{fill:#06b6d4}";
    clone.insertBefore(styleEl, clone.firstChild);
    const serialized = new XMLSerializer().serializeToString(clone);
    const blob = new Blob([serialized], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "undocy-wiring.svg";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast("Exported undocy-wiring.svg");
  }

  function copyMermaid() {
    const src = String(DATA.mermaid || "");
    function fallbackCopy() {
      const ta = document.createElement("textarea");
      ta.value = src;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch (_err) { ok = false; }
      ta.remove();
      showToast(ok ? "Copied Mermaid to clipboard" : "Select Mermaid source manually");
    }
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(src).then(() => showToast("Copied Mermaid to clipboard"), fallbackCopy);
    } else {
      fallbackCopy();
    }
  }

  const exportBtn = document.getElementById("btn-export-svg");
  const copyBtn = document.getElementById("btn-copy-mermaid");
  if (exportBtn) exportBtn.addEventListener("click", exportSvg);
  if (copyBtn) copyBtn.addEventListener("click", copyMermaid);

  const tabBtns = Array.from(document.querySelectorAll(".tab-btn"));
  const tabPanels = {
    wiring: document.getElementById("panel-wiring"),
    health: document.getElementById("panel-health"),
    quality: document.getElementById("panel-quality"),
    delta: document.getElementById("panel-delta"),
    contracts: document.getElementById("panel-contracts"),
    states: document.getElementById("panel-states"),
  };
  for (const btn of tabBtns) {
    btn.addEventListener("click", () => {
      const tab = btn.getAttribute("data-tab");
      for (const b of tabBtns) {
        const active = b === btn;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", active ? "true" : "false");
      }
      for (const [k, panel] of Object.entries(tabPanels)) {
        if (panel) panel.classList.toggle("active", k === tab);
      }
    });
  }

  function makeCard(title, count) {
    const card = el("div", "section-card");
    const h = el("h3", "", title);
    if (count !== undefined && count !== null) h.appendChild(el("span", "count-pill", count));
    card.appendChild(h);
    return card;
  }

  function makeTable(headers, rows) {
    const wrap = el("div", "table-scroll");
    const table = el("table", "data-table");
    const thead = el("thead");
    const hr = el("tr");
    for (const h of headers) hr.appendChild(el("th", "", h));
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = el("tbody");
    for (const cells of rows) {
      const tr = el("tr");
      for (const cell of cells) {
        const td = el("td");
        if (cell instanceof Node) td.appendChild(cell);
        else td.textContent = String(cell == null ? "" : cell);
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  function addTagCard(container, title, items, extraClass) {
    const list = Array.isArray(items) ? items : [];
    const card = makeCard(title, list.length);
    if (list.length === 0) {
      card.appendChild(el("p", "empty-note", "None reported."));
    } else {
      const wrap = el("div", "tag-list");
      for (const item of list) wrap.appendChild(el("span", "tag-item " + (extraClass || ""), item));
      card.appendChild(wrap);
    }
    container.appendChild(card);
  }

  function renderHealthTab() {
    const panel = tabPanels.health;
    if (!panel) return;
    clearEl(panel);
    const h = DATA.health || {};
    const scoreCard = makeCard("Health Score Breakdown");
    const grid = el("div", "score-grid");
    const metrics = [
      ["Overall", h.overall_score],
      ["Documentation", h.doc_score],
      ["Wiring Cleanliness", h.wiring_score],
      ["Coupling & Modularity", h.coupling_score],
      ["Static Quality", h.quality_score],
      ["Safety & Hygiene", h.safety_score],
      ["Test & Runtime Coverage", h.test_coverage_score],
    ];
    for (const [label, raw] of metrics) {
      const val = Number.isFinite(Number(raw)) ? Number(raw) : 0;
      const box = el("div", "score-row");
      const top = el("div", "score-top");
      top.appendChild(el("span", "", label));
      top.appendChild(el("span", "mono", val + " / 100"));
      const track = el("div", "bar-track");
      const fill = el("div", "bar-fill");
      fill.style.width = Math.max(0, Math.min(100, val)) + "%";
      fill.style.background = val >= 80 ? "var(--ok)" : (val >= 55 ? "var(--warn)" : "var(--err)");
      track.appendChild(fill);
      box.appendChild(top);
      box.appendChild(track);
      grid.appendChild(box);
    }
    scoreCard.appendChild(grid);
    panel.appendChild(scoreCard);

    addTagCard(panel, "Orphan Files", DATA.orphans, "tag-err");

    const cycles = Array.isArray(DATA.cycles) ? DATA.cycles : [];
    const cycCard = makeCard("Circular Dependencies", cycles.length);
    if (cycles.length === 0) cycCard.appendChild(el("p", "empty-note", "No cycles detected."));
    else {
      const wrap = el("div", "tag-list");
      for (const c of cycles) wrap.appendChild(el("span", "tag-item tag-err", (Array.isArray(c) ? c.join(" → ") : String(c))));
      cycCard.appendChild(wrap);
    }
    panel.appendChild(cycCard);

    const lv = Array.isArray(DATA.layer_violations) ? DATA.layer_violations : [];
    const lvCard = makeCard("Layer Violations", lv.length);
    if (lv.length === 0) lvCard.appendChild(el("p", "empty-note", "No layer violations."));
    else lvCard.appendChild(makeTable(["From", "To", "Rule"], lv.map((v) => [v.from, v.to, v.rule])));
    panel.appendChild(lvCard);

    addTagCard(panel, "Dead Exports", DATA.dead_exports, "tag-warn");
    addTagCard(panel, "Test-Only Files", DATA.test_only, "");
    addTagCard(panel, "Possible Dynamic Files", DATA.possible_dynamic, "tag-warn");
    addTagCard(panel, "Hotspots", DATA.hotspots, "");

    const uh = Array.isArray(DATA.untested_hotspots) ? DATA.untested_hotspots : [];
    const uhCard = makeCard("Untested Hotspots", uh.length);
    if (uh.length === 0) uhCard.appendChild(el("p", "empty-note", "No untested hotspots."));
    else uhCard.appendChild(makeTable(["File", "Fan-in", "Max Complexity", "Risk Score"], uh.map((u) => [u.file, u.fan_in, u.max_complexity, u.risk_score])));
    panel.appendChild(uhCard);

    const drift = DATA.config_drift || {};
    addTagCard(panel, "Missing in .env.example", drift.missing_in_env_example, "tag-warn");
    addTagCard(panel, "Unused in .env.example", drift.unused_in_env_example, "");
    addTagCard(panel, "Declared Unused Dependencies", drift.declared_unused_deps, "tag-warn");
    addTagCard(panel, "Env Reads", DATA.env_reads, "");
    addTagCard(panel, "Exposed Docker Ports", drift.exposed_ports, "");

    const se = Array.isArray(DATA.side_effects) ? DATA.side_effects : [];
    const seCard = makeCard("Side Effects", se.length);
    if (se.length === 0) seCard.appendChild(el("p", "empty-note", "None detected."));
    else seCard.appendChild(makeTable(["Kind", "File:Line", "Detail"], se.map((x) => [x.kind, x.file + ":" + x.line, x.detail])));
    panel.appendChild(seCard);
  }

  function renderQualityTab() {
    const panel = tabPanels.quality;
    if (!panel) return;
    clearEl(panel);

    const secrets = Array.isArray(DATA.secret_findings) ? DATA.secret_findings : [];
    const secCard = makeCard("Redacted Secret Findings", secrets.length);
    if (secrets.length === 0) secCard.appendChild(el("p", "empty-note", "Zero potential credential literals detected."));
    else secCard.appendChild(makeTable(
      ["Rule", "Location", "Variable", "Length", "Value"],
      secrets.map((s) => [s.rule_id, s.file + ":" + s.line, s.variable_name, s.length, "[REDACTED]"])
    ));
    panel.appendChild(secCard);

    const gods = Array.isArray(DATA.god_files) ? DATA.god_files : [];
    const godCard = makeCard("God Files", gods.length);
    if (gods.length === 0) godCard.appendChild(el("p", "empty-note", "No oversized coupled files detected."));
    else godCard.appendChild(makeTable(["File", "LOC", "Fan-out", "Max Complexity"], gods.map((g) => [g.file, g.loc, g.fan_out, g.max_complexity])));
    panel.appendChild(godCard);

    const smells = Array.isArray(DATA.code_smells) ? DATA.code_smells : [];
    const smellCard = makeCard("Code Smells", smells.length);
    if (smells.length === 0) smellCard.appendChild(el("p", "empty-note", "No static code smells flagged."));
    else smellCard.appendChild(makeTable(["Severity", "Rule", "Location", "Message"], smells.map((s) => [s.severity, s.rule_id, s.file + ":" + s.line, s.message])));
    panel.appendChild(smellCard);

    const unused = Array.isArray(DATA.unused_imports) ? DATA.unused_imports : [];
    const uCard = makeCard("Unused Imports", unused.length);
    if (unused.length === 0) uCard.appendChild(el("p", "empty-note", "None detected."));
    else uCard.appendChild(makeTable(["Identifier", "Location"], unused.map((u) => [u.name, u.file + ":" + u.line])));
    panel.appendChild(uCard);

    const dups = Array.isArray(DATA.duplicate_blocks) ? DATA.duplicate_blocks : [];
    const dCard = makeCard("Duplicate AST Blocks", dups.length);
    if (dups.length === 0) dCard.appendChild(el("p", "empty-note", "No duplicate blocks detected."));
    else dCard.appendChild(makeTable(
      ["Hash", "Tokens", "Occurrences"],
      dups.map((g) => [
        String(g.hash || "").slice(0, 12),
        g.token_count,
        (g.occurrences || []).map((o) => o.file + ":" + o.line + " (" + o.symbol + ")").join(", "),
      ])
    ));
    panel.appendChild(dCard);
  }

  function renderDeltaTab() {
    const panel = tabPanels.delta;
    if (!panel) return;
    clearEl(panel);
    const d = DATA.delta;
    if (!d) {
      const c = makeCard("Snapshot Delta");
      c.appendChild(el("p", "empty-note", "No delta snapshot attached to this IR."));
      panel.appendChild(c);
      return;
    }

    const summary = makeCard(d.baseline_only ? "Initial Baseline Snapshot" : "Delta vs Previous Snapshot");
    const kv = el("div", "kv-grid");
    kv.appendChild(makeKv("Previous Analyzed At", d.previous_analyzed_at || "(none)"));
    const hd = Number(d.health_delta || 0);
    const hdEl = makeKv("Health Delta", (hd > 0 ? "+" : "") + hd);
    const hdVal = hdEl.querySelector(".kv-v");
    if (hdVal && hd > 0) hdVal.classList.add("delta-pos");
    else if (hdVal && hd < 0) hdVal.classList.add("delta-neg");
    kv.appendChild(hdEl);
    summary.appendChild(kv);
    panel.appendChild(summary);

    addTagCard(panel, "Added Files", d.added_files, "tag-ok");
    addTagCard(panel, "Removed Files", d.removed_files, "tag-warn");
    const fmtCycles = (arr) => (Array.isArray(arr) ? arr.map((c) => (Array.isArray(c) ? c.join(" → ") : String(c))) : []);
    addTagCard(panel, "New Cycles", fmtCycles(d.new_cycles), "tag-err");
    addTagCard(panel, "Resolved Cycles", fmtCycles(d.resolved_cycles), "tag-ok");
    addTagCard(panel, "New Orphans", d.new_orphans, "tag-err");
    addTagCard(panel, "Resolved Orphans", d.resolved_orphans, "tag-ok");
    addTagCard(panel, "New Dead Exports", d.new_dead_exports, "tag-warn");
    addTagCard(panel, "Added Contracts", d.added_contracts, "tag-ok");
    addTagCard(panel, "Removed Contracts", d.removed_contracts, "tag-warn");
    addTagCard(panel, "New Env Keys", d.new_env_keys, "");
    addTagCard(panel, "New Redacted Secrets", d.new_secrets, "tag-err");
  }

  function renderContractsTab() {
    const panel = tabPanels.contracts;
    if (!panel) return;
    clearEl(panel);

    const routes = Array.isArray(DATA.routes) ? DATA.routes : [];
    const rCard = makeCard("Routes & Endpoints", routes.length);
    if (routes.length === 0) rCard.appendChild(el("p", "empty-note", "No HTTP/RPC/MCP/PyO3 routes discovered."));
    else rCard.appendChild(makeTable(["Method", "Path", "Handler", "Lang", "Location"], routes.map((r) => [r.method, r.path, r.handler, r.language, r.file + ":" + r.line])));
    panel.appendChild(rCard);

    const entities = Array.isArray(DATA.entities) ? DATA.entities : [];
    const eCard = makeCard("Data Contract Entities", entities.length);
    if (entities.length === 0) eCard.appendChild(el("p", "empty-note", "No contract entities extracted."));
    else {
      for (const ent of entities) {
        const box = el("div", "contract-card");
        const head = el("div", "contract-head");
        head.appendChild(el("strong", "mono", ent.name + " (" + ent.kind + ")"));
        head.appendChild(el("span", "chip-badge mono", ent.language + " · " + ent.file + ":" + ent.line));
        box.appendChild(head);
        const fields = Array.isArray(ent.fields) ? ent.fields : [];
        if (fields.length > 0) {
          box.appendChild(makeTable(["Field", "Type", "Optional"], fields.map((f) => [f.name, f.type_expr, f.optional ? "yes" : "no"])));
        }
        if (Array.isArray(ent.related_entities) && ent.related_entities.length > 0) {
          box.appendChild(el("p", "empty-note", "Related: " + ent.related_entities.join(", ")));
        }
        eCard.appendChild(box);
      }
    }
    panel.appendChild(eCard);

    const ckeys = Array.isArray(DATA.config_keys) ? DATA.config_keys : [];
    const cCard = makeCard("Config Key Contracts", ckeys.length);
    if (ckeys.length === 0) cCard.appendChild(el("p", "empty-note", "No config key contracts extracted."));
    else cCard.appendChild(makeTable(["Key", "In .env.example", "In Docker", "Read In"], ckeys.map((k) => [k.key, k.in_env_template ? "yes" : "no", k.in_docker ? "yes" : "no", (k.read_in_files || []).join(", ")])));
    panel.appendChild(cCard);

    const exts = Array.isArray(DATA.external_systems) ? DATA.external_systems : [];
    const xCard = makeCard("External Systems (C4)", exts.length);
    if (exts.length === 0) xCard.appendChild(el("p", "empty-note", "No external infrastructure detected."));
    else xCard.appendChild(makeTable(["ID", "Name", "Category", "Detected In"], exts.map((x) => [x.id, x.name, x.category, (x.detected_in || []).join(", ")])));
    panel.appendChild(xCard);
  }

  function renderStatesTab() {
    const panel = tabPanels.states;
    if (!panel) return;
    clearEl(panel);
    const models = Array.isArray(DATA.state_models) ? DATA.state_models : [];
    if (models.length === 0) {
      const c = makeCard("Runtime TTT State Models");
      c.appendChild(el("p", "empty-note", "No runtime state models linked yet. Run a live Undocy learning session to populate state diagrams."));
      panel.appendChild(c);
      return;
    }
    for (const m of models) {
      const card = makeCard(m.target_id + " · session " + m.session_id);
      const kv = el("div", "kv-grid");
      kv.appendChild(makeKv("States", m.state_count));
      kv.appendChild(makeKv("Transitions", m.transition_count));
      kv.appendChild(makeKv("Anomalies", m.anomaly_count));
      card.appendChild(kv);
      const pre = el("pre", "code-box", m.mermaid || "");
      card.appendChild(pre);
      panel.appendChild(card);
    }
  }

  document.addEventListener("keydown", (e) => {
    const tag = e.target && e.target.tagName ? e.target.tagName.toLowerCase() : "";
    const typing = tag === "input" || tag === "textarea" || tag === "select" || (e.target && e.target.isContentEditable);
    if (e.key === "Escape") {
      clearSelection();
      if (searchInput && document.activeElement === searchInput) searchInput.blur();
      return;
    }
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === "/") {
      e.preventDefault();
      if (searchInput) searchInput.focus();
    } else if (e.key === "r" || e.key === "R") {
      resetViewBox();
    } else if (e.key === "d" || e.key === "D") {
      toggleTheme();
    }
  });

  // Expose helper safely for debugging and keep unused esc reference meaningful.
  void esc;
  renderHealthTab();
  renderQualityTab();
  renderDeltaTab();
  renderContractsTab();
  renderStatesTab();
  applyHighlights();
})();
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_ir::{ContractField, DuplicateOccurrence, GraphEdge, SecretFinding};

    fn sample_ir() -> ProjectGraphIR {
        let mut ir = ProjectGraphIR::empty(
            "demo-app".to_owned(),
            "L:/work/demo-app".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        ir.languages = vec!["python".to_owned(), "rust".to_owned()];
        ir.nodes = vec![
            GraphNode {
                id: "file:src/main.rs".to_owned(),
                label: "src/main.rs".to_owned(),
                kind: NodeKind::File,
                language: "rust".to_owned(),
                file: "src/main.rs".to_owned(),
                line: 0,
                loc: 120,
                wiring_status: WiringStatus::Wired,
                exported: false,
                has_docs: true,
                has_tests: true,
                complexity: 5,
                max_nesting: 2,
                fan_in: 0,
                fan_out: 2,
                runtime_verified: true,
                covered_by_sessions: vec!["sess-1".to_owned()],
            },
            GraphNode {
                id: "file:src/app.py".to_owned(),
                label: "src/app.py".to_owned(),
                kind: NodeKind::File,
                language: "python".to_owned(),
                file: "src/app.py".to_owned(),
                line: 0,
                loc: 80,
                wiring_status: WiringStatus::PossibleDynamic,
                exported: true,
                has_docs: false,
                has_tests: false,
                complexity: 9,
                max_nesting: 3,
                fan_in: 1,
                fan_out: 1,
                runtime_verified: false,
                covered_by_sessions: Vec::new(),
            },
            GraphNode {
                id: "file:src/orphan.rs".to_owned(),
                label: "src/orphan.rs".to_owned(),
                kind: NodeKind::File,
                language: "rust".to_owned(),
                file: "src/orphan.rs".to_owned(),
                line: 0,
                loc: 30,
                wiring_status: WiringStatus::OrphanFile,
                exported: false,
                has_docs: false,
                has_tests: false,
                complexity: 2,
                max_nesting: 1,
                fan_in: 0,
                fan_out: 0,
                runtime_verified: false,
                covered_by_sessions: Vec::new(),
            },
            GraphNode {
                id: "ext:postgres".to_owned(),
                label: "PostgreSQL".to_owned(),
                kind: NodeKind::ExternalSystem,
                language: "external".to_owned(),
                file: String::new(),
                line: 0,
                loc: 0,
                wiring_status: WiringStatus::Wired,
                exported: false,
                has_docs: false,
                has_tests: false,
                complexity: 0,
                max_nesting: 0,
                fan_in: 1,
                fan_out: 0,
                runtime_verified: false,
                covered_by_sessions: Vec::new(),
            },
        ];
        ir.edges = vec![
            GraphEdge {
                from: "file:src/main.rs".to_owned(),
                to: "file:src/app.py".to_owned(),
                kind: EdgeKind::PyO3Link,
                file: "src/main.rs".to_owned(),
                line: 12,
                in_cycle: false,
                layer_violation: false,
                runtime_verified: true,
            },
            GraphEdge {
                from: "file:src/app.py".to_owned(),
                to: "ext:postgres".to_owned(),
                kind: EdgeKind::ExternalUse,
                file: "src/app.py".to_owned(),
                line: 20,
                in_cycle: false,
                layer_violation: false,
                runtime_verified: false,
            },
        ];
        ir.orphans = vec!["src/orphan.rs".to_owned()];
        ir
    }

    fn extract_embedded_json(html: &str) -> &str {
        let marker = r#"<script id="undocy-data" type="application/json">"#;
        let start = html.find(marker).expect("embedded JSON script tag") + marker.len();
        let end = html[start..].find("</script>").expect("closing script tag") + start;
        &html[start..end]
    }

    #[test]
    fn zero_external_urls_and_required_interactive_controls() {
        let html = render_offline_html(&sample_ir(), "graph TD\n  A-->B");
        let lower = html.to_ascii_lowercase();

        assert!(!lower.contains("<script src="));
        assert!(!lower.contains("<link href="));
        assert!(!lower.contains("@import"));
        assert!(!lower.contains("<img"));
        assert!(!lower.contains("fetch("));
        assert!(!lower.contains("http://"));
        assert!(!lower.contains("https://"));

        // Verify all 6 tabs.
        for tab in [
            "Wiring Graph",
            "Health &amp; Audit",
            "Quality &amp; Smells",
            "Delta",
            "Contracts",
            "State Models",
        ] {
            assert!(html.contains(tab), "missing tab {tab}");
        }

        // Verify all 13 filter chips.
        for chip in [
            "All",
            "Python",
            "Rust",
            "JS/TS",
            "PyO3",
            "HTTP",
            "Orphan",
            "Cycle",
            "Runtime Verified",
            "GodFile",
            "Untested",
            "Duplicate",
            "SecretRisk",
        ] {
            let needle = format!(r#"data-filter="{chip}""#);
            assert!(html.contains(&needle), "missing filter chip {chip}");
        }

        // Verify interactive helpers and keyboard shortcuts.
        assert!(html.contains("function findShortestPathBfs("));
        assert!(html.contains("e.shiftKey"));
        assert!(html.contains("undocy-wiring.svg"));
        assert!(html.contains("navigator.clipboard.writeText"));
        assert!(html.contains("execCommand(\"copy\")"));
        assert!(html.contains("e.key === \"/\""));
        assert!(html.contains("e.key === \"Escape\""));
        assert!(html.contains("e.key === \"r\""));
        assert!(html.contains("e.key === \"d\""));

        let parsed: serde_json::Value =
            serde_json::from_str(extract_embedded_json(&html)).expect("valid sample JSON");
        assert_eq!(parsed["nodes"].as_array().expect("nodes array").len(), 4);
    }

    #[test]
    fn xss_payloads_are_neutralized_across_html_svg_and_json() {
        let payload_a = "<script>alert(1)</script>";
        let payload_b = "</script><img onerror=alert(2)>";
        let payload_c = "<!-- <script>x</script> -->\u{2028}\u{2029}";

        let mut ir = ProjectGraphIR::empty(
            format!("slug-{payload_a}"),
            format!("javascript:alert(3)/{payload_b}"),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        ir.nodes.push(GraphNode {
            id: format!("file:{payload_b}"),
            label: payload_a.to_owned(),
            kind: NodeKind::File,
            language: "python".to_owned(),
            file: format!("src/{payload_a}.py"),
            line: 1,
            loc: 10,
            wiring_status: WiringStatus::Wired,
            exported: false,
            has_docs: false,
            has_tests: false,
            complexity: 1,
            max_nesting: 1,
            fan_in: 0,
            fan_out: 0,
            runtime_verified: false,
            covered_by_sessions: Vec::new(),
        });
        ir.code_smells.push(CodeSmell {
            rule_id: "py_eval".to_owned(),
            severity: "high".to_owned(),
            file: format!("src/{payload_a}.py"),
            line: 5,
            message: payload_c.to_owned(),
        });
        ir.entities.push(ContractEntity {
            id: format!("e::{payload_a}"),
            name: payload_b.to_owned(),
            kind: "dataclass".to_owned(),
            language: "python".to_owned(),
            file: "src/m.py".to_owned(),
            line: 2,
            fields: vec![ContractField {
                name: payload_a.to_owned(),
                type_expr: "str".to_owned(),
                optional: false,
            }],
            related_entities: Vec::new(),
        });
        ir.secret_findings.push(SecretFinding {
            rule_id: "hardcoded_password_literal".to_owned(),
            file: "src/s.py".to_owned(),
            line: 9,
            variable_name: payload_a.to_owned(),
            length: 16,
            masked_hint: "RAW_SECRET_SHOULD_NOT_LEAK".to_owned(),
        });

        let html = render_offline_html(&ir, payload_b);
        assert!(!html.contains(payload_a));
        assert!(!html.contains(payload_b));
        assert!(!html.contains("<img"));
        assert!(!html.contains("<!--"));
        assert!(!html.contains('\u{2028}'));
        assert!(!html.contains('\u{2029}'));
        assert!(!html.contains("RAW_SECRET_SHOULD_NOT_LEAK"));
        assert!(html.contains("[REDACTED]"));

        // Ensure embedded JSON block remains strictly valid RFC 8259 JSON and rejects javascript: URL.
        let json_block = extract_embedded_json(&html);
        assert!(!json_block.contains("</script>"));
        assert!(!json_block.contains("<!--"));
        let parsed: serde_json::Value =
            serde_json::from_str(json_block).expect("valid embedded JSON");
        assert_eq!(parsed["secret_findings"][0]["masked_hint"], "[REDACTED]");
        assert!(parsed["nodes"][0]["file_url"].is_null());
        assert_eq!(parsed["mermaid"], payload_b);
    }

    #[test]
    fn deterministic_svg_output_and_valid_viewbox() {
        let ir = sample_ir();
        let a = render_offline_html(&ir, "graph TD\n  A-->B");
        let b = render_offline_html(&ir, "graph TD\n  A-->B");
        assert_eq!(a, b);

        let vb_prefix = r#"<svg id="graph-svg" viewBox=""#;
        let start = a.find(vb_prefix).expect("svg tag") + vb_prefix.len();
        let end = a[start..].find('"').expect("viewBox end") + start;
        let parts: Vec<f64> = a[start..end]
            .split_whitespace()
            .map(|s| s.parse::<f64>().expect("finite coordinate"))
            .collect();
        assert_eq!(parts.len(), 4);
        assert!(parts[2] > 0.0 && parts[3] > 0.0);
    }

    #[test]
    fn large_graph_caps_default_svg_at_150_with_banner_and_full_json() {
        let mut ir = ProjectGraphIR::empty(
            "big-repo".to_owned(),
            "/srv/big-repo".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        for i in 0..200_usize {
            ir.nodes.push(GraphNode {
                id: format!("file:src/mod_{i:03}.py"),
                label: format!("src/mod_{i:03}.py"),
                kind: NodeKind::File,
                language: "python".to_owned(),
                file: format!("src/mod_{i:03}.py"),
                line: 0,
                loc: 10 + i,
                wiring_status: WiringStatus::Wired,
                exported: false,
                has_docs: true,
                has_tests: true,
                complexity: 2,
                max_nesting: 1,
                fan_in: i % 5,
                fan_out: i % 3,
                runtime_verified: false,
                covered_by_sessions: Vec::new(),
            });
        }
        for i in 0..199_usize {
            ir.edges.push(GraphEdge {
                from: format!("file:src/mod_{i:03}.py"),
                to: format!("file:src/mod_{:03}.py", i + 1),
                kind: EdgeKind::Import,
                file: format!("src/mod_{i:03}.py"),
                line: 1,
                in_cycle: false,
                layer_violation: false,
                runtime_verified: false,
            });
        }

        let html = render_offline_html(&ir, "graph TD");
        let svg_node_count = html.matches(r#"<g class="graph-node "#).count();
        assert_eq!(svg_node_count, MAX_RENDERED_NODES);
        assert!(html.contains("Showing top 150 of 200"));

        let parsed: serde_json::Value =
            serde_json::from_str(extract_embedded_json(&html)).expect("valid JSON");
        assert_eq!(parsed["nodes"].as_array().expect("nodes array").len(), 200);
        assert_eq!(parsed["truncated"], true);
    }

    #[test]
    fn handles_pure_cycle_empty_graph_unicode_and_file_urls() {
        // Empty graph.
        let empty = ProjectGraphIR::empty(
            "empty".to_owned(),
            "/tmp/empty".to_owned(),
            "2026-12-19T12:00:00Z".to_owned(),
        );
        let empty_html = render_offline_html(&empty, "");
        assert!(empty_html.contains("No file or external system nodes discovered"));

        // Pure cycle graph (no zero-indegree nodes) + duplicate group + unicode label.
        let mut cyc = sample_ir();
        cyc.nodes
            .retain(|n| n.kind == NodeKind::File && n.id != "file:src/orphan.rs");
        cyc.nodes[0].label = "src/โมดูล_ที่หนึ่ง_ยาวมากๆๆๆ/worker.rs".to_owned();
        cyc.edges = vec![
            GraphEdge {
                from: "file:src/main.rs".to_owned(),
                to: "file:src/app.py".to_owned(),
                kind: EdgeKind::Import,
                file: "src/main.rs".to_owned(),
                line: 1,
                in_cycle: true,
                layer_violation: true,
                runtime_verified: false,
            },
            GraphEdge {
                from: "file:src/app.py".to_owned(),
                to: "file:src/main.rs".to_owned(),
                kind: EdgeKind::Import,
                file: "src/app.py".to_owned(),
                line: 1,
                in_cycle: true,
                layer_violation: false,
                runtime_verified: false,
            },
        ];
        cyc.cycles = vec![vec![
            "file:src/app.py".to_owned(),
            "file:src/main.rs".to_owned(),
        ]];
        cyc.duplicate_blocks.push(DuplicateGroup {
            hash: "abcdef0123456789".to_owned(),
            token_count: 30,
            occurrences: vec![DuplicateOccurrence {
                file: "src/main.rs".to_owned(),
                symbol: "run".to_owned(),
                line: 4,
            }],
        });

        let cyc_html = render_offline_html(&cyc, "graph LR\n  A-->B");
        assert!(cyc_html.contains("edge-cycle"));
        assert_eq!(cyc_html.matches(r#"<g class="graph-node "#).count(), 2);

        // File URL validation and encoding checks.
        assert_eq!(
            build_file_url("L:\\My Repo", "src/a b#1.rs", 12).as_deref(),
            Some("file:///L:/My%20Repo/src/a%20b%231.rs#L12")
        );
        assert_eq!(
            build_file_url("/home/dev/app", "pkg/mod.py", 0).as_deref(),
            Some("file:///home/dev/app/pkg/mod.py")
        );
        assert!(build_file_url("https://example.com", "src/a.py", 1).is_none());
        assert!(build_file_url("javascript:alert(1)", "src/a.py", 1).is_none());
        assert!(build_file_url("/home/dev/app", "../etc/passwd", 1).is_none());
        assert!(build_file_url("relative/root", "src/a.py", 1).is_none());
        assert!(
            truncate_middle_chars("ภาษาไทยทดสอบความยาวเกินขีดจำกัดทั้งหมด", 12)
                .chars()
                .count()
                <= 12
        );
    }
}
