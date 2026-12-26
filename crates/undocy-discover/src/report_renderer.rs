//! Zero-I/O pure string renderer transforming a [`ProjectGraphIR`] into deterministic
//! Mermaid wiring/context/call-flow/ER/state diagrams and a 9-file Markdown/text report bundle.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::graph_ir::{
    ConfigDriftSummary, ContractEntity, EdgeKind, GraphEdge, GraphNode, NodeKind, ProjectDelta,
    ProjectGraphIR, SecretFinding, WiringStatus,
};
use crate::manifest::SideEffectKind;

/// Hard maximum number of nodes emitted in any single rendered Mermaid diagram.
pub const MAX_MERMAID_NODES: usize = 60;

/// Hard maximum UTF-8 byte size for the token-budgeted `AI_CONTEXT.md` brief.
pub const MAX_AI_CONTEXT_BYTES: usize = 10_240;

const MAX_DIR_SUBDIAGRAMS: usize = 12;
const MAX_ER_FIELDS_PER_ENTITY: usize = 12;
const MAX_SEQ_HOPS: usize = 40;
const MAX_SUMMARY_TREE_LINES: usize = 60;
const MAX_NODE_ID_BODY: usize = 56;
const MIME_MARKDOWN: &str = "text/markdown; charset=utf-8";
const MIME_TEXT: &str = "text/plain; charset=utf-8";
const REDACTED_MARKER: &str = "[REDACTED]";

/// Single in-memory rendered report artifact ready to be persisted by the workspace hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedReportFile {
    /// Safe relative output filename inside the project report directory.
    pub rel_path: String,
    /// Static MIME type including UTF-8 charset parameter.
    pub mime_type: &'static str,
    /// Fully rendered UTF-8 report payload.
    pub content: String,
}

/// Deterministic node-ID sanitizer that preserves uniqueness across colliding raw identifiers.
struct IdRegistry {
    prefix: &'static str,
    raw_to_id: BTreeMap<String, String>,
    used: BTreeSet<String>,
}

impl IdRegistry {
    fn new(prefix: &'static str) -> Self {
        Self {
            prefix,
            raw_to_id: BTreeMap::new(),
            used: BTreeSet::new(),
        }
    }

    fn reserve_exact(&mut self, exact_id: &str) {
        self.used.insert(exact_id.to_owned());
    }

    fn intern(&mut self, raw: &str) -> String {
        if let Some(existing) = self.raw_to_id.get(raw) {
            return existing.clone();
        }
        let mut body = String::with_capacity(raw.len().min(MAX_NODE_ID_BODY));
        for ch in raw.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                body.push(ch);
            } else {
                body.push('_');
            }
        }
        if body.is_empty() {
            body.push_str("node");
        }
        let base = if body.len() > MAX_NODE_ID_BODY {
            let hash = fnv1a_64(raw.as_bytes());
            let mut truncated = body[..MAX_NODE_ID_BODY - 9].to_owned();
            let _ = write!(truncated, "_{hash:08x}");
            format!("{}_{truncated}", self.prefix)
        } else {
            format!("{}_{body}", self.prefix)
        };
        let mut candidate = base.clone();
        let mut suffix: usize = 2;
        while !self.used.insert(candidate.clone()) {
            candidate = format!("{base}_{suffix}");
            suffix += 1;
        }
        self.raw_to_id.insert(raw.to_owned(), candidate.clone());
        candidate
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StyleClass {
    None,
    External,
    Orphan,
    PossibleDynamic,
    TestOnly,
    Verified,
}

impl StyleClass {
    fn as_str(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::External => Some("external"),
            Self::Orphan => Some("orphan"),
            Self::PossibleDynamic => Some("possible_dynamic"),
            Self::TestOnly => Some("test_only"),
            Self::Verified => Some("verified"),
        }
    }
}

#[derive(Debug, Clone)]
struct DiagramNode {
    key: String,
    label: String,
    style: StyleClass,
    is_external: bool,
    priority: (u8, usize, usize),
}

#[derive(Debug, Clone, Default)]
struct DiagramEdgeAgg {
    in_cycle: bool,
    layer_violation: bool,
    runtime_verified: bool,
    is_pyo3: bool,
    is_http_bridge: bool,
    is_external: bool,
}

impl DiagramEdgeAgg {
    fn record(&mut self, edge: &GraphEdge) {
        self.in_cycle |= edge.in_cycle;
        self.layer_violation |= edge.layer_violation;
        self.runtime_verified |= edge.runtime_verified;
        match edge.kind {
            EdgeKind::PyO3Link => self.is_pyo3 = true,
            EdgeKind::HttpBridge => self.is_http_bridge = true,
            EdgeKind::ExternalUse => self.is_external = true,
            EdgeKind::Import
            | EdgeKind::ModDecl
            | EdgeKind::Call
            | EdgeKind::CargoDep
            | EdgeKind::PkgDep
            | EdgeKind::HttpRoute
            | EdgeKind::StateTransition
            | EdgeKind::Contains => {}
        }
    }

    fn arrow(&self) -> &'static str {
        if self.in_cycle {
            "-.->|cycle|"
        } else if self.layer_violation {
            "-.->|layer|"
        } else if self.is_pyo3 {
            "-->|pyo3|"
        } else if self.is_http_bridge {
            "-->|http|"
        } else if self.is_external {
            "-->|ext|"
        } else if self.runtime_verified {
            "==>|rt|"
        } else {
            "-->"
        }
    }
}

struct DiagramGraph {
    nodes: Vec<DiagramNode>,
    edges: BTreeMap<(String, String), DiagramEdgeAgg>,
    overflow_nodes: usize,
    comments: Vec<String>,
}

/// Render a bare valid Mermaid `flowchart LR` wiring diagram without markdown fences.
///
/// Supports `scope` values `"macro"`, `"meso"`, and `"micro"`; unrecognized values normalize
/// to `"macro"`. Node count is strictly capped at [`MAX_MERMAID_NODES`].
#[must_use]
pub fn render_mermaid_wiring(ir: &ProjectGraphIR, scope: &str, focus_path: Option<&str>) -> String {
    let norm_scope = normalize_scope(scope);
    let norm_focus = focus_path.map(normalize_rel).filter(|s| !s.is_empty());
    let diagram = match norm_scope {
        "meso" => match norm_focus.as_deref() {
            Some(focus) => build_meso_diagram(ir, focus),
            None => build_macro_diagram(ir, Some("no focus_path supplied; showing macro view")),
        },
        "micro" => match norm_focus.as_deref() {
            Some(focus) => build_micro_diagram(ir, focus),
            None => build_macro_diagram(ir, Some("no focus_path supplied; showing macro view")),
        },
        _ => build_macro_diagram(ir, None),
    };
    emit_mermaid_flowchart(&diagram, "LR")
}

/// Render the complete deterministic 9-file architectural report bundle for `ir`.
#[must_use]
pub fn render_report_bundle(
    ir: &ProjectGraphIR,
    scope: &str,
    focus_path: Option<&str>,
) -> Vec<RenderedReportFile> {
    let norm_scope = normalize_scope(scope);
    let norm_focus = focus_path.map(normalize_rel).filter(|s| !s.is_empty());
    vec![
        RenderedReportFile {
            rel_path: "PROJECT_OVERVIEW.md".to_owned(),
            mime_type: MIME_MARKDOWN,
            content: render_project_overview(ir),
        },
        RenderedReportFile {
            rel_path: "WIRING_GRAPH.md".to_owned(),
            mime_type: MIME_MARKDOWN,
            content: render_wiring_graph(ir, norm_scope, norm_focus.as_deref()),
        },
        RenderedReportFile {
            rel_path: "CALL_FLOW.md".to_owned(),
            mime_type: MIME_MARKDOWN,
            content: render_call_flow(ir),
        },
        RenderedReportFile {
            rel_path: "DATA_CONTRACTS.md".to_owned(),
            mime_type: MIME_MARKDOWN,
            content: render_data_contracts(ir),
        },
        RenderedReportFile {
            rel_path: "STATE_MODELS.md".to_owned(),
            mime_type: MIME_MARKDOWN,
            content: render_state_models(ir),
        },
        RenderedReportFile {
            rel_path: "AUDIT_REPORT.md".to_owned(),
            mime_type: MIME_MARKDOWN,
            content: render_audit_report(ir),
        },
        RenderedReportFile {
            rel_path: "PROJECT_DIFF.md".to_owned(),
            mime_type: MIME_MARKDOWN,
            content: render_project_diff(ir),
        },
        RenderedReportFile {
            rel_path: "AI_CONTEXT.md".to_owned(),
            mime_type: MIME_MARKDOWN,
            content: render_ai_context(ir),
        },
        RenderedReportFile {
            rel_path: "PROJECT_SUMMARY.txt".to_owned(),
            mime_type: MIME_TEXT,
            content: render_project_summary(ir),
        },
    ]
}

// ---------------------------------------------------------------------------
// Diagram construction
// ---------------------------------------------------------------------------

fn file_nodes_of(ir: &ProjectGraphIR) -> Vec<&GraphNode> {
    let files: Vec<&GraphNode> = ir
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::File)
        .collect();
    if !files.is_empty() {
        return files;
    }
    ir.nodes
        .iter()
        .filter(|n| n.kind != NodeKind::ExternalSystem)
        .collect()
}

fn node_owner_map<'a>(
    ir: &'a ProjectGraphIR,
    target_keys: &BTreeSet<String>,
) -> BTreeMap<&'a str, String> {
    let mut file_to_node: BTreeMap<&str, &str> = BTreeMap::new();
    for node in &ir.nodes {
        if node.kind == NodeKind::File && !node.file.is_empty() && target_keys.contains(&node.id) {
            file_to_node.insert(node.file.as_str(), node.id.as_str());
        }
    }
    let mut map: BTreeMap<&'a str, String> = BTreeMap::new();
    for node in &ir.nodes {
        if target_keys.contains(&node.id) {
            map.insert(node.id.as_str(), node.id.clone());
        } else if !node.file.is_empty()
            && let Some(owner) = file_to_node.get(node.file.as_str())
        {
            map.insert(node.id.as_str(), (*owner).to_owned());
        }
    }
    map
}

fn build_macro_diagram(ir: &ProjectGraphIR, note: Option<&str>) -> DiagramGraph {
    let mut comments = Vec::new();
    if let Some(msg) = note {
        comments.push(msg.to_owned());
    }
    let files = file_nodes_of(ir);
    let externals: Vec<&GraphNode> = ir
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::ExternalSystem)
        .collect();

    if files.is_empty() && externals.is_empty() {
        return DiagramGraph {
            nodes: Vec::new(),
            edges: BTreeMap::new(),
            overflow_nodes: 0,
            comments,
        };
    }

    if files.len() > MAX_MERMAID_NODES {
        return build_clustered_diagram(ir, &files, &externals, comments);
    }

    let mut candidates: Vec<DiagramNode> = Vec::with_capacity(files.len() + externals.len());
    for node in &files {
        candidates.push(diagram_node_from_graph_node(node, 2));
    }
    for ext in &externals {
        candidates.push(diagram_node_from_graph_node(ext, 1));
    }

    let (kept, overflow) = cap_diagram_nodes(candidates, MAX_MERMAID_NODES);
    let kept_keys: BTreeSet<String> = kept.iter().map(|n| n.key.clone()).collect();
    let owner_map = node_owner_map(ir, &kept_keys);

    let mut edges: BTreeMap<(String, String), DiagramEdgeAgg> = BTreeMap::new();
    for edge in &ir.edges {
        let Some(from_key) = owner_map.get(edge.from.as_str()) else {
            continue;
        };
        let Some(to_key) = owner_map.get(edge.to.as_str()) else {
            continue;
        };
        if from_key == to_key {
            continue;
        }
        edges
            .entry((from_key.clone(), to_key.clone()))
            .or_default()
            .record(edge);
    }

    DiagramGraph {
        nodes: kept,
        edges,
        overflow_nodes: overflow,
        comments,
    }
}

#[derive(Default)]
struct ClusterStats {
    count: usize,
    fan_in: usize,
    fan_out: usize,
    all_orphan: bool,
    any_possible_dynamic: bool,
    all_test_only: bool,
    any_verified: bool,
    any_wired: bool,
}

fn build_clustered_diagram(
    ir: &ProjectGraphIR,
    files: &[&GraphNode],
    externals: &[&GraphNode],
    mut comments: Vec<String>,
) -> DiagramGraph {
    comments.push(format!(
        "auto-clustered {} files by top directory (cap={MAX_MERMAID_NODES})",
        files.len()
    ));
    let mut clusters: BTreeMap<String, ClusterStats> = BTreeMap::new();
    let mut node_to_cluster: BTreeMap<&str, String> = BTreeMap::new();
    let mut file_to_cluster: BTreeMap<&str, String> = BTreeMap::new();

    for node in files {
        let dir = top_dir_of(&node.file, &node.language);
        let key = format!("cluster:{dir}");
        let entry = clusters.entry(dir.clone()).or_insert_with(|| ClusterStats {
            count: 0,
            fan_in: 0,
            fan_out: 0,
            all_orphan: true,
            any_possible_dynamic: false,
            all_test_only: true,
            any_verified: false,
            any_wired: false,
        });
        entry.count += 1;
        entry.fan_in += node.fan_in;
        entry.fan_out += node.fan_out;
        entry.all_orphan &= node.wiring_status == WiringStatus::OrphanFile;
        entry.any_possible_dynamic |= node.wiring_status == WiringStatus::PossibleDynamic;
        entry.all_test_only &= node.wiring_status == WiringStatus::TestOnly;
        entry.any_verified |= node.runtime_verified;
        entry.any_wired |= node.wiring_status == WiringStatus::Wired;
        node_to_cluster.insert(node.id.as_str(), key.clone());
        if !node.file.is_empty() {
            file_to_cluster.insert(node.file.as_str(), key);
        }
    }

    for node in &ir.nodes {
        if node.kind == NodeKind::ExternalSystem {
            node_to_cluster.insert(node.id.as_str(), node.id.clone());
        } else if !node_to_cluster.contains_key(node.id.as_str())
            && !node.file.is_empty()
            && let Some(c_key) = file_to_cluster.get(node.file.as_str())
        {
            node_to_cluster.insert(node.id.as_str(), c_key.clone());
        }
    }

    let mut candidates: Vec<DiagramNode> = Vec::with_capacity(clusters.len() + externals.len());
    for (dir, stats) in &clusters {
        let style = if stats.all_orphan {
            StyleClass::Orphan
        } else if stats.any_possible_dynamic && !stats.any_wired {
            StyleClass::PossibleDynamic
        } else if stats.all_test_only {
            StyleClass::TestOnly
        } else if stats.any_verified {
            StyleClass::Verified
        } else {
            StyleClass::None
        };
        let label = format!("{dir} - {} files", stats.count);
        candidates.push(DiagramNode {
            key: format!("cluster:{dir}"),
            label,
            style,
            is_external: false,
            priority: (2, stats.count + stats.fan_in + stats.fan_out, stats.count),
        });
    }
    for ext in externals {
        candidates.push(diagram_node_from_graph_node(ext, 1));
    }

    let (kept, overflow) = cap_diagram_nodes(candidates, MAX_MERMAID_NODES);
    let kept_keys: BTreeSet<String> = kept.iter().map(|n| n.key.clone()).collect();

    let mut edges: BTreeMap<(String, String), DiagramEdgeAgg> = BTreeMap::new();
    for edge in &ir.edges {
        let Some(from_key) = node_to_cluster.get(edge.from.as_str()) else {
            continue;
        };
        let Some(to_key) = node_to_cluster.get(edge.to.as_str()) else {
            continue;
        };
        if from_key == to_key || !kept_keys.contains(from_key) || !kept_keys.contains(to_key) {
            continue;
        }
        edges
            .entry((from_key.clone(), to_key.clone()))
            .or_default()
            .record(edge);
    }

    DiagramGraph {
        nodes: kept,
        edges,
        overflow_nodes: overflow,
        comments,
    }
}

fn build_meso_diagram(ir: &ProjectGraphIR, focus: &str) -> DiagramGraph {
    let nodes_by_id: BTreeMap<&str, &GraphNode> =
        ir.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut focus_ids: BTreeSet<String> = BTreeSet::new();

    for node in &ir.nodes {
        let norm_file = normalize_rel(&node.file);
        let norm_id = normalize_rel(&node.id);
        let matches = (!norm_file.is_empty()
            && (norm_file.starts_with(focus) || norm_file.contains(focus)))
            || norm_id.starts_with(focus)
            || norm_id.contains(focus)
            || node.label.contains(focus);
        if matches && (node.kind == NodeKind::File || node.kind == NodeKind::ExternalSystem) {
            focus_ids.insert(node.id.clone());
        }
    }

    // Fallback when focus matches symbol nodes only: lift to their owning file nodes.
    if focus_ids.is_empty() {
        let mut matched_files: BTreeSet<String> = BTreeSet::new();
        for node in &ir.nodes {
            let norm_file = normalize_rel(&node.file);
            if (!norm_file.is_empty() && norm_file.contains(focus))
                || node.id.contains(focus)
                || node.label.contains(focus)
            {
                if !node.file.is_empty() {
                    matched_files.insert(node.file.clone());
                } else {
                    focus_ids.insert(node.id.clone());
                }
            }
        }
        for node in &ir.nodes {
            if node.kind == NodeKind::File && matched_files.contains(&node.file) {
                focus_ids.insert(node.id.clone());
            }
        }
    }

    if focus_ids.is_empty() {
        return build_macro_diagram(
            ir,
            Some(&format!(
                "no nodes matched focus {}; showing macro view",
                escape_mermaid_label(focus)
            )),
        );
    }

    let mut hop_ids: BTreeSet<String> = focus_ids.clone();
    let file_by_rel: BTreeMap<&str, &str> = ir
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::File && !n.file.is_empty())
        .map(|n| (n.file.as_str(), n.id.as_str()))
        .collect();

    let lift = |id: &str| -> String {
        if let Some(n) = nodes_by_id.get(id)
            && n.kind != NodeKind::File
            && n.kind != NodeKind::ExternalSystem
            && !n.file.is_empty()
            && let Some(file_id) = file_by_rel.get(n.file.as_str())
        {
            return (*file_id).to_owned();
        }
        id.to_owned()
    };

    for edge in &ir.edges {
        let f = lift(&edge.from);
        let t = lift(&edge.to);
        if focus_ids.contains(&f) && nodes_by_id.contains_key(t.as_str()) {
            hop_ids.insert(t);
        } else if focus_ids.contains(&t) && nodes_by_id.contains_key(f.as_str()) {
            hop_ids.insert(f);
        }
    }

    let mut candidates = Vec::new();
    for id in &hop_ids {
        if let Some(node) = nodes_by_id.get(id.as_str()) {
            let tier = if focus_ids.contains(id) { 3 } else { 1 };
            candidates.push(diagram_node_from_graph_node(node, tier));
        }
    }

    let (kept, overflow) = cap_diagram_nodes(candidates, MAX_MERMAID_NODES);
    let kept_keys: BTreeSet<String> = kept.iter().map(|n| n.key.clone()).collect();
    let mut edges: BTreeMap<(String, String), DiagramEdgeAgg> = BTreeMap::new();
    for edge in &ir.edges {
        let f = lift(&edge.from);
        let t = lift(&edge.to);
        if f == t || !kept_keys.contains(&f) || !kept_keys.contains(&t) {
            continue;
        }
        edges.entry((f, t)).or_default().record(edge);
    }

    DiagramGraph {
        nodes: kept,
        edges,
        overflow_nodes: overflow,
        comments: vec![format!("meso scope around {}", escape_mermaid_label(focus))],
    }
}

fn build_micro_diagram(ir: &ProjectGraphIR, focus: &str) -> DiagramGraph {
    let nodes_by_id: BTreeMap<&str, &GraphNode> =
        ir.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let file_by_rel: BTreeMap<&str, &str> = ir
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::File && !n.file.is_empty())
        .map(|n| (n.file.as_str(), n.id.as_str()))
        .collect();

    let target_id = ir
        .nodes
        .iter()
        .find(|n| n.kind == NodeKind::File && normalize_rel(&n.file) == focus)
        .or_else(|| {
            ir.nodes
                .iter()
                .find(|n| normalize_rel(&n.id) == focus || normalize_rel(&n.file) == focus)
        })
        .or_else(|| ir.nodes.iter().find(|n| n.label == focus))
        .map(|n| n.id.clone());

    let Some(target) = target_id else {
        return build_macro_diagram(
            ir,
            Some(&format!(
                "no exact node matched focus {}; showing macro view",
                escape_mermaid_label(focus)
            )),
        );
    };

    let target_file = nodes_by_id
        .get(target.as_str())
        .map_or("", |n| n.file.as_str());
    let target_members: BTreeSet<&str> = ir
        .nodes
        .iter()
        .filter(|n| n.id == target || (!target_file.is_empty() && n.file == target_file))
        .map(|n| n.id.as_str())
        .collect();

    let lift = |id: &str| -> String {
        if target_members.contains(id) {
            return target.clone();
        }
        if let Some(n) = nodes_by_id.get(id)
            && n.kind != NodeKind::File
            && n.kind != NodeKind::ExternalSystem
            && !n.file.is_empty()
            && let Some(file_id) = file_by_rel.get(n.file.as_str())
        {
            return (*file_id).to_owned();
        }
        id.to_owned()
    };

    let mut neighbor_ids: BTreeSet<String> = BTreeSet::new();
    let mut cycle_neighbors: BTreeSet<String> = BTreeSet::new();
    let mut edges: BTreeMap<(String, String), DiagramEdgeAgg> = BTreeMap::new();

    // Pass 1: collect all direct callers/callees/externals around target.
    for edge in &ir.edges {
        let f = lift(&edge.from);
        let t = lift(&edge.to);
        if f == t || !nodes_by_id.contains_key(f.as_str()) || !nodes_by_id.contains_key(t.as_str())
        {
            continue;
        }
        if f == target || t == target {
            let other = if f == target { t.clone() } else { f.clone() };
            neighbor_ids.insert(other.clone());
            if edge.in_cycle {
                cycle_neighbors.insert(other);
            }
            edges.entry((f, t)).or_default().record(edge);
        }
    }

    // Pass 2: include edges connecting discovered neighbors to external systems.
    for edge in &ir.edges {
        let f = lift(&edge.from);
        let t = lift(&edge.to);
        if f == t || f == target || t == target {
            continue;
        }
        let touches_ext = nodes_by_id
            .get(f.as_str())
            .is_some_and(|n| n.kind == NodeKind::ExternalSystem)
            || nodes_by_id
                .get(t.as_str())
                .is_some_and(|n| n.kind == NodeKind::ExternalSystem);
        if touches_ext && neighbor_ids.contains(&f) && neighbor_ids.contains(&t) {
            edges.entry((f, t)).or_default().record(edge);
        }
    }

    let mut candidates = Vec::new();
    if let Some(t_node) = nodes_by_id.get(target.as_str()) {
        candidates.push(diagram_node_from_graph_node(t_node, 4));
    }
    for nid in &neighbor_ids {
        if let Some(node) = nodes_by_id.get(nid.as_str()) {
            let tier = if node.kind == NodeKind::ExternalSystem || cycle_neighbors.contains(nid) {
                3
            } else {
                2
            };
            candidates.push(diagram_node_from_graph_node(node, tier));
        }
    }

    let (kept, overflow) = cap_diagram_nodes(candidates, MAX_MERMAID_NODES);
    let kept_keys: BTreeSet<String> = kept.iter().map(|n| n.key.clone()).collect();
    edges.retain(|(f, t), _| kept_keys.contains(f) && kept_keys.contains(t));

    DiagramGraph {
        nodes: kept,
        edges,
        overflow_nodes: overflow,
        comments: vec![format!("micro scope for {}", escape_mermaid_label(focus))],
    }
}

fn build_directory_subdiagram(
    ir: &ProjectGraphIR,
    dir: &str,
    members: &[&GraphNode],
) -> DiagramGraph {
    let mut candidates: Vec<DiagramNode> = Vec::with_capacity(members.len());
    for node in members {
        candidates.push(diagram_node_from_graph_node(node, 2));
    }
    let (kept, overflow) = cap_diagram_nodes(candidates, MAX_MERMAID_NODES);
    let kept_keys: BTreeSet<String> = kept.iter().map(|n| n.key.clone()).collect();
    let owner_map = node_owner_map(ir, &kept_keys);

    let mut edges: BTreeMap<(String, String), DiagramEdgeAgg> = BTreeMap::new();
    for edge in &ir.edges {
        let Some(f) = owner_map.get(edge.from.as_str()) else {
            continue;
        };
        let Some(t) = owner_map.get(edge.to.as_str()) else {
            continue;
        };
        if f != t {
            edges
                .entry((f.clone(), t.clone()))
                .or_default()
                .record(edge);
        }
    }

    DiagramGraph {
        nodes: kept,
        edges,
        overflow_nodes: overflow,
        comments: vec![format!(
            "directory sub-diagram for {}",
            escape_mermaid_label(dir)
        )],
    }
}

fn diagram_node_from_graph_node(node: &GraphNode, tier: u8) -> DiagramNode {
    let raw_label = if node.label.is_empty() {
        if node.file.is_empty() {
            node.id.as_str()
        } else {
            node.file.as_str()
        }
    } else {
        node.label.as_str()
    };
    let is_external = node.kind == NodeKind::ExternalSystem;
    let style = node_style_class(node);
    DiagramNode {
        key: node.id.clone(),
        label: raw_label.to_owned(),
        style,
        is_external,
        priority: (tier, node.fan_in + node.fan_out, node.complexity as usize),
    }
}

fn cap_diagram_nodes(mut nodes: Vec<DiagramNode>, max_nodes: usize) -> (Vec<DiagramNode>, usize) {
    if nodes.len() <= max_nodes {
        nodes.sort_by(|a, b| a.key.cmp(&b.key));
        return (nodes, 0);
    }
    nodes.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.key.cmp(&b.key)));
    let overflow = nodes.len() - max_nodes;
    nodes.truncate(max_nodes);
    nodes.sort_by(|a, b| a.key.cmp(&b.key));
    (nodes, overflow)
}

fn emit_mermaid_flowchart(diagram: &DiagramGraph, direction: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "flowchart {direction}");
    let _ = writeln!(out, "    classDef orphan stroke:#dc2626,stroke-width:2px");
    let _ = writeln!(
        out,
        "    classDef possible_dynamic stroke:#d97706,stroke-dasharray:5 5"
    );
    let _ = writeln!(out, "    classDef verified stroke:#16a34a,stroke-width:3px");
    let _ = writeln!(
        out,
        "    classDef test_only stroke:#64748b,stroke-dasharray:3 3"
    );
    let _ = writeln!(out, "    classDef external stroke:#2563eb");

    for comment in &diagram.comments {
        let safe = comment.replace(['\r', '\n'], " ");
        let _ = writeln!(out, "    %% {safe}");
    }

    if diagram.nodes.is_empty() {
        let _ = writeln!(out, "    n_empty[\"No nodes analyzed\"]");
        return out.trim_end().to_owned();
    }

    let mut ids = IdRegistry::new("n");
    let mut key_to_id: BTreeMap<&str, String> = BTreeMap::new();
    let mut class_groups: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();

    for node in &diagram.nodes {
        let id = ids.intern(&node.key);
        let label = escape_mermaid_label(&node.label);
        if node.is_external {
            let _ = writeln!(out, "    {id}(\"{label}\")");
        } else {
            let _ = writeln!(out, "    {id}[\"{label}\"]");
        }
        if let Some(cls) = node.style.as_str() {
            class_groups.entry(cls).or_default().push(id.clone());
        }
        key_to_id.insert(node.key.as_str(), id);
    }

    let mut red_links: Vec<usize> = Vec::new();
    let mut edge_index: usize = 0;
    for ((from_key, to_key), agg) in &diagram.edges {
        let Some(from_id) = key_to_id.get(from_key.as_str()) else {
            continue;
        };
        let Some(to_id) = key_to_id.get(to_key.as_str()) else {
            continue;
        };
        let _ = writeln!(out, "    {from_id} {} {to_id}", agg.arrow());
        if agg.in_cycle {
            red_links.push(edge_index);
        }
        edge_index += 1;
    }

    for (cls, members) in class_groups {
        let _ = writeln!(out, "    class {} {cls}", members.join(","));
    }

    for idx in red_links {
        let _ = writeln!(out, "    linkStyle {idx} stroke:#dc2626,stroke-width:2px");
    }

    if diagram.overflow_nodes > 0 {
        let _ = writeln!(
            out,
            "    %% overflow: {} additional nodes omitted",
            diagram.overflow_nodes
        );
    }

    out.trim_end().to_owned()
}

// ---------------------------------------------------------------------------
// 1. PROJECT_OVERVIEW.md
// ---------------------------------------------------------------------------

fn render_project_overview(ir: &ProjectGraphIR) -> String {
    let mut out = String::new();
    let file_count = file_nodes_of(ir).len();
    let langs = if ir.languages.is_empty() {
        "none detected".to_owned()
    } else {
        ir.languages.join(", ")
    };
    let delta_badge = format_delta_badge(ir.delta.as_ref());
    let drift_count = config_drift_total(&ir.config_drift);

    let _ = writeln!(out, "# Project Overview: {}", inline_text(&ir.project_slug));
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Hub Slug:** `{}`", inline_text(&ir.project_slug));
    let _ = writeln!(
        out,
        "- **Project Root:** `{}`",
        inline_text(&ir.project_root)
    );
    let _ = writeln!(out, "- **Analyzed At:** `{}`", inline_text(&ir.analyzed_at));
    let _ = writeln!(
        out,
        "- **IR Schema:** `{}`",
        inline_text(&ir.schema_version)
    );
    let _ = writeln!(
        out,
        "- **Workspace Digest:** `{}`",
        inline_text(if ir.workspace_digest.is_empty() {
            "n/a"
        } else {
            &ir.workspace_digest
        })
    );
    let _ = writeln!(out, "- **Languages:** {}", inline_text(&langs));
    let _ = writeln!(
        out,
        "- **Hub Directory:** `{}`{}",
        inline_text(&ir.hub_dir),
        if ir.hub_fallback {
            " (fallback temp hub)"
        } else {
            ""
        }
    );
    let _ = writeln!(out, "- **Delta Badge:** `{delta_badge}`");
    let _ = writeln!(out);

    let _ = writeln!(out, "## Health Breakdown");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Score (0-100) | Delta |");
    let _ = writeln!(out, "| :--- | ---: | :--- |");
    let _ = writeln!(
        out,
        "| Overall | {} | `{delta_badge}` |",
        ir.health.overall_score
    );
    let _ = writeln!(out, "| Documentation | {} | - |", ir.health.doc_score);
    let _ = writeln!(out, "| Wiring | {} | - |", ir.health.wiring_score);
    let _ = writeln!(out, "| Coupling | {} | - |", ir.health.coupling_score);
    let _ = writeln!(out, "| Quality | {} | - |", ir.health.quality_score);
    let _ = writeln!(out, "| Safety | {} | - |", ir.health.safety_score);
    let _ = writeln!(
        out,
        "| Test Coverage | {} | - |",
        ir.health.test_coverage_score
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Inventory Snapshot");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Dimension | Count |");
    let _ = writeln!(out, "| :--- | ---: |");
    let _ = writeln!(out, "| Graph nodes | {} |", ir.nodes.len());
    let _ = writeln!(out, "| File nodes | {file_count} |");
    let _ = writeln!(out, "| Edges | {} |", ir.edges.len());
    let _ = writeln!(out, "| External systems | {} |", ir.external_systems.len());
    let _ = writeln!(out, "| Cycles | {} |", ir.cycles.len());
    let _ = writeln!(out, "| Orphans | {} |", ir.orphans.len());
    let _ = writeln!(out, "| Dead exports | {} |", ir.dead_exports.len());
    let _ = writeln!(out, "| Test-only files | {} |", ir.test_only.len());
    let _ = writeln!(out, "| Possible dynamic | {} |", ir.possible_dynamic.len());
    let _ = writeln!(out, "| Layer violations | {} |", ir.layer_violations.len());
    let _ = writeln!(out, "| God files | {} |", ir.god_files.len());
    let _ = writeln!(out, "| Code smells | {} |", ir.code_smells.len());
    let _ = writeln!(
        out,
        "| Secret findings (redacted) | {} |",
        ir.secret_findings.len()
    );
    let _ = writeln!(out, "| Config drift items | {drift_count} |");
    let _ = writeln!(out, "| Contract entities | {} |", ir.entities.len());
    let _ = writeln!(out, "| Routes | {} |", ir.routes.len());
    let _ = writeln!(out, "| Runtime state models | {} |", ir.state_models.len());
    let _ = writeln!(out);

    let _ = writeln!(out, "## Macro C4 Context Diagram");
    let _ = writeln!(out);
    let _ = writeln!(out, "```mermaid");
    let _ = writeln!(out, "{}", render_c4_context_mermaid(ir));
    let _ = writeln!(out, "```");
    let _ = writeln!(out);

    if !ir.external_systems.is_empty() {
        let _ = writeln!(out, "| System | Category | Detected In |");
        let _ = writeln!(out, "| :--- | :--- | :--- |");
        for sys in &ir.external_systems {
            let evidence = if sys.detected_in.is_empty() {
                "-".to_owned()
            } else {
                sys.detected_in.join(", ")
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} |",
                md_cell(&sys.name),
                md_cell(&sys.category),
                md_cell(&evidence)
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Top Hotspots");
    let _ = writeln!(out);
    if ir.hotspots.is_empty() {
        let _ = writeln!(out, "No elevated hotspots flagged.");
    } else {
        for item in &ir.hotspots {
            let _ = writeln!(out, "- {}", inline_text(item));
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Sibling Reports");
    let _ = writeln!(out);
    let _ = writeln!(out, "- [index.html](index.html) - Interactive report hub");
    let _ = writeln!(
        out,
        "- [WIRING_GRAPH.md](WIRING_GRAPH.md) - Module wiring diagrams"
    );
    let _ = writeln!(
        out,
        "- [CALL_FLOW.md](CALL_FLOW.md) - Entrypoint flows and cross-language bridges"
    );
    let _ = writeln!(
        out,
        "- [DATA_CONTRACTS.md](DATA_CONTRACTS.md) - ER diagram, routes, config drift"
    );
    let _ = writeln!(
        out,
        "- [STATE_MODELS.md](STATE_MODELS.md) - Learned runtime state machines"
    );
    let _ = writeln!(
        out,
        "- [AUDIT_REPORT.md](AUDIT_REPORT.md) - Wiring, quality, and redacted safety findings"
    );
    let _ = writeln!(
        out,
        "- [PROJECT_DIFF.md](PROJECT_DIFF.md) - Architectural delta vs baseline"
    );
    let _ = writeln!(
        out,
        "- [AI_CONTEXT.md](AI_CONTEXT.md) - Token-budgeted LLM brief (<= 10,240 bytes)"
    );
    let _ = writeln!(
        out,
        "- [PROJECT_SUMMARY.txt](PROJECT_SUMMARY.txt) - Plain-text tree and summary"
    );
    out
}

fn render_c4_context_mermaid(ir: &ProjectGraphIR) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "flowchart LR");
    let _ = writeln!(out, "    classDef system stroke:#0369a1,stroke-width:2px");
    let _ = writeln!(out, "    classDef external stroke:#2563eb");

    let file_count = file_nodes_of(ir).len();
    let sys_label = escape_mermaid_label(&format!(
        "{} - {file_count} files, {} langs",
        ir.project_slug,
        ir.languages.len()
    ));
    let _ = writeln!(out, "    n_system[\"{sys_label}\"]");

    if ir.external_systems.is_empty() {
        let _ = writeln!(out, "    n_ext_none(\"No external systems detected\")");
        let _ = writeln!(out, "    n_system -.->|none| n_ext_none");
        let _ = writeln!(out, "    class n_system system");
        let _ = writeln!(out, "    class n_ext_none external");
        return out.trim_end().to_owned();
    }

    let max_ext = MAX_MERMAID_NODES.saturating_sub(1);
    let mut sorted: Vec<_> = ir.external_systems.iter().collect();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let overflow = sorted.len().saturating_sub(max_ext);

    let mut ids = IdRegistry::new("n");
    ids.reserve_exact("n_system");
    let mut ext_ids = Vec::new();
    for sys in sorted.into_iter().take(max_ext) {
        let id = ids.intern(&sys.id);
        let label = escape_mermaid_label(&format!("{} - {}", sys.name, sys.category));
        let edge_label = escape_mermaid_label(&sys.category);
        let _ = writeln!(out, "    {id}(\"{label}\")");
        let _ = writeln!(out, "    n_system -->|{edge_label}| {id}");
        ext_ids.push(id);
    }

    let _ = writeln!(out, "    class n_system system");
    if !ext_ids.is_empty() {
        let _ = writeln!(out, "    class {} external", ext_ids.join(","));
    }
    if overflow > 0 {
        let _ = writeln!(out, "    %% overflow: {overflow} additional nodes omitted");
    }
    out.trim_end().to_owned()
}

// ---------------------------------------------------------------------------
// 2. WIRING_GRAPH.md
// ---------------------------------------------------------------------------

fn render_wiring_graph(ir: &ProjectGraphIR, scope: &str, focus_path: Option<&str>) -> String {
    let mut out = String::new();
    let files = file_nodes_of(ir);
    let diagram = render_mermaid_wiring(ir, scope, focus_path);

    let _ = writeln!(out, "# Wiring Graph: {}", inline_text(&ir.project_slug));
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Scope:** `{scope}`");
    if let Some(focus) = focus_path {
        let _ = writeln!(out, "- **Focus Path:** `{}`", inline_text(focus));
    }
    let _ = writeln!(out, "- **File Nodes:** {}", files.len());
    let _ = writeln!(out, "- **Mermaid Node Cap:** {MAX_MERMAID_NODES}");
    let _ = writeln!(out);

    let _ = writeln!(out, "```mermaid");
    let _ = writeln!(out, "{diagram}");
    let _ = writeln!(out, "```");
    let _ = writeln!(out);

    if files.len() > MAX_MERMAID_NODES || diagram.contains("%% overflow:") {
        let _ = writeln!(
            out,
            "> **Overflow Note:** Repository contains {} file nodes (cap: {MAX_MERMAID_NODES} nodes per Mermaid diagram). Large views are auto-clustered or truncated with a `%% overflow:` comment inside the diagram block.",
            files.len()
        );
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Legend");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Style | Meaning |");
    let _ = writeln!(out, "| :--- | :--- |");
    let _ = writeln!(
        out,
        "| `orphan` (red solid stroke) | Unreachable file with no dynamic dispatch hint |"
    );
    let _ = writeln!(
        out,
        "| `possible_dynamic` (amber dashed) | Statically unreachable but carries dynamic/decorator marker |"
    );
    let _ = writeln!(
        out,
        "| `verified` (thick green stroke) | Exercised by live runtime coverage |"
    );
    let _ = writeln!(
        out,
        "| `test_only` (muted slate dashed) | Reachable exclusively from tests |"
    );
    let _ = writeln!(
        out,
        "| `external` (blue rounded node) | External infrastructure or service |"
    );
    let _ = writeln!(
        out,
        "| `-.->|cycle|` (red dashed arrow) | Edge belongs to a dependency cycle |"
    );
    let _ = writeln!(
        out,
        "| `-.->|layer|` | Edge violates architectural layering rules |"
    );
    let _ = writeln!(out, "| `==>|rt|` | Runtime-verified edge |");
    let _ = writeln!(
        out,
        "| `-->|pyo3|` / `-->|http|` / `-->|ext|` | Cross-language or external boundary link |"
    );
    let _ = writeln!(out);

    if files.len() > MAX_MERMAID_NODES {
        let mut by_dir: BTreeMap<String, Vec<&GraphNode>> = BTreeMap::new();
        for node in &files {
            by_dir
                .entry(top_dir_of(&node.file, &node.language))
                .or_default()
                .push(*node);
        }
        let mut dirs: Vec<(String, Vec<&GraphNode>)> = by_dir.into_iter().collect();
        dirs.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

        let total_dirs = dirs.len();
        let _ = writeln!(out, "## Per-Directory Sub-Diagrams");
        let _ = writeln!(out);
        for (dir, members) in dirs.into_iter().take(MAX_DIR_SUBDIAGRAMS) {
            let sub = build_directory_subdiagram(ir, &dir, &members);
            let _ = writeln!(
                out,
                "### Directory: `{}` ({} files)",
                inline_text(&dir),
                members.len()
            );
            let _ = writeln!(out);
            let _ = writeln!(out, "```mermaid");
            let _ = writeln!(out, "{}", emit_mermaid_flowchart(&sub, "LR"));
            let _ = writeln!(out, "```");
            let _ = writeln!(out);
        }
        if total_dirs > MAX_DIR_SUBDIAGRAMS {
            let _ = writeln!(
                out,
                "_{} additional directories omitted (showing top {MAX_DIR_SUBDIAGRAMS} by file count)._",
                total_dirs - MAX_DIR_SUBDIAGRAMS
            );
            let _ = writeln!(out);
        }
    }

    out
}

// ---------------------------------------------------------------------------
// 3. CALL_FLOW.md
// ---------------------------------------------------------------------------

fn render_call_flow(ir: &ProjectGraphIR) -> String {
    let mut out = String::new();
    let call_count = ir.edges.iter().filter(|e| e.kind == EdgeKind::Call).count();
    let pyo3_edges: Vec<&GraphEdge> = ir
        .edges
        .iter()
        .filter(|e| e.kind == EdgeKind::PyO3Link)
        .collect();
    let http_bridge_edges: Vec<&GraphEdge> = ir
        .edges
        .iter()
        .filter(|e| e.kind == EdgeKind::HttpBridge)
        .collect();
    let http_route_count = ir
        .edges
        .iter()
        .filter(|e| e.kind == EdgeKind::HttpRoute)
        .count();

    let _ = writeln!(
        out,
        "# Call Flow & Cross-Language Bridges: {}",
        inline_text(&ir.project_slug)
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Call Edges:** {call_count}");
    let _ = writeln!(out, "- **HTTP Route Edges:** {http_route_count}");
    let _ = writeln!(out, "- **PyO3 Bridge Links:** {}", pyo3_edges.len());
    let _ = writeln!(out, "- **HTTP Bridge Links:** {}", http_bridge_edges.len());
    let _ = writeln!(out);

    let _ = writeln!(out, "## Entrypoint Call Flow");
    let _ = writeln!(out);
    let _ = writeln!(out, "```mermaid");
    let _ = writeln!(out, "{}", render_call_flow_mermaid(ir));
    let _ = writeln!(out, "```");
    let _ = writeln!(out);

    let _ = writeln!(out, "## Cross-Language Bridges (PyO3 / HTTP)");
    let _ = writeln!(out);
    let mut bridges: Vec<&GraphEdge> =
        Vec::with_capacity(pyo3_edges.len() + http_bridge_edges.len());
    bridges.extend(pyo3_edges);
    bridges.extend(http_bridge_edges);
    bridges.sort();

    if bridges.is_empty() {
        let _ = writeln!(
            out,
            "No static `PyO3Link` or `HttpBridge` cross-language hops detected."
        );
        return out;
    }

    let _ = writeln!(out, "```mermaid");
    let _ = writeln!(out, "{}", render_bridge_sequence_mermaid(ir, &bridges));
    let _ = writeln!(out, "```");
    let _ = writeln!(out);

    let _ = writeln!(out, "| Kind | From | To | Source | Cycle | Runtime |");
    let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- | :--- |");
    for edge in &bridges {
        let kind = match edge.kind {
            EdgeKind::PyO3Link => "pyo3_link",
            EdgeKind::HttpBridge => "http_bridge",
            _ => "bridge",
        };
        let _ = writeln!(
            out,
            "| `{kind}` | `{}` | `{}` | `{}:{}` | {} | {} |",
            md_cell(&edge.from),
            md_cell(&edge.to),
            md_cell(&edge.file),
            edge.line,
            if edge.in_cycle { "yes" } else { "no" },
            if edge.runtime_verified { "yes" } else { "no" },
        );
    }
    out
}

fn render_call_flow_mermaid(ir: &ProjectGraphIR) -> String {
    let nodes_by_id: BTreeMap<&str, &GraphNode> =
        ir.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut entrypoints: Vec<&GraphNode> = ir
        .nodes
        .iter()
        .filter(|n| {
            matches!(
                n.kind,
                NodeKind::Route | NodeKind::McpTool | NodeKind::PyO3Bridge
            ) || (n.kind != NodeKind::ExternalSystem && n.fan_in == 0 && n.fan_out > 0)
        })
        .collect();
    if entrypoints.is_empty() {
        entrypoints = ir
            .nodes
            .iter()
            .filter(|n| n.kind != NodeKind::ExternalSystem)
            .collect();
    }
    entrypoints.sort_by(|a, b| {
        let kind_rank = |k: NodeKind| -> u8 {
            match k {
                NodeKind::Route | NodeKind::McpTool | NodeKind::PyO3Bridge => 3,
                NodeKind::File | NodeKind::Crate | NodeKind::Package => 2,
                _ => 1,
            }
        };
        kind_rank(b.kind)
            .cmp(&kind_rank(a.kind))
            .then_with(|| b.fan_out.cmp(&a.fan_out))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut outgoing: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
    for edge in &ir.edges {
        if matches!(
            edge.kind,
            EdgeKind::Call
                | EdgeKind::PyO3Link
                | EdgeKind::HttpBridge
                | EdgeKind::HttpRoute
                | EdgeKind::ExternalUse
                | EdgeKind::Import
        ) {
            outgoing.entry(edge.from.as_str()).or_default().push(edge);
        }
    }

    let mut selected: BTreeMap<String, DiagramNode> = BTreeMap::new();
    let mut frontier: Vec<String> = Vec::new();
    for ep in entrypoints.into_iter().take(12) {
        selected
            .entry(ep.id.clone())
            .or_insert_with(|| diagram_node_from_graph_node(ep, 3));
        frontier.push(ep.id.clone());
    }

    let mut omitted_ids: BTreeSet<String> = BTreeSet::new();
    let mut edges: BTreeMap<(String, String), DiagramEdgeAgg> = BTreeMap::new();
    for _depth in 0..2 {
        let mut next_frontier = Vec::new();
        for src in &frontier {
            let Some(list) = outgoing.get(src.as_str()) else {
                continue;
            };
            for edge in list {
                if !nodes_by_id.contains_key(edge.to.as_str()) || edge.from == edge.to {
                    continue;
                }
                if !selected.contains_key(&edge.to) {
                    if selected.len() >= MAX_MERMAID_NODES {
                        omitted_ids.insert(edge.to.clone());
                        continue;
                    }
                    if let Some(target_node) = nodes_by_id.get(edge.to.as_str()) {
                        selected.insert(
                            edge.to.clone(),
                            diagram_node_from_graph_node(target_node, 2),
                        );
                        next_frontier.push(edge.to.clone());
                    }
                }
                edges
                    .entry((edge.from.clone(), edge.to.clone()))
                    .or_default()
                    .record(edge);
            }
        }
        frontier = next_frontier;
    }

    let diagram = DiagramGraph {
        nodes: selected.into_values().collect(),
        edges,
        overflow_nodes: omitted_ids.len(),
        comments: vec!["top entrypoints expanded up to 2 hops".to_owned()],
    };
    emit_mermaid_flowchart(&diagram, "TD")
}

fn render_bridge_sequence_mermaid(ir: &ProjectGraphIR, bridges: &[&GraphEdge]) -> String {
    let nodes_by_id: BTreeMap<&str, &GraphNode> =
        ir.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut out = String::new();
    let _ = writeln!(out, "sequenceDiagram");

    let mut ids = IdRegistry::new("p");
    let mut participants: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut hop_lines = Vec::new();
    let mut overflow_nodes = 0usize;
    let mut overflow_hops = 0usize;

    for edge in bridges {
        if hop_lines.len() >= MAX_SEQ_HOPS {
            overflow_hops += 1;
            continue;
        }
        for raw in [&edge.from, &edge.to] {
            if !participants.contains_key(raw) {
                if participants.len() >= MAX_MERMAID_NODES {
                    overflow_nodes += 1;
                    continue;
                }
                let pid = ids.intern(raw);
                let label = nodes_by_id
                    .get(raw.as_str())
                    .map(|n| n.label.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(raw.as_str());
                participants.insert(raw.clone(), (pid, escape_mermaid_label(label)));
            }
        }
        let Some((from_pid, _)) = participants.get(&edge.from) else {
            continue;
        };
        let Some((to_pid, _)) = participants.get(&edge.to) else {
            continue;
        };
        let arrow = if edge.runtime_verified { "->>" } else { "-->>" };
        let kind_label = match edge.kind {
            EdgeKind::PyO3Link => "PyO3Link",
            EdgeKind::HttpBridge => "HttpBridge",
            _ => "Bridge",
        };
        let tag = if edge.in_cycle { " cycle" } else { "" };
        hop_lines.push(format!("    {from_pid}{arrow}{to_pid}: {kind_label}{tag}"));
    }

    for (pid, alias) in participants.values() {
        let _ = writeln!(out, "    participant {pid} as {alias}");
    }
    for line in hop_lines {
        let _ = writeln!(out, "{line}");
    }
    if overflow_nodes > 0 {
        let _ = writeln!(
            out,
            "    %% overflow: {overflow_nodes} additional nodes omitted"
        );
    }
    if overflow_hops > 0 {
        let _ = writeln!(
            out,
            "    %% overflow: {overflow_hops} additional hops omitted"
        );
    }
    out.trim_end().to_owned()
}

// ---------------------------------------------------------------------------
// 4. DATA_CONTRACTS.md
// ---------------------------------------------------------------------------

fn render_data_contracts(ir: &ProjectGraphIR) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Data Contracts & Config Drift: {}",
        inline_text(&ir.project_slug)
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Entities:** {}", ir.entities.len());
    let _ = writeln!(out, "- **Routes:** {}", ir.routes.len());
    let _ = writeln!(out, "- **Config Keys:** {}", ir.config_keys.len());
    let _ = writeln!(out);

    let _ = writeln!(out, "## Entity-Relationship Diagram");
    let _ = writeln!(out);
    if ir.entities.is_empty() {
        let _ = writeln!(out, "No data contract entities were extracted.");
    } else {
        let _ = writeln!(out, "```mermaid");
        let _ = writeln!(out, "{}", render_er_diagram_mermaid(&ir.entities));
        let _ = writeln!(out, "```");
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## HTTP / MCP / PyO3 Routes");
    let _ = writeln!(out);
    if ir.routes.is_empty() {
        let _ = writeln!(out, "No route contracts detected.");
    } else {
        let _ = writeln!(out, "| Method | Path | Handler | Language | Source |");
        let _ = writeln!(out, "| :--- | :--- | :--- | :--- | :--- |");
        for route in &ir.routes {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | {} | `{}:{}` |",
                md_cell(&route.method),
                md_cell(&route.path),
                md_cell(&route.handler),
                md_cell(&route.language),
                md_cell(&route.file),
                route.line
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Configuration Keys");
    let _ = writeln!(out);
    if ir.config_keys.is_empty() {
        let _ = writeln!(
            out,
            "No environment configuration keys referenced in scanned code."
        );
    } else {
        let _ = writeln!(out, "| Key | In Env Template | In Docker | Read In Files |");
        let _ = writeln!(out, "| :--- | :--- | :--- | :--- |");
        for cfg in &ir.config_keys {
            let files = if cfg.read_in_files.is_empty() {
                "-".to_owned()
            } else {
                cfg.read_in_files.join(", ")
            };
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                md_cell(&cfg.key),
                if cfg.in_env_template { "yes" } else { "no" },
                if cfg.in_docker { "yes" } else { "no" },
                md_cell(&files)
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Config Drift");
    let _ = writeln!(out);
    let drift = &ir.config_drift;
    write_string_list_section(
        &mut out,
        "### Missing in `.env.example`",
        &drift.missing_in_env_example,
    );
    write_string_list_section(
        &mut out,
        "### Unused in `.env.example`",
        &drift.unused_in_env_example,
    );
    write_string_list_section(
        &mut out,
        "### Declared Unused Dependencies",
        &drift.declared_unused_deps,
    );
    write_string_list_section(&mut out, "### Exposed Docker Ports", &drift.exposed_ports);

    let _ = writeln!(out, "### Parsed Manifests");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- `pyproject.toml`: {}",
        join_or_none(&drift.pyproject_files)
    );
    let _ = writeln!(
        out,
        "- `requirements*.txt`: {}",
        join_or_none(&drift.requirements_files)
    );
    let _ = writeln!(
        out,
        "- `package.json`: {}",
        join_or_none(&drift.package_json_files)
    );
    let _ = writeln!(
        out,
        "- `tsconfig.json`: {}",
        join_or_none(&drift.tsconfig_files)
    );
    let _ = writeln!(
        out,
        "- `.env` templates: {}",
        join_or_none(&drift.env_template_files)
    );
    let _ = writeln!(out, "- Docker files: {}", join_or_none(&drift.docker_files));
    out
}

fn render_er_diagram_mermaid(entities: &[ContractEntity]) -> String {
    let mut ranked: Vec<&ContractEntity> = entities.iter().collect();
    ranked.sort_by(|a, b| {
        (!b.related_entities.is_empty())
            .cmp(&(!a.related_entities.is_empty()))
            .then_with(|| b.fields.len().cmp(&a.fields.len()))
            .then_with(|| a.id.cmp(&b.id))
    });

    let overflow = ranked.len().saturating_sub(MAX_MERMAID_NODES);
    let kept: Vec<&ContractEntity> = ranked.into_iter().take(MAX_MERMAID_NODES).collect();

    let mut out = String::new();
    let _ = writeln!(out, "erDiagram");

    let mut used_names: BTreeSet<String> = BTreeSet::new();
    let mut entity_id_map: BTreeMap<&str, String> = BTreeMap::new();
    let mut entity_short_name_map: BTreeMap<&str, String> = BTreeMap::new();

    for entity in &kept {
        let base = sanitize_er_ident(&entity.name);
        let mut unique = base.clone();
        let mut suffix = 2usize;
        while !used_names.insert(unique.clone()) {
            unique = format!("{base}_{suffix}");
            suffix += 1;
        }
        entity_id_map.insert(entity.id.as_str(), unique.clone());
        entity_short_name_map
            .entry(entity.name.as_str())
            .or_insert(unique);
    }

    for entity in &kept {
        let Some(er_name) = entity_id_map.get(entity.id.as_str()) else {
            continue;
        };
        let _ = writeln!(out, "    {er_name} {{");
        for field in entity.fields.iter().take(MAX_ER_FIELDS_PER_ENTITY) {
            let ty = sanitize_er_type(&field.type_expr);
            let fname = sanitize_er_ident(&field.name);
            if field.optional {
                let _ = writeln!(out, "        {ty} {fname} \"optional\"");
            } else {
                let _ = writeln!(out, "        {ty} {fname}");
            }
        }
        let _ = writeln!(out, "    }}");
        if entity.fields.len() > MAX_ER_FIELDS_PER_ENTITY {
            let _ = writeln!(
                out,
                "    %% {er_name}: {} additional fields omitted",
                entity.fields.len() - MAX_ER_FIELDS_PER_ENTITY
            );
        }
    }

    let mut emitted_rels: BTreeSet<(String, String)> = BTreeSet::new();
    for entity in &kept {
        let Some(from_er) = entity_id_map.get(entity.id.as_str()) else {
            continue;
        };
        for rel in &entity.related_entities {
            if let Some(to_er) = entity_short_name_map.get(rel.as_str())
                && from_er != to_er
                && emitted_rels.insert((from_er.clone(), to_er.clone()))
            {
                let _ = writeln!(out, "    {from_er} }}o--o{{ {to_er} : refs");
            }
        }
    }

    if overflow > 0 {
        let _ = writeln!(
            out,
            "    %% overflow: {overflow} additional entities omitted"
        );
    }
    out.trim_end().to_owned()
}

// ---------------------------------------------------------------------------
// 5. STATE_MODELS.md
// ---------------------------------------------------------------------------

fn render_state_models(ir: &ProjectGraphIR) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Runtime State Models: {}",
        inline_text(&ir.project_slug)
    );
    let _ = writeln!(out);

    if ir.state_models.is_empty() {
        let _ = writeln!(
            out,
            "Static-only run: no runtime TTT state models are currently linked to this project."
        );
        return out;
    }

    let _ = writeln!(out, "- **Linked Models:** {}", ir.state_models.len());
    let _ = writeln!(out);

    for model in &ir.state_models {
        let _ = writeln!(
            out,
            "## Session `{}` - Target `{}`",
            inline_text(&model.session_id),
            inline_text(&model.target_id)
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "- **States:** {} | **Transitions:** {} | **Anomalies:** {}",
            model.state_count, model.transition_count, model.anomaly_count
        );
        let _ = writeln!(out);
        let trimmed = model.mermaid.trim();
        if trimmed.is_empty() {
            let _ = writeln!(
                out,
                "No Mermaid `stateDiagram-v2` payload attached for this session."
            );
        } else {
            let _ = writeln!(out, "```mermaid");
            if !trimmed.starts_with("stateDiagram") {
                let _ = writeln!(out, "stateDiagram-v2");
            }
            let _ = writeln!(out, "{}", sanitize_fenced_mermaid(trimmed));
            let _ = writeln!(out, "```");
        }
        let _ = writeln!(out);
    }
    out
}

// ---------------------------------------------------------------------------
// 6. AUDIT_REPORT.md
// ---------------------------------------------------------------------------

fn render_audit_report(ir: &ProjectGraphIR) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Audit Report: {}", inline_text(&ir.project_slug));
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Health score: **{} / 100** (wiring={}, coupling={}, quality={}, safety={}, tests={}, docs={})",
        ir.health.overall_score,
        ir.health.wiring_score,
        ir.health.coupling_score,
        ir.health.quality_score,
        ir.health.safety_score,
        ir.health.test_coverage_score,
        ir.health.doc_score
    );
    let _ = writeln!(out);

    write_string_list_section(&mut out, "## Orphan Files", &ir.orphans);
    write_string_list_section(&mut out, "## Dead Exports", &ir.dead_exports);
    write_string_list_section(&mut out, "## Test-Only Files", &ir.test_only);
    write_string_list_section(
        &mut out,
        "## Possible Dynamic Dispatch",
        &ir.possible_dynamic,
    );

    let _ = writeln!(out, "## Dependency Cycles");
    let _ = writeln!(out);
    if ir.cycles.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        for (idx, cycle) in ir.cycles.iter().enumerate() {
            let formatted = cycle
                .iter()
                .map(|c| format!("`{}`", inline_text(c)))
                .collect::<Vec<_>>()
                .join(" -> ");
            let _ = writeln!(out, "{}. {formatted}", idx + 1);
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Layer Violations");
    let _ = writeln!(out);
    if ir.layer_violations.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        let _ = writeln!(out, "| From | To | Rule |");
        let _ = writeln!(out, "| :--- | :--- | :--- |");
        for lv in &ir.layer_violations {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} |",
                md_cell(&lv.from),
                md_cell(&lv.to),
                md_cell(&lv.rule)
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## God Files");
    let _ = writeln!(out);
    if ir.god_files.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        let _ = writeln!(out, "| File | LOC | Fan-Out | Max Complexity |");
        let _ = writeln!(out, "| :--- | ---: | ---: | ---: |");
        for gf in &ir.god_files {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                md_cell(&gf.file),
                gf.loc,
                gf.fan_out,
                gf.max_complexity
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Code Smells");
    let _ = writeln!(out);
    if ir.code_smells.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        let mut smells: Vec<_> = ir.code_smells.iter().collect();
        smells.sort_by(|a, b| {
            severity_rank(&b.severity)
                .cmp(&severity_rank(&a.severity))
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        let _ = writeln!(out, "| Severity | Rule | Source | Message |");
        let _ = writeln!(out, "| :--- | :--- | :--- | :--- |");
        for s in smells {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}:{}` | {} |",
                md_cell(&s.severity),
                md_cell(&s.rule_id),
                md_cell(&s.file),
                s.line,
                md_cell(&s.message)
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Unused Imports");
    let _ = writeln!(out);
    if ir.unused_imports.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        let _ = writeln!(out, "| Source | Import |");
        let _ = writeln!(out, "| :--- | :--- |");
        for ui in &ir.unused_imports {
            let _ = writeln!(
                out,
                "| `{}:{}` | `{}` |",
                md_cell(&ui.file),
                ui.line,
                md_cell(&ui.name)
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Duplicate Logic Groups");
    let _ = writeln!(out);
    if ir.duplicate_blocks.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        for group in &ir.duplicate_blocks {
            let _ = writeln!(
                out,
                "- Hash `{}` ({} normalized tokens):",
                inline_text(&group.hash),
                group.token_count
            );
            for occ in &group.occurrences {
                let _ = writeln!(
                    out,
                    "  - `{}:{}` `{}`",
                    inline_text(&occ.file),
                    occ.line,
                    inline_text(&occ.symbol)
                );
            }
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Untested Hotspots");
    let _ = writeln!(out);
    if ir.untested_hotspots.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        let _ = writeln!(out, "| File | Fan-In | Max Complexity | Risk Score |");
        let _ = writeln!(out, "| :--- | ---: | ---: | ---: |");
        for uh in &ir.untested_hotspots {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                md_cell(&uh.file),
                uh.fan_in,
                uh.max_complexity,
                uh.risk_score
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Secret Findings (Redacted)");
    let _ = writeln!(out);
    if ir.secret_findings.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        let _ = writeln!(out, "| Location | Variable | Rule | Length | Hint |");
        let _ = writeln!(out, "| :--- | :--- | :--- | ---: | :--- |");
        for sf in &ir.secret_findings {
            let _ = writeln!(
                out,
                "| `{}:{}` | `{}` | `{}` | {} | `{REDACTED_MARKER}` |",
                md_cell(&sf.file),
                sf.line,
                md_cell(&sf.variable_name),
                md_cell(&sf.rule_id),
                sf.length
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Side-Effect Hints");
    let _ = writeln!(out);
    if ir.side_effects.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        let _ = writeln!(out, "| Kind | Source | Detail |");
        let _ = writeln!(out, "| :--- | :--- | :--- |");
        for se in &ir.side_effects {
            let _ = writeln!(
                out,
                "| `{}` | `{}:{}` | {} |",
                side_effect_label(se.kind),
                md_cell(&se.file),
                se.line,
                md_cell(&se.detail)
            );
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 7. PROJECT_DIFF.md
// ---------------------------------------------------------------------------

fn render_project_diff(ir: &ProjectGraphIR) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Project Diff: {}", inline_text(&ir.project_slug));
    let _ = writeln!(out);

    let Some(delta) = ir.delta.as_ref() else {
        write_baseline_notice(&mut out, ir, "no previous snapshot attached");
        return out;
    };

    if delta.baseline_only {
        write_baseline_notice(&mut out, ir, "first baseline run (`baseline_only = true`)");
        return out;
    }

    let prev_ts = delta.previous_analyzed_at.as_deref().unwrap_or("unknown");
    let badge = format_delta_badge(Some(delta));

    let _ = writeln!(out, "- **Previous Snapshot:** `{}`", inline_text(prev_ts));
    let _ = writeln!(
        out,
        "- **Current Snapshot:** `{}`",
        inline_text(&ir.analyzed_at)
    );
    let _ = writeln!(
        out,
        "- **Health Delta:** `{badge}` (current: {})",
        ir.health.overall_score
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "| Category | Count |");
    let _ = writeln!(out, "| :--- | ---: |");
    let _ = writeln!(out, "| Added files | {} |", delta.added_files.len());
    let _ = writeln!(out, "| Removed files | {} |", delta.removed_files.len());
    let _ = writeln!(out, "| New cycles | {} |", delta.new_cycles.len());
    let _ = writeln!(out, "| Resolved cycles | {} |", delta.resolved_cycles.len());
    let _ = writeln!(out, "| New orphans | {} |", delta.new_orphans.len());
    let _ = writeln!(
        out,
        "| Resolved orphans | {} |",
        delta.resolved_orphans.len()
    );
    let _ = writeln!(
        out,
        "| New dead exports | {} |",
        delta.new_dead_exports.len()
    );
    let _ = writeln!(out, "| Added contracts | {} |", delta.added_contracts.len());
    let _ = writeln!(
        out,
        "| Removed contracts | {} |",
        delta.removed_contracts.len()
    );
    let _ = writeln!(out, "| New env keys | {} |", delta.new_env_keys.len());
    let _ = writeln!(
        out,
        "| New secrets (redacted) | {} |",
        delta.new_secrets.len()
    );
    let _ = writeln!(out);

    write_string_list_section(&mut out, "## Added Files", &delta.added_files);
    write_string_list_section(&mut out, "## Removed Files", &delta.removed_files);

    write_cycle_list_section(&mut out, "## New Cycles", &delta.new_cycles);
    write_cycle_list_section(&mut out, "## Resolved Cycles", &delta.resolved_cycles);

    write_string_list_section(&mut out, "## New Orphans", &delta.new_orphans);
    write_string_list_section(&mut out, "## Resolved Orphans", &delta.resolved_orphans);
    write_string_list_section(&mut out, "## New Dead Exports", &delta.new_dead_exports);
    write_string_list_section(&mut out, "## Added Contracts", &delta.added_contracts);
    write_string_list_section(&mut out, "## Removed Contracts", &delta.removed_contracts);
    write_string_list_section(&mut out, "## New Environment Keys", &delta.new_env_keys);

    let _ = writeln!(out, "## New Secrets (Redacted)");
    let _ = writeln!(out);
    if delta.new_secrets.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        for label in &delta.new_secrets {
            let _ = writeln!(out, "- `{}` `{REDACTED_MARKER}`", inline_text(label));
        }
    }
    out
}

fn write_baseline_notice(out: &mut String, ir: &ProjectGraphIR, reason: &str) {
    let _ = writeln!(
        out,
        "> **Baseline First Run:** {reason}. No previous snapshot was available for delta comparison; this scan establishes the architectural baseline."
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Analyzed At:** `{}`", inline_text(&ir.analyzed_at));
    let _ = writeln!(out, "- **Overall Health:** {}/100", ir.health.overall_score);
    let _ = writeln!(out, "- **File Nodes:** {}", file_nodes_of(ir).len());
    let _ = writeln!(out, "- **Cycles:** {}", ir.cycles.len());
    let _ = writeln!(out, "- **Orphans:** {}", ir.orphans.len());
    let _ = writeln!(out, "- **Contracts:** {}", ir.entities.len());
    let _ = writeln!(
        out,
        "- **Secret Findings (Redacted):** {}",
        ir.secret_findings.len()
    );
}

fn write_cycle_list_section(out: &mut String, heading: &str, cycles: &[Vec<String>]) {
    let _ = writeln!(out, "{heading}");
    let _ = writeln!(out);
    if cycles.is_empty() {
        let _ = writeln!(out, "None.");
    } else {
        for cycle in cycles {
            let joined = cycle
                .iter()
                .map(|c| format!("`{}`", inline_text(c)))
                .collect::<Vec<_>>()
                .join(" -> ");
            let _ = writeln!(out, "- {joined}");
        }
    }
    let _ = writeln!(out);
}

// ---------------------------------------------------------------------------
// 8. AI_CONTEXT.md (strictly <= MAX_AI_CONTEXT_BYTES)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct AiBudgetTier {
    max_entrypoints: usize,
    max_externals: usize,
    max_cycles: usize,
    max_orphans: usize,
    max_secrets: usize,
    max_drift: usize,
    max_hotspots: usize,
    max_god_files: usize,
    max_entities: usize,
    max_routes: usize,
}

fn render_ai_context(ir: &ProjectGraphIR) -> String {
    const TIERS: [AiBudgetTier; 4] = [
        AiBudgetTier {
            max_entrypoints: 12,
            max_externals: 12,
            max_cycles: 10,
            max_orphans: 15,
            max_secrets: 10,
            max_drift: 10,
            max_hotspots: 10,
            max_god_files: 8,
            max_entities: 15,
            max_routes: 15,
        },
        AiBudgetTier {
            max_entrypoints: 6,
            max_externals: 8,
            max_cycles: 5,
            max_orphans: 8,
            max_secrets: 6,
            max_drift: 6,
            max_hotspots: 6,
            max_god_files: 5,
            max_entities: 8,
            max_routes: 8,
        },
        AiBudgetTier {
            max_entrypoints: 3,
            max_externals: 4,
            max_cycles: 3,
            max_orphans: 4,
            max_secrets: 4,
            max_drift: 3,
            max_hotspots: 3,
            max_god_files: 3,
            max_entities: 4,
            max_routes: 4,
        },
        AiBudgetTier {
            max_entrypoints: 1,
            max_externals: 2,
            max_cycles: 1,
            max_orphans: 1,
            max_secrets: 2,
            max_drift: 1,
            max_hotspots: 1,
            max_god_files: 1,
            max_entities: 1,
            max_routes: 1,
        },
    ];

    for tier in TIERS {
        let candidate = build_ai_context_candidate(ir, tier);
        if candidate.len() <= MAX_AI_CONTEXT_BYTES {
            return candidate;
        }
    }

    // Priority-ordered section assembly fallback for extreme IRs.
    let minimal_sections = build_ai_context_sections(ir, TIERS[3]);
    let footer = "\n\n_truncated to fit 10240-byte AI context budget_\n";
    let cap = MAX_AI_CONTEXT_BYTES.saturating_sub(footer.len());
    let mut out = String::new();
    for section in minimal_sections {
        if out.len() + section.len() <= cap {
            out.push_str(&section);
        } else {
            let remaining = cap.saturating_sub(out.len());
            if remaining > 0 {
                out.push_str(truncate_utf8_bytes(&section, remaining));
            }
            break;
        }
    }
    out.push_str(footer);
    if out.len() > MAX_AI_CONTEXT_BYTES {
        return truncate_utf8_bytes(&out, MAX_AI_CONTEXT_BYTES).to_owned();
    }
    out
}

fn build_ai_context_candidate(ir: &ProjectGraphIR, tier: AiBudgetTier) -> String {
    let mut out = String::new();
    for section in build_ai_context_sections(ir, tier) {
        out.push_str(&section);
    }
    out
}

fn build_ai_context_sections(ir: &ProjectGraphIR, tier: AiBudgetTier) -> [String; 6] {
    let files = file_nodes_of(ir);
    let badge = format_delta_badge(ir.delta.as_ref());
    let langs = if ir.languages.is_empty() {
        "none".to_owned()
    } else {
        ir.languages.join(", ")
    };

    // Priority 1: project identity
    let mut s1 = String::new();
    let slug = inline_trunc(&ir.project_slug, 120);
    let root = inline_trunc(&ir.project_root, 240);
    let digest = inline_trunc(&ir.workspace_digest, 64);
    let langs_short = inline_trunc(&langs, 120);
    let _ = writeln!(s1, "# AI Context Brief: {slug}");
    let _ = writeln!(s1);
    let _ = writeln!(s1, "- Root: `{root}`");
    let _ = writeln!(
        s1,
        "- Schema: `{}` | At: `{}`",
        inline_text(&ir.schema_version),
        inline_text(&ir.analyzed_at)
    );
    let _ = writeln!(
        s1,
        "- Digest: `{}` | Langs: {langs_short}",
        if digest.is_empty() { "n/a" } else { &digest }
    );
    let _ = writeln!(
        s1,
        "- Topology: {} files, {} nodes, {} edges",
        files.len(),
        ir.nodes.len(),
        ir.edges.len()
    );
    let _ = writeln!(s1);

    // Priority 2: health
    let mut s2 = String::new();
    let _ = writeln!(s2, "## Health");
    let _ = writeln!(
        s2,
        "overall={} (delta={badge}) | doc={} wiring={} coupling={} quality={} safety={} tests={}",
        ir.health.overall_score,
        ir.health.doc_score,
        ir.health.wiring_score,
        ir.health.coupling_score,
        ir.health.quality_score,
        ir.health.safety_score,
        ir.health.test_coverage_score
    );
    let _ = writeln!(s2);

    // Priority 3: key entrypoints / topology
    let mut s3 = String::new();
    let _ = writeln!(s3, "## Entrypoints & Topology");
    let pyo3_count = ir
        .edges
        .iter()
        .filter(|e| e.kind == EdgeKind::PyO3Link)
        .count();
    let http_count = ir
        .edges
        .iter()
        .filter(|e| e.kind == EdgeKind::HttpBridge)
        .count();
    let _ = writeln!(s3, "- Bridges: pyo3={pyo3_count}, http_bridge={http_count}");
    let mut eps: Vec<&GraphNode> = ir
        .nodes
        .iter()
        .filter(|n| {
            matches!(
                n.kind,
                NodeKind::Route | NodeKind::McpTool | NodeKind::PyO3Bridge
            ) || (n.kind == NodeKind::File && n.fan_in == 0 && n.fan_out > 0)
        })
        .collect();
    eps.sort_by(|a, b| b.fan_out.cmp(&a.fan_out).then_with(|| a.id.cmp(&b.id)));
    if !eps.is_empty() {
        let ep_list: Vec<String> = eps
            .iter()
            .take(tier.max_entrypoints)
            .map(|n| inline_trunc(&n.label, 80))
            .collect();
        let more = eps.len().saturating_sub(tier.max_entrypoints);
        let _ = writeln!(
            s3,
            "- Entrypoints: {}{}",
            ep_list.join(", "),
            more_suffix(more)
        );
    }
    if !ir.external_systems.is_empty() {
        let ext_list: Vec<String> = ir
            .external_systems
            .iter()
            .take(tier.max_externals)
            .map(|e| {
                format!(
                    "{}({})",
                    inline_trunc(&e.name, 40),
                    inline_trunc(&e.category, 20)
                )
            })
            .collect();
        let more = ir.external_systems.len().saturating_sub(tier.max_externals);
        let _ = writeln!(
            s3,
            "- Externals: {}{}",
            ext_list.join(", "),
            more_suffix(more)
        );
    }
    let _ = writeln!(s3);

    // Priority 4: cycles / orphans / secrets / drift
    let mut s4 = String::new();
    let _ = writeln!(s4, "## Risks (Cycles, Orphans, Secrets, Drift)");
    let _ = writeln!(
        s4,
        "- Counts: cycles={}, orphans={}, dead_exports={}, test_only={}, dynamic={}, layer_violations={}, smells={}, drift={}",
        ir.cycles.len(),
        ir.orphans.len(),
        ir.dead_exports.len(),
        ir.test_only.len(),
        ir.possible_dynamic.len(),
        ir.layer_violations.len(),
        ir.code_smells.len(),
        config_drift_total(&ir.config_drift)
    );
    for cycle in ir.cycles.iter().take(tier.max_cycles) {
        let line = cycle
            .iter()
            .map(|c| inline_trunc(c, 48))
            .collect::<Vec<_>>()
            .join(" -> ");
        let _ = writeln!(s4, "- Cycle: {line}");
    }
    if ir.cycles.len() > tier.max_cycles {
        let _ = writeln!(
            s4,
            "- Cycles omitted: +{}",
            ir.cycles.len() - tier.max_cycles
        );
    }
    if !ir.orphans.is_empty() {
        let items: Vec<String> = ir
            .orphans
            .iter()
            .take(tier.max_orphans)
            .map(|o| inline_trunc(o, 64))
            .collect();
        let more = ir.orphans.len().saturating_sub(tier.max_orphans);
        let _ = writeln!(s4, "- Orphans: {}{}", items.join(", "), more_suffix(more));
    }
    if !ir.secret_findings.is_empty() {
        let _ = writeln!(s4, "- Secrets ({} redacted):", ir.secret_findings.len());
        for sf in ir.secret_findings.iter().take(tier.max_secrets) {
            let _ = writeln!(
                s4,
                "  - {}:{} var={} rule={} len={} {REDACTED_MARKER}",
                inline_trunc(&sf.file, 80),
                sf.line,
                inline_trunc(&sf.variable_name, 48),
                inline_trunc(&sf.rule_id, 48),
                sf.length
            );
        }
        let more = ir.secret_findings.len().saturating_sub(tier.max_secrets);
        if more > 0 {
            let _ = writeln!(s4, "  - (+{more} more redacted findings)");
        }
    }
    if !ir.config_drift.missing_in_env_example.is_empty() {
        let items: Vec<String> = ir
            .config_drift
            .missing_in_env_example
            .iter()
            .take(tier.max_drift)
            .map(|k| inline_trunc(k, 48))
            .collect();
        let more = ir
            .config_drift
            .missing_in_env_example
            .len()
            .saturating_sub(tier.max_drift);
        let _ = writeln!(
            s4,
            "- Missing env template keys: {}{}",
            items.join(", "),
            more_suffix(more)
        );
    }
    if !ir.config_drift.declared_unused_deps.is_empty() {
        let items: Vec<String> = ir
            .config_drift
            .declared_unused_deps
            .iter()
            .take(tier.max_drift)
            .map(|k| inline_trunc(k, 48))
            .collect();
        let more = ir
            .config_drift
            .declared_unused_deps
            .len()
            .saturating_sub(tier.max_drift);
        let _ = writeln!(
            s4,
            "- Unused declared deps: {}{}",
            items.join(", "),
            more_suffix(more)
        );
    }
    let _ = writeln!(s4);

    // Priority 5: top hotspots & god files
    let mut s5 = String::new();
    let _ = writeln!(s5, "## Hotspots");
    if ir.hotspots.is_empty() && ir.untested_hotspots.is_empty() && ir.god_files.is_empty() {
        let _ = writeln!(s5, "- None flagged.");
    } else {
        for h in ir.hotspots.iter().take(tier.max_hotspots) {
            let _ = writeln!(s5, "- {}", inline_trunc(h, 120));
        }
        for uh in ir.untested_hotspots.iter().take(tier.max_hotspots) {
            let _ = writeln!(
                s5,
                "- Untested: {} (fan_in={}, cc={}, risk={})",
                inline_trunc(&uh.file, 80),
                uh.fan_in,
                uh.max_complexity,
                uh.risk_score
            );
        }
        for gf in ir.god_files.iter().take(tier.max_god_files) {
            let _ = writeln!(
                s5,
                "- God file: {} (loc={}, fan_out={}, cc={})",
                inline_trunc(&gf.file, 80),
                gf.loc,
                gf.fan_out,
                gf.max_complexity
            );
        }
    }
    let _ = writeln!(s5);

    // Priority 6: contracts summary
    let mut s6 = String::new();
    let _ = writeln!(s6, "## Contracts Summary");
    let _ = writeln!(
        s6,
        "- Entities: {}, Routes: {}, Config keys: {}, State models: {}",
        ir.entities.len(),
        ir.routes.len(),
        ir.config_keys.len(),
        ir.state_models.len()
    );
    if !ir.entities.is_empty() {
        let items: Vec<String> = ir
            .entities
            .iter()
            .take(tier.max_entities)
            .map(|e| format!("{}({}f)", inline_trunc(&e.name, 40), e.fields.len()))
            .collect();
        let more = ir.entities.len().saturating_sub(tier.max_entities);
        let _ = writeln!(
            s6,
            "- Top entities: {}{}",
            items.join(", "),
            more_suffix(more)
        );
    }
    if !ir.routes.is_empty() {
        let items: Vec<String> = ir
            .routes
            .iter()
            .take(tier.max_routes)
            .map(|r| {
                format!(
                    "{} {}",
                    inline_trunc(&r.method, 12),
                    inline_trunc(&r.path, 48)
                )
            })
            .collect();
        let more = ir.routes.len().saturating_sub(tier.max_routes);
        let _ = writeln!(
            s6,
            "- Top routes: {}{}",
            items.join(", "),
            more_suffix(more)
        );
    }

    [s1, s2, s3, s4, s5, s6]
}

// ---------------------------------------------------------------------------
// 9. PROJECT_SUMMARY.txt
// ---------------------------------------------------------------------------

fn render_project_summary(ir: &ProjectGraphIR) -> String {
    let mut out = String::new();
    let files = file_nodes_of(ir);
    let badge = format_delta_badge(ir.delta.as_ref());
    let langs = if ir.languages.is_empty() {
        "none detected".to_owned()
    } else {
        ir.languages.join(", ")
    };

    let _ = writeln!(
        out,
        "UNDOCY PROJECT SUMMARY: {}",
        inline_text(&ir.project_slug)
    );
    let _ = writeln!(out, "Root:     {}", inline_text(&ir.project_root));
    let _ = writeln!(
        out,
        "Analyzed: {} (schema {})",
        inline_text(&ir.analyzed_at),
        inline_text(&ir.schema_version)
    );
    let _ = writeln!(out, "Langs:    {}", inline_text(&langs));
    let _ = writeln!(out);
    let _ = writeln!(out, "HEALTH SCORES (delta: {badge})");
    let _ = writeln!(
        out,
        "  overall={} doc={} wiring={} coupling={} quality={} safety={} tests={}",
        ir.health.overall_score,
        ir.health.doc_score,
        ir.health.wiring_score,
        ir.health.coupling_score,
        ir.health.quality_score,
        ir.health.safety_score,
        ir.health.test_coverage_score
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "PROJECT TREE ({} files)", files.len());
    render_plain_tree(&mut out, &files);
    let _ = writeln!(out);
    let _ = writeln!(out, "TOP ISSUES");
    let _ = writeln!(
        out,
        "  cycles={} orphans={} dead_exports={} test_only={} dynamic={} layer_violations={}",
        ir.cycles.len(),
        ir.orphans.len(),
        ir.dead_exports.len(),
        ir.test_only.len(),
        ir.possible_dynamic.len(),
        ir.layer_violations.len()
    );
    let _ = writeln!(
        out,
        "  god_files={} untested_hotspots={} smells={} unused_imports={} dup_groups={}",
        ir.god_files.len(),
        ir.untested_hotspots.len(),
        ir.code_smells.len(),
        ir.unused_imports.len(),
        ir.duplicate_blocks.len()
    );
    let _ = writeln!(
        out,
        "  secrets_redacted={} config_drift={} externals={} state_models={}",
        ir.secret_findings.len(),
        config_drift_total(&ir.config_drift),
        ir.external_systems.len(),
        ir.state_models.len()
    );

    if !ir.cycles.is_empty() {
        let _ = writeln!(out, "  Cycles:");
        for c in ir.cycles.iter().take(5) {
            let _ = writeln!(
                out,
                "    - {}",
                c.iter()
                    .map(|x| inline_text(x))
                    .collect::<Vec<_>>()
                    .join(" -> ")
            );
        }
    }
    if !ir.orphans.is_empty() {
        let _ = writeln!(out, "  Orphans:");
        for o in ir.orphans.iter().take(5) {
            let _ = writeln!(out, "    - {}", inline_text(o));
        }
    }
    if !ir.secret_findings.is_empty() {
        let _ = writeln!(out, "  Secrets (redacted):");
        for sf in ir.secret_findings.iter().take(5) {
            let _ = writeln!(out, "    - {}", format_redacted_secret_line(sf));
        }
    }
    if !ir.untested_hotspots.is_empty() {
        let _ = writeln!(out, "  Untested Hotspots:");
        for uh in ir.untested_hotspots.iter().take(5) {
            let _ = writeln!(
                out,
                "    - {} (fan_in={}, cc={}, risk={})",
                inline_text(&uh.file),
                uh.fan_in,
                uh.max_complexity,
                uh.risk_score
            );
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "REPORTS: PROJECT_OVERVIEW.md | WIRING_GRAPH.md | CALL_FLOW.md | DATA_CONTRACTS.md | STATE_MODELS.md | AUDIT_REPORT.md | PROJECT_DIFF.md | AI_CONTEXT.md | index.html"
    );
    out
}

fn render_plain_tree(out: &mut String, files: &[&GraphNode]) {
    if files.is_empty() {
        let _ = writeln!(out, "  (no files)");
        return;
    }
    let mut dirs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in files {
        let path = if node.file.is_empty() {
            node.label.as_str()
        } else {
            node.file.as_str()
        };
        let norm = normalize_rel(path);
        let dir = top_dir_of(&norm, &node.language);
        let entry_name = if let Some((_, rest)) = norm.split_once('/') {
            rest.to_owned()
        } else {
            norm
        };
        dirs.entry(dir).or_default().push(entry_name);
    }

    let mut emitted = 0usize;
    let mut omitted = 0usize;
    for (dir, mut names) in dirs {
        names.sort();
        if emitted < MAX_SUMMARY_TREE_LINES {
            let _ = writeln!(out, "  {}/", inline_text(&dir));
            emitted += 1;
        } else {
            omitted += names.len();
            continue;
        }
        for name in names {
            if emitted < MAX_SUMMARY_TREE_LINES {
                let _ = writeln!(out, "    - {}", inline_text(&name));
                emitted += 1;
            } else {
                omitted += 1;
            }
        }
    }
    if omitted > 0 {
        let _ = writeln!(out, "  ... (+{omitted} more files)");
    }
}

// ---------------------------------------------------------------------------
// Shared formatting and sanitization helpers
// ---------------------------------------------------------------------------

fn normalize_scope(scope: &str) -> &'static str {
    match scope.trim().to_ascii_lowercase().as_str() {
        "meso" => "meso",
        "micro" => "micro",
        _ => "macro",
    }
}

fn normalize_rel(path: &str) -> String {
    path.trim().replace('\\', "/")
}

fn top_dir_of(file: &str, language: &str) -> String {
    let norm = normalize_rel(file);
    if norm.is_empty() {
        if language.is_empty() {
            return "(root)".to_owned();
        }
        return format!("({language})");
    }
    if let Some((head, _)) = norm.split_once('/')
        && !head.is_empty()
    {
        return head.to_owned();
    }
    "(root)".to_owned()
}

fn node_style_class(node: &GraphNode) -> StyleClass {
    if node.kind == NodeKind::ExternalSystem {
        StyleClass::External
    } else if node.wiring_status == WiringStatus::OrphanFile {
        StyleClass::Orphan
    } else if node.wiring_status == WiringStatus::PossibleDynamic {
        StyleClass::PossibleDynamic
    } else if node.wiring_status == WiringStatus::TestOnly {
        StyleClass::TestOnly
    } else if node.runtime_verified {
        StyleClass::Verified
    } else {
        StyleClass::None
    }
}

fn escape_mermaid_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_space = false;
    for ch in raw.chars() {
        let mapped = match ch {
            '"' | '`' => '\'',
            ':' => '-',
            '|' | '\\' => '/',
            ';' => ',',
            '[' | ']' | '(' | ')' | '{' | '}' | '<' | '>' | '#' | '\r' | '\n' | '\t' => ' ',
            other => other,
        };
        if mapped == ' ' {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(mapped);
            last_space = false;
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "node".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn sanitize_er_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    let mut last_us = false;
    for ch in raw.chars() {
        let keep = ch.is_ascii_alphanumeric() || ch == '_';
        if keep {
            out.push(ch);
            last_us = ch == '_';
        } else if !last_us && !out.is_empty() {
            out.push('_');
            last_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        return "E_Entity".to_owned();
    }
    if out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert_str(0, "E_");
    }
    out
}

fn sanitize_er_type(raw: &str) -> String {
    let sanitized = sanitize_er_ident(raw);
    if sanitized == "E_Entity" && raw.trim().is_empty() {
        "any_type".to_owned()
    } else {
        sanitized
    }
}

fn sanitize_fenced_mermaid(raw: &str) -> String {
    let mut safe_lines = Vec::new();
    for line in raw.replace("```", "'''").lines() {
        let trimmed = line.trim_start();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("%%{") || lower.starts_with("click ") || lower.contains("javascript:")
        {
            continue;
        }
        safe_lines.push(line.replace('<', "&lt;"));
    }
    safe_lines.join("\n")
}

fn inline_text(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ")
        .replace('`', "'")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .trim()
        .to_owned()
}

fn inline_trunc(raw: &str, max_bytes: usize) -> String {
    let cleaned = inline_text(raw);
    truncate_utf8_bytes(&cleaned, max_bytes).to_owned()
}

fn md_cell(raw: &str) -> String {
    inline_text(raw).replace('\\', "\\\\").replace('|', "\\|")
}

fn format_redacted_secret_line(sf: &SecretFinding) -> String {
    format!(
        "{}:{} var={} rule={} len={} {REDACTED_MARKER}",
        inline_text(&sf.file),
        sf.line,
        inline_text(&sf.variable_name),
        inline_text(&sf.rule_id),
        sf.length
    )
}

fn format_delta_badge(delta: Option<&ProjectDelta>) -> String {
    match delta {
        None => "baseline".to_owned(),
        Some(d) if d.baseline_only => "baseline".to_owned(),
        Some(d) if d.health_delta > 0 => format!("+{}", d.health_delta),
        Some(d) if d.health_delta < 0 => format!("{}", d.health_delta),
        Some(_) => "0".to_owned(),
    }
}

fn config_drift_total(drift: &ConfigDriftSummary) -> usize {
    drift.missing_in_env_example.len()
        + drift.unused_in_env_example.len()
        + drift.declared_unused_deps.len()
}

fn side_effect_label(kind: SideEffectKind) -> &'static str {
    match kind {
        SideEffectKind::FilesystemWrite => "filesystem_write",
        SideEffectKind::NetworkEgress => "network_egress",
        SideEffectKind::SubprocessExec => "subprocess_exec",
        SideEffectKind::EnvRead => "env_read",
        SideEffectKind::NativeFfi => "native_ffi",
        SideEffectKind::GlobalMutation => "global_mutation",
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "high" | "critical" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn write_string_list_section(out: &mut String, heading: &str, items: &[String]) {
    let _ = writeln!(out, "{heading}");
    let _ = writeln!(out);
    if items.is_empty() {
        let _ = writeln!(out, "None detected.");
    } else {
        for item in items {
            let _ = writeln!(out, "- `{}`", inline_text(item));
        }
    }
    let _ = writeln!(out);
}

fn join_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items
            .iter()
            .map(|s| format!("`{}`", inline_text(s)))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn more_suffix(more: usize) -> String {
    if more > 0 {
        format!(" (+{more} more)")
    } else {
        String::new()
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_ir::{
        CodeSmell, ConfigKeyContract, ContractField, DuplicateGroup, DuplicateOccurrence,
        ExternalSystem, GodFileFinding, HealthBreakdown, LayerViolation, RouteContract,
        StateModelSummary, UntestedHotspot, UnusedImport,
    };
    use crate::manifest::SideEffectHint;

    fn sample_file_node(id: &str, file: &str, status: WiringStatus, verified: bool) -> GraphNode {
        GraphNode {
            id: id.to_owned(),
            label: file.to_owned(),
            kind: NodeKind::File,
            language: "rust".to_owned(),
            file: file.to_owned(),
            line: 0,
            loc: 40,
            wiring_status: status,
            exported: false,
            has_docs: true,
            has_tests: true,
            complexity: 5,
            max_nesting: 2,
            fan_in: 1,
            fan_out: 1,
            runtime_verified: verified,
            covered_by_sessions: if verified {
                vec!["sess-1".to_owned()]
            } else {
                Vec::new()
            },
        }
    }

    fn rich_ir() -> ProjectGraphIR {
        let mut ir = ProjectGraphIR::empty(
            "demo-poly".to_owned(),
            "L:/work/demo-poly".to_owned(),
            "2026-12-19T15:30:00Z".to_owned(),
        );
        ir.workspace_digest = "abcdef0123456789".to_owned();
        ir.languages = vec!["rust".to_owned(), "python".to_owned(), "pyo3".to_owned()];
        ir.hub_dir = "C:/Users/dev/.undocy/demo-poly".to_owned();
        ir.health = HealthBreakdown {
            overall_score: 82,
            doc_score: 75,
            wiring_score: 80,
            coupling_score: 88,
            quality_score: 85,
            safety_score: 78,
            test_coverage_score: 84,
        };
        ir.nodes = vec![
            sample_file_node("file:src/main.rs", "src/main.rs", WiringStatus::Wired, true),
            sample_file_node("file:src/api.rs", "src/api.rs", WiringStatus::Wired, false),
            sample_file_node(
                "file:py/app.py",
                "py/app.py",
                WiringStatus::PossibleDynamic,
                false,
            ),
            sample_file_node(
                "file:src/dead.rs",
                "src/dead.rs",
                WiringStatus::OrphanFile,
                false,
            ),
            sample_file_node(
                "file:tests/t.rs",
                "tests/t.rs",
                WiringStatus::TestOnly,
                false,
            ),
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
                to: "file:src/api.rs".to_owned(),
                kind: EdgeKind::Import,
                file: "src/main.rs".to_owned(),
                line: 1,
                in_cycle: true,
                layer_violation: false,
                runtime_verified: true,
            },
            GraphEdge {
                from: "file:src/api.rs".to_owned(),
                to: "file:src/main.rs".to_owned(),
                kind: EdgeKind::Call,
                file: "src/api.rs".to_owned(),
                line: 10,
                in_cycle: true,
                layer_violation: false,
                runtime_verified: false,
            },
            GraphEdge {
                from: "file:py/app.py".to_owned(),
                to: "file:src/api.rs".to_owned(),
                kind: EdgeKind::PyO3Link,
                file: "py/app.py".to_owned(),
                line: 3,
                in_cycle: false,
                layer_violation: false,
                runtime_verified: true,
            },
            GraphEdge {
                from: "file:src/api.rs".to_owned(),
                to: "ext:postgres".to_owned(),
                kind: EdgeKind::ExternalUse,
                file: "src/api.rs".to_owned(),
                line: 20,
                in_cycle: false,
                layer_violation: false,
                runtime_verified: false,
            },
        ];
        ir.cycles = vec![vec!["src/api.rs".to_owned(), "src/main.rs".to_owned()]];
        ir.orphans = vec!["src/dead.rs".to_owned()];
        ir.dead_exports = vec!["src/api.rs::unused_fn".to_owned()];
        ir.test_only = vec!["tests/t.rs".to_owned()];
        ir.possible_dynamic = vec!["py/app.py".to_owned()];
        ir.layer_violations = vec![LayerViolation {
            from: "core/math.rs".to_owned(),
            to: "server/http.rs".to_owned(),
            rule: "domain must not depend on server".to_owned(),
        }];
        ir.hotspots = vec!["src/api.rs (fan_in=2, fan_out=2, complexity=12)".to_owned()];
        ir.untested_hotspots = vec![UntestedHotspot {
            file: "src/api.rs".to_owned(),
            fan_in: 2,
            max_complexity: 12,
            risk_score: 24,
        }];
        ir.god_files = vec![GodFileFinding {
            file: "src/api.rs".to_owned(),
            loc: 900,
            fan_out: 18,
            max_complexity: 30,
        }];
        ir.code_smells = vec![CodeSmell {
            rule_id: "rs_unwrap".to_owned(),
            severity: "medium".to_owned(),
            file: "src/api.rs".to_owned(),
            line: 42,
            message: "avoid unwrap | handle errors".to_owned(),
        }];
        ir.unused_imports = vec![UnusedImport {
            name: "std::fmt".to_owned(),
            file: "src/dead.rs".to_owned(),
            line: 1,
        }];
        ir.duplicate_blocks = vec![DuplicateGroup {
            hash: "deadbeef".to_owned(),
            token_count: 32,
            occurrences: vec![DuplicateOccurrence {
                file: "src/api.rs".to_owned(),
                symbol: "helper_a".to_owned(),
                line: 15,
            }],
        }];
        ir.secret_findings = vec![SecretFinding {
            rule_id: "hardcoded_password_literal".to_owned(),
            file: "src/cfg.rs".to_owned(),
            line: 9,
            variable_name: "db_pass".to_owned(),
            length: 14,
            masked_hint: "MUST_NEVER_LEAK_HINT".to_owned(),
        }];
        ir.config_drift.missing_in_env_example = vec!["API_SECRET".to_owned()];
        ir.config_drift.unused_in_env_example = vec!["LEGACY_FLAG".to_owned()];
        ir.config_drift.declared_unused_deps = vec!["unused-crate".to_owned()];
        ir.config_drift.exposed_ports = vec!["8080".to_owned()];
        ir.entities = vec![
            ContractEntity {
                id: "src/api.rs::Order".to_owned(),
                name: "Order".to_owned(),
                kind: "struct".to_owned(),
                language: "rust".to_owned(),
                file: "src/api.rs".to_owned(),
                line: 5,
                fields: vec![ContractField {
                    name: "id".to_owned(),
                    type_expr: "Option<Vec<String>>".to_owned(),
                    optional: true,
                }],
                related_entities: vec!["User".to_owned()],
            },
            ContractEntity {
                id: "src/api.rs::User".to_owned(),
                name: "User".to_owned(),
                kind: "struct".to_owned(),
                language: "rust".to_owned(),
                file: "src/api.rs".to_owned(),
                line: 15,
                fields: vec![ContractField {
                    name: "name".to_owned(),
                    type_expr: "String".to_owned(),
                    optional: false,
                }],
                related_entities: Vec::new(),
            },
        ];
        ir.routes = vec![RouteContract {
            method: "POST".to_owned(),
            path: "/orders".to_owned(),
            handler: "create_order".to_owned(),
            language: "rust".to_owned(),
            file: "src/api.rs".to_owned(),
            line: 55,
        }];
        ir.config_keys = vec![ConfigKeyContract {
            key: "API_SECRET".to_owned(),
            read_in_files: vec!["src/cfg.rs".to_owned()],
            in_env_template: false,
            in_docker: true,
        }];
        ir.external_systems = vec![ExternalSystem {
            id: "ext:postgres".to_owned(),
            name: "PostgreSQL".to_owned(),
            category: "database".to_owned(),
            detected_in: vec!["docker-compose.yml".to_owned()],
        }];
        ir.side_effects = vec![SideEffectHint {
            kind: SideEffectKind::EnvRead,
            file: "src/cfg.rs".to_owned(),
            line: 4,
            detail: "std::env::var(API_SECRET)".to_owned(),
        }];
        ir
    }

    fn find_file<'a>(bundle: &'a [RenderedReportFile], name: &str) -> &'a RenderedReportFile {
        bundle
            .iter()
            .find(|f| f.rel_path == name)
            .unwrap_or_else(|| panic!("missing report file {name}"))
    }

    fn count_mermaid_node_defs(mermaid: &str) -> usize {
        mermaid
            .lines()
            .filter(|line| {
                let t = line.trim();
                t.starts_with("n_") && (t.contains("[\"") || t.contains("(\""))
            })
            .count()
    }

    #[test]
    fn bundle_returns_exact_nine_files_in_order() {
        let ir = rich_ir();
        let bundle = render_report_bundle(&ir, "macro", None);
        let names: Vec<&str> = bundle.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "PROJECT_OVERVIEW.md",
                "WIRING_GRAPH.md",
                "CALL_FLOW.md",
                "DATA_CONTRACTS.md",
                "STATE_MODELS.md",
                "AUDIT_REPORT.md",
                "PROJECT_DIFF.md",
                "AI_CONTEXT.md",
                "PROJECT_SUMMARY.txt",
            ]
        );
        for file in &bundle {
            assert!(
                !file.content.trim().is_empty(),
                "{} was empty",
                file.rel_path
            );
            assert!(
                !file.content.contains("http://") && !file.content.contains("https://"),
                "unexpected external URL in {}",
                file.rel_path
            );
        }
        assert_eq!(
            find_file(&bundle, "PROJECT_SUMMARY.txt").mime_type,
            MIME_TEXT
        );
        assert_eq!(
            find_file(&bundle, "PROJECT_OVERVIEW.md").mime_type,
            MIME_MARKDOWN
        );
    }

    #[test]
    fn mermaid_escapes_special_chars_and_disambiguates_ids() {
        let mut ir = ProjectGraphIR::empty(
            "esc".to_owned(),
            "/tmp/esc".to_owned(),
            "2026-12-19T15:30:00Z".to_owned(),
        );
        let tricky = "a\"b:c[d](e){f}<g>|h\ni`j";
        let mut n1 = sample_file_node("file:src/a-b.rs", "src/a-b.rs", WiringStatus::Wired, false);
        n1.label = tricky.to_owned();
        let n2 = sample_file_node(
            "file:src/a_b.rs",
            "src/a_b.rs",
            WiringStatus::OrphanFile,
            false,
        );
        ir.nodes = vec![n1, n2];

        let mermaid = render_mermaid_wiring(&ir, "unknown_scope", None);
        assert!(mermaid.starts_with("flowchart LR"));
        assert!(!mermaid.contains("```"));
        assert!(mermaid.contains("classDef orphan stroke:#dc2626,stroke-width:2px"));
        assert!(mermaid.contains("classDef possible_dynamic stroke:#d97706,stroke-dasharray:5 5"));
        assert!(mermaid.contains("classDef verified stroke:#16a34a,stroke-width:3px"));
        assert!(mermaid.contains("classDef test_only stroke:#64748b,stroke-dasharray:3 3"));
        assert!(mermaid.contains("classDef external stroke:#2563eb"));

        let label_line = mermaid
            .lines()
            .find(|l| l.trim().starts_with("n_file_src_a_b_rs[\""))
            .expect("node line present");
        let start = label_line.find("[\"").expect("open") + 2;
        let end = label_line.rfind("\"]").expect("close");
        let inner = &label_line[start..end];
        for forbidden in [
            '"', ':', '[', ']', '(', ')', '{', '}', '<', '>', '|', '\n', '\r', '`',
        ] {
            assert!(
                !inner.contains(forbidden),
                "forbidden char {forbidden:?} in {inner:?}"
            );
        }
        assert_eq!(count_mermaid_node_defs(&mermaid), 2);
        assert!(mermaid.contains("n_file_src_a_b_rs_2"));
    }

    #[test]
    fn giant_repo_auto_clusters_and_caps_at_60_nodes() {
        let mut ir = ProjectGraphIR::empty(
            "huge".to_owned(),
            "/tmp/huge".to_owned(),
            "2026-12-19T15:30:00Z".to_owned(),
        );
        // 80 files across 80 unique top-level dirs forces clustering AND overflow capping.
        for i in 0..80usize {
            let file = format!("pkg_{i:02}/mod_{i:02}.rs");
            let id = format!("file:{file}");
            ir.nodes.push(sample_file_node(
                &id,
                &file,
                WiringStatus::Wired,
                i % 5 == 0,
            ));
            if i > 0 {
                ir.edges.push(GraphEdge {
                    from: format!("file:pkg_{:02}/mod_{:02}.rs", i - 1, i - 1),
                    to: id,
                    kind: EdgeKind::Import,
                    file: format!("pkg_{:02}/mod_{:02}.rs", i - 1, i - 1),
                    line: 1,
                    in_cycle: i == 1,
                    layer_violation: false,
                    runtime_verified: false,
                });
            }
        }
        let mermaid = render_mermaid_wiring(&ir, "macro", None);
        assert_eq!(count_mermaid_node_defs(&mermaid), MAX_MERMAID_NODES);
        assert!(mermaid.contains("%% overflow: 20 additional nodes omitted"));
        assert!(mermaid.contains("auto-clustered 80 files"));

        let bundle = render_report_bundle(&ir, "macro", None);
        let wiring_md = &find_file(&bundle, "WIRING_GRAPH.md").content;
        assert!(wiring_md.contains("## Per-Directory Sub-Diagrams"));
        assert!(wiring_md.contains("Overflow Note"));
    }

    #[test]
    fn ai_context_respects_10240_byte_cap_with_multibyte_utf8() {
        let mut ir = rich_ir();
        ir.project_root = "L:/โครงการ/ทดสอบ/".repeat(400);
        for i in 0..300usize {
            let path = format!("โมดูล_{i:03}/ไฟล์ทดสอบ_{i:03}.rs");
            ir.nodes.push(sample_file_node(
                &format!("file:{path}"),
                &path,
                WiringStatus::OrphanFile,
                false,
            ));
            ir.orphans.push(path.clone());
            ir.cycles.push(vec![path.clone(), "src/main.rs".to_owned()]);
            ir.hotspots
                .push(format!("{path} (fan_in={i}, complexity=99)"));
            ir.secret_findings.push(SecretFinding {
                rule_id: "hardcoded_token".to_owned(),
                file: path.clone(),
                line: i as u32 + 1,
                variable_name: format!("tok_{i}"),
                length: 32,
                masked_hint: "SUPER_SECRET_RAW_VALUE".to_owned(),
            });
            ir.config_drift
                .missing_in_env_example
                .push(format!("ENV_KEY_{i:03}"));
            ir.entities.push(ContractEntity {
                id: format!("{path}::Model{i}"),
                name: format!("Model{i}"),
                kind: "struct".to_owned(),
                language: "rust".to_owned(),
                file: path,
                line: 1,
                fields: Vec::new(),
                related_entities: Vec::new(),
            });
        }
        let bundle = render_report_bundle(&ir, "macro", None);
        let ai = &find_file(&bundle, "AI_CONTEXT.md").content;
        assert!(
            ai.len() <= MAX_AI_CONTEXT_BYTES,
            "AI_CONTEXT.md exceeded cap: {} bytes",
            ai.len()
        );
        assert!(ai.contains("# AI Context Brief:"));
        assert!(ai.contains("[REDACTED]"));
        assert!(!ai.contains("SUPER_SECRET_RAW_VALUE"));
    }

    #[test]
    fn overview_contains_c4_context_and_diff_handles_baseline_vs_delta() {
        let mut ir = rich_ir();
        let b0 = render_report_bundle(&ir, "macro", None);
        let overview = &find_file(&b0, "PROJECT_OVERVIEW.md").content;
        assert!(overview.contains("## Macro C4 Context Diagram"));
        assert!(overview.contains("PostgreSQL - database"));
        assert!(overview.contains("index.html"));
        assert!(
            find_file(&b0, "PROJECT_DIFF.md")
                .content
                .contains("Baseline First Run")
        );
        assert!(
            find_file(&b0, "STATE_MODELS.md")
                .content
                .contains("Static-only run")
        );

        ir.delta = Some(ProjectDelta {
            baseline_only: true,
            ..ProjectDelta::default()
        });
        let b1 = render_report_bundle(&ir, "macro", None);
        assert!(
            find_file(&b1, "PROJECT_DIFF.md")
                .content
                .contains("Baseline First Run")
        );

        ir.delta = Some(ProjectDelta {
            baseline_only: false,
            previous_analyzed_at: Some("2026-12-18T10:00:00Z".to_owned()),
            added_files: vec!["src/new.rs".to_owned()],
            removed_files: vec!["src/old.rs".to_owned()],
            new_cycles: vec![vec!["src/a.rs".to_owned(), "src/b.rs".to_owned()]],
            resolved_cycles: Vec::new(),
            new_orphans: vec!["src/new.rs".to_owned()],
            resolved_orphans: Vec::new(),
            new_dead_exports: Vec::new(),
            health_delta: -5,
            added_contracts: vec!["Order".to_owned()],
            removed_contracts: Vec::new(),
            new_env_keys: vec!["API_SECRET".to_owned()],
            new_secrets: vec!["src/cfg.rs:9 (1 finding)".to_owned()],
        });
        ir.state_models.push(StateModelSummary {
            session_id: "s-42".to_owned(),
            target_id: "py:app".to_owned(),
            state_count: 3,
            transition_count: 4,
            anomaly_count: 0,
            mermaid: "stateDiagram-v2\n    [*] --> Idle\n    Idle --> Active".to_owned(),
        });

        let b2 = render_report_bundle(&ir, "macro", None);
        let diff = &find_file(&b2, "PROJECT_DIFF.md").content;
        assert!(diff.contains("`-5`"));
        assert!(diff.contains("src/new.rs"));
        assert!(diff.contains("src/old.rs"));
        assert!(diff.contains("[REDACTED]"));
        assert!(
            find_file(&b2, "PROJECT_OVERVIEW.md")
                .content
                .contains("`-5`")
        );
        assert!(
            find_file(&b2, "STATE_MODELS.md")
                .content
                .contains("Idle --> Active")
        );
    }

    #[test]
    fn secret_findings_are_strictly_redacted_across_all_reports() {
        let ir = rich_ir();
        let bundle = render_report_bundle(&ir, "macro", None);
        for file in &bundle {
            assert!(
                !file.content.contains("MUST_NEVER_LEAK_HINT"),
                "unredacted hint leaked into {}",
                file.rel_path
            );
        }
        let audit = &find_file(&bundle, "AUDIT_REPORT.md").content;
        assert!(audit.contains("src/cfg.rs:9"));
        assert!(audit.contains("db_pass"));
        assert!(audit.contains("hardcoded_password_literal"));
        assert!(audit.contains("14"));
        assert!(audit.contains("[REDACTED]"));

        let call_flow = &find_file(&bundle, "CALL_FLOW.md").content;
        assert!(call_flow.contains("sequenceDiagram"));
        assert!(call_flow.contains("PyO3Link"));

        let contracts = &find_file(&bundle, "DATA_CONTRACTS.md").content;
        assert!(contracts.contains("erDiagram"));
        assert!(contracts.contains("Order }o--o{ User : refs"));
        assert!(contracts.contains("API_SECRET"));
        assert!(contracts.contains("8080"));
    }

    #[test]
    fn meso_and_micro_scopes_focus_properly() {
        let ir = rich_ir();
        let meso = render_mermaid_wiring(&ir, "meso", Some("src/api"));
        assert!(meso.contains("src/api.rs"));
        assert!(meso.contains("src/main.rs"));
        assert!(meso.contains("ext:postgres") || meso.contains("n_ext_postgres"));
        assert!(!meso.contains("src/dead.rs"));

        let micro = render_mermaid_wiring(&ir, "micro", Some("src/api.rs"));
        assert!(micro.contains("src/api.rs"));
        assert!(micro.contains("-.->|cycle|"));
        assert!(micro.contains("linkStyle"));
        assert!(!micro.contains("src/dead.rs"));
    }
}
