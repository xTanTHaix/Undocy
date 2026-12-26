//! Workspace-first incremental static discovery engine, polyglot wiring mapper,
//! quality/drift/secret auditor, and centralized report hub for Undocy.

#![forbid(unsafe_code)]

pub mod alphabet_synth;
pub mod call_graph;
pub mod config_analyzer;
pub mod contract_extractor;
pub mod graph_ir;
pub mod health_score;
pub mod html_viewer;
pub mod import_graph;
pub mod js_ts_analyzer;
pub mod manifest;
pub mod pyo3_bridge;
pub mod python_analyzer;
pub mod quality_audit;
pub mod report_renderer;
pub mod reset_detector;
pub mod rust_analyzer;
pub mod secret_guard;
pub mod snapshot_diff;
pub mod watcher;
pub mod wiring_audit;
pub mod workspace_hub;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use ignore::WalkBuilder;

pub use alphabet_synth::{AbstractionLevel, synthesize_candidate_alphabet};
pub use call_graph::{append_call_edges, compute_impact_radius};
pub use config_analyzer::{ConfigFacts, DeclaredDep, TsPathAlias};
pub use contract_extractor::extract_contracts;
pub use graph_ir::{
    GRAPH_IR_SCHEMA_VERSION, GraphEdge, GraphNode, HealthBreakdown, ImpactReport, ProjectDelta,
    ProjectGraphIR, StateModelSummary, WiringStatus,
};
pub use health_score::compute_health_breakdown;
pub use import_graph::build_import_graph;
pub use js_ts_analyzer::JsTsAnalyzer;
pub use manifest::{
    ArchaeologyManifest, DiscoverError, ExtractedAction, ExtractedParam, FileAnalysis, Hotspot,
    NormalizerRuleHint, ProposedAlphabet, PyO3Link, QuarantineRecommendation, ResetStrategy,
    RootSource, RustPyO3Export, SideEffectHint, SideEffectKind, TargetEntry, TargetKind,
    blake3_hex, normalize_rel_path, strip_utf8_bom,
};
pub use pyo3_bridge::link_pyo3_bridges;
pub use python_analyzer::PythonAnalyzer;
pub use quality_audit::run_quality_audit;
pub use reset_detector::detect_reset_strategy;
pub use rust_analyzer::{CargoManifestInfo, RustAnalyzer};
pub use secret_guard::{scan_file_for_secrets, scan_source_for_secrets};
pub use snapshot_diff::compute_project_delta;
pub use watcher::{
    IGNORED_DIR_NAMES, WorkspaceWatcher, is_forbidden_env_file, is_ignored_path, is_relevant_source,
};
pub use wiring_audit::audit_wiring;
pub use workspace_hub::{
    AnalysisLogEntry, DeleteProjectResult, HubRegistry, MAX_LOG_BYTES, MAX_LOG_RETAINED_LINES,
    MAX_UI_PINS, ProjectMeta, ProjectWorkspace, UI_PREFS_FILENAME, UiPrefs, WORKSPACE_HOME_ENV,
    WorkspaceHub, path_to_file_url, rfc3339_now_utc, sanitize_slug, validate_safe_rel_path,
};

/// Stateful incremental scanner maintaining per-file analyses, config facts, masked secret
/// findings, the Turn-0 manifest, and the unified [`ProjectGraphIR`].
pub struct WorkspaceScanner {
    root: PathBuf,
    root_source: RootSource,
    py_analyzer: PythonAnalyzer,
    rs_analyzer: RustAnalyzer,
    js_ts_analyzer: JsTsAnalyzer,
    file_cache: BTreeMap<String, FileAnalysis>,
    secret_cache: BTreeMap<String, Vec<graph_ir::SecretFinding>>,
    config_facts: ConfigFacts,
    cargo_manifests: Vec<String>,
    manifest: Option<ArchaeologyManifest>,
    last_ir: Option<ProjectGraphIR>,
    hub_slug: String,
    hub_dir: String,
    hub_fallback: bool,
}

impl WorkspaceScanner {
    /// Initialize a scanner bound to `root`.
    ///
    /// # Errors
    /// Returns [`DiscoverError::InvalidRoot`] if `root` does not exist or is not a directory,
    /// or [`DiscoverError::GrammarInit`] if tree-sitter grammars fail to load.
    pub fn new(root: PathBuf, root_source: RootSource) -> Result<Self, DiscoverError> {
        if !root.is_dir() {
            return Err(DiscoverError::InvalidRoot {
                path: root.to_string_lossy().replace('\\', "/"),
                reason: "directory does not exist".to_owned(),
            });
        }
        Ok(Self {
            root,
            root_source,
            py_analyzer: PythonAnalyzer::new()?,
            rs_analyzer: RustAnalyzer::new()?,
            js_ts_analyzer: JsTsAnalyzer::new()?,
            file_cache: BTreeMap::new(),
            secret_cache: BTreeMap::new(),
            config_facts: ConfigFacts::default(),
            cargo_manifests: Vec::new(),
            manifest: None,
            last_ir: None,
            hub_slug: String::new(),
            hub_dir: String::new(),
            hub_fallback: false,
        })
    }

    /// Attach centralized [`WorkspaceHub`] identity metadata propagated into manifests and IRs.
    pub fn set_hub_identity(&mut self, slug: String, hub_dir: String, hub_fallback: bool) {
        self.hub_slug = slug;
        self.hub_dir = hub_dir;
        self.hub_fallback = hub_fallback;
    }

    /// Return the normalized workspace root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return parsed configuration facts from the latest scan.
    #[must_use]
    pub fn config_facts(&self) -> &ConfigFacts {
        &self.config_facts
    }

    /// Return the latest cached [`ArchaeologyManifest`], if scanned.
    #[must_use]
    pub fn cached_manifest(&self) -> Option<&ArchaeologyManifest> {
        self.manifest.as_ref()
    }

    /// Return the latest cached [`ProjectGraphIR`], if assembled.
    #[must_use]
    pub fn cached_ir(&self) -> Option<&ProjectGraphIR> {
        self.last_ir.as_ref()
    }

    /// Perform a full `.gitignore`-aware workspace scan (skipping `target/`, `node_modules/`,
    /// build trees, and real secret `.env*`/key files).
    ///
    /// # Errors
    /// Returns [`DiscoverError`] on fatal grammar or root failures. Unreadable individual files
    /// are recorded in `parse_warnings` instead of aborting the scan.
    pub fn scan_full(&mut self) -> Result<ArchaeologyManifest, DiscoverError> {
        let start = Instant::now();
        self.file_cache.clear();
        self.secret_cache.clear();
        self.config_facts = ConfigFacts::default();
        self.cargo_manifests.clear();

        let mut walker = WalkBuilder::new(&self.root);
        walker
            .hidden(false)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(true)
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
                let name = entry.file_name().to_str().unwrap_or("");
                !(is_dir && IGNORED_DIR_NAMES.contains(&name))
            });

        for result in walker.build() {
            let Ok(entry) = result else {
                continue;
            };
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let path = entry.path();
            self.ingest_path(path);
        }

        self.config_facts.finalize();
        let prev = self.last_ir.clone();
        let (manifest, ir) =
            self.assemble_outputs(start.elapsed().as_millis() as u64, prev.as_ref());
        self.manifest = Some(manifest.clone());
        self.last_ir = Some(ir);
        Ok(manifest)
    }

    /// Incrementally re-parse only the specified changed/deleted paths and rebuild manifest + IR.
    ///
    /// If any config manifest changed, config facts are re-walked cleanly so drift stays exact.
    ///
    /// # Errors
    /// Returns [`DiscoverError`] if initial full scan has not run yet and falls back cleanly.
    pub fn scan_incremental(
        &mut self,
        changed_paths: &[PathBuf],
    ) -> Result<ArchaeologyManifest, DiscoverError> {
        if self.manifest.is_none() {
            return self.scan_full();
        }
        let start = Instant::now();
        let mut config_dirty = false;
        for path in changed_paths {
            if is_ignored_path(path) {
                continue;
            }
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if is_forbidden_env_file(file_name) {
                continue;
            }
            if is_config_filename(file_name) {
                config_dirty = true;
                continue;
            }
            let rel = normalize_rel_path(&self.root, path);
            let is_regular_non_symlink = std::fs::symlink_metadata(path)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());
            if !is_regular_non_symlink {
                self.file_cache.remove(&rel);
                self.secret_cache.remove(&rel);
                continue;
            }
            self.ingest_source_file(path);
        }

        if config_dirty {
            self.rescan_configs_only();
        }

        let prev = self.last_ir.clone();
        let (manifest, ir) =
            self.assemble_outputs(start.elapsed().as_millis() as u64, prev.as_ref());
        self.manifest = Some(manifest.clone());
        self.last_ir = Some(ir);
        Ok(manifest)
    }

    /// Build or refresh the unified [`ProjectGraphIR`] optionally diffed against `previous`.
    ///
    /// # Errors
    /// Returns [`DiscoverError`] if initial scan fails.
    pub fn analyze_wiring(
        &mut self,
        previous: Option<&ProjectGraphIR>,
    ) -> Result<ProjectGraphIR, DiscoverError> {
        if self.manifest.is_none() {
            let _ = self.scan_full()?;
        }
        let effective_prev = previous.or(self.last_ir.as_ref());
        let (manifest, ir) = self.assemble_outputs(
            self.manifest.as_ref().map_or(0, |m| m.scan_duration_ms),
            effective_prev,
        );
        self.manifest = Some(manifest);
        self.last_ir = Some(ir.clone());
        Ok(ir)
    }

    /// Compute upstream/downstream blast-radius impact for `target`.
    ///
    /// # Errors
    /// Returns [`DiscoverError`] if initial scan fails.
    pub fn impact_analysis(
        &mut self,
        target: &str,
        direction: &str,
        max_depth: usize,
    ) -> Result<ImpactReport, DiscoverError> {
        if self.last_ir.is_none() {
            let _ = self.scan_full()?;
        }
        let ir = self
            .last_ir
            .as_ref()
            .ok_or_else(|| DiscoverError::UnknownTarget {
                target_id: target.to_owned(),
            })?;
        Ok(compute_impact_radius(ir, target, direction, max_depth))
    }

    /// Propose a bounded input alphabet for `target_id` from the latest manifest.
    ///
    /// # Errors
    /// Returns [`DiscoverError::UnknownTarget`] if `target_id` does not exist.
    pub fn propose_alphabet(
        &mut self,
        target_id: &str,
        max_actions: usize,
        abstraction: AbstractionLevel,
    ) -> Result<ProposedAlphabet, DiscoverError> {
        if self.manifest.is_none() {
            let _ = self.scan_full()?;
        }
        let manifest = self
            .manifest
            .as_ref()
            .ok_or_else(|| DiscoverError::UnknownTarget {
                target_id: target_id.to_owned(),
            })?;
        let target = manifest
            .targets
            .iter()
            .find(|t| t.target_id == target_id)
            .ok_or_else(|| DiscoverError::UnknownTarget {
                target_id: target_id.to_owned(),
            })?;
        Ok(synthesize_candidate_alphabet(
            target,
            max_actions,
            abstraction,
        ))
    }

    /// Look up a [`TargetEntry`] by `target_id`.
    #[must_use]
    pub fn find_target(&self, target_id: &str) -> Option<&TargetEntry> {
        self.manifest
            .as_ref()?
            .targets
            .iter()
            .find(|t| t.target_id == target_id)
    }

    /// Fuse live runtime session coverage and TTT state models into a [`ProjectGraphIR`].
    pub fn fuse_runtime_coverage(
        ir: &mut ProjectGraphIR,
        session_id: &str,
        covered_files: &[String],
        state_models: Vec<StateModelSummary>,
    ) {
        let covered_norm: BTreeSet<String> =
            covered_files.iter().map(|p| p.replace('\\', "/")).collect();
        let mut verified_nodes = BTreeSet::new();
        for node in &mut ir.nodes {
            if !node.file.is_empty() && covered_norm.contains(&node.file) {
                node.runtime_verified = true;
                if !node.covered_by_sessions.iter().any(|s| s == session_id) {
                    node.covered_by_sessions.push(session_id.to_owned());
                    node.covered_by_sessions.sort();
                }
                verified_nodes.insert(node.id.clone());
            }
        }
        for edge in &mut ir.edges {
            if verified_nodes.contains(&edge.from) && verified_nodes.contains(&edge.to) {
                edge.runtime_verified = true;
            }
        }
        for sm in state_models {
            if !ir
                .state_models
                .iter()
                .any(|x| x.session_id == sm.session_id)
            {
                ir.state_models.push(sm);
            }
        }
        ir.state_models
            .sort_by(|a, b| a.session_id.cmp(&b.session_id));
    }

    fn ingest_path(&mut self, path: &Path) {
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if is_forbidden_env_file(file_name) {
            return;
        }
        if file_name == "Cargo.toml" {
            if let Ok(info) = RustAnalyzer::parse_cargo_toml(path) {
                if let Some(lib_name) = info.lib_name {
                    self.cargo_manifests.push(lib_name);
                }
                self.cargo_manifests.push(info.package_name);
            }
            return;
        }
        if is_config_filename(file_name) {
            self.config_facts.parse_workspace_file(&self.root, path);
            return;
        }
        self.ingest_source_file(path);
    }

    fn ingest_source_file(&mut self, path: &Path) {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        let rel = normalize_rel_path(&self.root, path);
        let analyzed = match ext.as_deref() {
            Some("py") => Some(self.py_analyzer.analyze_file(&self.root, path)),
            Some("rs") => Some(self.rs_analyzer.analyze_file(&self.root, path)),
            Some("js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts") => {
                Some(self.js_ts_analyzer.analyze_file(&self.root, path))
            }
            _ => None,
        };
        if let Some(result) = analyzed {
            match result {
                Ok(analysis) => {
                    let secrets = scan_file_for_secrets(&rel, path);
                    if secrets.is_empty() {
                        self.secret_cache.remove(&rel);
                    } else {
                        self.secret_cache.insert(rel.clone(), secrets);
                    }
                    self.file_cache.insert(rel, analysis);
                }
                Err(e) => {
                    self.file_cache.insert(
                        rel.clone(),
                        FileAnalysis {
                            rel_path: rel,
                            parse_warning: Some(e.to_string()),
                            ..FileAnalysis::default()
                        },
                    );
                }
            }
        }
    }

    fn rescan_configs_only(&mut self) {
        self.config_facts = ConfigFacts::default();
        self.cargo_manifests.clear();
        let mut walker = WalkBuilder::new(&self.root);
        walker
            .hidden(false)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(true)
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                let is_dir = entry.file_type().is_some_and(|ft| ft.is_dir());
                let name = entry.file_name().to_str().unwrap_or("");
                !(is_dir && IGNORED_DIR_NAMES.contains(&name))
            });
        for entry in walker.build().flatten() {
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            let path = entry.path();
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if is_forbidden_env_file(file_name) {
                continue;
            }
            if file_name == "Cargo.toml" {
                if let Ok(info) = RustAnalyzer::parse_cargo_toml(path) {
                    if let Some(lib_name) = info.lib_name {
                        self.cargo_manifests.push(lib_name);
                    }
                    self.cargo_manifests.push(info.package_name);
                }
            } else if is_config_filename(file_name) {
                self.config_facts.parse_workspace_file(&self.root, path);
            }
        }
        self.config_facts.finalize();
    }

    fn assemble_outputs(
        &self,
        scan_duration_ms: u64,
        previous_ir: Option<&ProjectGraphIR>,
    ) -> (ArchaeologyManifest, ProjectGraphIR) {
        let mut languages = BTreeSet::new();
        let mut lang_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut parse_warnings = Vec::new();
        let mut targets = Vec::new();
        let mut hotspots = Vec::new();
        let mut owned_files: Vec<FileAnalysis> = Vec::with_capacity(self.file_cache.len());
        let mut hasher = blake3::Hasher::new();

        for (rel, analysis) in &self.file_cache {
            hasher.update(rel.as_bytes());
            hasher.update(analysis.blake3_digest.as_bytes());
            owned_files.push(analysis.clone());
            if let Some(warn) = &analysis.parse_warning {
                parse_warnings.push(format!("{rel}: {warn}"));
            }
            let lang_tag = if !analysis.language.is_empty() {
                analysis.language.clone()
            } else if rel.ends_with(".py") {
                "python".to_owned()
            } else if rel.ends_with(".rs") {
                "rust".to_owned()
            } else if rel.ends_with(".ts")
                || rel.ends_with(".tsx")
                || rel.ends_with(".mts")
                || rel.ends_with(".cts")
            {
                "typescript".to_owned()
            } else {
                "javascript".to_owned()
            };
            languages.insert(lang_tag.clone());
            *lang_counts.entry(lang_tag).or_insert(0) += 1;
            targets.extend(analysis.targets.iter().cloned());
            hotspots.extend(analysis.hotspots.iter().cloned());
        }
        parse_warnings.extend(self.config_facts.parse_warnings.iter().cloned());

        let (pyo3_links, pyo3_targets) = link_pyo3_bridges(&owned_files, &self.cargo_manifests);
        if !pyo3_links.is_empty() {
            languages.insert("pyo3".to_owned());
            targets.extend(pyo3_targets);
        }

        // Order highest-risk targets first so Turn-0 inspection surfaces priority modules immediately.
        targets.sort_by(|a, b| {
            b.undocumented_score
                .cmp(&a.undocumented_score)
                .then_with(|| a.target_id.cmp(&b.target_id))
        });

        let undocumented_score = if targets.is_empty() {
            0
        } else {
            let sum: u64 = targets
                .iter()
                .map(|t| u64::from(t.undocumented_score))
                .sum();
            (sum / targets.len() as u64).min(100) as u8
        };

        let workspace_digest = hasher.finalize().to_hex().to_string();
        let root_str = self.root.to_string_lossy().replace('\\', "/");
        let slug = if self.hub_slug.is_empty() {
            sanitize_slug(
                self.root.file_name().and_then(|s| s.to_str()).unwrap_or(""),
                &workspace_digest,
            )
        } else {
            self.hub_slug.clone()
        };

        // Build unified ProjectGraphIR.
        let mut ir = ProjectGraphIR::empty(slug.clone(), root_str.clone(), rfc3339_now_utc());
        ir.workspace_digest = workspace_digest.clone();
        ir.languages = languages.iter().cloned().collect();
        ir.hub_dir = self.hub_dir.clone();
        ir.hub_fallback = self.hub_fallback;

        let graph_res = build_import_graph(&owned_files, &pyo3_links, &self.config_facts);
        ir.nodes = graph_res.nodes;
        ir.edges = graph_res.edges;
        ir.cycles = graph_res.cycles;
        ir.layer_violations = graph_res.layer_violations;
        ir.external_systems = graph_res.external_systems;

        let _wiring = audit_wiring(&owned_files, &mut ir, &self.config_facts);
        append_call_edges(&owned_files, &mut ir);

        let (entities, routes, config_keys) =
            extract_contracts(&owned_files, &pyo3_links, &self.config_facts);
        ir.entities = entities;
        ir.routes = routes;
        ir.config_keys = config_keys;
        ir.config_drift = self.config_facts.build_drift_summary(&owned_files);

        let mut env_set = BTreeSet::new();
        let mut side_effects = Vec::new();
        for f in &owned_files {
            env_set.extend(f.env_reads.iter().cloned());
            side_effects.extend(f.side_effects.iter().cloned());
        }
        side_effects.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.detail.cmp(&b.detail))
        });
        side_effects.dedup();
        ir.env_reads = env_set.into_iter().collect();
        ir.side_effects = side_effects;

        let quality = run_quality_audit(&owned_files, &ir.nodes);
        ir.god_files = quality.god_files;
        ir.code_smells = quality.code_smells;
        ir.unused_imports = quality.unused_imports;
        ir.duplicate_blocks = quality.duplicate_blocks;

        let mut secrets = Vec::new();
        for list in self.secret_cache.values() {
            secrets.extend(list.iter().cloned());
        }
        secrets.sort();
        secrets.dedup();
        ir.secret_findings = secrets;

        // Compact hotspot summaries ordered by fan_in + complexity.
        let mut hotspot_nodes: Vec<_> = ir
            .nodes
            .iter()
            .filter(|n| n.kind == graph_ir::NodeKind::File && (n.fan_in > 0 || n.complexity >= 5))
            .collect();
        hotspot_nodes.sort_by(|a, b| {
            (b.fan_in * b.complexity.max(1) as usize)
                .cmp(&(a.fan_in * a.complexity.max(1) as usize))
                .then_with(|| a.file.cmp(&b.file))
        });
        ir.hotspots = hotspot_nodes
            .into_iter()
            .take(15)
            .map(|n| {
                format!(
                    "{} (fan_in={}, fan_out={}, complexity={})",
                    n.file, n.fan_in, n.fan_out, n.complexity
                )
            })
            .collect();

        ir.health = compute_health_breakdown(&ir, &owned_files);
        ir.delta = Some(compute_project_delta(previous_ir, &ir));

        let config_drift_count = ir.config_drift.missing_in_env_example.len()
            + ir.config_drift.unused_in_env_example.len()
            + ir.config_drift.declared_unused_deps.len();

        let languages_summary: Vec<String> = lang_counts
            .into_iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect();

        let suggested_next_tool = if let Some(first) = targets.first() {
            format!(
                "undocy_analyze_wiring() or undocy_propose_alphabet(target_id=\"{}\")",
                first.target_id
            )
        } else {
            "undocy_analyze_wiring()".to_owned()
        };

        let manifest = ArchaeologyManifest {
            workspace_root: root_str,
            project_slug: slug,
            hub_dir: self.hub_dir.clone(),
            hub_fallback: self.hub_fallback,
            root_source: self.root_source,
            languages: languages.into_iter().collect(),
            languages_summary,
            files_scanned: self.file_cache.len(),
            parse_warnings,
            targets,
            undocumented_score,
            health_score: ir.health.overall_score,
            hotspots,
            pyo3_links,
            config_drift_count,
            secret_finding_count: ir.secret_findings.len(),
            cycle_count: ir.cycles.len(),
            orphan_count: ir.orphans.len(),
            workspace_digest,
            suggested_next_tool,
            scan_duration_ms,
        };

        (manifest, ir)
    }
}

fn is_config_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "pyproject.toml"
            | "package.json"
            | "tsconfig.json"
            | ".env.example"
            | ".env.sample"
            | ".env.template"
            | "dockerfile"
            | "docker-compose.yml"
            | "docker-compose.yaml"
            | "compose.yml"
            | "compose.yaml"
    ) {
        return true;
    }
    lower.starts_with("requirements") && lower.ends_with(".txt")
}

#[cfg(test)]
mod js_ts_abi_tests {
    use tree_sitter::{Language, Parser};

    #[test]
    fn js_ts_tsx_grammars_parse_with_tree_sitter_025() {
        let cases: &[(&str, Language, &str)] = &[
            (
                "javascript",
                Language::from(tree_sitter_javascript::LANGUAGE),
                "export function add(a, b) { return a + b; }",
            ),
            (
                "typescript",
                Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
                "export interface User { id: number; name: string; }",
            ),
            (
                "tsx",
                Language::from(tree_sitter_typescript::LANGUAGE_TSX),
                "export const Card = ({ title }: { title: string }) => <div>{title}</div>;",
            ),
        ];

        for (label, lang, src) in cases {
            let mut parser = Parser::new();
            parser
                .set_language(lang)
                .unwrap_or_else(|e| panic!("failed to load {label} grammar: {e}"));
            let tree = parser
                .parse(*src, None)
                .unwrap_or_else(|| panic!("failed to parse {label} sample"));
            assert!(
                !tree.root_node().has_error(),
                "unexpected syntax error in {label}: {}",
                tree.root_node().to_sexp()
            );
        }
    }
}

#[cfg(test)]
mod scanner_ignore_tests {
    use std::fs;
    use std::path::Path;

    use crate::{RootSource, WorkspaceScanner, is_ignored_path};

    #[test]
    fn scanner_skips_dot_md_directory_and_keeps_src_and_readme_allowed() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join(".md")).expect("mkdir .md");
        fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
        fs::write(
            dir.path().join(".md").join("foo.py"),
            "def hidden():\n    return 1\n",
        )
        .expect("write .md/foo.py");
        fs::write(
            dir.path().join("src").join("app.py"),
            "def main():\n    return 2\n",
        )
        .expect("write src/app.py");
        fs::write(dir.path().join("README.md"), "# Demo\n").expect("write README.md");

        assert!(!is_ignored_path(Path::new("README.md")));
        let mut scanner =
            WorkspaceScanner::new(dir.path().to_path_buf(), RootSource::Explicit).expect("scanner");
        let manifest = scanner.scan_full().expect("scan_full");
        assert_eq!(manifest.files_scanned, 1);
        let ir = scanner.cached_ir().expect("cached ir");
        let files: Vec<&str> = ir.nodes.iter().map(|n| n.file.as_str()).collect();
        assert!(files.contains(&"src/app.py"));
        assert!(
            !files
                .iter()
                .any(|f| f.contains(".md/") || *f == ".md/foo.py")
        );
    }
}
