//! Handlers for all 13 orthogonal Undocy MCP tools backed by real Rust/Python engines.

use std::cell::Cell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use serde_json::{Value, json};
use undocy_automata::{
    ActionSpec, ActionTag, Alphabet, Anomaly, ArtifactFormat, Efsm, InvariantSpec, LearnConfig,
    ParamClass, PredicateSpec, Severity, SynthesisContext, TttLearner, diff_mealy,
    find_ce_coverage_wp, find_ce_random_walk, find_ce_wp_method, hunt_anomalies,
    synthesize_artifacts,
};
use undocy_discover::{
    AbstractionLevel, AnalysisLogEntry, ArchaeologyManifest, ProjectGraphIR, ProjectWorkspace,
    StateModelSummary, TargetEntry, TargetKind, UiPrefs, WorkspaceHub, WorkspaceScanner,
    WorkspaceWatcher,
    html_viewer::render_offline_html,
    path_to_file_url,
    report_renderer::{render_mermaid_wiring, render_report_bundle},
    rfc3339_now_utc,
};
use undocy_harness::{
    FlakinessClassifier, OutputNormalizer, PythonDriver, PythonTargetSpec, QuarantineMode,
    QuarantinePolicy, RustDriver, RustTargetSpec, RustTargetTransport, TargetDriver,
};

use crate::badge::{BadgeOptions, BadgeScoreSource, BadgeStyle, generate_badge_bundle};
use crate::mcp_app::{
    ScannedContextUpdate, app_add_project_with_ctx, app_delete_project, app_pick_folder,
    app_project_data, app_read_logs, app_read_report, app_rescan_project_with_ctx, app_review_data,
    app_run_review, app_save_prefs, app_studio_cache_clear, app_studio_cache_info,
    app_studio_commits, app_studio_day_commits, app_studio_diff, app_studio_fs_history,
    app_studio_fs_read, app_studio_fs_tree, app_studio_fs_write, app_studio_git_branch_create,
    app_studio_git_branch_switch, app_studio_git_commit, app_studio_git_init, app_studio_git_stage,
    app_studio_overview, app_studio_pr_attach_review, app_studio_pr_comment, app_studio_pr_create,
    app_studio_pr_list, app_studio_pr_resolve_comment, app_studio_pr_transition,
    app_studio_run_cmd, app_studio_run_history, app_studio_secret_scan, app_studio_standup,
    app_studio_venv_delete, app_studio_venv_setup, app_studio_venv_status, hub_status_payload,
};
use crate::resources::{CONTRACTS_URI, HEALTH_URI, MANIFEST_URI, SubscriptionManager, WIRING_URI};
use crate::schemas::{
    AbstractionDto, ActionSpecDto, ActionTagDto, AnalyzeWiringInput, AppAddProjectInput,
    AppBadgeScoreSourceDto, AppBadgeStyleDto, AppCounterStyleDto, AppDeleteProjectInput,
    AppGenerateBadgeInput, AppHubStatusInput, AppLangDto, AppNavModeDto, AppPickFolderInput,
    AppProjectDataInput, AppReadLogsInput, AppReadReportInput, AppReviewDataInput,
    AppReviewModeDto, AppReviewSectionDto, AppRunReviewInput, AppSavePrefsInput, AppSectionDto,
    AppStudioCacheClearInput, AppStudioCmdPresetDto, AppStudioCommitsInput,
    AppStudioDayCommitsInput, AppStudioDiffInput, AppStudioDiffModeDto, AppStudioFsReadInput,
    AppStudioFsTreeInput, AppStudioFsWriteInput, AppStudioGitBranchCreateInput,
    AppStudioGitBranchSwitchInput, AppStudioGitCommitInput, AppStudioGitInitInput,
    AppStudioGitStageInput, AppStudioPrCommentInput, AppStudioPrCreateInput, AppStudioPrIdInput,
    AppStudioPrResolveCommentInput, AppStudioPrStateDto, AppStudioPrTransitionInput,
    AppStudioRunCmdInput, AppStudioRunHistoryInput, AppStudioSecretScanInput, AppStudioSlugInput,
    AppStudioStandupInput, AppStudioVenvConfirmInput, AppThemeDto, ArtifactFormatDto,
    DiagramScopeDto, DiffBehaviorInput, ExportReportInput, HuntAnomaliesInput, ImpactAnalysisInput,
    ImpactDirectionDto, InvariantSpecDto, LearnAutomatonInput, ManifestFocus, OpenHubInput,
    OracleDto, PredicateSpecDto, ProbeTraceInput, ProposeAlphabetInput, QuarantineAuditInput,
    QuarantineModeDto, QueryModeDto, QueryModelInput, RefineAbstractionInput, ReportFormatDto,
    SeverityDto, SynthesizeArtifactsInput, WiringFocusDto, WorkspaceManifestInput,
    validate_app_project_data, validate_app_read_logs, validate_app_review_data,
    validate_app_studio_commits, validate_app_studio_day_commits, validate_app_studio_fs_tree,
    validate_app_studio_run_history, validate_diff_behavior, validate_focus_path,
    validate_impact_analysis, validate_learn_automaton, validate_open_hub, validate_probe_trace,
    validate_propose_alphabet, validate_refine_abstraction,
};
use crate::session_store::{SessionStore, StoredSession};
use crate::telemetry::{SessionMetrics, estimate_tokens, inline_mermaid_if_compact};

/// Active stateful Undocy engine context shared across the lifetime of the MCP process (`BUG-PY-046`).
pub struct EngineContext {
    pub workspace_root: PathBuf,
    pub hub: WorkspaceHub,
    pub project_ws: ProjectWorkspace,
    pub scanner: WorkspaceScanner,
    pub watcher: Option<WorkspaceWatcher>,
    pub manifest: Option<ArchaeologyManifest>,
    pub last_ir: Option<ProjectGraphIR>,
    pub sessions: SessionStore,
    pub subscriptions: SubscriptionManager,
    /// When set, the current MCP root was classified as non-project (`BUG-003`) and Turn-0 auto-scan was skipped.
    pub auto_root_skip_reason: Option<&'static str>,
}

impl EngineContext {
    /// Drain any dirty filesystem paths collected by [`WorkspaceWatcher`], run incremental
    /// re-analysis, persist updated `last_ir.json` + hub metadata, and emit resource notifications.
    pub fn sync_watcher(&mut self) -> Vec<Value> {
        let Some(watcher) = &self.watcher else {
            return Vec::new();
        };
        let dirty = watcher.drain_dirty();
        if dirty.is_empty() {
            return Vec::new();
        }
        let Ok(m) = self.scanner.scan_incremental(&dirty) else {
            return Vec::new();
        };
        self.record_scan_outputs_with_event(m, "scan_incremental", "watcher")
    }

    /// Persist manifest, `ProjectGraphIR`, hub `INDEX.md`, and per-repo log entry for explicit tool scans.
    pub fn record_scan_outputs(&mut self, manifest: ArchaeologyManifest) -> Vec<Value> {
        self.record_scan_outputs_with_event(manifest, "scan_completed", "undocy_workspace_manifest")
    }

    /// Persist Turn-0 auto-scan outputs under distinct `turn0_auto_scan` event/tool names (`BUG-003`).
    pub fn record_turn0_scan_outputs(&mut self, manifest: ArchaeologyManifest) -> Vec<Value> {
        self.record_scan_outputs_with_event(manifest, "turn0_auto_scan", "turn0_auto_scan")
    }

    /// Synchronize live `EngineContext` state and re-arm the watcher when a UI add/refresh targets the bound repo.
    fn sync_active_context_after_scan(&mut self, update: Option<ScannedContextUpdate>) {
        let Some(upd) = update else {
            return;
        };
        let active_key = self.workspace_root.to_string_lossy().replace('\\', "/");
        let target_key = upd.ws.meta.original_path.replace('\\', "/");
        let matches = self.project_ws.slug == upd.ws.slug
            || if cfg!(windows) {
                active_key.eq_ignore_ascii_case(&target_key)
            } else {
                active_key == target_key
            };
        if !matches {
            return;
        }
        let root_path = PathBuf::from(&upd.ws.meta.original_path);
        let prev_source = self.scanner_root_source();
        self.project_ws = upd.ws;
        self.sessions = SessionStore::new_in_dir(self.project_ws.cache_dir.clone());
        self.manifest = Some(upd.manifest);
        self.last_ir = upd.ir;
        self.auto_root_skip_reason = None;
        if let Ok(mut scanner) = WorkspaceScanner::new(root_path.clone(), prev_source) {
            scanner.set_hub_identity(
                self.project_ws.slug.clone(),
                self.project_ws
                    .project_dir
                    .to_string_lossy()
                    .replace('\\', "/"),
                self.hub.is_fallback(),
            );
            self.scanner = scanner;
        }
        if self.watcher.is_none() && root_path.is_dir() {
            self.watcher = WorkspaceWatcher::start(&root_path).ok();
        }
    }

    fn scanner_root_source(&self) -> undocy_discover::RootSource {
        self.manifest
            .as_ref()
            .map_or(undocy_discover::RootSource::CwdFallback, |m| m.root_source)
    }

    /// Persist scan artifacts and append a structured event to `<hub>/<slug>/logs/analysis.jsonl`.
    pub fn record_scan_outputs_with_event(
        &mut self,
        manifest: ArchaeologyManifest,
        event: &str,
        tool: &str,
    ) -> Vec<Value> {
        let ir = self.scanner.cached_ir().cloned();
        let health_delta = ir.as_ref().and_then(|g| g.delta.as_ref()).and_then(|d| {
            if d.baseline_only {
                None
            } else {
                Some(d.health_delta)
            }
        });
        if let Some(g) = &ir {
            if manifest.files_scanned > 0 {
                if let Err(err) = self.sessions.save_last_ir(g) {
                    tracing::warn!(slug = %self.project_ws.slug, error = %err, "failed saving last_ir.json");
                }
                if let Err(err) = self.hub.record_analysis(
                    &mut self.project_ws,
                    manifest.languages.clone(),
                    g.health.overall_score,
                    health_delta,
                    manifest.files_scanned,
                ) {
                    tracing::warn!(slug = %self.project_ws.slug, error = %err, "failed recording analysis metadata");
                }
                let warn_count = manifest.parse_warnings.len();
                let status = if warn_count > 0 { "warn" } else { "ok" };
                let msg = if warn_count > 0 {
                    format!(
                        "{} files, {} nodes, {} edges, {} secret(s) redacted, {} warning(s)",
                        manifest.files_scanned,
                        g.nodes.len(),
                        g.edges.len(),
                        g.secret_findings.len(),
                        warn_count
                    )
                } else {
                    format!(
                        "{} files, {} nodes, {} edges, {} secret(s) redacted",
                        manifest.files_scanned,
                        g.nodes.len(),
                        g.edges.len(),
                        g.secret_findings.len()
                    )
                };
                if let Err(err) = self.hub.append_log(
                    &self.project_ws,
                    &AnalysisLogEntry {
                        ts: rfc3339_now_utc(),
                        event: event.to_owned(),
                        tool: tool.to_owned(),
                        status: status.to_owned(),
                        duration_ms: manifest.scan_duration_ms,
                        files_scanned: manifest.files_scanned,
                        languages: manifest.languages.clone(),
                        health_score: g.health.overall_score,
                        health_delta,
                        nodes: g.nodes.len(),
                        edges: g.edges.len(),
                        secrets_count: g.secret_findings.len(),
                        reports_written: 0,
                        message: msg,
                    },
                ) {
                    tracing::warn!(slug = %self.project_ws.slug, error = %err, "failed appending analysis log");
                }
            }
            self.last_ir = Some(g.clone());
        }
        for t in &manifest.targets {
            let _ = self
                .sessions
                .invalidate_if_stale(&t.target_id, &t.blake3_digest);
        }
        self.manifest = Some(manifest);
        let mut notes = Vec::new();
        for uri in [MANIFEST_URI, WIRING_URI, CONTRACTS_URI, HEALTH_URI] {
            if let Some(n) = self.subscriptions.updated_notification(uri) {
                notes.push(n);
            }
        }
        notes
    }

    /// Dispatch one MCP tool call by name with strict typed deserialization and validation.
    ///
    /// Returns `(result_json, notifications_to_emit)`.
    ///
    /// # Errors
    /// Returns `(json_rpc_code, concise_message)` for invalid params (`-32602`) or tool errors (`-32000`).
    pub fn dispatch_tool(
        &mut self,
        name: &str,
        raw_args: Value,
        cancel_flag: &Arc<AtomicBool>,
    ) -> Result<(Value, Vec<Value>), (i64, String)> {
        match name {
            "undocy_workspace_manifest" => {
                let inp: WorkspaceManifestInput = parse_strict(raw_args)?;
                Ok((self.tool_workspace_manifest(inp)?, Vec::new()))
            }
            "undocy_propose_alphabet" => {
                let inp: ProposeAlphabetInput = parse_strict(raw_args)?;
                validate_propose_alphabet(&inp).map_err(|m| (-32602, m))?;
                Ok((self.tool_propose_alphabet(inp)?, Vec::new()))
            }
            "undocy_learn_automaton" => {
                let inp: LearnAutomatonInput = parse_strict(raw_args)?;
                validate_learn_automaton(&inp).map_err(|m| (-32602, m))?;
                self.tool_learn_automaton(inp, cancel_flag)
            }
            "undocy_query_model" => {
                let inp: QueryModelInput = parse_strict(raw_args)?;
                Ok((self.tool_query_model(inp)?, Vec::new()))
            }
            "undocy_hunt_anomalies" => {
                let inp: HuntAnomaliesInput = parse_strict(raw_args)?;
                self.tool_hunt_anomalies(inp)
            }
            "undocy_diff_behavior" => {
                let inp: DiffBehaviorInput = parse_strict(raw_args)?;
                validate_diff_behavior(&inp).map_err(|m| (-32602, m))?;
                self.tool_diff_behavior(inp)
            }
            "undocy_probe_trace" => {
                let inp: ProbeTraceInput = parse_strict(raw_args)?;
                validate_probe_trace(&inp).map_err(|m| (-32602, m))?;
                Ok((self.tool_probe_trace(inp)?, Vec::new()))
            }
            "undocy_refine_abstraction" => {
                let inp: RefineAbstractionInput = parse_strict(raw_args)?;
                validate_refine_abstraction(&inp).map_err(|m| (-32602, m))?;
                self.tool_refine_abstraction(inp, cancel_flag)
            }
            "undocy_synthesize_artifacts" => {
                let inp: SynthesizeArtifactsInput = parse_strict(raw_args)?;
                Ok((self.tool_synthesize_artifacts(inp)?, Vec::new()))
            }
            "undocy_quarantine_audit" => {
                let inp: QuarantineAuditInput = parse_strict(raw_args)?;
                Ok((self.tool_quarantine_audit(inp)?, Vec::new()))
            }
            "undocy_analyze_wiring" => {
                let inp: AnalyzeWiringInput = parse_strict(raw_args)?;
                validate_focus_path(inp.focus_path.as_deref()).map_err(|m| (-32602, m))?;
                Ok((self.tool_analyze_wiring(inp)?, Vec::new()))
            }
            "undocy_impact_analysis" => {
                let inp: ImpactAnalysisInput = parse_strict(raw_args)?;
                validate_impact_analysis(&inp).map_err(|m| (-32602, m))?;
                Ok((self.tool_impact_analysis(inp)?, Vec::new()))
            }
            "undocy_export_report" => {
                let inp: ExportReportInput = parse_strict(raw_args)?;
                validate_focus_path(inp.focus_path.as_deref()).map_err(|m| (-32602, m))?;
                Ok((self.tool_export_report(inp)?, Vec::new()))
            }
            "undocy_open_hub" => {
                let inp: OpenHubInput = parse_strict(raw_args)?;
                validate_open_hub(&inp).map_err(|m| (-32602, m))?;
                let slug = inp.slug.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let view = inp.view.as_deref().map(str::trim).filter(|v| !v.is_empty());
                Ok((hub_status_payload(&self.hub, slug, view), Vec::new()))
            }
            "undocy_app_hub_status" => {
                let inp: AppHubStatusInput = parse_strict(raw_args)?;
                let rescan_summary = inp
                    .rescan_slug
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|slug| {
                        let (summary, upd) = app_rescan_project_with_ctx(&self.hub, slug);
                        self.sync_active_context_after_scan(upd);
                        summary
                    });
                let mut payload = hub_status_payload(&self.hub, None, None);
                if let Some(rescan) = rescan_summary
                    && let Some(obj) = payload.as_object_mut()
                {
                    obj.insert("rescan".to_owned(), rescan);
                }
                Ok((payload, Vec::new()))
            }
            "undocy_app_project_data" => {
                let inp: AppProjectDataInput = parse_strict(raw_args)?;
                validate_app_project_data(&inp).map_err(|m| (-32602, m))?;
                let section = match inp.section {
                    AppSectionDto::Overview => "overview",
                    AppSectionDto::Graph => "graph",
                    AppSectionDto::Audit => "audit",
                    AppSectionDto::Contracts => "contracts",
                    AppSectionDto::Reports => "reports",
                };
                let data = app_project_data(
                    &self.hub,
                    &inp.slug,
                    section,
                    inp.category.as_deref(),
                    inp.query.as_deref(),
                    inp.status.as_deref(),
                    inp.language.as_deref(),
                    inp.page,
                    inp.page_size,
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_read_report" => {
                let inp: AppReadReportInput = parse_strict(raw_args)?;
                let data =
                    app_read_report(&self.hub, &inp.slug, &inp.name).map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_read_logs" => {
                let inp: AppReadLogsInput = parse_strict(raw_args)?;
                validate_app_read_logs(&inp).map_err(|m| (-32602, m))?;
                let data = app_read_logs(
                    &self.hub,
                    &inp.slug,
                    inp.query.as_deref(),
                    inp.status.as_deref(),
                    inp.language.as_deref(),
                    inp.page,
                    inp.page_size,
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_add_project" => {
                let inp: AppAddProjectInput = parse_strict(raw_args)?;
                let (data, upd) = app_add_project_with_ctx(&self.hub, &inp.path, inp.run_scan)
                    .map_err(|m| (-32000, m))?;
                self.sync_active_context_after_scan(upd);
                Ok((data, Vec::new()))
            }
            "undocy_app_pick_folder" => {
                let _inp: AppPickFolderInput = parse_strict(raw_args)?;
                let data = app_pick_folder().map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_delete_project" => {
                let inp: AppDeleteProjectInput = parse_strict(raw_args)?;
                let data = app_delete_project(&self.hub, &inp.slug, inp.confirm)
                    .map_err(|m| (-32000, m))?;
                // Prevent the live file watcher from resurrecting a deleted active workspace.
                if self.project_ws.slug == inp.slug {
                    self.watcher = None;
                    self.last_ir = None;
                    self.manifest = None;
                }
                Ok((data, Vec::new()))
            }
            "undocy_app_save_prefs" => {
                let inp: AppSavePrefsInput = parse_strict(raw_args)?;
                let existing = self.hub.load_ui_prefs();
                let mut last_state = existing.last_state;
                if let Some(ls) = inp.last_state {
                    if let Some(v) = ls.last_view {
                        last_state.last_view = v;
                    }
                    if let Some(v) = ls.active_tool_id {
                        last_state.active_tool_id = v;
                    }
                    if let Some(v) = ls.last_slug {
                        last_state.last_slug = v;
                    }
                    if let Some(v) = ls.last_report_subtab {
                        last_state.last_report_subtab = v;
                    }
                    if let Some(v) = ls.home_search {
                        last_state.home_search = v;
                    }
                    if let Some(v) = ls.audit_cat {
                        last_state.audit_cat = v;
                    }
                    if let Some(v) = ls.audit_query {
                        last_state.audit_query = v;
                    }
                    if let Some(v) = ls.contract_cat {
                        last_state.contract_cat = v;
                    }
                    if let Some(v) = ls.contract_query {
                        last_state.contract_query = v;
                    }
                    if let Some(v) = ls.logs_query {
                        last_state.logs_query = v;
                    }
                    if let Some(v) = ls.selected_report {
                        last_state.selected_report = v;
                    }
                    if let Some(v) = ls.review_mode {
                        last_state.review_mode = v;
                    }
                    if let Some(v) = ls.review_view_mode {
                        last_state.review_view_mode = v;
                    }
                    if let Some(v) = ls.review_severity {
                        last_state.review_severity = v;
                    }
                    if let Some(v) = ls.review_query {
                        last_state.review_query = v;
                    }
                    if let Some(v) = ls.wiring_mode {
                        last_state.wiring_mode = v;
                    }
                    if let Some(v) = ls.conduit_colorway {
                        last_state.conduit_colorway = v;
                    }
                    if let Some(v) = ls.wiring_node_id {
                        last_state.wiring_node_id = v;
                    }
                    if let Some(v) = ls.wiring_lang {
                        last_state.wiring_lang = v;
                    }
                    if let Some(v) = ls.wiring_status {
                        last_state.wiring_status = v;
                    }
                    if let Some(v) = ls.audit_page {
                        last_state.audit_page = v;
                    }
                    if let Some(v) = ls.contract_page {
                        last_state.contract_page = v;
                    }
                    if let Some(v) = ls.logs_page {
                        last_state.logs_page = v;
                    }
                    if let Some(v) = ls.review_page {
                        last_state.review_page = v;
                    }
                    if let Some(v) = ls.review_selected_rule_id {
                        last_state.review_selected_rule_id = v;
                    }
                    if let Some(v) = ls.expanded_detail_slugs {
                        last_state.expanded_detail_slugs = v;
                    }
                    if let Some(v) = ls.music_volume {
                        last_state.music_volume = v;
                    }
                    if let Some(v) = ls.studio_slug {
                        last_state.studio_slug = v;
                    }
                    if let Some(v) = ls.studio_tab {
                        last_state.studio_tab = v;
                    }
                    if let Some(v) = ls.studio_heatmap_range {
                        last_state.studio_heatmap_range = v;
                    }
                    if let Some(v) = ls.studio_file_path {
                        last_state.studio_file_path = v;
                    }
                    if let Some(v) = ls.studio_file_mode {
                        last_state.studio_file_mode = v;
                    }
                    if let Some(v) = ls.studio_runner_open {
                        last_state.studio_runner_open = v;
                    }
                }
                let prefs = UiPrefs {
                    lang: inp
                        .lang
                        .map(|l| match l {
                            AppLangDto::En => "en".to_owned(),
                            AppLangDto::Th => "th".to_owned(),
                        })
                        .or(existing.lang),
                    theme: inp
                        .theme
                        .map(|t| match t {
                            AppThemeDto::Dark => "dark".to_owned(),
                            AppThemeDto::Light => "light".to_owned(),
                        })
                        .or(existing.theme),
                    nav_mode: inp
                        .nav_mode
                        .map(|m| match m {
                            AppNavModeDto::Expanded => "expanded".to_owned(),
                            AppNavModeDto::Compact => "compact".to_owned(),
                        })
                        .unwrap_or(existing.nav_mode),
                    counter_style: inp
                        .counter_style
                        .map(|c| match c {
                            AppCounterStyleDto::Calendar => "calendar".to_owned(),
                            AppCounterStyleDto::Wheel => "wheel".to_owned(),
                            AppCounterStyleDto::Odometer => "odometer".to_owned(),
                        })
                        .unwrap_or(existing.counter_style),
                    sfx_enabled: inp.sfx_enabled.unwrap_or(existing.sfx_enabled),
                    pinned_slugs: inp.pinned_slugs.unwrap_or(existing.pinned_slugs),
                    repo_icons: inp.repo_icons.unwrap_or(existing.repo_icons),
                    repo_banners: inp.repo_banners.unwrap_or(existing.repo_banners),
                    sort_mode: inp.sort_mode.unwrap_or(existing.sort_mode),
                    icon_group_order: inp.icon_group_order.unwrap_or(existing.icon_group_order),
                    show_group_headers: inp
                        .show_group_headers
                        .unwrap_or(existing.show_group_headers),
                    dossier_hover_enabled: inp
                        .dossier_hover_enabled
                        .unwrap_or(existing.dossier_hover_enabled),
                    studio_theme: inp.studio_theme.unwrap_or(existing.studio_theme),
                    studio_heatmap: inp.studio_heatmap.unwrap_or(existing.studio_heatmap),
                    studio_motion: inp.studio_motion.unwrap_or(existing.studio_motion),
                    studio_auto_review: inp
                        .studio_auto_review
                        .unwrap_or(existing.studio_auto_review),
                    last_state,
                    schema_version: existing.schema_version,
                };
                let data = app_save_prefs(&self.hub, &prefs).map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_run_review" => {
                let inp: AppRunReviewInput = parse_strict(raw_args)?;
                let mode = match inp.mode {
                    AppReviewModeDto::Deep => "deep",
                    AppReviewModeDto::Pr => "pr",
                };
                let data = app_run_review(&self.hub, &inp.slug, mode).map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_review_data" => {
                let inp: AppReviewDataInput = parse_strict(raw_args)?;
                validate_app_review_data(&inp).map_err(|m| (-32602, m))?;
                let section = match inp.section {
                    AppReviewSectionDto::Summary => "summary",
                    AppReviewSectionDto::Threads => "threads",
                    AppReviewSectionDto::Grouped => "grouped",
                    AppReviewSectionDto::Hotspots => "hotspots",
                    AppReviewSectionDto::Graph => "graph",
                };
                let data = app_review_data(
                    &self.hub,
                    &inp.slug,
                    section,
                    inp.query.as_deref(),
                    inp.severity.as_deref(),
                    inp.page,
                    inp.page_size,
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_generate_badge" => {
                let inp: AppGenerateBadgeInput = parse_strict(raw_args)?;
                let style = match inp.style {
                    AppBadgeStyleDto::Seal => BadgeStyle::Seal,
                    AppBadgeStyleDto::Flat => BadgeStyle::Flat,
                    AppBadgeStyleDto::Pill => BadgeStyle::Pill,
                };
                let score_source = match inp.score_source {
                    AppBadgeScoreSourceDto::Review => BadgeScoreSource::Review,
                    AppBadgeScoreSourceDto::Combined => BadgeScoreSource::Combined,
                };
                let opts = BadgeOptions {
                    slug: inp.slug,
                    style,
                    score_source,
                    include_paw: inp.include_paw,
                    show_digest: inp.show_digest,
                    include_html: inp.include_html,
                    output_dir: inp.output_dir,
                    dry_run: inp.dry_run,
                };
                let data = generate_badge_bundle(&self.hub, &opts).map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_overview" => {
                let inp: AppStudioSlugInput = parse_strict(raw_args)?;
                let data = app_studio_overview(&self.hub, &inp.slug).map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_commits" => {
                let inp: AppStudioCommitsInput = parse_strict(raw_args)?;
                validate_app_studio_commits(&inp).map_err(|m| (-32602, m))?;
                let data = app_studio_commits(
                    &self.hub,
                    &inp.slug,
                    inp.branch.as_deref(),
                    inp.limit,
                    inp.offset,
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_diff" => {
                let inp: AppStudioDiffInput = parse_strict(raw_args)?;
                let mode = match inp.mode {
                    AppStudioDiffModeDto::Unstaged => "unstaged",
                    AppStudioDiffModeDto::Staged => "staged",
                    AppStudioDiffModeDto::Commit => "commit",
                };
                let data = app_studio_diff(
                    &self.hub,
                    &inp.slug,
                    mode,
                    inp.sha_a.as_deref(),
                    inp.sha_b.as_deref(),
                    inp.file.as_deref(),
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_pr_list" => {
                let inp: AppStudioSlugInput = parse_strict(raw_args)?;
                let data = app_studio_pr_list(&self.hub, &inp.slug).map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_pr_create" => {
                let inp: AppStudioPrCreateInput = parse_strict(raw_args)?;
                let data = app_studio_pr_create(
                    &self.hub,
                    &inp.slug,
                    &inp.title,
                    &inp.description,
                    &inp.base_branch,
                    &inp.head_branch,
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_pr_transition" => {
                let inp: AppStudioPrTransitionInput = parse_strict(raw_args)?;
                let next = match inp.next_state {
                    AppStudioPrStateDto::Draft => undocy_studio::PrState::Draft,
                    AppStudioPrStateDto::Open => undocy_studio::PrState::Open,
                    AppStudioPrStateDto::Reviewing => undocy_studio::PrState::Reviewing,
                    AppStudioPrStateDto::Approved => undocy_studio::PrState::Approved,
                    AppStudioPrStateDto::Merged => undocy_studio::PrState::Merged,
                    AppStudioPrStateDto::Closed => undocy_studio::PrState::Closed,
                };
                let data = app_studio_pr_transition(&self.hub, &inp.slug, &inp.pr_id, next)
                    .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_pr_comment" => {
                let inp: AppStudioPrCommentInput = parse_strict(raw_args)?;
                let data = app_studio_pr_comment(
                    &self.hub,
                    &inp.slug,
                    &inp.pr_id,
                    inp.file.as_deref(),
                    inp.line,
                    &inp.body,
                    inp.author.as_deref(),
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_pr_resolve_comment" => {
                let inp: AppStudioPrResolveCommentInput = parse_strict(raw_args)?;
                let data = app_studio_pr_resolve_comment(
                    &self.hub,
                    &inp.slug,
                    &inp.pr_id,
                    &inp.comment_id,
                    inp.resolved,
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_pr_attach_review" => {
                let inp: AppStudioPrIdInput = parse_strict(raw_args)?;
                let data = app_studio_pr_attach_review(&self.hub, &inp.slug, &inp.pr_id)
                    .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_standup" => {
                let inp: AppStudioStandupInput = parse_strict(raw_args)?;
                let data = app_studio_standup(
                    &self.hub,
                    &inp.slug,
                    inp.date.as_deref(),
                    inp.lang.as_deref(),
                    inp.manual_note.as_deref(),
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_secret_scan" => {
                let inp: AppStudioSecretScanInput = parse_strict(raw_args)?;
                let data = app_studio_secret_scan(&self.hub, &inp.slug, inp.max_bytes)
                    .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_run_cmd" => {
                let inp: AppStudioRunCmdInput = parse_strict(raw_args)?;
                let preset = match inp.preset {
                    AppStudioCmdPresetDto::GitStatus => undocy_studio::CommandPresetId::GitStatus,
                    AppStudioCmdPresetDto::GitDiffStat => {
                        undocy_studio::CommandPresetId::GitDiffStat
                    }
                    AppStudioCmdPresetDto::GitLogOneline => {
                        undocy_studio::CommandPresetId::GitLogOneline
                    }
                    AppStudioCmdPresetDto::CargoCheck => undocy_studio::CommandPresetId::CargoCheck,
                    AppStudioCmdPresetDto::CargoTest => undocy_studio::CommandPresetId::CargoTest,
                    AppStudioCmdPresetDto::CargoClippy => {
                        undocy_studio::CommandPresetId::CargoClippy
                    }
                    AppStudioCmdPresetDto::Pytest => undocy_studio::CommandPresetId::Pytest,
                    AppStudioCmdPresetDto::RuffCheck => undocy_studio::CommandPresetId::RuffCheck,
                };
                let data =
                    app_studio_run_cmd(&self.hub, &inp.slug, preset).map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_run_history" => {
                let inp: AppStudioRunHistoryInput = parse_strict(raw_args)?;
                validate_app_studio_run_history(&inp).map_err(|m| (-32602, m))?;
                let data = app_studio_run_history(&self.hub, &inp.slug, inp.limit)
                    .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_venv_status" => {
                let inp: AppStudioSlugInput = parse_strict(raw_args)?;
                let data = app_studio_venv_status(&self.hub, &inp.slug).map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_venv_setup" => {
                let inp: AppStudioVenvConfirmInput = parse_strict(raw_args)?;
                let data = app_studio_venv_setup(&self.hub, &inp.slug, inp.confirm)
                    .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_venv_delete" => {
                let inp: AppStudioVenvConfirmInput = parse_strict(raw_args)?;
                let data = app_studio_venv_delete(&self.hub, &inp.slug, inp.confirm)
                    .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_day_commits" => {
                let inp: AppStudioDayCommitsInput = parse_strict(raw_args)?;
                validate_app_studio_day_commits(&inp).map_err(|m| (-32602, m))?;
                let data = app_studio_day_commits(&self.hub, &inp.slug, &inp.date, inp.limit)
                    .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_git_init" => {
                let inp: AppStudioGitInitInput = parse_strict(raw_args)?;
                let data =
                    app_studio_git_init(&self.hub, &inp.slug, inp.branch.as_deref(), inp.confirm)
                        .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_git_stage" => {
                let inp: AppStudioGitStageInput = parse_strict(raw_args)?;
                let data =
                    app_studio_git_stage(&self.hub, &inp.slug, &inp.paths, inp.all, inp.unstage)
                        .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_git_commit" => {
                let inp: AppStudioGitCommitInput = parse_strict(raw_args)?;
                let data = app_studio_git_commit(
                    &self.hub,
                    &inp.slug,
                    &inp.message,
                    inp.confirm,
                    inp.allow_secrets,
                    inp.auto_review,
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_git_branch_create" => {
                let inp: AppStudioGitBranchCreateInput = parse_strict(raw_args)?;
                let data =
                    app_studio_git_branch_create(&self.hub, &inp.slug, &inp.name, inp.checkout)
                        .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_git_branch_switch" => {
                let inp: AppStudioGitBranchSwitchInput = parse_strict(raw_args)?;
                let data =
                    app_studio_git_branch_switch(&self.hub, &inp.slug, &inp.name, inp.confirm)
                        .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_cache_info" => {
                let inp: AppStudioSlugInput = parse_strict(raw_args)?;
                let data = app_studio_cache_info(&self.hub, &inp.slug).map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_cache_clear" => {
                let inp: AppStudioCacheClearInput = parse_strict(raw_args)?;
                let data = app_studio_cache_clear(
                    &self.hub,
                    &inp.slug,
                    inp.clear_heatmap,
                    inp.clear_secrets,
                    inp.clear_runs,
                    inp.clear_mem_cache,
                    inp.sweep_hub_lru,
                    inp.confirm,
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_fs_tree" => {
                let inp: AppStudioFsTreeInput = parse_strict(raw_args)?;
                validate_app_studio_fs_tree(&inp).map_err(|m| (-32602, m))?;
                let data = app_studio_fs_tree(
                    &self.hub,
                    &inp.slug,
                    &inp.rel_dir,
                    inp.show_ignored,
                    inp.max_entries,
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_fs_read" => {
                let inp: AppStudioFsReadInput = parse_strict(raw_args)?;
                let data = app_studio_fs_read(&self.hub, &inp.slug, &inp.rel_path)
                    .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_fs_write" => {
                let inp: AppStudioFsWriteInput = parse_strict(raw_args)?;
                let data = app_studio_fs_write(
                    &self.hub,
                    &inp.slug,
                    &inp.rel_path,
                    &inp.content,
                    inp.confirm,
                    inp.expected_hash.as_deref(),
                )
                .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            "undocy_app_studio_fs_history" => {
                let inp: AppStudioFsReadInput = parse_strict(raw_args)?;
                let data = app_studio_fs_history(&self.hub, &inp.slug, &inp.rel_path)
                    .map_err(|m| (-32000, m))?;
                Ok((data, Vec::new()))
            }
            other => Err((-32601, format!("unknown tool: '{other}'"))),
        }
    }

    fn ensure_manifest(
        &mut self,
        force_rescan: bool,
    ) -> Result<ArchaeologyManifest, (i64, String)> {
        if let Some(reason) = self.auto_root_skip_reason {
            return Err((
                -32000,
                format!(
                    "refusing to scan non-project directory ({reason}): '{}'. Open a specific repository folder or add it explicitly in Undocy Hub.",
                    self.workspace_root.display()
                ),
            ));
        }
        if force_rescan || self.manifest.is_none() {
            let m = self
                .scanner
                .scan_full()
                .map_err(|e| (-32000, e.to_string()))?;
            let _ = self.record_scan_outputs(m);
        }
        self.manifest
            .clone()
            .ok_or_else(|| (-32000, "manifest unavailable".to_owned()))
    }

    fn build_ir_with_options(
        &mut self,
        fuse_runtime: bool,
    ) -> Result<ProjectGraphIR, (i64, String)> {
        let _ = self.ensure_manifest(false)?;
        let prev = self.sessions.load_last_ir();
        let mut ir = self
            .scanner
            .analyze_wiring(prev.as_ref())
            .map_err(|e| (-32000, e.to_string()))?;
        if fuse_runtime {
            self.fuse_sessions_into_ir(&mut ir);
        }
        let _ = self.sessions.save_last_ir(&ir);
        self.last_ir = Some(ir.clone());
        Ok(ir)
    }

    fn fuse_sessions_into_ir(&self, ir: &mut ProjectGraphIR) {
        let Some(manifest) = &self.manifest else {
            return;
        };
        for sid in self.sessions.list_ids() {
            let Some(sess) = self.sessions.get(&sid) else {
                continue;
            };
            let covered_files: Vec<String> = manifest
                .targets
                .iter()
                .filter(|t| t.target_id == sess.target_id)
                .map(|t| t.file.clone())
                .collect();
            let ctx = SynthesisContext {
                target_id: sess.target_id.clone(),
                converged: sess.converged,
                branch_coverage_pct: Some(sess.metrics.branch_coverage_pct),
                env_reads: sess.quarantine_audit.env_reads.clone(),
                side_effects: Vec::new(),
                anomalies: sess.anomalies.clone(),
                witnesses: sess.witnesses.clone(),
            };
            let mermaid =
                synthesize_artifacts(&sess.automaton, &ctx, &[ArtifactFormat::Mermaid], false)
                    .into_iter()
                    .next()
                    .map(|a| a.content)
                    .unwrap_or_default();
            let sm = StateModelSummary {
                session_id: sess.session_id.clone(),
                target_id: sess.target_id.clone(),
                state_count: sess.automaton.state_count,
                transition_count: sess.automaton.state_count * sess.automaton.alphabet.len(),
                anomaly_count: sess.anomalies.len(),
                mermaid,
            };
            WorkspaceScanner::fuse_runtime_coverage(ir, &sid, &covered_files, vec![sm]);
        }
    }

    fn tool_workspace_manifest(
        &mut self,
        inp: WorkspaceManifestInput,
    ) -> Result<Value, (i64, String)> {
        let m = self.ensure_manifest(inp.force_rescan)?;
        let targets: Vec<&TargetEntry> = m
            .targets
            .iter()
            .filter(|t| match inp.focus {
                ManifestFocus::All => true,
                ManifestFocus::Python => t.language == "python",
                ManifestFocus::Rust => t.language == "rust",
                ManifestFocus::Pyo3 => t.language == "pyo3",
            })
            .collect();
        Ok(json!({
            "workspace_root": m.workspace_root,
            "project_slug": m.project_slug,
            "hub_dir": m.hub_dir,
            "hub_fallback": m.hub_fallback,
            "index_md_path": self.hub.index_md_path().to_string_lossy().replace('\\', "/"),
            "root_source": m.root_source,
            "languages": m.languages,
            "languages_summary": m.languages_summary,
            "files_scanned": m.files_scanned,
            "undocumented_score": m.undocumented_score,
            "health_score": m.health_score,
            "cycle_count": m.cycle_count,
            "orphan_count": m.orphan_count,
            "config_drift_count": m.config_drift_count,
            "secret_finding_count": m.secret_finding_count,
            "targets": targets,
            "hotspots": m.hotspots,
            "pyo3_links": m.pyo3_links,
            "parse_warnings": m.parse_warnings,
            "suggested_next_tool": m.suggested_next_tool,
            "scan_duration_ms": m.scan_duration_ms,
        }))
    }

    fn tool_analyze_wiring(&mut self, inp: AnalyzeWiringInput) -> Result<Value, (i64, String)> {
        let mut ir = self.build_ir_with_options(inp.fuse_runtime_sessions)?;
        let scope = scope_str(inp.scope);
        let focus_path = inp.focus_path.as_deref().filter(|s| !s.trim().is_empty());

        if !inp.include_tests {
            ir.nodes
                .retain(|n| !n.file.contains("/tests/") && !n.file.starts_with("tests/"));
            let keep: std::collections::BTreeSet<String> =
                ir.nodes.iter().map(|n| n.id.clone()).collect();
            ir.edges
                .retain(|e| keep.contains(&e.from) && keep.contains(&e.to));
        }

        match inp.focus {
            WiringFocusDto::All => {}
            WiringFocusDto::Python => {
                ir.nodes
                    .retain(|n| n.language == "python" || n.language == "external");
            }
            WiringFocusDto::Rust => {
                ir.nodes
                    .retain(|n| n.language == "rust" || n.language == "external");
            }
            WiringFocusDto::JsTs => {
                ir.nodes.retain(|n| {
                    n.language == "javascript"
                        || n.language == "typescript"
                        || n.language == "external"
                });
            }
            WiringFocusDto::Pyo3 => {
                ir.nodes.retain(|n| {
                    n.language == "pyo3"
                        || n.language == "python"
                        || n.language == "rust"
                        || n.language == "external"
                });
            }
        }
        if inp.focus != WiringFocusDto::All {
            let keep: std::collections::BTreeSet<String> =
                ir.nodes.iter().map(|n| n.id.clone()).collect();
            ir.edges
                .retain(|e| keep.contains(&e.from) && keep.contains(&e.to));
        }

        let mermaid = render_mermaid_wiring(&ir, scope, focus_path);
        Ok(json!({
            "project_slug": ir.project_slug,
            "hub_dir": ir.hub_dir,
            "scope": scope,
            "health": ir.health,
            "delta": ir.delta,
            "node_count": ir.nodes.len(),
            "edge_count": ir.edges.len(),
            "cycles": ir.cycles,
            "orphans": ir.orphans,
            "dead_exports": ir.dead_exports,
            "test_only": ir.test_only,
            "possible_dynamic": ir.possible_dynamic,
            "layer_violations": ir.layer_violations,
            "untested_hotspots": ir.untested_hotspots,
            "god_files": ir.god_files,
            "code_smell_count": ir.code_smells.len(),
            "unused_import_count": ir.unused_imports.len(),
            "duplicate_blocks": ir.duplicate_blocks,
            "secret_findings": ir.secret_findings,
            "config_drift": ir.config_drift,
            "external_systems": ir.external_systems,
            "mermaid": mermaid,
            "resources": {
                "wiring": WIRING_URI,
                "contracts": CONTRACTS_URI,
                "health": HEALTH_URI,
            }
        }))
    }

    fn tool_impact_analysis(&mut self, inp: ImpactAnalysisInput) -> Result<Value, (i64, String)> {
        let _ = self.build_ir_with_options(false)?;
        let direction = match inp.direction {
            ImpactDirectionDto::Upstream => "upstream",
            ImpactDirectionDto::Downstream => "downstream",
            ImpactDirectionDto::Both => "both",
        };
        let report = self
            .scanner
            .impact_analysis(&inp.target, direction, inp.max_depth)
            .map_err(|e| (-32000, e.to_string()))?;
        serde_json::to_value(report).map_err(|e| (-32603, e.to_string()))
    }

    fn tool_export_report(&mut self, inp: ExportReportInput) -> Result<Value, (i64, String)> {
        let started = Instant::now();
        let ir = self.build_ir_with_options(inp.fuse_runtime_sessions)?;
        let scope = scope_str(inp.scope);
        let focus_path = inp.focus_path.as_deref().filter(|s| !s.trim().is_empty());

        let selected = inp.formats.unwrap_or_else(|| {
            vec![
                ReportFormatDto::Markdown,
                ReportFormatDto::Txt,
                ReportFormatDto::Html,
                ReportFormatDto::JsonIr,
            ]
        });
        let want_md = selected.contains(&ReportFormatDto::Markdown);
        let want_txt = selected.contains(&ReportFormatDto::Txt);
        let want_html = selected.contains(&ReportFormatDto::Html);
        let want_json = selected.contains(&ReportFormatDto::JsonIr);

        let bundle = render_report_bundle(&ir, scope, focus_path);
        let mermaid = render_mermaid_wiring(&ir, scope, focus_path);
        let mut written: Vec<Value> = Vec::new();
        let mut archived_pairs: Vec<(String, String)> = Vec::new();

        for file in bundle {
            let include = (want_md && file.rel_path.ends_with(".md"))
                || (want_txt && file.rel_path.ends_with(".txt"));
            if !include {
                continue;
            }
            let full = self
                .hub
                .write_report_file(&self.project_ws, &file.rel_path, &file.content)
                .map_err(|e| (-32000, e.to_string()))?;
            written.push(json!({
                "rel_path": file.rel_path,
                "path": full.to_string_lossy().replace('\\', "/"),
                "file_url": path_to_file_url(&full),
                "bytes": file.content.len(),
            }));
            if inp.archive_history {
                archived_pairs.push((file.rel_path, file.content));
            }
        }

        if want_html {
            let html = render_offline_html(&ir, &mermaid);
            let full = self
                .hub
                .write_report_file(&self.project_ws, "index.html", &html)
                .map_err(|e| (-32000, e.to_string()))?;
            written.push(json!({
                "rel_path": "index.html",
                "path": full.to_string_lossy().replace('\\', "/"),
                "file_url": path_to_file_url(&full),
                "bytes": html.len(),
            }));
            if inp.archive_history {
                archived_pairs.push(("index.html".to_owned(), html));
            }
        }

        if want_json {
            let json_ir = serde_json::to_string_pretty(&ir)
                .map_err(|e| (-32603, format!("failed serializing ProjectGraphIR: {e}")))?;
            let full = self
                .hub
                .write_report_file(&self.project_ws, "project_graph_ir.json", &json_ir)
                .map_err(|e| (-32000, e.to_string()))?;
            written.push(json!({
                "rel_path": "project_graph_ir.json",
                "path": full.to_string_lossy().replace('\\', "/"),
                "file_url": path_to_file_url(&full),
                "bytes": json_ir.len(),
            }));
            if inp.archive_history {
                archived_pairs.push(("project_graph_ir.json".to_owned(), json_ir));
            }
        }

        let archive_dir = if inp.archive_history && !archived_pairs.is_empty() {
            let snap = self
                .hub
                .archive_reports_snapshot(&self.project_ws, &archived_pairs)
                .map_err(|e| (-32000, e.to_string()))?;
            Some(snap.to_string_lossy().replace('\\', "/"))
        } else {
            None
        };

        let index_path = self.hub.index_md_path();
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let msg = if let Some(ref arch) = archive_dir {
            format!(
                "exported {} file(s) (scope: {scope}, archived: {arch})",
                written.len()
            )
        } else {
            format!("exported {} file(s) (scope: {scope})", written.len())
        };
        if let Err(err) = self.hub.append_log(
            &self.project_ws,
            &AnalysisLogEntry {
                ts: rfc3339_now_utc(),
                event: "report_exported".to_owned(),
                tool: "undocy_export_report".to_owned(),
                status: "ok".to_owned(),
                duration_ms: elapsed_ms,
                files_scanned: self.manifest.as_ref().map_or(0, |m| m.files_scanned),
                languages: ir.languages.clone(),
                health_score: ir.health.overall_score,
                health_delta: ir.delta.as_ref().and_then(|d| {
                    if d.baseline_only {
                        None
                    } else {
                        Some(d.health_delta)
                    }
                }),
                nodes: ir.nodes.len(),
                edges: ir.edges.len(),
                secrets_count: ir.secret_findings.len(),
                reports_written: written.len(),
                message: msg,
            },
        ) {
            tracing::warn!(slug = %self.project_ws.slug, error = %err, "failed appending export log");
        }
        let log_path = self.hub.log_file_path(&self.project_ws.slug).ok();
        Ok(json!({
            "project_slug": ir.project_slug,
            "hub_root": self.hub.root().to_string_lossy().replace('\\', "/"),
            "hub_dir": self.project_ws.project_dir.to_string_lossy().replace('\\', "/"),
            "reports_dir": self.project_ws.reports_dir.to_string_lossy().replace('\\', "/"),
            "log_path": log_path.map(|p| p.to_string_lossy().replace('\\', "/")),
            "hub_fallback": self.hub.is_fallback(),
            "index_md_path": index_path.to_string_lossy().replace('\\', "/"),
            "index_md_url": path_to_file_url(&index_path),
            "archive_dir": archive_dir,
            "files_written": written.len(),
            "files": written,
        }))
    }

    fn tool_propose_alphabet(&mut self, inp: ProposeAlphabetInput) -> Result<Value, (i64, String)> {
        let _ = self.ensure_manifest(false)?;
        let level = match inp.abstraction {
            AbstractionDto::Coarse => AbstractionLevel::Coarse,
            AbstractionDto::Standard => AbstractionLevel::Standard,
            AbstractionDto::Fine => AbstractionLevel::Fine,
        };
        let proposed = self
            .scanner
            .propose_alphabet(&inp.target_id, inp.max_actions, level)
            .map_err(|e| (-32000, e.to_string()))?;
        serde_json::to_value(proposed).map_err(|e| (-32603, e.to_string()))
    }

    fn tool_learn_automaton(
        &mut self,
        inp: LearnAutomatonInput,
        cancel_flag: &Arc<AtomicBool>,
    ) -> Result<(Value, Vec<Value>), (i64, String)> {
        let start = Instant::now();
        let manifest = self.ensure_manifest(false)?;
        let target = manifest
            .targets
            .iter()
            .find(|t| t.target_id == inp.target_id)
            .cloned()
            .ok_or_else(|| (-32000, format!("unknown target_id '{}'", inp.target_id)))?;

        let actions: Vec<ActionSpec> = match inp.alphabet_override {
            Some(ov) => ov.into_iter().map(convert_action_dto).collect(),
            None => {
                self.scanner
                    .propose_alphabet(&target.target_id, 16, AbstractionLevel::Coarse)
                    .map_err(|e| (-32000, e.to_string()))?
                    .alphabet
            }
        };
        let alphabet = Alphabet::new(actions.clone()).map_err(|e| (-32602, e.to_string()))?;
        let mode = convert_quarantine_mode(inp.quarantine_mode);
        let oracle_label = match inp.oracle {
            OracleDto::Wp => "wp",
            OracleDto::CoverageWp => "coverage_wp",
            OracleDto::Random => "random",
        };

        let mut driver = self.spawn_driver(
            &target,
            mode,
            inp.timeout_ms,
            inp.oracle == OracleDto::CoverageWp,
        )?;
        let learn_cfg = LearnConfig {
            query_budget: inp.query_budget,
            max_refinements: 256,
            nondet_repeat_checks: 1,
            minimize_discriminators: true,
        };
        let mut learner = TttLearner::new(alphabet, learn_cfg);
        let cancel_clone = Arc::clone(cancel_flag);
        let use_cov = inp.oracle == OracleDto::CoverageWp;
        let pending_edges = Rc::new(Cell::new(0usize));
        let cov_pct_cell = Rc::new(Cell::new(0.0f64));
        let learn_res = {
            let mut adapter = RelayOracleAdapter {
                driver: driver.as_mut(),
                actions: &actions,
                capture_coverage: use_cov,
                pending_edges: Rc::clone(&pending_edges),
                cov_pct: Rc::clone(&cov_pct_cell),
            };
            let mut cov_relay = RelayEdgeView {
                pending_edges: Rc::clone(&pending_edges),
                cov_pct: Rc::clone(&cov_pct_cell),
            };
            learner
                .learn_with_oracle(&mut adapter, |hyp, cache, tgt| {
                    if cancel_clone.load(Ordering::Relaxed) {
                        return Err(undocy_automata::AutomataError::BudgetExhausted {
                            used: cache.target_steps(),
                            limit: cache.budget_limit(),
                        });
                    }
                    match inp.oracle {
                        OracleDto::Wp => {
                            let wp_depth = if hyp.state_count <= 4 && hyp.alphabet.len() <= 6 {
                                2
                            } else {
                                1
                            };
                            find_ce_wp_method(hyp, cache, tgt, wp_depth)
                        }
                        OracleDto::CoverageWp => find_ce_coverage_wp(
                            hyp,
                            cache,
                            tgt,
                            &mut cov_relay,
                            0,
                            0x554E_444F_4359_0001,
                            128,
                            4,
                        ),
                        OracleDto::Random => {
                            find_ce_random_walk(hyp, cache, tgt, 0x554E_444F_4359_0001, 64, 8)
                        }
                    }
                })
                .map_err(|e| (-32000, e.to_string()))?
        };
        let audit = driver.quarantine_audit();
        let cov_pct = driver.branch_coverage_pct();
        driver.shutdown();

        let anomalies = hunt_anomalies(
            &learn_res.hypothesis,
            &learn_res.nondeterministic_edges,
            &[],
        )
        .unwrap_or_default();
        let session_id = self.sessions.allocate_id();
        let elapsed_ms = start.elapsed().as_millis() as u64;
        let mermaid = inline_mermaid_if_compact(&learn_res.hypothesis);
        let mut metrics = SessionMetrics::compute(
            learn_res.target_steps,
            learn_res.target_resets,
            learn_res.cache_hits,
            elapsed_ms,
            cov_pct,
        );
        let resource_uri = format!("undocy://session/{session_id}/automaton");
        let anomalies_uri = format!("undocy://session/{session_id}/anomalies");

        let mut summary = json!({
            "session_id": session_id,
            "target_id": target.target_id,
            "converged": learn_res.converged,
            "states_count": learn_res.hypothesis.state_count,
            "branch_coverage_pct": cov_pct,
            "nondeterministic_edges": learn_res.nondeterministic_edges,
            "anomalies_count": anomalies.len(),
            "stop_reason": learn_res.stop_reason,
            "mermaid": mermaid,
            "resource_uri": resource_uri,
            "anomalies_uri": anomalies_uri,
            "metrics": metrics,
        });
        metrics.estimated_response_tokens = estimate_tokens(&summary.to_string());
        summary["metrics"] = serde_json::to_value(&metrics).unwrap_or_else(|_| json!({}));

        let stored = StoredSession {
            session_id: session_id.clone(),
            target_id: target.target_id,
            source_digest: target.blake3_digest,
            alphabet: actions,
            quarantine_mode: mode,
            oracle: oracle_label.to_owned(),
            query_budget: inp.query_budget,
            automaton: learn_res.hypothesis,
            converged: learn_res.converged,
            stop_reason: learn_res.stop_reason,
            nondeterministic_edges: learn_res.nondeterministic_edges,
            anomalies: anomalies.clone(),
            witnesses: Vec::new(),
            quarantine_audit: audit,
            metrics,
        };
        self.sessions
            .save(stored)
            .map_err(|e| (-32000, format!("failed persisting session: {e}")))?;

        let mut notifications = Vec::new();
        if let Some(n) = self.subscriptions.updated_notification(&resource_uri) {
            notifications.push(n);
        }
        if !anomalies.is_empty() {
            if let Some(n) = self.subscriptions.updated_notification(&anomalies_uri) {
                notifications.push(n);
            } else if self
                .subscriptions
                .is_subscribed("undocy://session/*/anomalies")
            {
                notifications.push(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/resources/updated",
                    "params": { "uri": anomalies_uri }
                }));
            }
        }
        Ok((summary, notifications))
    }

    fn tool_query_model(&self, inp: QueryModelInput) -> Result<Value, (i64, String)> {
        let session = self
            .sessions
            .get(&inp.session_id)
            .ok_or_else(|| (-32000, format!("unknown session_id '{}'", inp.session_id)))?;
        let machine = &session.automaton;
        let from_state = inp.from_state.unwrap_or(machine.initial_state);
        if (from_state as usize) >= machine.state_count {
            return Err((
                -32602,
                format!(
                    "from_state {from_state} out of bounds (state_count={})",
                    machine.state_count
                ),
            ));
        }

        match inp.mode {
            QueryModeDto::Simulate => {
                let inputs = inp
                    .inputs
                    .ok_or_else(|| (-32602, "mode 'simulate' requires 'inputs'".to_owned()))?;
                let syms = machine
                    .alphabet
                    .encode(&inputs)
                    .map_err(|e| (-32602, e.to_string()))?;
                let (outs, final_state, complete) = machine.run_from(from_state, &syms);
                let labels: Vec<String> = outs
                    .iter()
                    .map(|&id| machine.outputs.label(id).unwrap_or("?").to_owned())
                    .collect();
                Ok(json!({
                    "path": inputs,
                    "predicted_outputs": labels,
                    "exact_state_id": final_state,
                    "confidence": if complete && session.converged { "exact_model" } else { "partial_model" },
                }))
            }
            QueryModeDto::ShortestPath => {
                let target_out = inp.to_output.ok_or_else(|| {
                    (
                        -32602,
                        "mode 'shortest_path' requires 'to_output'".to_owned(),
                    )
                })?;
                let needle = target_out.to_ascii_lowercase();
                let mut visited = vec![false; machine.state_count];
                let mut queue: VecDeque<(u32, Vec<String>, Vec<String>)> = VecDeque::new();
                visited[from_state as usize] = true;
                queue.push_back((from_state, Vec::new(), Vec::new()));

                while let Some((state, path, outs)) = queue.pop_front() {
                    for sym in machine.alphabet.symbol_ids() {
                        if let Some((next, out_id)) = machine.step(state, sym) {
                            let label = machine.outputs.label(out_id).unwrap_or("");
                            let action = machine.alphabet.name(sym).unwrap_or("?");
                            let mut next_path = path.clone();
                            next_path.push(action.to_owned());
                            let mut next_outs = outs.clone();
                            next_outs.push(label.to_owned());
                            if label.to_ascii_lowercase().contains(&needle) {
                                return Ok(json!({
                                    "path": next_path,
                                    "predicted_outputs": next_outs,
                                    "exact_state_id": next,
                                    "confidence": if session.converged { "exact_model" } else { "partial_model" },
                                }));
                            }
                            if !visited[next as usize] {
                                visited[next as usize] = true;
                                queue.push_back((next, next_path, next_outs));
                            }
                        }
                    }
                }
                Ok(json!({
                    "path": [],
                    "predicted_outputs": [],
                    "exact_state_id": null,
                    "confidence": "unreachable_in_model",
                }))
            }
            QueryModeDto::ReachableFrom => {
                let mut visited = vec![false; machine.state_count];
                let mut queue = VecDeque::new();
                visited[from_state as usize] = true;
                queue.push_back(from_state);
                let mut reachable = Vec::new();
                while let Some(s) = queue.pop_front() {
                    reachable.push(s);
                    for sym in machine.alphabet.symbol_ids() {
                        if let Some((next, _)) = machine.step(s, sym)
                            && !visited[next as usize]
                        {
                            visited[next as usize] = true;
                            queue.push_back(next);
                        }
                    }
                }
                Ok(json!({
                    "from_state": from_state,
                    "reachable_states": reachable,
                    "confidence": if session.converged { "exact_model" } else { "partial_model" },
                }))
            }
            QueryModeDto::StateInfo => {
                let mut edges = Vec::new();
                for sym in machine.alphabet.symbol_ids() {
                    let action = machine.alphabet.name(sym).unwrap_or("?");
                    if let Some((next, out_id)) = machine.step(from_state, sym) {
                        edges.push(json!({
                            "action": action,
                            "next_state": next,
                            "output": machine.outputs.label(out_id).unwrap_or("?"),
                        }));
                    }
                }
                Ok(json!({
                    "exact_state_id": from_state,
                    "transitions": edges,
                    "confidence": if session.converged { "exact_model" } else { "partial_model" },
                }))
            }
        }
    }

    fn tool_hunt_anomalies(
        &mut self,
        inp: HuntAnomaliesInput,
    ) -> Result<(Value, Vec<Value>), (i64, String)> {
        let mut session = self
            .sessions
            .get(&inp.session_id)
            .cloned()
            .ok_or_else(|| (-32000, format!("unknown session_id '{}'", inp.session_id)))?;
        let invariants: Vec<InvariantSpec> = inp
            .invariants
            .into_iter()
            .map(convert_invariant_dto)
            .collect();
        let mut anomalies: Vec<Anomaly> = hunt_anomalies(
            &session.automaton,
            &session.nondeterministic_edges,
            &invariants,
        )
        .map_err(|e| (-32602, e.to_string()))?;

        if inp.verify_live && !anomalies.is_empty() {
            let manifest = self.ensure_manifest(false)?;
            if let Some(target) = manifest
                .targets
                .iter()
                .find(|t| t.target_id == session.target_id)
                .cloned()
                && let Ok(mut driver) =
                    self.spawn_driver(&target, session.quarantine_mode, 5_000, false)
            {
                for anomaly in &mut anomalies {
                    if anomaly.minimal_repro_sequence.is_empty() {
                        continue;
                    }
                    if driver.reset().is_err() {
                        continue;
                    }
                    let mut last_out = None;
                    for act_name in &anomaly.minimal_repro_sequence {
                        if let Some(spec) = session.alphabet.iter().find(|a| &a.name == act_name)
                            && let Ok(step) = driver.step(spec, false)
                        {
                            last_out = Some(step.output_label);
                        }
                    }
                    if let (Some(expected), Some(actual)) = (&anomaly.observed_output, &last_out) {
                        anomaly.live_verified = actual == expected;
                    } else if last_out.is_some() {
                        anomaly.live_verified = true;
                    }
                }
                session.quarantine_audit.merge(&driver.quarantine_audit());
                driver.shutdown();
            }
        }

        let anomalies_uri = format!("undocy://session/{}/anomalies", session.session_id);
        session.anomalies = anomalies.clone();
        self.sessions
            .save(session)
            .map_err(|e| (-32000, format!("failed updating session: {e}")))?;

        let mut notifications = Vec::new();
        if !anomalies.is_empty() {
            if let Some(n) = self.subscriptions.updated_notification(&anomalies_uri) {
                notifications.push(n);
            } else if self
                .subscriptions
                .is_subscribed("undocy://session/*/anomalies")
            {
                notifications.push(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/resources/updated",
                    "params": { "uri": anomalies_uri }
                }));
            }
        }
        Ok((json!({ "anomalies": anomalies }), notifications))
    }

    fn tool_diff_behavior(
        &mut self,
        inp: DiffBehaviorInput,
    ) -> Result<(Value, Vec<Value>), (i64, String)> {
        let mut sess_a = self
            .sessions
            .get(&inp.session_a)
            .cloned()
            .ok_or_else(|| (-32000, format!("unknown session_a '{}'", inp.session_a)))?;
        let mut sess_b = self
            .sessions
            .get(&inp.session_b)
            .cloned()
            .ok_or_else(|| (-32000, format!("unknown session_b '{}'", inp.session_b)))?;

        let diff = diff_mealy(&sess_a.automaton, &sess_b.automaton, inp.max_witnesses)
            .map_err(|e| (-32602, e.to_string()))?;

        sess_a.witnesses = diff.distinguishing_witnesses.clone();
        sess_b.witnesses = diff.distinguishing_witnesses.clone();
        let uri_a = format!("undocy://session/{}/witnesses", sess_a.session_id);
        let uri_b = format!("undocy://session/{}/witnesses", sess_b.session_id);
        let _ = self.sessions.save(sess_a);
        let _ = self.sessions.save(sess_b);

        let mut notifications = Vec::new();
        if let Some(n) = self.subscriptions.updated_notification(&uri_a) {
            notifications.push(n);
        }
        if let Some(n) = self.subscriptions.updated_notification(&uri_b) {
            notifications.push(n);
        }

        let payload = serde_json::to_value(diff).map_err(|e| (-32603, e.to_string()))?;
        Ok((payload, notifications))
    }

    fn tool_probe_trace(&mut self, inp: ProbeTraceInput) -> Result<Value, (i64, String)> {
        let manifest = self.ensure_manifest(false)?;
        let target = manifest
            .targets
            .iter()
            .find(|t| t.target_id == inp.target_id)
            .cloned()
            .ok_or_else(|| (-32000, format!("unknown target_id '{}'", inp.target_id)))?;
        let mode = convert_quarantine_mode(inp.quarantine_mode);
        let mut driver = self.spawn_driver(&target, mode, 5_000, inp.capture_coverage)?;

        let mut repeat_samples: Vec<(String, u64)> = Vec::new();
        let mut last_outputs = Vec::new();
        let mut covered_lines = Vec::new();

        for _ in 0..inp.repeat_flakiness_check {
            driver.reset().map_err(|e| (-32000, e.to_string()))?;
            let mut outputs = Vec::with_capacity(inp.sequence.len());
            let mut elapsed_total = 0u64;
            for act_name in &inp.sequence {
                let spec = ActionSpec {
                    name: act_name.clone(),
                    entrypoint: act_name.clone(),
                    params: Vec::new(),
                    tags: Vec::new(),
                    refined_from: None,
                };
                let step = driver
                    .step(&spec, inp.capture_coverage)
                    .map_err(|e| (-32000, e.to_string()))?;
                elapsed_total = elapsed_total.saturating_add(step.elapsed_us);
                outputs.push(step.output_label);
                for line in step.covered_lines {
                    if !covered_lines.contains(&line) {
                        covered_lines.push(line);
                    }
                }
            }
            repeat_samples.push((outputs.join(" -> "), elapsed_total));
            last_outputs = outputs;
        }
        let audit = driver.quarantine_audit();
        driver.shutdown();

        let verdict = FlakinessClassifier::classify(&repeat_samples);
        Ok(json!({
            "step_outputs": last_outputs,
            "covered_files_lines": covered_lines,
            "blocked_side_effects": {
                "fs_writes_intercepted": audit.fs_writes_intercepted,
                "net_egress_blocked": audit.net_egress_blocked,
                "subprocesses_blocked": audit.subprocesses_blocked,
                "env_reads": audit.env_reads,
            },
            "is_deterministic": verdict.is_deterministic,
            "flakiness": verdict,
        }))
    }

    fn tool_refine_abstraction(
        &mut self,
        inp: RefineAbstractionInput,
        cancel_flag: &Arc<AtomicBool>,
    ) -> Result<(Value, Vec<Value>), (i64, String)> {
        let session = self
            .sessions
            .get(&inp.session_id)
            .cloned()
            .ok_or_else(|| (-32000, format!("unknown session_id '{}'", inp.session_id)))?;
        let old_nondet = session.nondeterministic_edges.len();
        let old_alpha =
            Alphabet::new(session.alphabet.clone()).map_err(|e| (-32602, e.to_string()))?;
        let preds: Vec<PredicateSpec> = inp
            .split_predicates
            .into_iter()
            .map(convert_predicate_dto)
            .collect();
        let plan = Efsm::plan_refinement(&old_alpha, &inp.action, &preds)
            .map_err(|e| (-32602, e.to_string()))?;

        let override_dtos: Vec<ActionSpecDto> = plan
            .refined_alphabet
            .actions()
            .iter()
            .map(action_to_dto)
            .collect();
        let learn_inp = LearnAutomatonInput {
            target_id: session.target_id,
            alphabet_override: Some(override_dtos),
            query_budget: inp.resume_budget,
            oracle: match session.oracle.as_str() {
                "wp" => OracleDto::Wp,
                "random" => OracleDto::Random,
                _ => OracleDto::CoverageWp,
            },
            timeout_ms: 15_000,
            quarantine_mode: match session.quarantine_mode {
                QuarantineMode::Strict => QuarantineModeDto::Strict,
                QuarantineMode::AllowLoopback => QuarantineModeDto::AllowLoopback,
            },
        };
        let (summary, notes) = self.tool_learn_automaton(learn_inp, cancel_flag)?;
        let new_nondet = summary["nondeterministic_edges"]
            .as_array()
            .map_or(0, Vec::len);
        Ok((
            json!({
                "session_id": summary["session_id"],
                "updated_states_count": summary["states_count"],
                "resolved_nondeterminism": old_nondet.saturating_sub(new_nondet),
                "new_coverage_pct": summary["branch_coverage_pct"],
                "created_actions": plan.created_actions,
                "resource_uri": summary["resource_uri"],
            }),
            notes,
        ))
    }

    fn tool_synthesize_artifacts(
        &self,
        inp: SynthesizeArtifactsInput,
    ) -> Result<Value, (i64, String)> {
        let session = self
            .sessions
            .get(&inp.session_id)
            .ok_or_else(|| (-32000, format!("unknown session_id '{}'", inp.session_id)))?;
        let formats: Vec<ArtifactFormat> = inp
            .formats
            .into_iter()
            .map(|f| match f {
                ArtifactFormatDto::Mermaid => ArtifactFormat::Mermaid,
                ArtifactFormatDto::MarkdownSpec => ArtifactFormat::MarkdownSpec,
                ArtifactFormatDto::Pytest => ArtifactFormat::Pytest,
                ArtifactFormatDto::RustTest => ArtifactFormat::RustTest,
                ArtifactFormatDto::OpenapiDraft => ArtifactFormat::OpenapiDraft,
            })
            .collect();
        let mut side_effects = session.quarantine_audit.fs_writes_intercepted.clone();
        side_effects.extend(session.quarantine_audit.net_egress_blocked.iter().cloned());
        side_effects.extend(
            session
                .quarantine_audit
                .subprocesses_blocked
                .iter()
                .cloned(),
        );
        let ctx = SynthesisContext {
            target_id: session.target_id.clone(),
            converged: session.converged,
            branch_coverage_pct: Some(session.metrics.branch_coverage_pct),
            env_reads: session.quarantine_audit.env_reads.clone(),
            side_effects,
            anomalies: session.anomalies.clone(),
            witnesses: session.witnesses.clone(),
        };
        let artifacts = synthesize_artifacts(
            &session.automaton,
            &ctx,
            &formats,
            inp.include_anomaly_tests,
        );
        serde_json::to_value(json!({ "artifacts": artifacts })).map_err(|e| (-32603, e.to_string()))
    }

    fn tool_quarantine_audit(&self, inp: QuarantineAuditInput) -> Result<Value, (i64, String)> {
        let session = self
            .sessions
            .get(&inp.session_id)
            .ok_or_else(|| (-32000, format!("unknown session_id '{}'", inp.session_id)))?;
        serde_json::to_value(&session.quarantine_audit).map_err(|e| (-32603, e.to_string()))
    }

    fn spawn_driver(
        &self,
        target: &TargetEntry,
        mode: QuarantineMode,
        timeout_ms: u64,
        enable_coverage: bool,
    ) -> Result<Box<dyn TargetDriver>, (i64, String)> {
        let policy = QuarantinePolicy {
            mode,
            step_timeout_ms: timeout_ms.clamp(500, 10_000),
            memory_limit_mb: Some(512),
            freeze_clock: true,
            deterministic_seed: 0x554E_444F_4359_0001,
        };
        if target.language == "python" {
            let drv = PythonDriver::new(PythonTargetSpec {
                workspace_root: self.workspace_root.clone(),
                module_path: self.workspace_root.join(&target.file),
                target_class: target.symbol.clone(),
                factory: None,
                policy,
                normalizer: OutputNormalizer::new(),
                enable_coverage,
                pool_size: 2,
                extra_env: Vec::new(),
            })
            .map_err(|e| (-32000, e.to_string()))?;
            return Ok(Box::new(drv));
        }

        if target.language == "rust" || target.kind == TargetKind::RustBinary {
            let bin_path = self.resolve_rust_binary(target)?;
            let drv = RustDriver::new(RustTargetSpec {
                transport: RustTargetTransport::StdioBinary {
                    binary_path: bin_path,
                    args: vec!["--stdio".to_owned()],
                },
                policy,
                normalizer: OutputNormalizer::new(),
                enable_shm_coverage: enable_coverage,
                extra_env: Vec::new(),
            })
            .map_err(|e| (-32000, e.to_string()))?;
            return Ok(Box::new(drv));
        }

        Err((
            -32000,
            format!(
                "no live probe driver available for target '{}'",
                target.target_id
            ),
        ))
    }

    fn resolve_rust_binary(&self, target: &TargetEntry) -> Result<PathBuf, (i64, String)> {
        let exe_ext = if cfg!(windows) { ".exe" } else { "" };
        let crate_dir = self
            .workspace_root
            .join(&target.file)
            .ancestors()
            .find(|p| p.join("Cargo.toml").is_file())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.workspace_root.clone());
        let name = target
            .symbol
            .clone()
            .or_else(|| {
                crate_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "target_bin".to_owned());

        let mut candidates = Vec::with_capacity(6);
        if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from) {
            candidates.push(target_dir.join("release").join(format!("{name}{exe_ext}")));
            candidates.push(target_dir.join("debug").join(format!("{name}{exe_ext}")));
        }
        candidates.push(
            crate_dir
                .join("target")
                .join("release")
                .join(format!("{name}{exe_ext}")),
        );
        candidates.push(
            crate_dir
                .join("target")
                .join("debug")
                .join(format!("{name}{exe_ext}")),
        );
        candidates.push(
            self.workspace_root
                .join("target")
                .join("release")
                .join(format!("{name}{exe_ext}")),
        );
        candidates.push(
            self.workspace_root
                .join("target")
                .join("debug")
                .join(format!("{name}{exe_ext}")),
        );
        for cand in candidates {
            if cand.is_file() {
                return Ok(cand);
            }
        }
        Err((
            -32000,
            format!(
                "compiled Rust binary '{name}' not found under {} — build it first with `cargo build`",
                crate_dir.display()
            ),
        ))
    }
}

/// Relay adapter feeding live driver edge deltas into `find_ce_coverage_wp` without
/// double-borrowing the driver or double-counting edges.
struct RelayOracleAdapter<'a> {
    driver: &'a mut dyn TargetDriver,
    actions: &'a [ActionSpec],
    capture_coverage: bool,
    pending_edges: Rc<Cell<usize>>,
    cov_pct: Rc<Cell<f64>>,
}

impl undocy_automata::OracleTarget for RelayOracleAdapter<'_> {
    fn reset(&mut self) -> Result<(), undocy_automata::AutomataError> {
        self.driver
            .reset()
            .map_err(|e| undocy_automata::AutomataError::TargetError {
                reason: e.to_string(),
            })
    }

    fn step(
        &mut self,
        symbol: undocy_automata::SymbolId,
    ) -> Result<String, undocy_automata::AutomataError> {
        let action = self.actions.get(symbol.0 as usize).ok_or(
            undocy_automata::AutomataError::InvalidSymbolId {
                symbol_id: symbol.0,
                alphabet_size: self.actions.len(),
            },
        )?;
        let out = self
            .driver
            .step(action, self.capture_coverage)
            .map_err(|e| undocy_automata::AutomataError::TargetError {
                reason: e.to_string(),
            })?;
        self.pending_edges
            .set(self.pending_edges.get().saturating_add(out.new_edges));
        self.cov_pct.set(self.driver.branch_coverage_pct());
        Ok(out.output_label)
    }
}

struct RelayEdgeView {
    pending_edges: Rc<Cell<usize>>,
    cov_pct: Rc<Cell<f64>>,
}

impl undocy_automata::EdgeBitmapView for RelayEdgeView {
    fn consume_new_edges(&mut self) -> usize {
        let n = self.pending_edges.get();
        self.pending_edges.set(0);
        n
    }

    fn coverage_pct(&self) -> f64 {
        self.cov_pct.get()
    }
}

fn parse_strict<T: serde::de::DeserializeOwned>(raw: Value) -> Result<T, (i64, String)> {
    serde_json::from_value(raw).map_err(|e| (-32602, format!("invalid tool parameters: {e}")))
}

fn convert_quarantine_mode(m: QuarantineModeDto) -> QuarantineMode {
    match m {
        QuarantineModeDto::Strict => QuarantineMode::Strict,
        QuarantineModeDto::AllowLoopback => QuarantineMode::AllowLoopback,
    }
}

fn convert_tag_dto(t: ActionTagDto) -> ActionTag {
    match t {
        ActionTagDto::Auth => ActionTag::Auth,
        ActionTagDto::Privileged => ActionTag::Privileged,
        ActionTagDto::Idempotent => ActionTag::Idempotent,
        ActionTagDto::Mutating => ActionTag::Mutating,
        ActionTagDto::RevokeAuth => ActionTag::RevokeAuth,
        ActionTagDto::ReadOnly => ActionTag::ReadOnly,
    }
}

fn tag_to_dto(t: ActionTag) -> ActionTagDto {
    match t {
        ActionTag::Auth => ActionTagDto::Auth,
        ActionTag::Privileged => ActionTagDto::Privileged,
        ActionTag::Idempotent => ActionTagDto::Idempotent,
        ActionTag::Mutating => ActionTagDto::Mutating,
        ActionTag::RevokeAuth => ActionTagDto::RevokeAuth,
        ActionTag::ReadOnly => ActionTagDto::ReadOnly,
    }
}

fn convert_action_dto(a: ActionSpecDto) -> ActionSpec {
    ActionSpec {
        name: a.name,
        entrypoint: a.entrypoint,
        params: a
            .params
            .into_iter()
            .map(|p| ParamClass {
                name: p.name,
                class_label: p.class_label,
                sample_value: p.sample_value,
            })
            .collect(),
        tags: a.tags.into_iter().map(convert_tag_dto).collect(),
        refined_from: a.refined_from,
    }
}

fn action_to_dto(a: &ActionSpec) -> ActionSpecDto {
    ActionSpecDto {
        name: a.name.clone(),
        entrypoint: a.entrypoint.clone(),
        params: a
            .params
            .iter()
            .map(|p| crate::schemas::ParamClassDto {
                name: p.name.clone(),
                class_label: p.class_label.clone(),
                sample_value: p.sample_value.clone(),
            })
            .collect(),
        tags: a.tags.iter().copied().map(tag_to_dto).collect(),
        refined_from: a.refined_from.clone(),
    }
}

fn convert_predicate_dto(p: PredicateSpecDto) -> PredicateSpec {
    PredicateSpec {
        param_name: p.param_name,
        class_label: p.class_label,
        expression: p.expression,
        sample_value: p.sample_value,
    }
}

fn convert_invariant_dto(i: InvariantSpecDto) -> InvariantSpec {
    InvariantSpec {
        name: i.name,
        forbidden_output_contains: i.forbidden_output_contains,
        required_prior_action: i.required_prior_action,
        severity: match i.severity {
            SeverityDto::Low => Severity::Low,
            SeverityDto::Medium => Severity::Medium,
            SeverityDto::High => Severity::High,
            SeverityDto::Critical => Severity::Critical,
        },
    }
}

const fn scope_str(scope: DiagramScopeDto) -> &'static str {
    match scope {
        DiagramScopeDto::Macro => "macro",
        DiagramScopeDto::Meso => "meso",
        DiagramScopeDto::Micro => "micro",
    }
}
