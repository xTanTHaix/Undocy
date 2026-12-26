//! Centralized, collision-safe output workspace hub (`<UNDOCY_WORKSPACE_HOME>/<slug>/`).
//!
//! Keeps every analyzed repository 100% untouched (zero `.undocy/` clutter inside target repos)
//! while collecting all caches, reports, snapshots, and a browsable `INDEX.md` under one root.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

use serde::{Deserialize, Serialize};

use crate::manifest::{DiscoverError, blake3_hex, display_path};

/// Environment variable overriding the centralized workspace hub root directory.
pub const WORKSPACE_HOME_ENV: &str = "UNDOCY_WORKSPACE_HOME";

/// Maximum pinned project cards remembered inside `ui_prefs.json`.
pub const MAX_UI_PINS: usize = 5;

/// Maximum byte length allowed for a single persisted hero banner data URI (`128 KiB`).
pub const MAX_REPO_BANNER_BYTES: usize = 128 * 1024;

/// Maximum number of persisted hero banners stored in `ui_prefs.json`.
pub const MAX_REPO_BANNERS: usize = 100;

/// Filename for persisted MCP App UI profile preferences under `<hub>/`.
pub const UI_PREFS_FILENAME: &str = "ui_prefs.json";

/// Maximum byte length for free-text query strings saved inside [`UiLastState`].
pub const MAX_LAST_QUERY_BYTES: usize = 120;

/// Maximum byte length for a persisted relative file path inside [`UiLastState`].
pub const MAX_LAST_FILE_PATH_BYTES: usize = 260;

/// Static last-action UI snapshot persisted inside `<hub>/ui_prefs.json` (no multi-profile switching).
///
/// Only non-ephemeral view and filter selections are stored. Destructive modals, unsaved editor
/// drafts, runner shell args, transient errors, and active audio playback are deliberately excluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiLastState {
    #[serde(default = "default_last_view")]
    pub last_view: String,
    #[serde(default)]
    pub active_tool_id: String,
    #[serde(default)]
    pub last_slug: String,
    #[serde(default = "default_report_subtab")]
    pub last_report_subtab: String,
    #[serde(default)]
    pub home_search: String,
    #[serde(default = "default_audit_cat")]
    pub audit_cat: String,
    #[serde(default)]
    pub audit_query: String,
    #[serde(default = "default_contract_cat")]
    pub contract_cat: String,
    #[serde(default)]
    pub contract_query: String,
    #[serde(default)]
    pub logs_query: String,
    #[serde(default)]
    pub selected_report: String,
    #[serde(default = "default_review_mode")]
    pub review_mode: String,
    #[serde(default = "default_review_view_mode")]
    pub review_view_mode: String,
    #[serde(default = "default_review_severity")]
    pub review_severity: String,
    #[serde(default)]
    pub review_query: String,
    #[serde(default = "default_wiring_mode")]
    pub wiring_mode: String,
    #[serde(default = "default_conduit_colorway")]
    pub conduit_colorway: String,
    #[serde(default)]
    pub wiring_node_id: String,
    #[serde(default)]
    pub wiring_lang: String,
    #[serde(default)]
    pub wiring_status: String,
    #[serde(default = "default_page_one")]
    pub audit_page: u32,
    #[serde(default = "default_page_one")]
    pub contract_page: u32,
    #[serde(default = "default_page_one")]
    pub logs_page: u32,
    #[serde(default = "default_page_one")]
    pub review_page: u32,
    #[serde(default)]
    pub review_selected_rule_id: String,
    #[serde(default)]
    pub expanded_detail_slugs: Vec<String>,
    #[serde(default = "default_music_volume")]
    pub music_volume: u8,
    #[serde(default)]
    pub studio_slug: String,
    #[serde(default = "default_studio_tab")]
    pub studio_tab: String,
    #[serde(default = "default_studio_heatmap_range")]
    pub studio_heatmap_range: String,
    #[serde(default)]
    pub studio_file_path: String,
    #[serde(default = "default_studio_file_mode")]
    pub studio_file_mode: String,
    #[serde(default)]
    pub studio_runner_open: bool,
}

fn default_last_view() -> String {
    "home".to_owned()
}
fn default_report_subtab() -> String {
    "docs".to_owned()
}
fn default_audit_cat() -> String {
    "code_smells".to_owned()
}
fn default_contract_cat() -> String {
    "entities".to_owned()
}
fn default_review_mode() -> String {
    "deep".to_owned()
}
fn default_review_view_mode() -> String {
    "grouped".to_owned()
}
fn default_review_severity() -> String {
    "ALL".to_owned()
}
fn default_wiring_mode() -> String {
    "circuit".to_owned()
}
fn default_conduit_colorway() -> String {
    "aurora".to_owned()
}
const fn default_page_one() -> u32 {
    1
}
const fn default_music_volume() -> u8 {
    65
}
fn default_studio_tab() -> String {
    "activity".to_owned()
}
fn default_studio_heatmap_range() -> String {
    "all".to_owned()
}
fn default_studio_file_mode() -> String {
    "plain".to_owned()
}
fn default_theme() -> Option<String> {
    Some("dark".to_owned())
}

fn sanitize_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

fn is_safe_report_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.chars().any(char::is_control)
}

fn is_safe_rel_file_path(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_LAST_FILE_PATH_BYTES || raw.chars().any(char::is_control) {
        return false;
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') || normalized.contains(':') {
        return false;
    }
    !normalized
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

impl Default for UiLastState {
    fn default() -> Self {
        Self {
            last_view: default_last_view(),
            active_tool_id: String::new(),
            last_slug: String::new(),
            last_report_subtab: default_report_subtab(),
            home_search: String::new(),
            audit_cat: default_audit_cat(),
            audit_query: String::new(),
            contract_cat: default_contract_cat(),
            contract_query: String::new(),
            logs_query: String::new(),
            selected_report: String::new(),
            review_mode: default_review_mode(),
            review_view_mode: default_review_view_mode(),
            review_severity: default_review_severity(),
            review_query: String::new(),
            wiring_mode: default_wiring_mode(),
            conduit_colorway: default_conduit_colorway(),
            wiring_node_id: String::new(),
            wiring_lang: String::new(),
            wiring_status: String::new(),
            audit_page: default_page_one(),
            contract_page: default_page_one(),
            logs_page: default_page_one(),
            review_page: default_page_one(),
            review_selected_rule_id: String::new(),
            expanded_detail_slugs: Vec::new(),
            music_volume: default_music_volume(),
            studio_slug: String::new(),
            studio_tab: default_studio_tab(),
            studio_heatmap_range: default_studio_heatmap_range(),
            studio_file_path: String::new(),
            studio_file_mode: default_studio_file_mode(),
            studio_runner_open: false,
        }
    }
}

impl UiLastState {
    /// Normalize enum allowlists, strip control characters, and drop unsafe paths/slugs.
    #[must_use]
    pub fn sanitize(mut self) -> Self {
        if !matches!(
            self.last_view.as_str(),
            "home" | "overview" | "wiring" | "audit" | "contracts" | "reports" | "studio"
        ) {
            self.last_view = default_last_view();
        }
        if self.active_tool_id != "code-radar" {
            self.active_tool_id.clear();
        }
        if !is_safe_slug(&self.last_slug) {
            self.last_slug.clear();
        }
        if !matches!(self.last_report_subtab.as_str(), "docs" | "logs" | "review") {
            self.last_report_subtab = default_report_subtab();
        }
        self.home_search = sanitize_text(&self.home_search, MAX_LAST_QUERY_BYTES);
        if !matches!(
            self.audit_cat.as_str(),
            "code_smells"
                | "orphans"
                | "dead_exports"
                | "cycles"
                | "layer_violations"
                | "god_files"
                | "untested_hotspots"
                | "unused_imports"
                | "duplicate_blocks"
                | "secret_findings"
        ) {
            self.audit_cat = default_audit_cat();
        }
        self.audit_query = sanitize_text(&self.audit_query, MAX_LAST_QUERY_BYTES);
        if !matches!(
            self.contract_cat.as_str(),
            "all" | "entities" | "routes" | "config_keys" | "external_systems"
        ) {
            self.contract_cat = default_contract_cat();
        }
        self.contract_query = sanitize_text(&self.contract_query, MAX_LAST_QUERY_BYTES);
        self.logs_query = sanitize_text(&self.logs_query, MAX_LAST_QUERY_BYTES);
        if !is_safe_report_name(&self.selected_report) {
            self.selected_report.clear();
        }
        if !matches!(self.review_mode.as_str(), "deep" | "pr") {
            self.review_mode = default_review_mode();
        }
        if !matches!(self.review_view_mode.as_str(), "grouped" | "flat") {
            self.review_view_mode = default_review_view_mode();
        }
        if !matches!(
            self.review_severity.as_str(),
            "ALL" | "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
        ) {
            self.review_severity = default_review_severity();
        }
        self.review_query = sanitize_text(&self.review_query, MAX_LAST_QUERY_BYTES);
        if !matches!(self.wiring_mode.as_str(), "circuit" | "canvas") {
            self.wiring_mode = default_wiring_mode();
        }
        if !matches!(
            self.conduit_colorway.as_str(),
            "aurora" | "ember" | "cobalt" | "orchid"
        ) {
            self.conduit_colorway = default_conduit_colorway();
        }
        self.wiring_node_id = sanitize_text(&self.wiring_node_id, MAX_LAST_FILE_PATH_BYTES);
        if self.wiring_lang.len() > 32
            || !self.wiring_lang.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'_' | b'-' | b'+' | b'#')
            })
        {
            self.wiring_lang.clear();
        }
        if !matches!(
            self.wiring_status.as_str(),
            "" | "wired" | "cycle" | "orphan_file" | "dead_export" | "test_only"
        ) {
            self.wiring_status.clear();
        }
        self.audit_page = self.audit_page.clamp(1, 10_000);
        self.contract_page = self.contract_page.clamp(1, 10_000);
        self.logs_page = self.logs_page.clamp(1, 10_000);
        self.review_page = self.review_page.clamp(1, 10_000);
        self.review_selected_rule_id =
            sanitize_text(&self.review_selected_rule_id, MAX_LAST_QUERY_BYTES);
        let mut seen_exp = BTreeSet::new();
        self.expanded_detail_slugs
            .retain(|s| seen_exp.len() < 64 && is_safe_slug(s) && seen_exp.insert(s.clone()));
        self.music_volume = self.music_volume.min(100);
        if !is_safe_slug(&self.studio_slug) {
            self.studio_slug.clear();
        }
        if !matches!(
            self.studio_tab.as_str(),
            "activity" | "commits" | "diff" | "prs" | "journal" | "files"
        ) {
            self.studio_tab = default_studio_tab();
        }
        if !matches!(
            self.studio_heatmap_range.as_str(),
            "today" | "7d" | "30d" | "all"
        ) {
            self.studio_heatmap_range = default_studio_heatmap_range();
        }
        if !is_safe_rel_file_path(&self.studio_file_path) {
            self.studio_file_path.clear();
        } else {
            self.studio_file_path = self.studio_file_path.replace('\\', "/");
        }
        if !matches!(self.studio_file_mode.as_str(), "plain" | "edit" | "preview") {
            self.studio_file_mode = default_studio_file_mode();
        }
        self
    }
}

/// Persisted MCP App UI profile stored separately from `registry.json` at `<hub>/ui_prefs.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiPrefs {
    /// Preferences schema version (`"0.1.0b"`).
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    /// Explicit UI language override (`"en"` or `"th"`); `None` follows host locale.
    #[serde(default)]
    pub lang: Option<String>,
    /// UI theme (`"dark"` or `"light"`); defaults to `"dark"`.
    #[serde(default = "default_theme")]
    pub theme: Option<String>,
    /// Navigation pill dock layout (`"expanded"` or `"compact"`).
    #[serde(default = "default_nav_mode")]
    pub nav_mode: String,
    /// Hero project counter display style (`"calendar"`, `"wheel"`, or `"odometer"`).
    #[serde(default = "default_counter_style")]
    pub counter_style: String,
    /// Master toggle for synthesized WebAudio UI sound effects.
    #[serde(default = "default_sfx_enabled")]
    pub sfx_enabled: bool,
    /// Pinned project slugs in display order (newest pinned first, capped at [`MAX_UI_PINS`]).
    #[serde(default)]
    pub pinned_slugs: Vec<String>,
    /// Optional built-in 1:1 cover icon id per project slug (`slug -> icon_id`).
    #[serde(default)]
    pub repo_icons: BTreeMap<String, String>,
    /// Optional compressed hero banner image data URI per project slug (`slug -> data:image/...`).
    #[serde(default)]
    pub repo_banners: BTreeMap<String, String>,
    /// Active Home card ordering mode (`default`, `name`, `date`, `score_desc`, `score_asc`, `icon`).
    #[serde(default = "default_sort_mode")]
    pub sort_mode: String,
    /// User-defined icon group priority order used when `sort_mode == "icon"`.
    #[serde(default)]
    pub icon_group_order: Vec<String>,
    /// Whether to display section divider headers in `icon` group mode.
    #[serde(default = "default_show_group_headers")]
    pub show_group_headers: bool,
    /// Whether hovering repo cards fans out the stacked language dossier sheets.
    #[serde(default = "default_dossier_hover_enabled")]
    pub dossier_hover_enabled: bool,
    /// Active Studio workspace theme (`onyx`, `brass`, `steel`, `ember`, or `alabaster`).
    #[serde(default = "default_studio_theme")]
    pub studio_theme: String,
    /// Active Studio commit heatmap renderer (`velocity`, `ember`, `ribbon`, or `radial`).
    #[serde(default = "default_studio_heatmap")]
    pub studio_heatmap: String,
    /// Studio motion intensity (`full`, `subtle`, or `off`).
    #[serde(default = "default_studio_motion")]
    pub studio_motion: String,
    /// Automatically run `undocy-review` after local Studio commits and attach verdicts to matching PRs.
    #[serde(default = "default_studio_auto_review")]
    pub studio_auto_review: bool,
    /// Static last-action UI snapshot restored automatically on reopen.
    #[serde(default)]
    pub last_state: UiLastState,
}

const fn default_dossier_hover_enabled() -> bool {
    true
}

fn default_studio_theme() -> String {
    "onyx".to_owned()
}

fn default_studio_heatmap() -> String {
    "velocity".to_owned()
}

fn default_studio_motion() -> String {
    "full".to_owned()
}

const fn default_studio_auto_review() -> bool {
    true
}

fn is_safe_banner_data_uri(uri: &str) -> bool {
    if uri.is_empty() || uri.len() > MAX_REPO_BANNER_BYTES {
        return false;
    }
    let Some(b64) = uri
        .strip_prefix("data:image/webp;base64,")
        .or_else(|| uri.strip_prefix("data:image/jpeg;base64,"))
        .or_else(|| uri.strip_prefix("data:image/png;base64,"))
    else {
        return false;
    };
    !b64.is_empty()
        && b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn default_sort_mode() -> String {
    "default".to_owned()
}

const fn default_show_group_headers() -> bool {
    true
}

fn default_nav_mode() -> String {
    "expanded".to_owned()
}

fn default_counter_style() -> String {
    "calendar".to_owned()
}

const fn default_sfx_enabled() -> bool {
    true
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            lang: None,
            theme: default_theme(),
            nav_mode: default_nav_mode(),
            counter_style: default_counter_style(),
            sfx_enabled: true,
            pinned_slugs: Vec::new(),
            repo_icons: BTreeMap::new(),
            repo_banners: BTreeMap::new(),
            sort_mode: default_sort_mode(),
            icon_group_order: Vec::new(),
            show_group_headers: true,
            dossier_hover_enabled: true,
            studio_theme: default_studio_theme(),
            studio_heatmap: default_studio_heatmap(),
            studio_motion: default_studio_motion(),
            studio_auto_review: true,
            last_state: UiLastState::default(),
        }
    }
}

impl UiPrefs {
    /// Normalize enum values, deduplicate safe slugs, and cap `pinned_slugs` at [`MAX_UI_PINS`].
    #[must_use]
    pub fn sanitize(mut self) -> Self {
        self.schema_version = default_schema_version();
        self.lang = self
            .lang
            .as_deref()
            .filter(|v| matches!(*v, "en" | "th"))
            .map(str::to_owned);
        self.theme = self
            .theme
            .as_deref()
            .filter(|v| matches!(*v, "dark" | "light"))
            .map(str::to_owned)
            .or_else(default_theme);
        if !matches!(self.nav_mode.as_str(), "expanded" | "compact") {
            self.nav_mode = default_nav_mode();
        }
        if !matches!(
            self.counter_style.as_str(),
            "calendar" | "wheel" | "odometer"
        ) {
            self.counter_style = default_counter_style();
        }
        let mut seen = BTreeSet::new();
        let mut clean_pins = Vec::with_capacity(MAX_UI_PINS);
        for slug in self.pinned_slugs {
            if is_safe_slug(&slug) && seen.insert(slug.clone()) {
                clean_pins.push(slug);
                if clean_pins.len() >= MAX_UI_PINS {
                    break;
                }
            }
        }
        self.pinned_slugs = clean_pins;
        self.repo_icons.retain(|slug, icon| {
            is_safe_slug(slug)
                && !icon.is_empty()
                && icon.len() <= 32
                && icon
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
        self.repo_banners = self
            .repo_banners
            .into_iter()
            .filter(|(slug, uri)| is_safe_slug(slug) && is_safe_banner_data_uri(uri))
            .take(MAX_REPO_BANNERS)
            .collect();
        if !matches!(
            self.sort_mode.as_str(),
            "default" | "name" | "date" | "score_desc" | "score_asc" | "icon"
        ) {
            self.sort_mode = default_sort_mode();
        }
        let mut seen_icons = BTreeSet::new();
        let mut clean_order = Vec::new();
        for icon in self.icon_group_order {
            if !icon.is_empty()
                && icon.len() <= 32
                && icon
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && seen_icons.insert(icon.clone())
            {
                clean_order.push(icon);
                if clean_order.len() >= 30 {
                    break;
                }
            }
        }
        self.icon_group_order = clean_order;
        if !matches!(
            self.studio_theme.as_str(),
            "onyx" | "brass" | "steel" | "ember" | "alabaster"
        ) {
            self.studio_theme = default_studio_theme();
        }
        if !matches!(
            self.studio_heatmap.as_str(),
            "velocity" | "ember" | "ribbon" | "radial"
        ) {
            self.studio_heatmap = default_studio_heatmap();
        }
        if !matches!(self.studio_motion.as_str(), "full" | "subtle" | "off") {
            self.studio_motion = default_studio_motion();
        }
        self.last_state = self.last_state.sanitize();
        self
    }
}

/// Maximum byte size of `<hub>/<slug>/logs/analysis.jsonl` before compaction.
pub const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum number of newest log entries retained when compacting `analysis.jsonl`.
pub const MAX_LOG_RETAINED_LINES: usize = 500;

/// Maximum sanitized byte length for a single log entry's `message` field.
const MAX_LOG_MESSAGE_BYTES: usize = 512;

/// Structured per-repo analysis event persisted in `<hub>/<slug>/logs/analysis.jsonl`.
///
/// Only aggregate metrics and counts are stored; raw secret values MUST never be logged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisLogEntry {
    /// Live RFC 3339 UTC timestamp.
    pub ts: String,
    /// Event identifier (`workspace_created`, `scan_completed`, `scan_incremental`, `report_exported`, `analysis_error`).
    pub event: String,
    /// Tool or subsystem name that triggered the event.
    pub tool: String,
    /// Outcome status (`ok`, `warn`, or `error`).
    pub status: String,
    /// Operation wall-clock duration in milliseconds.
    #[serde(default)]
    pub duration_ms: u64,
    /// Number of files scanned during the operation.
    #[serde(default)]
    pub files_scanned: usize,
    /// Detected language tags.
    #[serde(default)]
    pub languages: Vec<String>,
    /// Overall health score (`0..=100`).
    #[serde(default)]
    pub health_score: u8,
    /// Signed health delta compared to previous run (`None` for baseline).
    #[serde(default)]
    pub health_delta: Option<i16>,
    /// Graph node count (when IR is available).
    #[serde(default)]
    pub nodes: usize,
    /// Graph edge count (when IR is available).
    #[serde(default)]
    pub edges: usize,
    /// Count of redacted secret findings (count only, never raw values).
    #[serde(default)]
    pub secrets_count: usize,
    /// Number of report artifacts written during export.
    #[serde(default)]
    pub reports_written: usize,
    /// Redacted single-line summary message.
    #[serde(default)]
    pub message: String,
}

/// Summary returned after safely removing a project workspace from the hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteProjectResult {
    /// Deleted workspace slug.
    pub slug: String,
    /// True if `<hub>/<slug>` existed on disk and was removed.
    pub removed_dir: bool,
    /// Number of matching entries removed from `registry.json`.
    pub removed_registry_entries: usize,
    /// Recorded original source repository path (never touched by deletion).
    pub original_path: String,
}

/// Maximum slug length before truncation to avoid Windows path limits (`BUG-PY-055`).
const MAX_SLUG_LEN: usize = 48;

/// Win32 reserved device names that cannot be used verbatim as directory basenames.
const WIN32_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Persistent entry stored inside `<hub>/registry.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryEntry {
    /// Collision-safe directory slug under the hub root.
    pub slug: String,
    /// Normalized canonical path of the analyzed project.
    pub original_path: String,
    /// First-seen RFC 3339 UTC timestamp.
    pub created_at: String,
    /// Most recent analysis RFC 3339 UTC timestamp.
    pub last_analyzed_at: String,
    /// Detected language tags from last scan.
    #[serde(default)]
    pub languages: Vec<String>,
    /// Last computed overall health score (`0..=100`).
    #[serde(default)]
    pub health_score: u8,
    /// Signed health delta from last run.
    #[serde(default)]
    pub health_delta: Option<i16>,
}

/// Persistent registry mapping `BLAKE3(canonical_path)` -> [`RegistryEntry`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubRegistry {
    /// Registry schema version (`"0.1.0b"`).
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    /// Map keyed by canonical root BLAKE3 hex digest.
    #[serde(default)]
    pub projects: BTreeMap<String, RegistryEntry>,
}

fn default_schema_version() -> String {
    "0.1.0b".to_owned()
}

/// Metadata written to `<hub>/<slug>/meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMeta {
    /// Assigned directory slug.
    pub slug: String,
    /// BLAKE3 digest of normalized canonical target root.
    pub canonical_root_hash: String,
    /// Normalized absolute target project root path.
    pub original_path: String,
    /// True if temp-dir fallback hub was used because `$HOME` / `%USERPROFILE%` was unwritable.
    pub hub_fallback: bool,
    /// First-seen RFC 3339 UTC timestamp.
    pub created_at: String,
    /// Most recent analysis RFC 3339 UTC timestamp.
    pub last_analyzed_at: String,
    /// Detected languages.
    #[serde(default)]
    pub languages: Vec<String>,
    /// Overall health score (`0..=100`).
    #[serde(default)]
    pub health_score: u8,
    /// Signed change in health score since previous analysis.
    #[serde(default)]
    pub health_delta: Option<i16>,
    /// Count of files analyzed during last scan.
    #[serde(default)]
    pub files_scanned: usize,
}

/// Resolved output workspace directories belonging to a single target project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectWorkspace {
    /// Collision-safe slug.
    pub slug: String,
    /// BLAKE3 hash of canonical project root.
    pub canonical_root_hash: String,
    /// Hub root directory.
    pub hub_root: PathBuf,
    /// Project directory (`<hub_root>/<slug>`).
    pub project_dir: PathBuf,
    /// Cache directory (`<project_dir>/cache`).
    pub cache_dir: PathBuf,
    /// Report export directory (`<project_dir>/reports`).
    pub reports_dir: PathBuf,
    /// Optional timestamped history archive directory (`<project_dir>/history`).
    pub history_dir: PathBuf,
    /// Per-project append-only log directory (`<project_dir>/logs`).
    pub logs_dir: PathBuf,
    /// True if temp-dir fallback hub was used.
    pub hub_fallback: bool,
    /// Project metadata snapshot.
    pub meta: ProjectMeta,
}

/// Centralized manager for `<UNDOCY_WORKSPACE_HOME>`.
#[derive(Debug, Clone)]
pub struct WorkspaceHub {
    hub_root: PathBuf,
    hub_fallback: bool,
}

impl WorkspaceHub {
    /// Open or initialize the centralized hub using the standard resolution order:
    /// 1. `UNDOCY_WORKSPACE_HOME` environment variable (if set & non-empty)
    /// 2. `<undocy_install_root>/workspaces` (co-located inside the Undocy folder!)
    /// 3. `%USERPROFILE%\Undocy-Workspaces` (Windows) or `$HOME/Undocy-Workspaces` (Linux)
    /// 4. `std::env::temp_dir().join("Undocy-Workspaces")` (with `hub_fallback = true`)
    ///
    /// # Errors
    /// Returns [`DiscoverError::Io`] only if even the temp-dir fallback cannot be created.
    pub fn open_default() -> Result<Self, DiscoverError> {
        let env_override = std::env::var_os(WORKSPACE_HOME_ENV)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        if let Some(root) = env_override {
            match ensure_writable_dir(&root) {
                Ok(()) => {
                    return Ok(Self {
                        hub_root: root,
                        hub_fallback: false,
                    });
                }
                Err(_) => {
                    let fallback = std::env::temp_dir().join("Undocy-Workspaces");
                    ensure_writable_dir(&fallback)?;
                    return Ok(Self {
                        hub_root: fallback,
                        hub_fallback: true,
                    });
                }
            }
        }

        if let Some(exe_root) = exe_relative_hub_dir()
            && ensure_writable_dir(&exe_root).is_ok()
        {
            return Ok(Self {
                hub_root: exe_root,
                hub_fallback: false,
            });
        }

        if let Some(home_root) = default_home_hub_dir()
            && ensure_writable_dir(&home_root).is_ok()
        {
            return Ok(Self {
                hub_root: home_root,
                hub_fallback: false,
            });
        }

        let fallback = std::env::temp_dir().join("Undocy-Workspaces");
        ensure_writable_dir(&fallback)?;
        Ok(Self {
            hub_root: fallback,
            hub_fallback: true,
        })
    }

    /// Open or initialize a hub explicitly rooted at `hub_root` (used by isolated tests).
    ///
    /// # Errors
    /// Returns [`DiscoverError::Io`] if `hub_root` cannot be created or written.
    pub fn open_at(hub_root: PathBuf) -> Result<Self, DiscoverError> {
        ensure_writable_dir(&hub_root)?;
        Ok(Self {
            hub_root,
            hub_fallback: false,
        })
    }

    /// Return the resolved hub root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.hub_root
    }

    /// Return true if fallback temp directory was selected.
    #[must_use]
    pub fn is_fallback(&self) -> bool {
        self.hub_fallback
    }

    /// Path to `<hub>/registry.json`.
    #[must_use]
    pub fn registry_path(&self) -> PathBuf {
        self.hub_root.join("registry.json")
    }

    /// Path to `<hub>/INDEX.md`.
    #[must_use]
    pub fn index_md_path(&self) -> PathBuf {
        self.hub_root.join("INDEX.md")
    }

    /// Path to `<hub>/ui_prefs.json`.
    #[must_use]
    pub fn ui_prefs_path(&self) -> PathBuf {
        self.hub_root.join(UI_PREFS_FILENAME)
    }

    /// Load persisted UI preferences, quarantining corrupt JSON instead of failing startup.
    #[must_use]
    pub fn load_ui_prefs(&self) -> UiPrefs {
        let path = self.ui_prefs_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return UiPrefs::default();
        };
        let cleaned = crate::manifest::strip_utf8_bom(&raw);
        match serde_json::from_str::<UiPrefs>(cleaned) {
            Ok(prefs) => prefs.sanitize(),
            Err(_) => {
                let quarantine = self.hub_root.join("ui_prefs.json.corrupt");
                let _ = fs::rename(&path, quarantine);
                UiPrefs::default()
            }
        }
    }

    /// Sanitize and atomically write `<hub>/ui_prefs.json`.
    ///
    /// # Errors
    /// Returns [`DiscoverError::Io`] on filesystem failure.
    pub fn save_ui_prefs(&self, prefs: &UiPrefs) -> Result<UiPrefs, DiscoverError> {
        let clean = prefs.clone().sanitize();
        write_json_atomic(&self.ui_prefs_path(), &clean)?;
        Ok(clean)
    }

    /// Load `registry.json`, quarantining corrupt files to `registry.json.corrupt` instead of crashing.
    #[must_use]
    pub fn load_registry(&self) -> HubRegistry {
        let path = self.registry_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return HubRegistry {
                schema_version: default_schema_version(),
                projects: BTreeMap::new(),
            };
        };
        let cleaned = crate::manifest::strip_utf8_bom(&raw);
        match serde_json::from_str::<HubRegistry>(cleaned) {
            Ok(reg) => reg,
            Err(_) => {
                let quarantine = self.hub_root.join("registry.json.corrupt");
                let _ = fs::rename(&path, quarantine);
                HubRegistry {
                    schema_version: default_schema_version(),
                    projects: BTreeMap::new(),
                }
            }
        }
    }

    /// Resolve (or register) the isolated [`ProjectWorkspace`] for `target_root`.
    ///
    /// - Re-scanning the **same** canonical path always reuses its existing slug.
    /// - Scanning a **different** canonical path with the same folder name appends `-2`, `-3`, ...
    /// - Creates zero files inside `target_root`.
    ///
    /// # Errors
    /// Returns [`DiscoverError::Io`] on filesystem failure or invalid escaping path.
    pub fn resolve_project(&self, target_root: &Path) -> Result<ProjectWorkspace, DiscoverError> {
        self.resolve_project_inner(target_root, true)
    }

    /// Return the registered workspace slug for `target_root` if already tracked, without writing disk state.
    #[must_use]
    pub fn contains_project(&self, target_root: &Path) -> Option<String> {
        let canonical = canonicalize_normalized(target_root);
        let hash = canonical_root_hash(&canonical);
        let registry = self.load_registry();
        registry
            .projects
            .get(&hash)
            .filter(|e| is_safe_slug(&e.slug))
            .map(|e| e.slug.clone())
    }

    /// Resolve a [`ProjectWorkspace`] handle without creating directories or writing
    /// `registry.json` / `INDEX.md` yet. Used by `undocy-mcp` during initial `cwd_fallback`
    /// startup so empty/plugin folders never clutter `workspaces/INDEX.md`.
    ///
    /// # Errors
    /// Returns [`DiscoverError::InvalidRoot`] if the derived slug escapes the hub root.
    pub fn resolve_project_lazy(
        &self,
        target_root: &Path,
    ) -> Result<ProjectWorkspace, DiscoverError> {
        self.resolve_project_inner(target_root, false)
    }

    fn resolve_project_inner(
        &self,
        target_root: &Path,
        persist_now: bool,
    ) -> Result<ProjectWorkspace, DiscoverError> {
        let canonical = canonicalize_normalized(target_root);
        let hash = canonical_root_hash(&canonical);
        let orig_display = display_path(&canonical);
        let now = rfc3339_now_utc();

        let mut registry = self.load_registry();
        let (slug, created_at) = if let Some(existing) = registry.projects.get(&hash)
            && is_safe_slug(&existing.slug)
            && registry
                .projects
                .iter()
                .all(|(k, v)| k == &hash || v.slug != existing.slug)
        {
            (existing.slug.clone(), existing.created_at.clone())
        } else {
            let used_slugs: BTreeSet<String> =
                registry.projects.values().map(|e| e.slug.clone()).collect();
            let base = sanitize_slug(
                canonical.file_name().and_then(|s| s.to_str()).unwrap_or(""),
                &hash,
            );
            let chosen = allocate_unique_slug(&base, &used_slugs, &self.hub_root);
            if persist_now {
                registry.projects.insert(
                    hash.clone(),
                    RegistryEntry {
                        slug: chosen.clone(),
                        original_path: orig_display.clone(),
                        created_at: now.clone(),
                        last_analyzed_at: now.clone(),
                        languages: Vec::new(),
                        health_score: 0,
                        health_delta: None,
                    },
                );
                self.save_registry(&registry)?;
            }
            (chosen, now.clone())
        };

        let project_dir = self.safe_join_slug(&slug)?;
        let cache_dir = project_dir.join("cache");
        let reports_dir = project_dir.join("reports");
        let history_dir = project_dir.join("history");
        let logs_dir = project_dir.join("logs");

        if persist_now {
            for dir in [
                &project_dir,
                &cache_dir,
                &reports_dir,
                &history_dir,
                &logs_dir,
            ] {
                ensure_writable_dir(dir)?;
            }
        }

        let existing_meta = self.load_project_meta(&project_dir);
        let is_new_workspace = existing_meta.is_none();
        let meta = ProjectMeta {
            slug: slug.clone(),
            canonical_root_hash: hash.clone(),
            original_path: orig_display,
            hub_fallback: self.hub_fallback,
            created_at: existing_meta
                .as_ref()
                .map_or_else(|| created_at.clone(), |m| m.created_at.clone()),
            last_analyzed_at: now,
            languages: existing_meta
                .as_ref()
                .map_or_else(Vec::new, |m| m.languages.clone()),
            health_score: existing_meta.as_ref().map_or(0, |m| m.health_score),
            health_delta: existing_meta.as_ref().and_then(|m| m.health_delta),
            files_scanned: existing_meta.as_ref().map_or(0, |m| m.files_scanned),
        };
        if persist_now {
            write_json_atomic(&project_dir.join("meta.json"), &meta)?;
            self.write_index_md(&registry)?;
        }

        let ws = ProjectWorkspace {
            slug,
            canonical_root_hash: hash,
            hub_root: self.hub_root.clone(),
            project_dir,
            cache_dir,
            reports_dir,
            history_dir,
            logs_dir,
            hub_fallback: self.hub_fallback,
            meta,
        };
        if persist_now && is_new_workspace {
            let _ = self.append_log(
                &ws,
                &AnalysisLogEntry {
                    ts: rfc3339_now_utc(),
                    event: "workspace_created".to_owned(),
                    tool: "workspace_hub".to_owned(),
                    status: "ok".to_owned(),
                    duration_ms: 0,
                    files_scanned: 0,
                    languages: Vec::new(),
                    health_score: 0,
                    health_delta: None,
                    nodes: 0,
                    edges: 0,
                    secrets_count: 0,
                    reports_written: 0,
                    message: format!("initialized workspace for {}", ws.meta.original_path),
                },
            );
        }
        Ok(ws)
    }

    /// Update stored metrics in `<slug>/meta.json`, `<hub>/registry.json`, and `<hub>/INDEX.md`.
    ///
    /// # Errors
    /// Returns [`DiscoverError::Io`] on atomic write failure.
    pub fn record_analysis(
        &self,
        ws: &mut ProjectWorkspace,
        languages: Vec<String>,
        health_score: u8,
        health_delta: Option<i16>,
        files_scanned: usize,
    ) -> Result<(), DiscoverError> {
        let now = rfc3339_now_utc();
        ws.meta.last_analyzed_at = now.clone();
        ws.meta.languages = languages.clone();
        ws.meta.health_score = health_score;
        ws.meta.health_delta = health_delta;
        ws.meta.files_scanned = files_scanned;
        write_json_atomic(&ws.project_dir.join("meta.json"), &ws.meta)?;

        let mut registry = self.load_registry();
        registry.projects.insert(
            ws.canonical_root_hash.clone(),
            RegistryEntry {
                slug: ws.slug.clone(),
                original_path: ws.meta.original_path.clone(),
                created_at: ws.meta.created_at.clone(),
                last_analyzed_at: now,
                languages,
                health_score,
                health_delta,
            },
        );
        self.save_registry(&registry)?;
        self.write_index_md(&registry)?;
        Ok(())
    }

    /// Validate and write a relative report file strictly inside `ws.reports_dir`.
    ///
    /// Rejects any `rel_path` containing `..`, root prefixes, or drive prefixes.
    ///
    /// # Errors
    /// Returns [`DiscoverError::InvalidRoot`] on path traversal or [`DiscoverError::Io`] on write failure.
    pub fn write_report_file(
        &self,
        ws: &ProjectWorkspace,
        rel_path: &str,
        content: &str,
    ) -> Result<PathBuf, DiscoverError> {
        let clean = validate_safe_rel_path(rel_path)?;
        let full = ws.reports_dir.join(&clean);
        ensure_contained_non_symlink(&ws.reports_dir, &full)?;
        if let Some(parent) = full.parent() {
            ensure_writable_dir(parent)?;
        }
        write_bytes_atomic(&full, content.as_bytes())?;
        Ok(full)
    }

    /// Copy the current reports snapshot into `<project_dir>/history/<stamp>/`.
    ///
    /// # Errors
    /// Returns [`DiscoverError::Io`] if snapshot directory creation or copying fails.
    pub fn archive_reports_snapshot(
        &self,
        ws: &ProjectWorkspace,
        files: &[(String, String)],
    ) -> Result<PathBuf, DiscoverError> {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let stamp = format!("{}-{seq}", rfc3339_now_utc().replace([':', '.'], "-"));
        let snap_dir = ws.history_dir.join(stamp);
        ensure_contained_non_symlink(&ws.history_dir, &snap_dir)?;
        ensure_writable_dir(&snap_dir)?;
        for (rel, content) in files {
            let clean = validate_safe_rel_path(rel)?;
            let target = snap_dir.join(&clean);
            ensure_contained_non_symlink(&snap_dir, &target)?;
            if let Some(parent) = target.parent() {
                ensure_writable_dir(parent)?;
            }
            write_bytes_atomic(&target, content.as_bytes())?;
        }
        Ok(snap_dir)
    }

    /// Return the contained per-project log file path `<hub>/<slug>/logs/analysis.jsonl`.
    ///
    /// # Errors
    /// Returns [`DiscoverError::InvalidRoot`] if `slug` is unsafe or escapes the hub root.
    pub fn log_file_path(&self, slug: &str) -> Result<PathBuf, DiscoverError> {
        let project_dir = self.safe_join_slug(slug)?;
        let log_path = project_dir.join("logs").join("analysis.jsonl");
        ensure_contained_non_symlink(&self.hub_root, &log_path)?;
        Ok(log_path)
    }

    /// Append one structured event to `<hub>/<slug>/logs/analysis.jsonl`, compacting atomically
    /// to the newest [`MAX_LOG_RETAINED_LINES`] lines whenever the file would exceed [`MAX_LOG_BYTES`].
    ///
    /// # Errors
    /// Returns [`DiscoverError::InvalidRoot`] on unsafe/escaping paths or [`DiscoverError::Io`] on write failure.
    pub fn append_log(
        &self,
        ws: &ProjectWorkspace,
        entry: &AnalysisLogEntry,
    ) -> Result<PathBuf, DiscoverError> {
        let log_path = self.log_file_path(&ws.slug)?;
        let logs_dir = log_path
            .parent()
            .ok_or_else(|| DiscoverError::InvalidRoot {
                path: display_path(&log_path),
                reason: "log path missing parent directory".to_owned(),
            })?;
        ensure_writable_dir(logs_dir)?;

        let mut clean = entry.clone();
        clean.message = sanitize_log_text(&clean.message, MAX_LOG_MESSAGE_BYTES);
        clean.event = sanitize_log_text(&clean.event, 64);
        clean.tool = sanitize_log_text(&clean.tool, 64);
        clean.status = sanitize_log_text(&clean.status, 16);

        let mut line = serde_json::to_string(&clean).map_err(|e| DiscoverError::Io {
            path: display_path(&log_path),
            source: std::io::Error::other(e.to_string()),
        })?;
        line.push('\n');

        let cur_len = fs::metadata(&log_path).map_or(0_u64, |m| m.len());
        if cur_len.saturating_add(line.len() as u64) > MAX_LOG_BYTES {
            let mut kept: Vec<String> = fs::read_to_string(&log_path)
                .ok()
                .map(|raw| {
                    crate::manifest::strip_utf8_bom(&raw)
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let max_prev = MAX_LOG_RETAINED_LINES.saturating_sub(1);
            if kept.len() > max_prev {
                let drop_n = kept.len() - max_prev;
                kept.drain(0..drop_n);
            }
            kept.push(line.trim_end_matches('\n').to_owned());
            let mut payload = kept.join("\n");
            payload.push('\n');
            write_bytes_atomic(&log_path, payload.as_bytes())?;
            return Ok(log_path);
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|source| DiscoverError::Io {
                path: display_path(&log_path),
                source,
            })?;
        file.write_all(line.as_bytes())
            .map_err(|source| DiscoverError::Io {
                path: display_path(&log_path),
                source,
            })?;
        Ok(log_path)
    }

    /// Read structured log entries from `<hub>/<slug>/logs/analysis.jsonl` in newest-first order.
    ///
    /// Missing log files return an empty list without error so older analyzed workspaces remain viewable.
    /// Malformed lines are skipped defensively instead of failing the whole view.
    ///
    /// # Errors
    /// Returns [`DiscoverError::InvalidRoot`] if `slug` is unsafe or escapes the hub root.
    pub fn read_logs(
        &self,
        slug: &str,
        query: &str,
        page: usize,
        page_size: usize,
    ) -> Result<(PathBuf, bool, Vec<AnalysisLogEntry>, usize), DiscoverError> {
        self.read_logs_filtered(slug, query, "", "", page, page_size)
    }

    /// Read structured log entries filtered case-insensitively by `query`, `status`, and `language`.
    ///
    /// Empty or `"all"` values disable the corresponding filter. Filtering runs strictly before
    /// computing `total` and paginating.
    ///
    /// # Errors
    /// Returns [`DiscoverError::InvalidRoot`] if `slug` is unsafe or escapes the hub root.
    pub fn read_logs_filtered(
        &self,
        slug: &str,
        query: &str,
        status: &str,
        language: &str,
        page: usize,
        page_size: usize,
    ) -> Result<(PathBuf, bool, Vec<AnalysisLogEntry>, usize), DiscoverError> {
        let log_path = self.log_file_path(slug)?;
        if !log_path.is_file() {
            return Ok((log_path, false, Vec::new(), 0));
        }
        let raw = fs::read_to_string(&log_path).map_err(|source| DiscoverError::Io {
            path: display_path(&log_path),
            source,
        })?;
        let needle = query.trim().to_ascii_lowercase();
        let raw_status = status.trim().to_ascii_lowercase();
        let status_needle = if raw_status == "all" {
            ""
        } else {
            raw_status.as_str()
        };
        let raw_lang = language.trim().to_ascii_lowercase();
        let lang_needle = if raw_lang == "all" {
            ""
        } else {
            raw_lang.as_str()
        };
        let mut parsed: Vec<AnalysisLogEntry> = Vec::new();
        for line in crate::manifest::strip_utf8_bom(&raw).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<AnalysisLogEntry>(trimmed) else {
                continue;
            };
            if !status_needle.is_empty() && entry.status.to_ascii_lowercase() != status_needle {
                continue;
            }
            if !lang_needle.is_empty()
                && !entry
                    .languages
                    .iter()
                    .any(|l| l.to_ascii_lowercase() == lang_needle)
            {
                continue;
            }
            if !needle.is_empty() {
                let hay = format!(
                    "{} {} {} {} {} {}",
                    entry.ts,
                    entry.event,
                    entry.tool,
                    entry.status,
                    entry.languages.join(" "),
                    entry.message
                )
                .to_ascii_lowercase();
                if !hay.contains(&needle) {
                    continue;
                }
            }
            parsed.push(entry);
        }
        parsed.reverse();
        let total = parsed.len();
        let size = page_size.clamp(1, 200);
        let pages = total.div_ceil(size).max(1);
        let cur = page.clamp(1, pages);
        let start = (cur - 1) * size;
        let items: Vec<AnalysisLogEntry> = parsed.into_iter().skip(start).take(size).collect();
        Ok((log_path, true, items, total))
    }

    /// Safely delete `<hub>/<slug>/` (including its reports, cache, history, meta, and logs)
    /// and remove matching entries from `registry.json` + regenerate `INDEX.md`.
    ///
    /// Order invariant: the directory is removed **before** mutating `registry.json` so a Windows
    /// sharing violation never hides an undeleted folder from the UI. Original source repositories
    /// referenced by `original_path` are NEVER touched.
    ///
    /// # Errors
    /// Returns [`DiscoverError::InvalidRoot`] on unsafe/escaping/symlink targets or [`DiscoverError::Io`] on removal failure.
    pub fn delete_project(&self, slug: &str) -> Result<DeleteProjectResult, DiscoverError> {
        let target = self.safe_join_slug(slug)?;
        let mut registry = self.load_registry();
        let mut original_path = registry
            .projects
            .values()
            .find(|e| e.slug == slug)
            .map(|e| e.original_path.clone())
            .unwrap_or_default();
        if original_path.is_empty()
            && let Some(meta) = self.load_project_meta(&target)
        {
            original_path = meta.original_path;
        }

        let removed_dir = match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(DiscoverError::InvalidRoot {
                        path: display_path(&target),
                        reason: "refusing to delete symlink inside workspace hub".to_owned(),
                    });
                }
                let canon_hub =
                    fs::canonicalize(&self.hub_root).map_err(|source| DiscoverError::Io {
                        path: display_path(&self.hub_root),
                        source,
                    })?;
                let canon_target =
                    fs::canonicalize(&target).map_err(|source| DiscoverError::Io {
                        path: display_path(&target),
                        source,
                    })?;
                if !canon_target.starts_with(&canon_hub) || canon_target == canon_hub {
                    return Err(DiscoverError::InvalidRoot {
                        path: display_path(&target),
                        reason: "delete target escapes hub root or equals hub root".to_owned(),
                    });
                }
                if !canon_target.is_dir() {
                    return Err(DiscoverError::InvalidRoot {
                        path: display_path(&target),
                        reason: "delete target is not a directory".to_owned(),
                    });
                }
                fs::remove_dir_all(&canon_target).map_err(|source| DiscoverError::Io {
                    path: display_path(&target),
                    source,
                })?;
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(source) => {
                return Err(DiscoverError::Io {
                    path: display_path(&target),
                    source,
                });
            }
        };

        let before = registry.projects.len();
        registry.projects.retain(|_, entry| entry.slug != slug);
        let removed_registry_entries = before.saturating_sub(registry.projects.len());
        if removed_registry_entries > 0 || self.registry_path().exists() {
            self.save_registry(&registry)?;
            self.write_index_md(&registry)?;
        }

        if self.ui_prefs_path().exists() {
            let mut prefs = self.load_ui_prefs();
            let pin_before = prefs.pinned_slugs.len();
            prefs.pinned_slugs.retain(|s| s != slug);
            let removed_icon = prefs.repo_icons.remove(slug).is_some();
            let removed_banner = prefs.repo_banners.remove(slug).is_some();
            if prefs.pinned_slugs.len() != pin_before || removed_icon || removed_banner {
                self.save_ui_prefs(&prefs)?;
            }
        }

        if !removed_dir && removed_registry_entries == 0 {
            return Err(DiscoverError::InvalidRoot {
                path: slug.to_owned(),
                reason: "project not found in workspace hub".to_owned(),
            });
        }

        Ok(DeleteProjectResult {
            slug: slug.to_owned(),
            removed_dir,
            removed_registry_entries,
            original_path,
        })
    }

    fn save_registry(&self, registry: &HubRegistry) -> Result<(), DiscoverError> {
        write_json_atomic(&self.registry_path(), registry)
    }

    fn load_project_meta(&self, project_dir: &Path) -> Option<ProjectMeta> {
        let raw = fs::read_to_string(project_dir.join("meta.json")).ok()?;
        let cleaned = crate::manifest::strip_utf8_bom(&raw);
        serde_json::from_str::<ProjectMeta>(cleaned).ok()
    }

    fn safe_join_slug(&self, slug: &str) -> Result<PathBuf, DiscoverError> {
        if !is_safe_slug(slug) {
            return Err(DiscoverError::InvalidRoot {
                path: slug.to_owned(),
                reason: "hub slug contains disallowed characters or control name".to_owned(),
            });
        }
        let rel = validate_safe_rel_path(slug)?;
        if rel.components().count() != 1 {
            return Err(DiscoverError::InvalidRoot {
                path: slug.to_owned(),
                reason: "hub slug must be a single path segment".to_owned(),
            });
        }
        let joined = self.hub_root.join(rel);
        ensure_contained_non_symlink(&self.hub_root, &joined)?;
        Ok(joined)
    }

    fn write_index_md(&self, registry: &HubRegistry) -> Result<(), DiscoverError> {
        let mut entries: Vec<&RegistryEntry> = registry.projects.values().collect();
        entries.sort_by(|a, b| a.slug.cmp(&b.slug));

        let mut out = String::new();
        out.push_str("# Undocy Workspace Hub Index\n\n");
        out.push_str(&format!(
            "- **Hub Root:** `{}`\n- **Projects Tracked:** `{}`\n\n",
            escape_md_cell(&display_path(&self.hub_root)),
            entries.len()
        ));
        out.push_str("| Slug | Original Path | Languages | Health | Delta | Last Analyzed (UTC) | Reports |\n");
        out.push_str("| :--- | :--- | :--- | :---: | :---: | :--- | :--- |\n");
        for e in entries {
            if !is_safe_slug(&e.slug) {
                continue;
            }
            let langs = if e.languages.is_empty() {
                "-".to_owned()
            } else {
                escape_md_cell(&e.languages.join(", "))
            };
            let delta = match e.health_delta {
                Some(d) if d > 0 => format!("+{d}"),
                Some(d) => format!("{d}"),
                None => "baseline".to_owned(),
            };
            let escaped_path = escape_md_cell(&e.original_path);
            let escaped_ts = escape_md_cell(&e.last_analyzed_at);
            out.push_str(&format!(
                "| `{}` | `{}` | {} | {}/100 | {} | `{}` | [reports]({}/reports/) · [html]({}/reports/index.html) |\n",
                e.slug, escaped_path, langs, e.health_score, delta, escaped_ts, e.slug, e.slug
            ));
        }
        write_bytes_atomic(&self.index_md_path(), out.as_bytes())
    }
}

/// Sanitize a basename into an ASCII lowercase kebab-case slug safe on Windows & Linux.
#[must_use]
pub fn sanitize_slug(raw_name: &str, root_hash: &str) -> String {
    let mut slug = String::with_capacity(raw_name.len().min(MAX_SLUG_LEN));
    let mut prev_dash = true;
    for ch in raw_name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= MAX_SLUG_LEN {
            break;
        }
    }
    while slug.ends_with('-') || slug.ends_with('.') {
        slug.pop();
    }
    if slug.is_empty() {
        let short: String = root_hash
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(8)
            .collect();
        return if short.is_empty() {
            "project-unnamed".to_owned()
        } else {
            format!("project-{short}")
        };
    }
    if WIN32_RESERVED_NAMES.contains(&slug.as_str()) {
        slug.push_str("-proj");
    }
    slug
}

fn is_safe_slug(slug: &str) -> bool {
    if slug.is_empty() || slug.len() > MAX_SLUG_LEN + 8 {
        return false;
    }
    if matches!(
        slug,
        "registry.json"
            | "registry.json.corrupt"
            | "ui_prefs.json"
            | "ui_prefs.json.corrupt"
            | "index.md"
            | "INDEX.md"
    ) {
        return false;
    }
    if WIN32_RESERVED_NAMES.contains(&slug.to_ascii_lowercase().as_str()) {
        return false;
    }
    slug.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.starts_with('-')
        && !slug.ends_with('-')
}

fn sanitize_log_text(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ")
        .replace('`', "'")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\\', "\\\\")
        .replace('|', "\\|")
}

/// Reject symlink components between `base` and `target` and verify canonical containment.
fn ensure_contained_non_symlink(base: &Path, target: &Path) -> Result<(), DiscoverError> {
    let rel = target
        .strip_prefix(base)
        .map_err(|_| DiscoverError::InvalidRoot {
            path: display_path(target),
            reason: "target path escapes hub root".to_owned(),
        })?;
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(DiscoverError::InvalidRoot {
                path: display_path(&cur),
                reason: "symlink component rejected inside workspace hub".to_owned(),
            });
        }
    }
    if let Ok(canon_base) = fs::canonicalize(base) {
        // Walk up to the deepest existing ancestor of `target` and confirm it stays under `base`.
        let mut ancestor = target;
        while !ancestor.exists() {
            match ancestor.parent() {
                Some(p) => ancestor = p,
                None => break,
            }
        }
        if let Ok(canon_anc) = fs::canonicalize(ancestor)
            && !canon_anc.starts_with(&canon_base)
        {
            return Err(DiscoverError::InvalidRoot {
                path: display_path(target),
                reason: "resolved path escapes workspace hub".to_owned(),
            });
        }
    }
    Ok(())
}

/// Validate that `rel_path` contains only normal relative components (zero `..`, root prefixes,
/// Win32 reserved device names, or trailing dots/spaces).
///
/// # Errors
/// Returns [`DiscoverError::InvalidRoot`] if traversal or unsafe filename syntax is detected.
pub fn validate_safe_rel_path(rel_path: &str) -> Result<PathBuf, DiscoverError> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(DiscoverError::InvalidRoot {
            path: rel_path.to_owned(),
            reason: "empty or NUL-containing relative path".to_owned(),
        });
    }
    let normalized = rel_path.replace('\\', "/");
    let candidate = Path::new(&normalized);
    let mut out = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') {
                    return Err(DiscoverError::InvalidRoot {
                        path: rel_path.to_owned(),
                        reason: "drive/stream colon not allowed in relative path".to_owned(),
                    });
                }
                if s.trim().is_empty() || s.ends_with(' ') || s.ends_with('.') {
                    return Err(DiscoverError::InvalidRoot {
                        path: rel_path.to_owned(),
                        reason: "segment with empty/trailing dot or space rejected".to_owned(),
                    });
                }
                let stem = s.split('.').next().unwrap_or(&s).to_ascii_lowercase();
                if WIN32_RESERVED_NAMES.contains(&stem.as_str()) {
                    return Err(DiscoverError::InvalidRoot {
                        path: rel_path.to_owned(),
                        reason: "Win32 reserved device name rejected".to_owned(),
                    });
                }
                out.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DiscoverError::InvalidRoot {
                    path: rel_path.to_owned(),
                    reason: "path traversal or absolute component rejected".to_owned(),
                });
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(DiscoverError::InvalidRoot {
            path: rel_path.to_owned(),
            reason: "path resolves to empty".to_owned(),
        });
    }
    Ok(out)
}

/// Format an absolute path as a safe `file:///` URL with forward slashes and percent-encoding.
///
/// Rejects UNC (`//host`), `..` traversal, control characters, and non-drive colons.
#[must_use]
pub fn path_to_file_url(path: &Path) -> String {
    let raw = display_path(path);
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return String::new();
    }
    if raw.starts_with("//?/UNC/") || raw.starts_with("//?/unc/") {
        return String::new();
    }
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    if stripped.starts_with("//") {
        return String::new();
    }
    let is_win_drive = stripped.len() >= 3
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
        && stripped.as_bytes()[2] == b'/';
    let is_posix_abs = stripped.starts_with('/');
    if !is_win_drive && !is_posix_abs {
        return String::new();
    }
    if stripped.split('/').any(|seg| seg == "..") {
        return String::new();
    }

    let mut encoded = String::with_capacity(stripped.len() + 16);
    if is_posix_abs {
        encoded.push_str("file://");
    } else {
        encoded.push_str("file:///");
    }
    for (idx, byte) in stripped.bytes().enumerate() {
        let safe_colon = is_win_drive && idx == 1 && byte == b':';
        if safe_colon
            || matches!(
                byte,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~'
            )
        {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            let hex = format!("{byte:02X}");
            encoded.push_str(&hex);
        }
    }
    encoded
}

/// Compute a live RFC 3339 UTC timestamp string using Howard Hinnant's civil-from-days formula.
#[must_use]
pub fn rfc3339_now_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0_u64, |d| d.as_secs());
    format_unix_rfc3339(secs)
}

fn format_unix_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Civil date conversion from Unix days (1970-01-01 = 0).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn allocate_unique_slug(base: &str, used_slugs: &BTreeSet<String>, hub_root: &Path) -> String {
    if !used_slugs.contains(base) && !hub_root.join(base).exists() {
        return base.to_owned();
    }
    for n in 2_u32..=100_000 {
        let candidate = format!("{base}-{n}");
        if !used_slugs.contains(&candidate) && !hub_root.join(&candidate).exists() {
            return candidate;
        }
    }
    let fallback_hash = blake3_hex(format!("{base}-overflow").as_bytes());
    format!("{base}-{}", &fallback_hash[..8])
}

fn exe_relative_hub_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    let dir_name = exe_dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let install_root = if matches!(dir_name, "release" | "debug") {
        let target_dir = exe_dir.parent()?;
        let t_name = target_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if matches!(t_name, "target" | "target-linux") {
            target_dir.parent()?
        } else {
            exe_dir
        }
    } else if dir_name == "bin" {
        exe_dir.parent()?
    } else {
        exe_dir
    };
    Some(install_root.join("workspaces"))
}

fn default_home_hub_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("Undocy-Workspaces"))
    } else {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("Undocy-Workspaces"))
    }
}

fn canonicalize_normalized(path: &Path) -> PathBuf {
    let raw = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = display_path(&raw);
    let cleaned = s.strip_prefix("//?/").unwrap_or(&s);
    PathBuf::from(cleaned.trim_end_matches('/'))
}

fn canonical_root_hash(canonical: &Path) -> String {
    let mut normalized = display_path(canonical);
    if cfg!(windows) {
        normalized = normalized.to_ascii_lowercase();
    }
    blake3_hex(normalized.as_bytes())
}

fn ensure_writable_dir(dir: &Path) -> Result<(), DiscoverError> {
    fs::create_dir_all(dir).map_err(|source| DiscoverError::Io {
        path: display_path(dir),
        source,
    })
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), DiscoverError> {
    let payload = serde_json::to_vec_pretty(value).map_err(|e| DiscoverError::Io {
        path: display_path(path),
        source: std::io::Error::other(e.to_string()),
    })?;
    write_bytes_atomic(path, &payload)
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), DiscoverError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_writable_dir(parent)?;
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{seq}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(DiscoverError::Io {
            path: display_path(&tmp_path),
            source,
        });
    }

    // On POSIX, rename replaces atomically without deleting destination first.
    // On Windows, stage a backup if direct rename fails so a failed replace never loses data.
    if fs::rename(&tmp_path, path).is_ok() {
        return Ok(());
    }
    let backup_path = parent.join(format!(
        ".{}.bak.{}.{seq}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    let had_existing = path.exists();
    if had_existing && fs::rename(path, &backup_path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(DiscoverError::Io {
            path: display_path(path),
            source: std::io::Error::other("failed to stage backup for atomic replace"),
        });
    }
    match fs::rename(&tmp_path, path) {
        Ok(()) => {
            if had_existing {
                let _ = fs::remove_file(&backup_path);
            }
            Ok(())
        }
        Err(source) => {
            if had_existing {
                let _ = fs::rename(&backup_path, path);
            }
            let _ = fs::remove_file(&tmp_path);
            Err(DiscoverError::Io {
                path: display_path(path),
                source,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_sanitizes_unicode_and_win32_reserved_names() {
        assert_eq!(sanitize_slug("My Cool_App!", "abcdef123456"), "my-cool-app");
        assert_eq!(sanitize_slug("CON", "abcdef123456"), "con-proj");
        assert_eq!(sanitize_slug("โปรเจกต์", "abcdef123456"), "project-abcdef12");
        assert!(sanitize_slug(&"a".repeat(80), "abcdef123456").len() <= MAX_SLUG_LEN);
    }

    #[test]
    fn hub_handles_idempotency_three_way_collision_and_index_md() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");

        let d1 = tmp.path().join("one").join("app");
        let d2 = tmp.path().join("two").join("app");
        let d3 = tmp.path().join("three").join("app");
        for d in [&d1, &d2, &d3] {
            fs::create_dir_all(d).expect("mkdir");
        }

        let w1 = hub.resolve_project(&d1).expect("resolve 1");
        let w1_again = hub.resolve_project(&d1).expect("resolve 1 again");
        let w2 = hub.resolve_project(&d2).expect("resolve 2");
        let w3 = hub.resolve_project(&d3).expect("resolve 3");

        assert_eq!(w1.slug, "app");
        assert_eq!(w1_again.slug, "app");
        assert_eq!(w2.slug, "app-2");
        assert_eq!(w3.slug, "app-3");
        assert!(!d1.join(".undocy").exists());
        assert!(!d2.join(".undocy").exists());

        let index = fs::read_to_string(hub.index_md_path()).expect("read INDEX.md");
        assert!(index.contains("`app`"));
        assert!(index.contains("`app-2`"));
        assert!(index.contains("`app-3`"));
    }

    #[test]
    fn corrupt_registry_quarantines_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        fs::write(hub.registry_path(), "{broken json").expect("seed corrupt");
        let reg = hub.load_registry();
        assert!(reg.projects.is_empty());
        assert!(hub.root().join("registry.json.corrupt").exists());
    }

    #[test]
    fn rejects_path_traversal_and_formats_unix_timestamps() {
        assert!(validate_safe_rel_path("../escape.md").is_err());
        assert!(validate_safe_rel_path("/abs.md").is_err());
        assert!(validate_safe_rel_path("C:/evil.md").is_err());
        assert_eq!(
            validate_safe_rel_path("reports/WIRING_GRAPH.md").expect("valid"),
            PathBuf::from("reports/WIRING_GRAPH.md")
        );
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn file_url_encodes_spaces_and_normalizes_slashes() {
        let u = path_to_file_url(Path::new("L:\\My Folder\\index.html"));
        assert_eq!(u, "file:///L:/My%20Folder/index.html");
    }

    #[test]
    fn lazy_resolve_writes_nothing_until_record_analysis() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let target = tmp.path().join("plugin_empty");
        fs::create_dir_all(&target).expect("mkdir target");

        let mut ws = hub.resolve_project_lazy(&target).expect("lazy resolve");
        assert!(!ws.project_dir.exists());
        assert!(!hub.registry_path().exists());
        assert!(!hub.index_md_path().exists());

        hub.record_analysis(&mut ws, vec!["rust".to_owned()], 92, None, 5)
            .expect("record analysis");
        assert!(ws.project_dir.join("meta.json").exists());
        assert!(hub.registry_path().exists());
        assert!(hub.index_md_path().exists());
    }

    #[test]
    fn append_log_reads_newest_first_skips_corrupt_and_handles_missing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let target = tmp.path().join("repo-a");
        fs::create_dir_all(&target).expect("mkdir target");

        let ws = hub.resolve_project(&target).expect("resolve");
        assert!(ws.logs_dir.is_dir());

        let log_path = hub.log_file_path(&ws.slug).expect("log path");
        // Append a malformed line to verify defensive skipping.
        let mut bad = OpenOptions::new()
            .append(true)
            .open(&log_path)
            .expect("open log");
        bad.write_all(b"{corrupt json line\n").expect("write bad");
        drop(bad);

        hub.append_log(
            &ws,
            &AnalysisLogEntry {
                ts: "2026-12-24T00:00:01Z".to_owned(),
                event: "scan_completed".to_owned(),
                tool: "undocy_workspace_manifest".to_owned(),
                status: "ok".to_owned(),
                duration_ms: 42,
                files_scanned: 10,
                languages: vec!["rust".to_owned()],
                health_score: 77,
                health_delta: None,
                nodes: 20,
                edges: 35,
                secrets_count: 1,
                reports_written: 0,
                message: "line1\nline2".to_owned(),
            },
        )
        .expect("append log");

        let (_, exists, items, total) = hub.read_logs(&ws.slug, "", 1, 10).expect("read logs");
        assert!(exists);
        assert_eq!(total, 2);
        assert_eq!(items[0].event, "scan_completed");
        assert_eq!(items[0].message, "line1 line2");
        assert_eq!(items[1].event, "workspace_created");

        let (_, _, filtered, f_total) = hub
            .read_logs(&ws.slug, "manifest", 1, 10)
            .expect("filter logs");
        assert_eq!(f_total, 1);
        assert_eq!(filtered[0].files_scanned, 10);

        let (_, _, by_status, s_total) = hub
            .read_logs_filtered(&ws.slug, "", "OK", "RUST", 1, 10)
            .expect("status+lang filter");
        assert_eq!(s_total, 1);
        assert_eq!(by_status[0].event, "scan_completed");

        let (_, _, no_match, n_total) = hub
            .read_logs_filtered(&ws.slug, "", "error", "rust", 1, 10)
            .expect("non-matching filter");
        assert_eq!(n_total, 0);
        assert!(no_match.is_empty());

        let (_, _, all_match, a_total) = hub
            .read_logs_filtered(&ws.slug, "", "all", "ALL", 1, 10)
            .expect("all filter");
        assert_eq!(a_total, 2);
        assert_eq!(all_match.len(), 2);

        // Missing log returns cleanly without error.
        fs::remove_file(&log_path).expect("remove log");
        let (_, missing_exists, missing_items, missing_total) =
            hub.read_logs(&ws.slug, "", 1, 10).expect("missing ok");
        assert!(!missing_exists);
        assert!(missing_items.is_empty());
        assert_eq!(missing_total, 0);
    }

    #[test]
    fn delete_project_removes_dir_logs_registry_and_rejects_escape() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let src1 = tmp.path().join("one").join("demo");
        let src2 = tmp.path().join("two").join("demo");
        fs::create_dir_all(&src1).expect("mkdir src1");
        fs::create_dir_all(&src2).expect("mkdir src2");
        fs::write(src1.join("keep.txt"), "do not touch").expect("seed src1");

        let w1 = hub.resolve_project(&src1).expect("resolve 1");
        let w2 = hub.resolve_project(&src2).expect("resolve 2");
        assert!(w1.logs_dir.join("analysis.jsonl").is_file());

        // Path traversal & reserved names are strictly rejected.
        assert!(hub.delete_project("../escape").is_err());
        assert!(hub.delete_project("registry.json").is_err());
        assert!(hub.delete_project("CON").is_err());

        let del = hub.delete_project(&w1.slug).expect("delete w1");
        assert!(del.removed_dir);
        assert_eq!(del.removed_registry_entries, 1);
        assert!(!w1.project_dir.exists());
        assert!(
            src1.join("keep.txt").is_file(),
            "source repo must remain untouched"
        );
        assert!(
            w2.project_dir.exists(),
            "sibling collision workspace must remain intact"
        );

        let reg = hub.load_registry();
        assert!(!reg.projects.values().any(|e| e.slug == w1.slug));
        assert!(reg.projects.values().any(|e| e.slug == w2.slug));
        let idx = fs::read_to_string(hub.index_md_path()).expect("read INDEX.md");
        assert!(!idx.contains(&format!("`{}`", w1.slug)));
        assert!(idx.contains(&format!("`{}`", w2.slug)));

        // Ghost registry entry (folder already removed externally) clears cleanly.
        fs::remove_dir_all(&w2.project_dir).expect("simulate external deletion");
        let ghost = hub.delete_project(&w2.slug).expect("clean ghost");
        assert!(!ghost.removed_dir);
        assert_eq!(ghost.removed_registry_entries, 1);
        assert!(hub.load_registry().projects.is_empty());

        // Deleting an unknown slug returns an error.
        assert!(hub.delete_project("nonexistent").is_err());
    }

    #[test]
    fn ui_prefs_round_trip_sanitizes_quarantines_and_prunes_deleted_pins() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");
        let repo = tmp.path().join("alpha");
        fs::create_dir_all(&repo).expect("mkdir repo");
        let ws = hub.resolve_project(&repo).expect("resolve");

        // Missing file returns clean defaults.
        assert_eq!(hub.load_ui_prefs(), UiPrefs::default());

        let safe_webp =
            "data:image/webp;base64,UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=";
        let mut dirty_banners = BTreeMap::new();
        dirty_banners.insert(ws.slug.clone(), safe_webp.to_owned());
        dirty_banners.insert("../escape".to_owned(), safe_webp.to_owned());
        dirty_banners.insert("p2".to_owned(), "https://evil.example/a.png".to_owned());
        dirty_banners.insert(
            "p3".to_owned(),
            "data:image/svg+xml;base64,PHN2Zz4=".to_owned(),
        );

        let dirty = UiPrefs {
            lang: Some("invalid".to_owned()),
            theme: Some("light".to_owned()),
            nav_mode: "bogus".to_owned(),
            counter_style: "wheel".to_owned(),
            sfx_enabled: false,
            pinned_slugs: vec![
                ws.slug.clone(),
                "../escape".to_owned(),
                ws.slug.clone(),
                "p2".to_owned(),
                "p3".to_owned(),
                "p4".to_owned(),
                "p5".to_owned(),
                "p6".to_owned(),
            ],
            repo_banners: dirty_banners,
            studio_theme: "invalid-theme".to_owned(),
            studio_heatmap: "ember".to_owned(),
            studio_motion: "bogus".to_owned(),
            ..UiPrefs::default()
        };
        let saved = hub.save_ui_prefs(&dirty).expect("save prefs");
        assert_eq!(saved.lang, None);
        assert_eq!(saved.theme.as_deref(), Some("light"));
        assert_eq!(saved.nav_mode, "expanded");
        assert_eq!(saved.counter_style, "wheel");
        assert!(!saved.sfx_enabled);
        assert_eq!(saved.studio_theme, "onyx");
        assert_eq!(saved.studio_heatmap, "ember");
        assert_eq!(saved.studio_motion, "full");
        assert_eq!(saved.repo_banners.len(), 1);
        assert_eq!(
            saved.repo_banners.get(&ws.slug).map(String::as_str),
            Some(safe_webp)
        );
        assert_eq!(
            saved.pinned_slugs,
            vec![
                ws.slug.clone(),
                "p2".to_owned(),
                "p3".to_owned(),
                "p4".to_owned(),
                "p5".to_owned(),
            ]
        );

        // Reserved ui_prefs filenames cannot be deleted as projects.
        assert!(hub.delete_project("ui_prefs.json").is_err());

        // Deleting a pinned project prunes it from ui_prefs.json automatically.
        hub.delete_project(&ws.slug).expect("delete alpha");
        let after_del = hub.load_ui_prefs();
        assert_eq!(after_del.pinned_slugs, vec!["p2", "p3", "p4", "p5"]);
        assert!(after_del.repo_banners.is_empty());

        // Corrupt JSON is quarantined instead of failing load.
        fs::write(hub.ui_prefs_path(), "{corrupt").expect("write corrupt prefs");
        assert_eq!(hub.load_ui_prefs(), UiPrefs::default());
        assert!(hub.root().join("ui_prefs.json.corrupt").is_file());
    }

    #[test]
    fn ui_last_state_defaults_dark_migrates_legacy_and_sanitizes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = WorkspaceHub::open_at(tmp.path().join("hub")).expect("open hub");

        // Fresh default is always Dark theme with Onyx studio theme.
        let def = hub.load_ui_prefs();
        assert_eq!(def.theme.as_deref(), Some("dark"));
        assert_eq!(def.studio_theme, "onyx");
        assert_eq!(def.last_state.last_view, "home");
        assert_eq!(def.last_state.wiring_mode, "circuit");
        assert_eq!(def.last_state.music_volume, 65);

        // Legacy ui_prefs.json without last_state or theme migrates cleanly.
        fs::write(
            hub.ui_prefs_path(),
            r#"{"schema_version":"0.1.0b","lang":"th","nav_mode":"compact"}"#,
        )
        .expect("write legacy prefs");
        let migrated = hub.load_ui_prefs();
        assert_eq!(migrated.theme.as_deref(), Some("dark"));
        assert_eq!(migrated.lang.as_deref(), Some("th"));
        assert_eq!(migrated.nav_mode, "compact");
        assert_eq!(migrated.last_state, UiLastState::default());

        // Dirty snapshot values are strictly clamped or cleared.
        let dirty = UiPrefs {
            theme: Some("neon".to_owned()),
            last_state: UiLastState {
                last_view: "admin".to_owned(),
                active_tool_id: "evil-tool".to_owned(),
                last_slug: "../etc".to_owned(),
                last_report_subtab: "review".to_owned(),
                home_search: format!("a\x00b{}", "x".repeat(200)),
                audit_cat: "bad".to_owned(),
                audit_query: "secret\nline".to_owned(),
                contract_cat: "routes".to_owned(),
                contract_query: "api".to_owned(),
                logs_query: "ok".to_owned(),
                selected_report: "../secret.md".to_owned(),
                review_mode: "pr".to_owned(),
                review_view_mode: "flat".to_owned(),
                review_severity: "BOGUS".to_owned(),
                review_query: "SEC".to_owned(),
                wiring_mode: "canvas".to_owned(),
                conduit_colorway: "invalid".to_owned(),
                wiring_node_id: "node::main\r\n".to_owned(),
                wiring_lang: "rust;rm".to_owned(),
                wiring_status: "cycle".to_owned(),
                audit_page: 0,
                contract_page: 99_999,
                logs_page: 3,
                review_page: 2,
                review_selected_rule_id: "SEC-001\n".to_owned(),
                expanded_detail_slugs: vec![
                    "alpha-app".to_owned(),
                    "alpha-app".to_owned(),
                    "../evil".to_owned(),
                ],
                music_volume: 250,
                studio_slug: "alpha-app".to_owned(),
                studio_tab: "files".to_owned(),
                studio_heatmap_range: "7d".to_owned(),
                studio_file_path: "../../windows/system32".to_owned(),
                studio_file_mode: "preview".to_owned(),
                studio_runner_open: true,
            },
            ..UiPrefs::default()
        };
        let saved = hub.save_ui_prefs(&dirty).expect("save dirty last_state");
        assert_eq!(saved.theme.as_deref(), Some("dark"));
        assert_eq!(saved.last_state.last_view, "home");
        assert_eq!(saved.last_state.active_tool_id, "");
        assert_eq!(saved.last_state.last_slug, "");
        assert_eq!(saved.last_state.last_report_subtab, "review");
        assert!(!saved.last_state.home_search.contains('\0'));
        assert!(saved.last_state.home_search.len() <= MAX_LAST_QUERY_BYTES);
        assert_eq!(saved.last_state.audit_cat, "code_smells");
        assert_eq!(saved.last_state.audit_query, "secretline");
        assert_eq!(saved.last_state.contract_cat, "routes");
        assert_eq!(saved.last_state.selected_report, "");
        assert_eq!(saved.last_state.review_mode, "pr");
        assert_eq!(saved.last_state.review_view_mode, "flat");
        assert_eq!(saved.last_state.review_severity, "ALL");
        assert_eq!(saved.last_state.wiring_mode, "canvas");
        assert_eq!(saved.last_state.conduit_colorway, "aurora");
        assert_eq!(saved.last_state.wiring_node_id, "node::main");
        assert_eq!(saved.last_state.wiring_lang, "");
        assert_eq!(saved.last_state.wiring_status, "cycle");
        assert_eq!(saved.last_state.audit_page, 1);
        assert_eq!(saved.last_state.contract_page, 10_000);
        assert_eq!(saved.last_state.logs_page, 3);
        assert_eq!(saved.last_state.review_page, 2);
        assert_eq!(saved.last_state.review_selected_rule_id, "SEC-001");
        assert_eq!(
            saved.last_state.expanded_detail_slugs,
            vec!["alpha-app".to_owned()]
        );
        assert_eq!(saved.last_state.music_volume, 100);
        assert_eq!(saved.last_state.studio_slug, "alpha-app");
        assert_eq!(saved.last_state.studio_tab, "files");
        assert_eq!(saved.last_state.studio_heatmap_range, "7d");
        assert_eq!(saved.last_state.studio_file_path, "");
        assert_eq!(saved.last_state.studio_file_mode, "preview");
        assert!(saved.last_state.studio_runner_open);

        // Safe relative path normalizes slashes and survives round-trip.
        let mut safe = saved;
        safe.last_state.studio_file_path = r"src\lib.rs".to_owned();
        let reloaded = hub.save_ui_prefs(&safe).expect("save safe path");
        assert_eq!(reloaded.last_state.studio_file_path, "src/lib.rs");
        assert_eq!(hub.load_ui_prefs().last_state, reloaded.last_state);
    }
}
