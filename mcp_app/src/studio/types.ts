// =============================================================================
// UNDOCY LOCAL GIT STUDIO — Strict DTO & Host Contract Types
// Zero external dependencies; matches crates/undocy-studio & MCP tool payloads.
// =============================================================================

export type StudioLang = "en" | "th";
export type StudioLocaleDict = Record<string, Record<string, string>>;
export type StudioLocalePacks = Record<StudioLang, StudioLocaleDict>;
export type StudioTheme = "onyx" | "brass" | "steel" | "ember" | "alabaster";
export type StudioHeatmap = "velocity" | "ember" | "ribbon" | "radial";
export type StudioMotion = "full" | "subtle" | "off";
export type StudioTabId = "activity" | "commits" | "diff" | "prs" | "journal" | "files";
export type StudioSfxKind = "tab" | "pick" | "open" | "close" | "snap" | "tick" | "error";

export type PrState = "draft" | "open" | "reviewing" | "approved" | "merged" | "closed";
export type DiffSourceMode = "unstaged" | "staged" | "commit";
export type DiffViewMode = "unified" | "split";
export type JournalMode = "read" | "edit" | "preview" | "split";

export type CommandPresetId =
  | "git_status"
  | "git_diff_stat"
  | "git_log_oneline"
  | "cargo_check"
  | "cargo_test"
  | "cargo_clippy"
  | "pytest"
  | "ruff_check";

export interface StudioProjectItem {
  slug: string;
  original_path?: string;
  languages?: string[];
  health_score?: number;
  last_analyzed_at?: string;
  files_scanned?: number;
  total_loc?: number;
}

export type StudioToolResult<T = Record<string, unknown>> = {
  ok: boolean;
  error?: string;
} & T &
  Record<string, unknown>;

export type FileViewMode = "plain" | "edit" | "preview";
export type HeatmapRange = "today" | "7d" | "30d" | "all";

export interface StudioPrefsPatch {
  studio_theme?: StudioTheme;
  studio_heatmap?: StudioHeatmap;
  studio_motion?: StudioMotion;
  studio_auto_review?: boolean;
  studio_slug?: string;
  studio_tab?: StudioTabId;
  studio_heatmap_range?: HeatmapRange;
  studio_file_path?: string;
  studio_file_mode?: FileViewMode;
  studio_runner_open?: boolean;
}

export interface StudioHostContext {
  lang: StudioLang;
  locales?: StudioLocalePacks;
  projects: StudioProjectItem[];
  activeSlug: string | null;
  hubRoot: string;
  studioTheme: StudioTheme;
  studioHeatmap: StudioHeatmap;
  studioMotion: StudioMotion;
  studioAutoReview?: boolean;
  initialTab?: StudioTabId;
  initialHeatmapRange?: HeatmapRange;
  initialFilePath?: string;
  initialFileMode?: FileViewMode;
  initialRunnerOpen?: boolean;
  repoIcons?: Record<string, string>;
  getRepoIconSrc?: (iconId?: string) => string;
  h: (
    tag: string,
    attrs?: Record<string, unknown>,
    children?: Array<Node | string | null | undefined | false>,
  ) => HTMLElement;
  svgEl: (
    tag: string,
    attrs?: Record<string, string | number | boolean>,
    children?: Array<Node | string | null>,
  ) => SVGElement;
  clear: (el: Element) => void;
  callTool: <T = Record<string, unknown>>(
    name: string,
    args: Record<string, unknown>,
  ) => Promise<StudioToolResult<T>>;
  toast: (message: string, kind?: "info" | "ok" | "warn" | "err") => void;
  copyToClipboard: (text: string, label?: string) => Promise<boolean> | void;
  playSfx?: (kind: StudioSfxKind) => void;
  onSelectProject?: (slug: string) => void;
  openProjectReview?: (slug: string) => void;
  saveStudioPrefs?: (patch: StudioPrefsPatch) => void;
}

export interface StudioHandle {
  dispose(): void;
  updateContext(patch: Partial<StudioHostContext>): void;
}

// -----------------------------------------------------------------------------
// Rust DTO mirrors (crates/undocy-studio)
// -----------------------------------------------------------------------------

export interface ChangedFile {
  path: string;
  status?: string;
  index_status?: string;
  worktree_status?: string;
  staged?: boolean;
  unstaged?: boolean;
  untracked?: boolean;
  conflicted?: boolean;
  old_path?: string | null;
  xy?: string;
}

export interface WorkingTreeSummary {
  staged: number;
  unstaged: number;
  untracked: number;
  conflicted: number;
  total: number;
  files: ChangedFile[];
}

export interface BranchInfo {
  name: string;
  is_current?: boolean;
  current?: boolean;
  head_sha?: string;
  sha?: string;
  upstream?: string | null;
  ahead?: number;
  behind?: number;
  is_remote?: boolean;
}

export interface RepoOverview {
  is_git_repo: boolean;
  is_worktree: boolean;
  git_available: boolean;
  branch: string;
  detached: boolean;
  head_sha: string;
  remotes_count: number;
  remote_urls_redacted: string[];
  status: WorkingTreeSummary;
  branches: BranchInfo[];
  error?: string | null;
}

export interface CommitEntry {
  sha: string;
  short_sha: string;
  parents: string[];
  author: string;
  date: string;
  subject: string;
  lane: number;
  refs: string[];
}

export interface CommitLogPage {
  branch: string;
  commits: CommitEntry[];
  has_more: boolean;
  total_lanes: number;
}

export interface HeatmapDay {
  date: string;
  count: number;
  level: number;
  top_subjects: string[];
}

export interface HeatmapPayload {
  head_sha: string;
  total_commits: number;
  active_days: number;
  max_per_day: number;
  longest_streak: number;
  current_streak: number;
  days: HeatmapDay[];
  cached: boolean;
}

export type DiffLineKind = "context" | "add" | "del" | "meta";

export interface DiffLine {
  kind: DiffLineKind;
  old_line?: number | null;
  new_line?: number | null;
  text: string;
  redacted: boolean;
}

export interface DiffHunk {
  header: string;
  old_start: number;
  new_start: number;
  lines: DiffLine[];
}

export interface FileDiff {
  old_path: string;
  new_path: string;
  status: string;
  is_binary: boolean;
  additions: number;
  deletions: number;
  hunks: DiffHunk[];
}

export interface DiffPayload {
  files: FileDiff[];
  total_additions: number;
  total_deletions: number;
  truncated: boolean;
  secret_hits: number;
}

export interface PrComment {
  id: string;
  file?: string | null;
  line?: number | null;
  body: string;
  author?: string;
  created_at: string;
  resolved: boolean;
}

export interface LocalPr {
  id: string;
  number: number;
  title: string;
  description: string;
  base_branch: string;
  head_branch: string;
  state: PrState;
  created_at: string;
  updated_at: string;
  review_verdict?: string | null;
  review_score?: number | null;
  diff_snapshot?: DiffPayload | null;
  comments: PrComment[];
}

export interface StandupEntry {
  date: string;
  lang: string;
  auto_markdown: string;
  manual_note: string;
  updated_at: string;
}

export interface HistorySecretFinding {
  sha: string;
  committed_at: string;
  file: string;
  line: number;
  rule_id: string;
  severity: string;
  preview_redacted: string;
}

export interface HistorySecretReport {
  scanned_bytes: number;
  scanned_commits: number;
  truncated: boolean;
  findings: HistorySecretFinding[];
  scanned_at: string;
}

export interface CommandRunRecord {
  id: string;
  preset: CommandPresetId | string;
  label: string;
  exit_code?: number | null;
  timed_out: boolean;
  truncated: boolean;
  duration_ms: number;
  stdout: string;
  stderr: string;
  ran_at: string;
}

export type VenvState = "python_missing" | "not_created" | "ready_repo_venv" | "ready_studio_venv";

export interface VenvStatus {
  state: VenvState;
  python_found: boolean;
  python_cmd?: string | null;
  python_version?: string | null;
  venv_path: string;
  source: "none" | "repo" | "studio" | string;
  pytest_ready: boolean;
  studio_venv_exists: boolean;
  suggested_commands: string[];
}

export interface VenvSetupResult {
  status: VenvStatus;
  venv_output: string;
  pip_output: string;
  duration_ms: number;
}

export interface GitInitResult {
  branch: string;
  repo_dir: string;
  message: string;
}

export interface CommitResult {
  committed: boolean;
  blocked_by_secrets: boolean;
  secret_hits: number;
  sha?: string | null;
  short_sha?: string | null;
  branch?: string | null;
  message: string;
}

export interface AutoReviewOutcome {
  ran: boolean;
  ok: boolean;
  verdict?: string | null;
  score?: number | null;
  updated_pr_numbers?: number[];
  error?: string | null;
}

export interface BranchActionResult {
  branch: string;
  checked_out: boolean;
  message: string;
}

export interface DayCommitsResponse {
  date?: string;
  commits?: CommitEntry[];
}

export interface CacheItemInfo {
  id: string;
  filename: string;
  path: string;
  bytes: number;
  exists: boolean;
}

export interface CacheReport {
  studio_dir: string;
  items: CacheItemInfo[];
  total_cache_bytes: number;
  venv_bytes: number;
  preserved_files: string[];
}

export interface CacheClearResult {
  freed_bytes: number;
  removed_files: string[];
  report: CacheReport;
}

export interface LruStats {
  entries: number;
  max_entries: number;
  bytes: number;
  max_bytes: number;
  hits: number;
  misses: number;
  evictions: number;
  hit_rate_pct: number;
}

export interface DiskLruReport {
  hub_root: string;
  repos_with_cache: number;
  max_repos: number;
  total_bytes: number;
  max_total_bytes: number;
  evicted_repos: string[];
  freed_bytes: number;
}

export interface CacheInfoPayload {
  report?: CacheReport;
  mem_lru?: LruStats;
  hub_disk?: DiskLruReport;
}

export interface CacheClearPayload {
  result?: CacheClearResult;
  mem_removed_entries?: number;
  mem_freed_bytes?: number;
  mem_lru?: LruStats;
  hub_sweep?: DiskLruReport | null;
  hub_disk?: DiskLruReport;
}

export interface RepoFsEntry {
  name: string;
  rel_path: string;
  is_dir: boolean;
  size_bytes: number;
  ext: string;
  ignored: boolean;
}

export interface RepoFsListing {
  rel_dir: string;
  entries: RepoFsEntry[];
  truncated: boolean;
}

export interface RepoFileContent {
  rel_path: string;
  name: string;
  ext: string;
  size_bytes: number;
  is_binary: boolean;
  is_markdown: boolean;
  is_image?: boolean;
  image_mime?: string | null;
  image_data_url?: string | null;
  truncated: boolean;
  content: string;
  content_hash?: string;
}

// -----------------------------------------------------------------------------
// Cross-module Studio UI Contracts
// -----------------------------------------------------------------------------

export interface StudioOverviewResponse {
  overview?: RepoOverview;
  heatmap?: HeatmapPayload | null;
  pr_count?: number;
  venv_source?: "none" | "repo" | "studio" | string;
  venv_ready?: boolean;
}

export interface DiffNavigationRequest {
  mode: DiffSourceMode;
  sha_a?: string;
  sha_b?: string;
  file?: string;
}

export interface CommandPaletteItem {
  id: string;
  group: string;
  label: string;
  hint?: string;
  run: () => void;
}
