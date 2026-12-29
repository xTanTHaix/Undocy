// =============================================================================
// UNDOCY MCP APP (SEP-1865) — single-file interactive UI for Antigravity
// Works identically in right-side aux_pane (~420px) and global sidebar view.
// Features:
//   - Shared external JSON locales (i18n/en.json & i18n/th.json) with toggle
//   - Real WebGPU (WGSL instanced Bezier + SDF nodes) with Canvas 2D fallback
//   - Zero innerHTML, optional user-initiated SoundCloud embed & external links, zero hardcoded project names
// =============================================================================

import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables,
} from "@modelcontextprotocol/ext-apps";
import { buildConduitMap, type ConduitColorway } from "./conduit_map";
import { attachDotMatrixThemeToggle, type ThemeToggleController } from "./theme_toggle";
import { mountLakesideHeroBg } from "./lakeside_bg";
import { buildWiringCircuitCockpit } from "./wiring_circuit";
import {
  mountStudio,
  type StudioHandle,
  type StudioHeatmap,
  type StudioMotion,
  type StudioTheme,
} from "./studio/index";

type LangCode = "en" | "th";
type LocaleDict = Record<string, Record<string, string>>;
type HealthIconKey = "unknown" | "red" | "orange" | "yellow" | "green";
declare const __UNDOCY_LOCALES__: Record<LangCode, LocaleDict>;
declare const __UNDOCY_NAV_ICONS__: Record<ViewId | "toggle" | "tools" | "donate" | "issues", string>;
declare const __UNDOCY_HEALTH_ICONS__: Record<HealthIconKey, string>;
declare const __UNDOCY_PLAYER_ASSETS__: {
  deck: string;
  disc: string;
  tonearm: string;
  fx: string;
};
declare const __UNDOCY_REVIEW_WRENCH__: string;
declare const __UNDOCY_CARD_STUDIO_BOOK__: string;
declare const __UNDOCY_LOCK_ICON__: string;
declare const __UNDOCY_MASCOT_SLEEP__: string;
declare const __UNDOCY_DOG_DELETE__: string;
declare const __UNDOCY_DOG_STAR__: string;
declare const __UNDOCY_DOG_INSPECT__: string;
declare const __UNDOCY_CLEAR_PINS__: string;
declare const __UNDOCY_TOOLS_HTML__: Record<ToolId, string>;
declare const __UNDOCY_TOOL_ICONS__: Record<ToolId, string>;
declare const __UNDOCY_REPO_ICONS__: Record<string, string>;

const LOCALES: Record<LangCode, LocaleDict> = __UNDOCY_LOCALES__;
const NAV_ICONS: Record<ViewId | "toggle" | "tools" | "donate" | "issues", string> = __UNDOCY_NAV_ICONS__;
const HEALTH_ICONS: Record<HealthIconKey, string> = __UNDOCY_HEALTH_ICONS__;
const PLAYER_ASSETS = __UNDOCY_PLAYER_ASSETS__;
const REVIEW_WRENCH_ICON: string = __UNDOCY_REVIEW_WRENCH__;
const CARD_STUDIO_BOOK_ICON: string = __UNDOCY_CARD_STUDIO_BOOK__;
const LOCK_ICON: string = __UNDOCY_LOCK_ICON__;
const MASCOT_SLEEP: string = __UNDOCY_MASCOT_SLEEP__;
const DOG_DELETE_ICON: string = __UNDOCY_DOG_DELETE__;
const DOG_STAR_ICON: string = __UNDOCY_DOG_STAR__;
const DOG_INSPECT_ICON: string = __UNDOCY_DOG_INSPECT__;
const CLEAR_PINS_ICON: string = __UNDOCY_CLEAR_PINS__;
const KOFI_DONATE_URL = "https://ko-fi.com/xtanthaix";
const GITHUB_ISSUES_URL = "https://github.com/xTanTHaix/Undocy/issues";
const TOOLS_HTML: Record<ToolId, string> = __UNDOCY_TOOLS_HTML__;
const TOOL_ICONS: Record<ToolId, string> = __UNDOCY_TOOL_ICONS__;
const REPO_ICONS: Record<string, string> = __UNDOCY_REPO_ICONS__;
const REPO_ICON_ORDER: string[] = [
  "undocy-dog", "code-tome", "radar-scope", "pcb-chip", "shield-lock",
  "deep-inspect", "rust-gears", "terminal", "lantern", "blueprint",
  "brass-wrench", "git-branch", "tape-reel", "bone-badge", "paw-print",
  "hourglass", "compact-disc", "idea-bulb", "toolbox", "vault-lock",
  "compass", "microscope", "cargo-crate", "floppy-disk", "server-stack",
  "alarm-bell", "patch-cables", "binoculars", "system-vitals", "heavy-anchor",
].filter((id) => Boolean(REPO_ICONS[id]));

function repoIconLabel(id: string): string {
  return id.split("-").map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
}

function cardTierKey(p: ProjectSummary): "unknown" | "low" | "mid-low" | "mid-high" | "high" {
  if (healthIconKey(p) === "unknown") return "unknown";
  const s = Math.max(0, Math.min(100, Math.round(Number(p.health_score ?? 0))));
  if (s >= 76) return "high";
  if (s >= 50) return "mid-high";
  if (s >= 26) return "mid-low";
  return "low";
}

const MAX_BANNER_URI_BYTES = 128 * 1024;

function isSafeBannerDataUri(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_BANNER_URI_BYTES) {
    return false;
  }
  const match = value.match(/^data:image\/(?:webp|jpeg|png);base64,([A-Za-z0-9+/=]+)$/);
  return Boolean(match && match[1].length > 0);
}

function buildCardWatermark(p: ProjectSummary): HTMLElement | null {
  const banner = state.repoBanners[p.slug];
  if (banner && isSafeBannerDataUri(banner)) {
    return h("div", { class: "card-bg-watermark card-bg-watermark--hero", "aria-hidden": true }, [
      h("img", {
        class: "card-bg-hero-img",
        src: banner,
        alt: "",
        draggable: "false",
      }),
    ]);
  }
  if (cardTierKey(p) !== "unknown") return null;
  return h("div", { class: "card-bg-watermark card-bg-watermark--unanalyzed", "aria-hidden": true }, [
    h("span", { class: "card-bg-unana-text mono", text: "UNANALYZED" }),
  ]);
}

function syncCardWatermark(cardEl: HTMLElement | null, p: ProjectSummary): void {
  if (!cardEl) return;
  const oldWm = cardEl.querySelector(":scope > .card-bg-watermark");
  if (oldWm) oldWm.remove();
  const nextWm = buildCardWatermark(p);
  if (nextWm) {
    cardEl.insertBefore(nextWm, cardEl.firstChild);
  }
}

const SOUNDCLOUD_ORIGIN = "https://w.soundcloud.com";
const SOUNDCLOUD_PLAYLIST_URL = "https://soundcloud.com/neffexmusic/sets/copyright-free-songs-with";
const SOUNDCLOUD_EMBED_SRC =
  "https://w.soundcloud.com/player/?url=https%3A%2F%2Fapi.soundcloud.com%2Fplaylists%2F1409446471&color=%23b0b0b0&auto_play=false&hide_related=true&show_comments=false&show_user=false&show_reposts=false&show_teaser=false&visual=false";

function healthIconKeyForScore(score: number, hasData: boolean): HealthIconKey {
  if (!hasData || !Number.isFinite(score)) return "unknown";
  const s = Math.max(0, Math.min(100, Math.round(score)));
  if (s >= 75) return "green";
  if (s >= 50) return "yellow";
  if (s >= 25) return "orange";
  return "red";
}

function animateCountUp(el: HTMLElement, target: number, suffix = "", durationMs = 760): void {
  const safeTarget = Number.isFinite(target) ? Math.max(0, Math.round(target)) : 0;
  const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  if (reduced || safeTarget === 0) {
    el.textContent = `${fmtInt(safeTarget)}${suffix}`;
    return;
  }
  const start = performance.now();
  let rafId = 0;
  let cancelled = false;
  el.textContent = `0${suffix}`;
  const tick = (now: number) => {
    if (cancelled) return;
    const raw = Math.min(1, (now - start) / durationMs);
    const eased = 1 - Math.pow(1 - raw, 3);
    el.textContent = `${fmtInt(Math.round(safeTarget * eased))}${suffix}`;
    if (raw < 1) {
      rafId = window.requestAnimationFrame(tick);
    }
  };
  rafId = window.requestAnimationFrame(tick);
  state.cleanup.push(() => {
    cancelled = true;
    if (rafId) window.cancelAnimationFrame(rafId);
  });
}

function healthIconKey(p: ProjectSummary): HealthIconKey {
  const raw = Number(p.health_score);
  const issues = p.issues || [];
  if (
    !Number.isFinite(raw) ||
    issues.includes("meta_missing") ||
    (!p.last_analyzed_at && raw === 0) ||
    (p.files_scanned === 0 && raw === 0)
  ) {
    return "unknown";
  }
  const s = Math.max(0, Math.min(100, Math.round(raw)));
  if (s >= 75) return "green";
  if (s >= 50) return "yellow";
  if (s >= 25) return "orange";
  return "red";
}

type ViewId = "home" | "studio" | "overview" | "wiring" | "audit" | "contracts" | "reports";
type ToolId = "code-radar";

interface ToolDefinition {
  id: ToolId;
  nameKey: string;
  descKey: string;
  version: string;
}

/**
 * Pluggable offline tool registry. To attach another tool later, add its
 * HTML file in `mcp_app/build.mjs`, its i18n keys, and one entry below.
 */
const TOOLS_REGISTRY: ToolDefinition[] = [
  {
    id: "code-radar",
    nameKey: "tools.code_radar_name",
    descKey: "tools.code_radar_desc",
    version: "v0.1.0",
  },
];

interface LangStat {
  language: string;
  files: number;
  loc: number;
}

interface ProjectSummary {
  slug: string;
  slug_base: string;
  original_path: string;
  languages: string[];
  health_score: number;
  analyzer_score?: number;
  has_review?: boolean;
  review_score?: number | null;
  review_verdict?: string | null;
  health_delta: number | null;
  files_scanned: number;
  last_analyzed_at: string;
  duplicate_group?: boolean;
  sibling_count?: number;
  issues?: string[];
  counts: Record<string, number>;
  health: Record<string, number>;
  lang_stats?: LangStat[];
  total_loc?: number;
}

interface UiPrefsPayload {
  schema_version?: string;
  lang?: string | null;
  theme?: string | null;
  nav_mode?: string;
  counter_style?: string;
  sfx_enabled?: boolean;
  pinned_slugs?: string[];
  repo_icons?: Record<string, string>;
  repo_banners?: Record<string, string>;
  sort_mode?: string;
  icon_group_order?: string[];
  show_group_headers?: boolean;
  dossier_hover_enabled?: boolean;
  studio_theme?: string;
  studio_heatmap?: string;
  studio_motion?: string;
  studio_auto_review?: boolean;
  last_state?: UiLastStatePayload;
}

interface UiLastStatePayload {
  last_view?: string;
  active_tool_id?: string;
  last_slug?: string;
  last_report_subtab?: string;
  home_search?: string;
  audit_cat?: string;
  audit_query?: string;
  contract_cat?: string;
  contract_query?: string;
  logs_query?: string;
  selected_report?: string;
  review_mode?: string;
  review_view_mode?: string;
  review_severity?: string;
  review_query?: string;
  wiring_mode?: string;
  conduit_colorway?: string;
  wiring_node_id?: string;
  wiring_lang?: string;
  wiring_status?: string;
  audit_page?: number;
  contract_page?: number;
  logs_page?: number;
  review_page?: number;
  review_selected_rule_id?: string;
  expanded_detail_slugs?: string[];
  music_volume?: number;
  studio_slug?: string;
  studio_tab?: string;
  studio_heatmap_range?: string;
  studio_file_path?: string;
  studio_file_mode?: string;
  studio_runner_open?: boolean;
}

type SortMode = "default" | "name" | "date" | "score_desc" | "score_asc" | "icon";

interface RescanSummary {
  ok: boolean;
  slug: string;
  files_scanned?: number;
  health_score?: number;
  languages?: string[];
  warnings?: string[];
  error?: string;
}

interface HubStatusPayload {
  ok: boolean;
  hub_root: string;
  hub_fallback: boolean;
  app_version: string;
  schema_version: string;
  project_count: number;
  projects: ProjectSummary[];
  ui_prefs?: UiPrefsPayload;
  rescan?: RescanSummary;
}

interface GraphNode {
  id: string;
  label: string;
  kind: string;
  language: string;
  file: string;
  line: number;
  wiring_status: string;
  fan_in: number;
  fan_out: number;
  complexity: number;
  runtime_verified: boolean;
  _r?: number;
  _x?: number;
  _y?: number;
}

interface GraphEdge {
  from: string;
  to: string;
  kind: string;
  in_cycle: boolean;
  runtime_verified: boolean;
  layer_violation: boolean;
}

interface GraphPayload {
  ok: boolean;
  slug: string;
  project_root: string;
  analyzed_at: string;
  languages: string[];
  nodes: GraphNode[];
  edges: GraphEdge[];
  total_nodes: number;
  total_edges: number;
  filtered_nodes?: number;
  truncated: boolean;
  cycles: string[][];
  cycle_count?: number;
  raw_status_counts?: {
    wired?: number;
    cycle?: number;
    orphan_file?: number;
    dead_export?: number;
    test_only?: number;
  };
  orphans: string[];
  dead_exports: string[];
}

interface AnyPayload {
  ok: boolean;
  error?: string;
  [k: string]: unknown;
}

const VIEWS: Array<{ id: ViewId; key: string; needsProject: boolean }> = [
  { id: "home", key: "nav.home", needsProject: false },
  { id: "studio", key: "nav.studio", needsProject: false },
  { id: "overview", key: "nav.overview", needsProject: true },
  { id: "wiring", key: "nav.wiring", needsProject: true },
  { id: "audit", key: "nav.audit", needsProject: true },
  { id: "contracts", key: "nav.contracts", needsProject: true },
  { id: "reports", key: "nav.reports", needsProject: true },
];

const DIMENSIONS = [
  { key: "doc_score", labelKey: "overview.doc" },
  { key: "wiring_score", labelKey: "overview.wiring" },
  { key: "coupling_score", labelKey: "overview.coupling" },
  { key: "quality_score", labelKey: "overview.quality" },
  { key: "safety_score", labelKey: "overview.safety" },
  { key: "test_coverage_score", labelKey: "overview.tests" },
];

const STATUS_COLOR_DARK: Record<string, string> = {
  wired: "#d4d4d4",
  orphan_file: "#8f8f8f",
  dead_export: "#ffffff",
  test_only: "#636363",
  possible_dynamic: "#b0b0b0",
};

const STATUS_COLOR_LIGHT: Record<string, string> = {
  wired: "#262626",
  orphan_file: "#737373",
  dead_export: "#000000",
  test_only: "#8c8c8c",
  possible_dynamic: "#4d4d4d",
};

const AUDIT_CATS = [
  { id: "code_smells", key: "audit.code_smells" },
  { id: "orphans", key: "audit.orphans" },
  { id: "dead_exports", key: "audit.dead_exports" },
  { id: "cycles", key: "audit.cycles" },
  { id: "layer_violations", key: "audit.layer_violations" },
  { id: "god_files", key: "audit.god_files" },
  { id: "untested_hotspots", key: "audit.untested_hotspots" },
  { id: "unused_imports", key: "audit.unused_imports" },
  { id: "duplicate_blocks", key: "audit.duplicate_blocks" },
  { id: "secret_findings", key: "audit.secret_findings" },
];

const CONTRACT_CATS = [
  { id: "all", key: "contracts.all" },
  { id: "entities", key: "contracts.entities" },
  { id: "routes", key: "contracts.routes" },
  { id: "config_keys", key: "contracts.config_keys" },
  { id: "external_systems", key: "contracts.external_systems" },
];

const MAX_PINS = 5;

let pinAudioCtx: AudioContext | null = null;

function getPinAudioCtx(): AudioContext | null {
  if (!state.sfxEnabled) return null;
  try {
    if (!pinAudioCtx) {
      const Ctx =
        window.AudioContext ||
        (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (Ctx) pinAudioCtx = new Ctx();
    }
    if (pinAudioCtx && pinAudioCtx.state === "suspended") {
      void pinAudioCtx.resume();
    }
    return pinAudioCtx;
  } catch {
    return null;
  }
}

function playSfxEnableChime(): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(660, now);
    osc.frequency.exponentialRampToValueAtTime(990, now + 0.08);
    gain.gain.setValueAtTime(0.001, now);
    gain.gain.linearRampToValueAtTime(0.042, now + 0.018);
    gain.gain.exponentialRampToValueAtTime(0.001, now + 0.11);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + 0.12);
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function playTraceRunSfx(durationMs: number): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const dur = Math.min(0.4, Math.max(0.12, durationMs / 1000));
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(520, now);
    osc.frequency.exponentialRampToValueAtTime(1180, now + dur);
    gain.gain.setValueAtTime(0.001, now);
    gain.gain.linearRampToValueAtTime(0.024, now + dur * 0.35);
    gain.gain.exponentialRampToValueAtTime(0.001, now + dur);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + dur + 0.02);
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function playSnapLockSfx(): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    // Crisp dry mechanical detent click ("กริ๊บ!")
    const clickOsc = ctx.createOscillator();
    const clickGain = ctx.createGain();
    clickOsc.type = "triangle";
    clickOsc.frequency.setValueAtTime(1520, now);
    clickOsc.frequency.exponentialRampToValueAtTime(240, now + 0.028);
    clickGain.gain.setValueAtTime(0.16, now);
    clickGain.gain.exponentialRampToValueAtTime(0.001, now + 0.032);
    clickOsc.connect(clickGain);
    clickGain.connect(ctx.destination);
    clickOsc.start(now);
    clickOsc.stop(now + 0.035);

    // Subtle metallic resonant ping
    const pingOsc = ctx.createOscillator();
    const pingGain = ctx.createGain();
    pingOsc.type = "sine";
    pingOsc.frequency.setValueAtTime(1020, now + 0.007);
    pingOsc.frequency.exponentialRampToValueAtTime(860, now + 0.09);
    pingGain.gain.setValueAtTime(0.055, now + 0.007);
    pingGain.gain.exponentialRampToValueAtTime(0.001, now + 0.11);
    pingOsc.connect(pingGain);
    pingGain.connect(ctx.destination);
    pingOsc.start(now + 0.007);
    pingOsc.stop(now + 0.12);
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function playUnpinSfx(): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(480, now);
    osc.frequency.exponentialRampToValueAtTime(220, now + 0.055);
    gain.gain.setValueAtTime(0.055, now);
    gain.gain.exponentialRampToValueAtTime(0.001, now + 0.06);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + 0.065);
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function playThemeSwitchSfx(toLight: boolean): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    // Tactile mechanical rocker clack
    const clack = ctx.createOscillator();
    const clackGain = ctx.createGain();
    clack.type = "triangle";
    clack.frequency.setValueAtTime(toLight ? 980 : 760, now);
    clack.frequency.exponentialRampToValueAtTime(220, now + 0.02);
    clackGain.gain.setValueAtTime(0.08, now);
    clackGain.gain.exponentialRampToValueAtTime(0.001, now + 0.024);
    clack.connect(clackGain);
    clackGain.connect(ctx.destination);
    clack.start(now);
    clack.stop(now + 0.028);

    // Subtle tonal cue: bright rising chime for Light, warm descending tone for Dark
    const tone = ctx.createOscillator();
    const toneGain = ctx.createGain();
    tone.type = "sine";
    tone.frequency.setValueAtTime(toLight ? 520 : 440, now + 0.01);
    tone.frequency.exponentialRampToValueAtTime(toLight ? 780 : 290, now + 0.12);
    toneGain.gain.setValueAtTime(0.001, now + 0.01);
    toneGain.gain.linearRampToValueAtTime(0.036, now + 0.028);
    toneGain.gain.exponentialRampToValueAtTime(0.001, now + 0.13);
    tone.connect(toneGain);
    toneGain.connect(ctx.destination);
    tone.start(now + 0.01);
    tone.stop(now + 0.14);
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function playSelectOpenSfx(opening: boolean): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "sine";
    if (opening) {
      osc.frequency.setValueAtTime(360, now);
      osc.frequency.exponentialRampToValueAtTime(640, now + 0.032);
    } else {
      osc.frequency.setValueAtTime(420, now);
      osc.frequency.exponentialRampToValueAtTime(250, now + 0.026);
    }
    gain.gain.setValueAtTime(0.001, now);
    gain.gain.linearRampToValueAtTime(opening ? 0.038 : 0.026, now + 0.007);
    gain.gain.exponentialRampToValueAtTime(0.001, now + (opening ? 0.038 : 0.03));
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + 0.045);
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function playSelectPickSfx(): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    // Crisp double-tick confirmation
    const notes: Array<[number, number, number]> = [
      [0, 880, 0.045],
      [0.032, 1175, 0.038],
    ];
    for (const [offset, freq, peak] of notes) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "triangle";
      osc.frequency.setValueAtTime(freq, now + offset);
      osc.frequency.exponentialRampToValueAtTime(freq * 0.86, now + offset + 0.032);
      gain.gain.setValueAtTime(peak, now + offset);
      gain.gain.exponentialRampToValueAtTime(0.001, now + offset + 0.036);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + offset);
      osc.stop(now + offset + 0.042);
    }
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function playToolsToggleSfx(opening: boolean): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const freqs = opening ? [420, 560, 740] : [680, 500];
    freqs.forEach((f, idx) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      const t0 = now + idx * 0.036;
      osc.type = "triangle";
      osc.frequency.setValueAtTime(f, t0);
      osc.frequency.exponentialRampToValueAtTime(f * 0.78, t0 + 0.028);
      gain.gain.setValueAtTime(0.001, t0);
      gain.gain.linearRampToValueAtTime(0.036, t0 + 0.006);
      gain.gain.exponentialRampToValueAtTime(0.001, t0 + 0.032);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(t0);
      osc.stop(t0 + 0.036);
    });
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function playTabClickSfx(): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = "triangle";
    osc.frequency.setValueAtTime(1180, now);
    osc.frequency.exponentialRampToValueAtTime(620, now + 0.018);
    gain.gain.setValueAtTime(0.034, now);
    gain.gain.exponentialRampToValueAtTime(0.001, now + 0.022);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start(now);
    osc.stop(now + 0.026);
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function playNavModeSfx(expanded: boolean): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    const dur = 0.11;
    const length = Math.max(1, Math.floor(ctx.sampleRate * dur));
    const buf = ctx.createBuffer(1, length, ctx.sampleRate);
    const data = buf.getChannelData(0);
    for (let i = 0; i < length; i++) {
      data[i] = Math.random() * 2 - 1;
    }
    const noise = ctx.createBufferSource();
    noise.buffer = buf;

    const filter = ctx.createBiquadFilter();
    filter.type = "bandpass";
    filter.Q.setValueAtTime(2.4, now);
    filter.frequency.setValueAtTime(expanded ? 520 : 1480, now);
    filter.frequency.exponentialRampToValueAtTime(expanded ? 1640 : 460, now + dur);

    const noiseGain = ctx.createGain();
    noiseGain.gain.setValueAtTime(0.001, now);
    noiseGain.gain.linearRampToValueAtTime(0.095, now + dur * 0.25);
    noiseGain.gain.exponentialRampToValueAtTime(0.001, now + dur);

    noise.connect(filter);
    filter.connect(noiseGain);
    noiseGain.connect(ctx.destination);
    noise.start(now);
    noise.stop(now + dur + 0.01);

    // Subtle tonal glide confirming expand vs collapse direction
    const glide = ctx.createOscillator();
    const glideGain = ctx.createGain();
    glide.type = "sine";
    glide.frequency.setValueAtTime(expanded ? 380 : 680, now);
    glide.frequency.exponentialRampToValueAtTime(expanded ? 720 : 340, now + 0.085);
    glideGain.gain.setValueAtTime(0.001, now);
    glideGain.gain.linearRampToValueAtTime(0.048, now + 0.02);
    glideGain.gain.exponentialRampToValueAtTime(0.001, now + 0.095);
    glide.connect(glideGain);
    glideGain.connect(ctx.destination);
    glide.start(now);
    glide.stop(now + 0.11);

    // Crisp end-stop rail latch tick
    const latch = ctx.createOscillator();
    const latchGain = ctx.createGain();
    latch.type = "triangle";
    const tLatch = now + 0.075;
    latch.frequency.setValueAtTime(expanded ? 960 : 760, tLatch);
    latch.frequency.exponentialRampToValueAtTime(expanded ? 620 : 440, tLatch + 0.022);
    latchGain.gain.setValueAtTime(0.068, tLatch);
    latchGain.gain.exponentialRampToValueAtTime(0.001, tLatch + 0.026);
    latch.connect(latchGain);
    latchGain.connect(ctx.destination);
    latch.start(tLatch);
    latch.stop(tLatch + 0.03);
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function playCounterStyleSfx(mode: "calendar" | "wheel" | "odometer"): void {
  const ctx = getPinAudioCtx();
  if (!ctx) return;
  try {
    const now = ctx.currentTime;
    if (mode === "calendar") {
      // Crisp card-flip detent
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "triangle";
      osc.frequency.setValueAtTime(760, now);
      osc.frequency.exponentialRampToValueAtTime(360, now + 0.028);
      gain.gain.setValueAtTime(0.085, now);
      gain.gain.exponentialRampToValueAtTime(0.001, now + 0.034);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now);
      osc.stop(now + 0.04);

      const flap = ctx.createOscillator();
      const flapGain = ctx.createGain();
      flap.type = "sine";
      flap.frequency.setValueAtTime(1080, now + 0.022);
      flap.frequency.exponentialRampToValueAtTime(880, now + 0.07);
      flapGain.gain.setValueAtTime(0.045, now + 0.022);
      flapGain.gain.exponentialRampToValueAtTime(0.001, now + 0.08);
      flap.connect(flapGain);
      flapGain.connect(ctx.destination);
      flap.start(now + 0.022);
      flap.stop(now + 0.09);
      return;
    }
    if (mode === "wheel") {
      // Tactile rotary scroll ratchet double-tick
      const ticks: Array<[number, number, number]> = [
        [0, 980, 0.07],
        [0.038, 1220, 0.06],
      ];
      for (const [offset, freq, peak] of ticks) {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = "triangle";
        osc.frequency.setValueAtTime(freq, now + offset);
        osc.frequency.exponentialRampToValueAtTime(freq * 0.62, now + offset + 0.024);
        gain.gain.setValueAtTime(peak, now + offset);
        gain.gain.exponentialRampToValueAtTime(0.001, now + offset + 0.028);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now + offset);
        osc.stop(now + offset + 0.034);
      }
      return;
    }
    // Odometer: mechanical drum clack + soft metallic ring
    const thud = ctx.createOscillator();
    const thudGain = ctx.createGain();
    thud.type = "triangle";
    thud.frequency.setValueAtTime(520, now);
    thud.frequency.exponentialRampToValueAtTime(180, now + 0.042);
    thudGain.gain.setValueAtTime(0.11, now);
    thudGain.gain.exponentialRampToValueAtTime(0.001, now + 0.048);
    thud.connect(thudGain);
    thudGain.connect(ctx.destination);
    thud.start(now);
    thud.stop(now + 0.055);

    const ring = ctx.createOscillator();
    const ringGain = ctx.createGain();
    ring.type = "sine";
    ring.frequency.setValueAtTime(1240, now + 0.012);
    ring.frequency.exponentialRampToValueAtTime(1020, now + 0.09);
    ringGain.gain.setValueAtTime(0.04, now + 0.012);
    ringGain.gain.exponentialRampToValueAtTime(0.001, now + 0.1);
    ring.connect(ringGain);
    ringGain.connect(ctx.destination);
    ring.start(now + 0.012);
    ring.stop(now + 0.11);
  } catch {
    // WebAudio blocked or unavailable in host sandbox.
  }
}

function isProtectedProject(slug: string): boolean {
  return slug.toLowerCase() === "undocy";
}

const CORNER_BUS_TRACES = {
  // Routed cleanly above and below the score badge so no trace or via collides with digits.
  traces: [
    { d: "M 102 15 L 92 5 L 12 5", primary: true, width: 1.45 },
    { d: "M 100 19 L 94 11 L 34 11", primary: false, width: 1.15 },
    { d: "M 100 39 L 92 47 L 44 47", primary: false, width: 1.1 },
    { d: "M 123 36 L 132 45 L 132 58", primary: false, width: 1.25 },
  ],
  vias: [
    { cx: 12, cy: 5, r: 2.3 },
    { cx: 34, cy: 11, r: 2.0 },
    { cx: 44, cy: 47, r: 1.9 },
    { cx: 132, cy: 58, r: 2.1 },
  ],
  silkscreen: ["M 24 2 L 42 2", "M 58 51 L 76 51", "M 136 44 L 136 55"],
  smd: [
    { x: 48, y: 9.2, w: 5.5, h: 3.6 },
    { x: 130.2, y: 47.5, w: 3.6, h: 5.5 },
  ],
};

const state = {
  lang: "en" as LangCode,
  theme: "dark" as "dark" | "light",
  navMode: "expanded" as "compact" | "expanded",
  counterStyle: "calendar" as "calendar" | "wheel" | "odometer",
  sfxEnabled: true,
  pinnedSlugs: [] as string[],
  repoIcons: {} as Record<string, string>,
  repoBanners: {} as Record<string, string>,
  sortMode: "default" as SortMode,
  iconGroupOrder: [] as string[],
  showGroupHeaders: true,
  dossierHoverEnabled: true,
  studioTheme: "onyx" as StudioTheme,
  studioHeatmap: "velocity" as StudioHeatmap,
  studioMotion: "full" as StudioMotion,
  studioAutoReview: true,
  studioSlug: "",
  studioTab: "activity" as "activity" | "commits" | "diff" | "prs" | "journal" | "files",
  studioHeatmapRange: "all" as "today" | "7d" | "30d" | "all",
  studioFilePath: "",
  studioFileMode: "plain" as "plain" | "edit" | "preview",
  studioRunnerOpen: false,
  toolsOpen: false,
  activeToolId: "" as ToolId | "",
  searchQuery: "",
  view: "home" as ViewId,
  activeSlug: "",
  hub: null as HubStatusPayload | null,
  auditCat: "code_smells",
  auditQuery: "",
  auditPage: 1,
  contractCat: "entities",
  contractQuery: "",
  contractPage: 1,
  reportsSubtab: "docs" as "docs" | "logs" | "review",
  reviewMode: "deep" as "deep" | "pr",
  reviewViewMode: "grouped" as "grouped" | "flat",
  reviewSelectedRuleId: "",
  reviewSeverity: "ALL",
  reviewSevCountsCache: {} as Record<string, number>,
  reviewSevCountsKey: "",
  reviewAllTotalCache: 0,
  reviewQuery: "",
  reviewPage: 1,
  reviewRunning: false,
  expandedDetailSlugs: new Set<string>(),
  logsQuery: "",
  logsPage: 1,
  selectedReport: "",
  selectedNodeId: "",
  wiringHistory: [] as string[],
  graphLang: "",
  graphStatus: "",
  graphViewMode: "circuit" as "circuit" | "canvas",
  conduitColorway: "aurora" as ConduitColorway,
  renderToken: 0,
  cleanup: [] as Array<() => void>,
};

function t(key: string, vars?: Record<string, string | number>): string {
  const [section, field] = key.split(".");
  const pack = LOCALES[state.lang] || LOCALES.en;
  const fallback = LOCALES.en;
  let template = pack?.[section]?.[field] ?? fallback?.[section]?.[field] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      template = template.replaceAll(`{${k}}`, String(v));
    }
  }
  return template;
}

// ---------------------------------------------------------------------------
// DOM helpers (textContent only, zero innerHTML, zero inline style)
// ---------------------------------------------------------------------------

function h(
  tag: string,
  attrs: Record<string, unknown> = {},
  children: Array<Node | string | null | undefined | false> = [],
): HTMLElement {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = String(v);
    else if (k === "text") el.textContent = String(v);
    else if (k === "style" || k === "innerHTML" || k === "outerHTML") {
      throw new Error(`Forbidden attribute: ${k}`);
    } else if (k.startsWith("on") && typeof v === "function") {
      el.addEventListener(k.slice(2).toLowerCase(), v as EventListener);
    } else {
      el.setAttribute(k, v === true ? "" : String(v));
    }
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function svgEl(
  tag: string,
  attrs: Record<string, string | number | boolean> = {},
  children: Array<Node | string | null> = [],
): SVGElement {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "text") el.textContent = String(v);
    else el.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (!c) continue;
    el.appendChild(c instanceof Node ? c : document.createTextNode(c));
  }
  return el;
}

function clear(el: Element): void {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function scoreTint(score: number): string {
  if (score >= 80) return "ok";
  if (score >= 60) return "accent";
  if (score >= 40) return "warn";
  return "err";
}

function fmtInt(n: unknown): string {
  const v = Number(n);
  return Number.isFinite(v) ? v.toLocaleString("en-US") : "0";
}

function fmtBytes(n: unknown): string {
  const v = Number(n);
  if (!Number.isFinite(v) || v <= 0) return "0 B";
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / (1024 * 1024)).toFixed(2)} MB`;
}

function toast(msg: string, isErr = false): void {
  const host = document.getElementById("toast-stack");
  if (!host) return;
  const node = h("div", { class: `toast${isErr ? " err" : ""}`, text: msg });
  host.appendChild(node);
  window.setTimeout(() => node.remove(), isErr ? 4500 : 2600);
}

function scoreBar(val: number, tone: string): SVGElement {
  const pct = Math.max(0, Math.min(100, Number(val) || 0));
  const fillClass =
    tone === "ok"
      ? "bar-fill--ok"
      : tone === "warn"
        ? "bar-fill--warn"
        : tone === "err"
          ? "bar-fill--err"
          : "bar-fill--accent";
  return svgEl(
    "svg",
    { class: "bar-svg", viewBox: "0 0 100 6", preserveAspectRatio: "none" },
    [
      svgEl("rect", { x: 0, y: 0, width: 100, height: 6, rx: 3, class: "bar-track" }),
      pct > 0 ? svgEl("rect", { x: 0, y: 0, width: pct, height: 6, rx: 3, class: fillClass }) : null,
    ],
  );
}

// ---------------------------------------------------------------------------
// MCP Apps SDK setup
// ---------------------------------------------------------------------------

const app = new App({ name: "Undocy Hub", version: "0.1.0" }, {});
let connected = false;
let heroIntroPlayed = false;
let lastHealthWaveAt = 0;

async function callAppTool<T extends AnyPayload>(
  name: string,
  args: Record<string, unknown> = {},
): Promise<T> {
  if (!connected) {
    return { ok: false, error: "not_connected" } as T;
  }
  try {
    const result = await app.callServerTool({ name, arguments: args });
    const structured = result?.structuredContent as T | undefined;
    const firstText = result?.content?.find((b) => b.type === "text") as
      | { type: "text"; text?: string }
      | undefined;
    if (result?.isError) {
      const sErr = structured && typeof structured === "object" && typeof structured.error === "string"
        ? structured.error
        : "";
      const errMsg = sErr || firstText?.text || "tool_error";
      return { ok: false, error: errMsg } as T;
    }
    if (structured && typeof structured === "object") return structured;
    if (firstText?.text) {
      try {
        return JSON.parse(firstText.text) as T;
      } catch {
        return { ok: false, error: firstText.text } as T;
      }
    }
    return { ok: false, error: result?.isError ? "tool_error" : "empty_result" } as T;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, error: msg || "rpc_error" } as T;
  }
}

async function openSourceFile(root: string, relPath: string, line = 0): Promise<void> {
  if (!root || !relPath) return;
  const normalizedRoot = root.replace(/\\/g, "/").replace(/\/+$/, "");
  const normalizedRel = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
  const prefix = /^[A-Za-z]:/.test(normalizedRoot) ? "file:///" : "file://";
  const uri = `${prefix}${normalizedRoot}/${normalizedRel}${line > 0 ? `#L${line}` : ""}`;
  try {
    await app.request(
      {
        method: "com.google.antigravity/toggle-aux-pane",
        params: { tabType: "fileView", uri },
      },
      { parse: (v: unknown) => v } as never,
    );
  } catch {
    const ok = await copyToClipboard(`${normalizedRoot}/${normalizedRel}${line > 0 ? `:${line}` : ""}`);
    toast(ok ? t("status.copied_path") : t("status.clipboard_unavailable"), !ok);
  }
}

async function copyToClipboard(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below.
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

let themeSwitch: ThemeToggleController | null = null;

let lastDarkStudioTheme: StudioTheme = "onyx";
let studioThemeOverriddenInSession = false;

function applyTheme(theme: string | undefined, animate = false): void {
  const mode: "dark" | "light" = theme === "light" ? "light" : "dark";
  state.theme = mode;
  document.documentElement.dataset.theme = mode;
  applyDocumentTheme(mode);
  themeSwitch?.sync(mode, animate);
  syncActiveToolFrame();
}

// ---------------------------------------------------------------------------
// Hub state & navigation chrome
// ---------------------------------------------------------------------------

function tabIcon(id: ViewId): HTMLElement {
  return h("img", {
    class: "tab-icon-img",
    src: NAV_ICONS[id],
    alt: "",
    width: 24,
    height: 24,
    draggable: "false",
    "aria-hidden": true,
  });
}

function navModeIcon(): HTMLElement {
  return h("img", {
    class: "nav-mode-img",
    src: NAV_ICONS.toggle,
    alt: "",
    width: 22,
    height: 22,
    draggable: "false",
    "aria-hidden": true,
  });
}

function toggleNavMode(): void {
  const nextExpanded = state.navMode === "compact";
  state.navMode = nextExpanded ? "expanded" : "compact";
  playNavModeSfx(nextExpanded);
  syncChrome();
  scheduleSavePrefs();
}

function ensureTabDock(tabs: HTMLElement): void {
  if (tabs.querySelector(".tab-dock")) return;
  const dock = h("div", { class: "tab-dock", "data-nav-mode": state.navMode });
  for (const item of VIEWS) {
    dock.appendChild(
      h(
        "button",
        {
          type: "button",
          class: "tab",
          role: "tab",
          "data-view": item.id,
          "aria-selected": "false",
          onClick: () => go(item.id),
        },
        [
          h("span", { class: "tab-icon", "aria-hidden": true }, [tabIcon(item.id)]),
          h("span", { class: "tab-tail-wrap" }, [
            h("span", { class: "tab-tail", "aria-hidden": "true" }, [
              h("span", { class: "tab-label", text: t(item.key) }),
              h("span", { class: "tab-dot", "aria-hidden": true }),
            ]),
          ]),
        ],
      ),
    );
  }
  dock.appendChild(
    h(
      "button",
      {
        type: "button",
        id: "btn-donate",
        class: "tab tab-donate",
        "data-open": "false",
        "aria-haspopup": "dialog",
        "aria-expanded": "false",
        onClick: () => openDonateModal(),
      },
      [
        h("span", { class: "tab-icon tab-icon--donate", "aria-hidden": true }, [
          h("img", {
            class: "tab-icon-img donate-bone-img",
            src: NAV_ICONS.donate,
            alt: "",
            width: 24,
            height: 24,
            draggable: "false",
          }),
        ]),
        h("span", { class: "tab-tail-wrap" }, [
          h("span", { class: "tab-tail", "aria-hidden": "true" }, [
            h("span", { class: "tab-label donate-tab-label", text: t("nav.donate") }),
            h("span", { class: "tab-dot donate-tab-dot", "aria-hidden": true }),
          ]),
        ]),
      ],
    ),
  );
  dock.appendChild(
    h(
      "button",
      {
        type: "button",
        id: "btn-issues",
        class: "tab tab-issues",
        onClick: () => {
          playTabClickSfx();
          void openExternalUrl(GITHUB_ISSUES_URL, "GitHub Issues");
        },
      },
      [
        h("span", { class: "tab-icon tab-icon--issues", "aria-hidden": true }, [
          h("img", {
            class: "tab-icon-img issues-quill-img",
            src: NAV_ICONS.issues,
            alt: "",
            width: 24,
            height: 24,
            draggable: "false",
          }),
        ]),
        h("span", { class: "tab-tail-wrap" }, [
          h("span", { class: "tab-tail", "aria-hidden": "true" }, [
            h("span", { class: "tab-label issues-tab-label", text: t("nav.issues") }),
          ]),
        ]),
      ],
    ),
  );
  dock.appendChild(
    h(
      "button",
      {
        type: "button",
        id: "btn-tools-toggle",
        class: "tab tab-tools",
        "data-open": "false",
        "data-active-tool": "false",
        "aria-expanded": "false",
        "aria-controls": "tools-drawer",
        onClick: () => toggleToolsDrawer(),
      },
      [
        h("span", { class: "tab-icon tab-icon--gear", "aria-hidden": true }, [
          h("img", {
            class: "tab-icon-img tools-gear-img",
            src: NAV_ICONS.tools,
            alt: "",
            width: 24,
            height: 24,
            draggable: "false",
          }),
        ]),
        h("span", { class: "tab-tail-wrap" }, [
          h("span", { class: "tab-tail", "aria-hidden": "true" }, [
            h("span", { class: "tab-label tools-tab-label", text: t("nav.tools") }),
            h("span", { class: "tab-dot tools-tab-dot", "aria-hidden": true }),
          ]),
        ]),
      ],
    ),
  );
  const modeBtn = h("button", {
    type: "button",
    id: "btn-nav-mode",
    class: "nav-mode-btn",
    "aria-pressed": "false",
    onClick: toggleNavMode,
  }, [navModeIcon()]);
  tabs.appendChild(dock);
  tabs.appendChild(modeBtn);
  ensureMusicDeck(tabs);
  ensureToolsDrawer(tabs);
}

// ---------------------------------------------------------------------------
// Pluggable Tools Slide-Out Drawer & Sandboxed Offline Tool Host
// ---------------------------------------------------------------------------

const toolFrameCache = new Map<ToolId, HTMLIFrameElement>();
let toolSyncListenerBound = false;

function buildToolIcon(id: ToolId): HTMLElement {
  return h("span", { class: "tool-card-ico", "aria-hidden": true }, [
    h("img", {
      class: "tool-card-img",
      src: TOOL_ICONS[id],
      alt: "",
      width: 44,
      height: 44,
      draggable: "false",
    }),
  ]);
}

function getToolTargetOrigin(): string {
  const origin = window.location.origin;
  return origin && origin !== "null" ? origin : "*";
}

function bindToolSyncListener(): void {
  if (toolSyncListenerBound) return;
  toolSyncListenerBound = true;
  window.addEventListener("message", (ev: MessageEvent) => {
    const parentOrigin = window.location.origin;
    if (parentOrigin && parentOrigin !== "null" && ev.origin !== parentOrigin && ev.origin !== "null") {
      return;
    }
    const msg = ev.data;
    if (!msg || typeof msg !== "object") return;
    if (msg.type !== "undocy-tool-ready") return;
    const targetOrigin = getToolTargetOrigin();
    for (const [, iframe] of toolFrameCache.entries()) {
      if (iframe.contentWindow && ev.source === iframe.contentWindow) {
        iframe.contentWindow.postMessage(
          { type: "undocy-tool-sync", lang: state.lang, theme: state.theme },
          targetOrigin,
        );
      }
    }
  });
}

function syncActiveToolFrame(): void {
  const targetOrigin = getToolTargetOrigin();
  for (const [, iframe] of toolFrameCache.entries()) {
    try {
      iframe.contentWindow?.postMessage(
        { type: "undocy-tool-sync", lang: state.lang, theme: state.theme },
        targetOrigin,
      );
    } catch {
      // Frame not yet initialized.
    }
  }
}

function getOrCreateToolIframe(id: ToolId): HTMLIFrameElement {
  bindToolSyncListener();
  const cached = toolFrameCache.get(id);
  if (cached) return cached;
  const iframe = document.createElement("iframe");
  iframe.className = "tool-frame";
  iframe.setAttribute("sandbox", "allow-scripts allow-same-origin allow-modals allow-downloads");
  iframe.title = id;
  const initTag = `<script>window.__UNDOCY_INIT__=${JSON.stringify({ lang: state.lang, theme: state.theme })};</script>`;
  const hydratedHtml = TOOLS_HTML[id]
    .replace(/<html\s+lang="[^"]*"/i, `<html lang="${state.lang}" data-theme="${state.theme}"`)
    .replace("</head>", `${initTag}</head>`);
  iframe.srcdoc = hydratedHtml;
  iframe.addEventListener("load", () => {
    try {
      iframe.contentWindow?.postMessage(
        { type: "undocy-tool-sync", lang: state.lang, theme: state.theme },
        getToolTargetOrigin(),
      );
    } catch {
      // Ignore postMessage race before frame initializes.
    }
  });
  toolFrameCache.set(id, iframe);
  return iframe;
}

function ensureToolsDrawer(tabs: HTMLElement): void {
  if (document.getElementById("tools-drawer")) return;
  const drawer = h(
    "aside",
    {
      id: "tools-drawer",
      class: "tools-drawer",
      "data-open": "false",
      "aria-hidden": "true",
      "aria-label": t("tools.drawer_label"),
    },
    [
      h("div", { class: "tools-drawer-inner" }, [
        h("div", { class: "tools-drawer-band" }, [
          h("div", { class: "tools-drawer-meta" }, [
            h("span", { class: "tools-drawer-title", text: t("tools.drawer_label") }),
            h("span", { class: "tools-drawer-hint", text: t("tools.drawer_hint") }),
            h("span", { class: "tools-drawer-count mono", text: String(TOOLS_REGISTRY.length) }),
          ]),
          h("div", { class: "tools-drawer-list", id: "tools-drawer-list" }),
        ]),
      ]),
    ],
  );
  tabs.insertAdjacentElement("afterend", drawer);
}

function syncToolsDrawer(): void {
  const btn = document.getElementById("btn-tools-toggle") as HTMLButtonElement | null;
  const drawer = document.getElementById("tools-drawer");
  const isToolActive = Boolean(state.activeToolId);
  const labelText = t("nav.tools");
  if (btn) {
    btn.setAttribute("data-open", state.toolsOpen ? "true" : "false");
    btn.setAttribute("data-active-tool", isToolActive ? "true" : "false");
    btn.setAttribute("aria-expanded", state.toolsOpen ? "true" : "false");
    btn.setAttribute("aria-label", labelText);
    btn.title = labelText;
    const lbl = btn.querySelector(".tools-tab-label");
    if (lbl) lbl.textContent = labelText;
    const tail = btn.querySelector(".tab-tail");
    if (tail) tail.setAttribute("aria-hidden", state.toolsOpen || isToolActive || state.navMode === "expanded" ? "false" : "true");
  }
  if (!drawer) return;
  drawer.setAttribute("data-open", state.toolsOpen ? "true" : "false");
  drawer.setAttribute("aria-hidden", state.toolsOpen ? "false" : "true");
  drawer.setAttribute("aria-label", t("tools.drawer_label"));
  const titleEl = drawer.querySelector(".tools-drawer-title");
  if (titleEl) titleEl.textContent = t("tools.drawer_label");
  const hintEl = drawer.querySelector(".tools-drawer-hint");
  if (hintEl) hintEl.textContent = t("tools.drawer_hint");
  const listEl = drawer.querySelector("#tools-drawer-list");
  if (listEl) {
    clear(listEl as HTMLElement);
    for (const def of TOOLS_REGISTRY) {
      const active = state.activeToolId === def.id;
      listEl.appendChild(
        h(
          "button",
          {
            type: "button",
            class: "tool-card",
            "data-tool-id": def.id,
            "data-active": active ? "true" : "false",
            onClick: () => openTool(def.id),
          },
          [
            buildToolIcon(def.id),
            h("span", { class: "tool-card-copy" }, [
              h("span", { class: "tool-card-head" }, [
                h("span", { class: "tool-card-name", text: t(def.nameKey) }),
                h("span", { class: "tool-card-ver mono", text: def.version }),
                active
                  ? h("span", { class: "tool-card-active", text: t("tools.open_badge") })
                  : null,
              ]),
              h("span", { class: "tool-card-desc", text: t(def.descKey) }),
            ]),
          ],
        ),
      );
    }
  }
}

function toggleToolsDrawer(): void {
  state.toolsOpen = !state.toolsOpen;
  if (state.toolsOpen && playerState.open) {
    playerState.open = false;
    syncMusicUi();
  }
  playToolsToggleSfx(state.toolsOpen);
  syncToolsDrawer();
}

function openTool(id: ToolId): void {
  playTabClickSfx();
  state.activeToolId = id;
  state.toolsOpen = false;
  syncChrome();
  scheduleSavePrefs();
  void render();
}

function closeActiveTool(): void {
  if (!state.activeToolId) return;
  playTabClickSfx();
  state.activeToolId = "";
  syncChrome();
  scheduleSavePrefs();
  void render();
}

function renderToolStage(id: ToolId): HTMLElement {
  const def = TOOLS_REGISTRY.find((x) => x.id === id) || TOOLS_REGISTRY[0];
  const iframe = getOrCreateToolIframe(def.id);
  iframe.title = t(def.nameKey);
  syncActiveToolFrame();
  return h("section", { class: "tool-view-shell", id: "tool-view-shell" }, [
    h("div", { class: "tool-view-bar" }, [
      h("button", {
        type: "button",
        class: "btn btn-sm tool-back-btn",
        onClick: () => closeActiveTool(),
        text: `← ${t("tools.back")}`,
      }),
      h("span", { class: "tool-view-name", text: t(def.nameKey) }),
      h("span", { class: "badge mono", text: def.version }),
      h("span", { class: "spacer" }),
      h("span", { class: "tool-view-note", text: t("tools.sandbox_notice") }),
    ]),
    iframe,
  ]);
}

// ---------------------------------------------------------------------------
// Animated 4-Layer Turntable & Official SoundCloud Widget Controller
// Uses SoundCloud's documented postMessage JSON protocol (zero external JS).
// ---------------------------------------------------------------------------

interface ScTrack {
  index: number;
  title: string;
  artist: string;
  durationMs: number;
}

const playerState = {
  mounted: false,
  iframeLoaded: false,
  ready: false,
  playing: false,
  errored: false,
  autoplayBlocked: false,
  open: false,
  volume: 65,
  currentIndex: 0,
  currentTitle: "NEFFEX · Drops Playlist",
  currentArtist: "SoundCloud",
  tracks: [] as ScTrack[],
};

let scIframe: HTMLIFrameElement | null = null;
let musicDeckBtn: HTMLButtonElement | null = null;
let musicPopover: HTMLElement | null = null;
let musicListenerBound = false;
let musicPlayCheckTimer = 0;

function retryMusicEmbed(): void {
  playerState.errored = false;
  playerState.ready = false;
  playerState.autoplayBlocked = false;
  playerState.playing = false;
  playerState.iframeLoaded = true;
  if (scIframe) {
    scIframe.src = "";
    window.setTimeout(() => {
      if (scIframe && playerState.iframeLoaded) {
        scIframe.src = SOUNDCLOUD_EMBED_SRC;
      }
    }, 40);
  }
  syncMusicUi();
}

function scSend(method: string, value?: unknown): void {
  const win = scIframe?.contentWindow;
  if (!win) return;
  try {
    const msg = value === undefined ? { method } : { method, value };
    win.postMessage(JSON.stringify(msg), SOUNDCLOUD_ORIGIN);
  } catch {
    // Frame blocked or unavailable offline.
  }
}

function formatMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "";
  const total = Math.floor(ms / 1000);
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

function buildTurntableStage(sizeClass: "mini" | "hero"): HTMLElement {
  return h("span", { class: `turntable-stage turntable-stage--${sizeClass}`, "aria-hidden": true }, [
    sizeClass === "hero"
      ? h("img", { class: "tt-layer tt-fx", src: PLAYER_ASSETS.fx, alt: "", draggable: "false" })
      : null,
    h("img", { class: "tt-layer tt-deck", src: PLAYER_ASSETS.deck, alt: "", draggable: "false" }),
    h("img", { class: "tt-layer tt-disc", src: PLAYER_ASSETS.disc, alt: "", draggable: "false" }),
    h("img", { class: "tt-layer tt-arm", src: PLAYER_ASSETS.tonearm, alt: "", draggable: "false" }),
  ]);
}

function positionMusicPopover(): void {
  if (!musicPopover || !musicDeckBtn) return;
  const rect = musicDeckBtn.getBoundingClientRect();
  const popW = Math.min(352, window.innerWidth - 20);
  const left = Math.max(10, Math.min(window.innerWidth - popW - 10, rect.right - popW));
  const top = Math.min(window.innerHeight - 160, rect.bottom + 8);
  musicPopover.style.width = `${popW}px`;
  musicPopover.style.left = `${left}px`;
  musicPopover.style.top = `${top}px`;
}

function syncMusicUi(): void {
  const playAttr = playerState.playing ? "true" : "false";
  const isTh = state.lang === "th";
  if (musicDeckBtn) {
    musicDeckBtn.dataset.playing = playAttr;
    musicDeckBtn.dataset.open = playerState.open ? "true" : "false";
    musicDeckBtn.setAttribute("aria-expanded", playerState.open ? "true" : "false");
    const tip = isTh
      ? `เครื่องเล่นเพลง NEFFEX — ${playerState.currentTitle}`
      : `Music deck — ${playerState.currentTitle}`;
    musicDeckBtn.title = tip;
    musicDeckBtn.setAttribute("aria-label", tip);
    const titleEl = musicDeckBtn.querySelector(".deck-track-name");
    if (titleEl) titleEl.textContent = playerState.currentTitle;
    const subEl = musicDeckBtn.querySelector(".deck-track-sub");
    if (subEl) {
      subEl.textContent = playerState.errored
        ? (isTh ? "โหลดไม่สำเร็จ" : "Unavailable")
        : playerState.playing
          ? (isTh ? "กำลังเล่น" : "Playing")
          : playerState.ready
            ? (isTh ? "พร้อมเล่น" : "Ready")
            : playerState.iframeLoaded
              ? (isTh ? "กำลังเชื่อมต่อ…" : "Connecting…")
              : (isTh ? "พร้อมเชื่อมต่อ" : "SoundCloud");
    }
  }
  if (!musicPopover) return;
  musicPopover.dataset.playing = playAttr;
  musicPopover.classList.toggle("is-closed", !playerState.open);
  musicPopover.setAttribute("aria-hidden", playerState.open ? "false" : "true");
  musicPopover.setAttribute("aria-label", isTh ? "เครื่องเล่นเพลง Undocy" : "Undocy Music Deck");

  const footNote = musicPopover.querySelector(".mp-foot-note");
  if (footNote) footNote.textContent = isTh ? "สตรีมผ่าน SoundCloud · " : "Streamed via SoundCloud · ";
  const copyLinkBtn = musicPopover.querySelector(".mp-copy-link");
  if (copyLinkBtn) copyLinkBtn.textContent = isTh ? "คัดลอกลิงก์เพลย์ลิสต์" : "Copy playlist URL";

  const titleHero = musicPopover.querySelector(".mp-title");
  if (titleHero) titleHero.textContent = playerState.currentTitle;
  const subHero = musicPopover.querySelector(".mp-sub");
  if (subHero) {
    const statusText = playerState.errored
      ? (isTh ? "โหลด SoundCloud ไม่สำเร็จ" : "SoundCloud unavailable")
      : playerState.autoplayBlocked && !playerState.playing
        ? (isTh ? "รอการกดเล่นในวิดเจ็ต" : "Tap play in widget")
        : playerState.playing
          ? (isTh ? "กำลังเล่น" : "Playing")
          : playerState.ready
            ? (isTh ? "พร้อมเล่น" : "Paused / Ready")
            : (isTh ? "กำลังเชื่อมต่อ SoundCloud…" : "Connecting SoundCloud…");
    subHero.textContent = `${playerState.currentArtist} · ${statusText}`;
  }
  const hintBox = musicPopover.querySelector<HTMLElement>(".mp-hint");
  if (hintBox) {
    const showHint = playerState.errored || (playerState.autoplayBlocked && !playerState.playing);
    hintBox.hidden = !showHint;
    const hintText = hintBox.querySelector(".mp-hint-text");
    if (hintText) {
      hintText.textContent = playerState.errored
        ? (isTh ? "เชื่อมต่อ SoundCloud ไม่สำเร็จ ลองโหลดใหม่" : "Could not load SoundCloud. Retry to reconnect.")
        : (isTh ? "เบราว์เซอร์บล็อกการเล่นอัตโนมัติ — กด ▶ ในวิดเจ็ตด้านล่าง" : "Autoplay blocked — press ▶ inside the SoundCloud widget below.");
    }
    const retryBtn = hintBox.querySelector<HTMLButtonElement>(".mp-retry-btn");
    if (retryBtn) {
      retryBtn.textContent = isTh ? "ลองใหม่" : "Retry";
      retryBtn.hidden = !playerState.errored && playerState.ready;
    }
  }
  const playBtn = musicPopover.querySelector<HTMLButtonElement>("#mp-btn-play");
  if (playBtn) {
    playBtn.textContent = playerState.playing ? "❚❚" : "▶";
    playBtn.title = playerState.playing ? (isTh ? "พัก" : "Pause") : (isTh ? "เล่น" : "Play");
    playBtn.setAttribute("aria-label", playBtn.title);
    playBtn.setAttribute("aria-pressed", playAttr);
  }
  const volSlider = musicPopover.querySelector<HTMLInputElement>("#mp-volume");
  if (volSlider) {
    volSlider.setAttribute("aria-label", isTh ? "ระดับเสียงเพลง" : "Music volume");
    if (Number(volSlider.value) !== playerState.volume) {
      volSlider.value = String(playerState.volume);
    }
  }
  const volVal = musicPopover.querySelector(".mp-vol-val");
  if (volVal) volVal.textContent = `${playerState.volume}%`;

  const listWrap = musicPopover.querySelector<HTMLElement>(".mp-tracks");
  const embedWrap = musicPopover.querySelector<HTMLElement>(".mp-embed-wrap");
  if (embedWrap) {
    embedWrap.classList.toggle("is-ready", playerState.ready);
  }
  if (listWrap) {
    clear(listWrap);
    if (!playerState.tracks.length) {
      listWrap.appendChild(
        h("div", {
          class: "mp-tracks-empty",
          text: playerState.ready
            ? (isTh ? "เลือกเพลงได้โดยตรงจากเพลย์ลิสต์ SoundCloud ด้านล่าง" : "Pick any track directly in the SoundCloud widget below.")
            : (isTh ? "เปิดหน้านี้เมื่อออนไลน์เพื่อโหลดรายชื่อเพลง NEFFEX" : "Loading NEFFEX playlist from SoundCloud…"),
        }),
      );
    } else {
      playerState.tracks.forEach((tr) => {
        const active = tr.index === playerState.currentIndex;
        const row = h(
          "button",
          {
            type: "button",
            class: `mp-track-item${active ? " is-active" : ""}`,
            onClick: () => {
              playerState.currentIndex = tr.index;
              playerState.currentTitle = tr.title;
              playerState.currentArtist = tr.artist;
              scSend("skip", tr.index);
              scSend("play");
              syncMusicUi();
            },
          },
          [
            h("span", { class: "mp-track-idx mono", text: String(tr.index + 1).padStart(2, "0") }),
            h("span", { class: "mp-track-title", text: tr.title }),
            tr.durationMs > 0
              ? h("span", { class: "mp-track-dur mono", text: formatMs(tr.durationMs) })
              : null,
          ],
        );
        listWrap.appendChild(row);
      });
    }
  }
}

function handleScMessage(ev: MessageEvent): void {
  if (ev.origin !== SOUNDCLOUD_ORIGIN) return;
  if (!scIframe || ev.source !== scIframe.contentWindow) return;
  if (typeof ev.data !== "string") return;
  let msg: { method?: string; value?: unknown };
  try {
    msg = JSON.parse(ev.data) as { method?: string; value?: unknown };
  } catch {
    return;
  }
  const method = msg?.method;
  const value = msg?.value;
  if (!method) return;

  if (method === "ready") {
    playerState.ready = true;
    playerState.errored = false;
    scSend("addEventListener", "play");
    scSend("addEventListener", "pause");
    scSend("addEventListener", "finish");
    scSend("addEventListener", "error");
    scSend("setVolume", playerState.volume);
    scSend("getSounds");
    scSend("getCurrentSound");
    scSend("getCurrentSoundIndex");
    syncMusicUi();
    return;
  }
  if (method === "play") {
    if (musicPlayCheckTimer) {
      window.clearTimeout(musicPlayCheckTimer);
      musicPlayCheckTimer = 0;
    }
    playerState.playing = true;
    playerState.autoplayBlocked = false;
    scSend("getCurrentSound");
    scSend("getCurrentSoundIndex");
    syncMusicUi();
    return;
  }
  if (method === "pause") {
    playerState.playing = false;
    syncMusicUi();
    return;
  }
  if (method === "finish") {
    playerState.playing = false;
    scSend("getCurrentSound");
    scSend("getCurrentSoundIndex");
    syncMusicUi();
    return;
  }
  if (method === "error") {
    playerState.errored = true;
    playerState.playing = false;
    syncMusicUi();
    return;
  }
  if (method === "getCurrentSound" && value && typeof value === "object") {
    const s = value as { title?: string; user?: { username?: string } };
    if (typeof s.title === "string" && s.title.trim()) {
      playerState.currentTitle = s.title.trim();
    }
    if (typeof s.user?.username === "string" && s.user.username.trim()) {
      playerState.currentArtist = s.user.username.trim();
    }
    syncMusicUi();
    return;
  }
  if (method === "getCurrentSoundIndex" && typeof value === "number" && Number.isFinite(value)) {
    playerState.currentIndex = Math.max(0, Math.floor(value));
    syncMusicUi();
    return;
  }
  if (method === "getSounds" && Array.isArray(value)) {
    const parsed: ScTrack[] = [];
    value.forEach((raw, idx) => {
      if (!raw || typeof raw !== "object") return;
      const obj = raw as { title?: string; duration?: number; user?: { username?: string } };
      const title = typeof obj.title === "string" && obj.title.trim() ? obj.title.trim() : `Track ${idx + 1}`;
      const artist = typeof obj.user?.username === "string" && obj.user.username.trim() ? obj.user.username.trim() : "NEFFEX";
      parsed.push({
        index: idx,
        title,
        artist,
        durationMs: typeof obj.duration === "number" ? obj.duration : 0,
      });
    });
    if (parsed.length) {
      playerState.tracks = parsed;
      if (playerState.currentIndex < parsed.length) {
        playerState.currentTitle = parsed[playerState.currentIndex].title;
        playerState.currentArtist = parsed[playerState.currentIndex].artist;
      }
      syncMusicUi();
    }
  }
}

function toggleMusicPopover(): void {
  if (!musicPopover) return;
  playerState.open = !playerState.open;
  if (playerState.open && state.toolsOpen) {
    state.toolsOpen = false;
  }
  if (playerState.open && !playerState.iframeLoaded && scIframe) {
    playerState.iframeLoaded = true;
    scIframe.src = SOUNDCLOUD_EMBED_SRC;
  }
  if (playerState.open) {
    playSelectOpenSfx(true);
    positionMusicPopover();
  } else {
    playSelectOpenSfx(false);
  }
  syncToolsDrawer();
  syncMusicUi();
}
function ensureMusicDeck(tabs: HTMLElement): void {
  if (!musicListenerBound) {
    musicListenerBound = true;
    window.addEventListener("message", handleScMessage);
    window.addEventListener("resize", () => {
      if (playerState.open) positionMusicPopover();
    });
    window.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && playerState.open) {
        playerState.open = false;
        syncMusicUi();
      }
    });
    document.addEventListener("pointerdown", (ev) => {
      const tgt = ev.target as Node | null;
      if (!tgt) return;
      if (playerState.open && !musicPopover?.contains(tgt) && !musicDeckBtn?.contains(tgt)) {
        playerState.open = false;
        syncMusicUi();
      }
      if (state.toolsOpen) {
        const drawer = document.getElementById("tools-drawer");
        const toggleBtn = document.getElementById("btn-tools-toggle");
        if (!drawer?.contains(tgt) && !toggleBtn?.contains(tgt)) {
          state.toolsOpen = false;
          syncToolsDrawer();
        }
      }
    });
  }

  if (!tabs.querySelector("#btn-music-deck")) {
    const btn = h(
      "button",
      {
        type: "button",
        id: "btn-music-deck",
        class: "music-deck-btn",
        "aria-haspopup": "dialog",
        "aria-expanded": "false",
        "data-playing": "false",
        "data-open": "false",
        onClick: () => toggleMusicPopover(),
      },
      [
        buildTurntableStage("mini"),
        h("span", { class: "deck-meta" }, [
          h("span", { class: "deck-track-name", text: playerState.currentTitle }),
          h("span", { class: "deck-track-sub", text: "SoundCloud" }),
        ]),
        h("span", { class: "deck-eq", "aria-hidden": true }, [
          h("span", { class: "deck-eq-bar" }),
          h("span", { class: "deck-eq-bar" }),
          h("span", { class: "deck-eq-bar" }),
        ]),
      ],
    ) as HTMLButtonElement;
    musicDeckBtn = btn;
    tabs.appendChild(btn);
  }

  if (!musicPopover) {
    const iframe = h("iframe", {
      id: "sc-widget-frame",
      class: "mp-sc-frame",
      title: "NEFFEX Copyright-Free Songs on SoundCloud",
      allow: "autoplay; encrypted-media",
      scrolling: "no",
    }) as HTMLIFrameElement;
    iframe.addEventListener("load", () => {
      if (playerState.iframeLoaded) {
        musicPopover?.querySelector(".mp-embed-wrap")?.classList.add("is-ready");
      }
    });
    scIframe = iframe;

    const volSlider = h("input", {
      id: "mp-volume",
      class: "mp-vol-slider",
      type: "range",
      min: "0",
      max: "100",
      value: String(playerState.volume),
      "aria-label": "Music volume",
    }) as HTMLInputElement;
    volSlider.addEventListener("input", () => {
      playerState.volume = Math.max(0, Math.min(100, Math.round(Number(volSlider.value) || 0)));
      scSend("setVolume", playerState.volume);
      const volVal = musicPopover?.querySelector(".mp-vol-val");
      if (volVal) volVal.textContent = `${playerState.volume}%`;
      scheduleSavePrefs();
    });

    const pop = h(
      "aside",
      {
        id: "music-popover",
        class: "music-popover is-closed",
        role: "dialog",
        "aria-label": "Undocy Music Deck",
        "aria-hidden": "true",
        "data-playing": "false",
      },
      [
        h("div", { class: "mp-head" }, [
          buildTurntableStage("hero"),
          h("div", { class: "mp-now" }, [
            h("div", { class: "mp-eyebrow mono", text: "SOUNDCLOUD · NEFFEX" }),
            h("div", { class: "mp-title", text: playerState.currentTitle }),
            h("div", { class: "mp-sub", text: `${playerState.currentArtist} · SoundCloud` }),
          ]),
          h("button", {
            type: "button",
            class: "mp-close",
            title: t("actions.close"),
            "aria-label": t("actions.close"),
            text: "×",
            onClick: () => {
              playerState.open = false;
              syncMusicUi();
            },
          }),
        ]),
        h("div", { class: "mp-controls" }, [
          h("button", {
            type: "button",
            class: "mp-ctrl-btn",
            title: "Previous",
            "aria-label": "Previous track",
            text: "⏮",
            onClick: () => {
              playTabClickSfx();
              scSend("prev");
              window.setTimeout(() => {
                scSend("getCurrentSound");
                scSend("getCurrentSoundIndex");
              }, 120);
            },
          }),
          h("button", {
            type: "button",
            id: "mp-btn-play",
            class: "mp-ctrl-btn mp-ctrl-btn--primary",
            title: "Play",
            "aria-label": "Play",
            text: "▶",
            onClick: () => {
              if (!playerState.iframeLoaded && scIframe) {
                playerState.iframeLoaded = true;
                scIframe.src = SOUNDCLOUD_EMBED_SRC;
              }
              if (musicPlayCheckTimer) {
                window.clearTimeout(musicPlayCheckTimer);
                musicPlayCheckTimer = 0;
              }
              if (playerState.playing) {
                scSend("pause");
              } else {
                scSend("play");
                musicPlayCheckTimer = window.setTimeout(() => {
                  musicPlayCheckTimer = 0;
                  if (!playerState.playing && playerState.iframeLoaded) {
                    playerState.autoplayBlocked = true;
                    syncMusicUi();
                  }
                }, 1800);
              }
            },
          }),
          h("button", {
            type: "button",
            class: "mp-ctrl-btn",
            title: "Stop",
            "aria-label": "Stop",
            text: "■",
            onClick: () => {
              scSend("pause");
              scSend("seekTo", 0);
              playerState.playing = false;
              syncMusicUi();
            },
          }),
          h("button", {
            type: "button",
            class: "mp-ctrl-btn",
            title: "Next",
            "aria-label": "Next track",
            text: "⏭",
            onClick: () => {
              playTabClickSfx();
              scSend("next");
              window.setTimeout(() => {
                scSend("getCurrentSound");
                scSend("getCurrentSoundIndex");
              }, 120);
            },
          }),
          h("div", { class: "mp-vol" }, [
            volSlider,
            h("span", { class: "mp-vol-val mono", text: `${playerState.volume}%` }),
          ]),
        ]),
        h("div", { class: "mp-hint", hidden: true }, [
          h("span", { class: "mp-hint-text", text: "" }),
          h("button", {
            type: "button",
            class: "mp-retry-btn",
            text: state.lang === "th" ? "ลองใหม่" : "Retry",
            onClick: () => retryMusicEmbed(),
          }),
        ]),
        h("div", { class: "mp-tracks", role: "list", "aria-label": "Playlist tracks" }),
        h("div", { class: "mp-embed-wrap" }, [iframe]),
        h("div", { class: "mp-foot" }, [
          h("span", { class: "mp-foot-note", text: "Streamed via SoundCloud · " }),
          h("button", {
            type: "button",
            class: "mp-copy-link",
            text: "Copy playlist URL",
            onClick: () => {
              void copyToClipboard(SOUNDCLOUD_PLAYLIST_URL).then((ok) => {
                if (ok) toast(state.lang === "th" ? "คัดลอกลิงก์ SoundCloud แล้ว" : "Copied SoundCloud playlist URL");
              });
            },
          }),
        ]),
      ],
    );
    musicPopover = pop;
    document.body.appendChild(pop);
    playerState.mounted = true;
  }
  syncToolsDrawer();
  syncMusicUi();
}
function syncChrome(): void {
  document.documentElement.lang = state.lang;
  const ver = document.getElementById("brand-ver");
  if (ver && state.hub?.app_version) ver.textContent = state.hub.app_version;

  const langBtn = document.getElementById("btn-lang");
  const langLabel = document.getElementById("lang-label");
  if (langLabel) {
    langLabel.textContent = LOCALES[state.lang]?.meta?.label || state.lang.toUpperCase();
  }
  if (langBtn) {
    langBtn.title = t("actions.toggle_lang");
    langBtn.setAttribute("aria-label", t("actions.toggle_lang"));
  }
  const sfxBtn = document.getElementById("btn-sfx");
  const sfxLabel = document.getElementById("sfx-label");
  if (sfxLabel) {
    sfxLabel.textContent = t(state.sfxEnabled ? "actions.sfx_on" : "actions.sfx_off");
  }
  if (sfxBtn) {
    sfxBtn.setAttribute("aria-pressed", state.sfxEnabled ? "true" : "false");
    sfxBtn.setAttribute("data-sfx-state", state.sfxEnabled ? "on" : "off");
    sfxBtn.title = t("actions.toggle_sfx");
    sfxBtn.setAttribute("aria-label", t("actions.toggle_sfx"));
  }
  const themeBtn = document.getElementById("btn-theme");
  if (themeBtn) {
    themeBtn.title = t("actions.toggle_theme");
    themeBtn.setAttribute("aria-label", t("actions.toggle_theme"));
  }

  const refreshBtn = document.getElementById("btn-refresh");
  if (refreshBtn) {
    refreshBtn.title = t("actions.refresh");
    refreshBtn.setAttribute("aria-label", t("actions.refresh"));
  }

  const searchInput = document.getElementById("global-search") as HTMLInputElement | null;
  if (searchInput) {
    const ph = state.lang === "th"
      ? "ค้นหาโปรเจกต์ / ภาษา / พาธ"
      : "Search projects / languages / paths";
    searchInput.placeholder = ph;
    searchInput.setAttribute("aria-label", ph);
    if (searchInput.value !== state.searchQuery) searchInput.value = state.searchQuery;
  }
  const hasQuery = state.searchQuery.trim().length > 0;
  const clearBtn = document.getElementById("btn-search-clear") as HTMLButtonElement | null;
  if (clearBtn) {
    clearBtn.hidden = !hasQuery;
    clearBtn.title = t("actions.clear");
    clearBtn.setAttribute("aria-label", t("actions.clear"));
  }

  const sel = document.getElementById("project-select") as HTMLSelectElement | null;
  if (sel) {
    clear(sel);
    const list = state.hub?.projects || [];
    const pickLabel = list.length ? t("nav.pick_project") : t("nav.no_projects");
    if (typeof CSS !== "undefined" && CSS.supports?.("appearance", "base-select")) {
      const trigger = document.createElement("button");
      trigger.type = "button";
      const sc = document.createElement("selectedcontent");
      trigger.appendChild(sc);
      sel.appendChild(trigger);
    }
    sel.appendChild(
      h("option", { value: "" }, [
        h("span", { class: "opt-label", text: pickLabel }),
        list.length ? " " : null,
        list.length ? h("span", { class: "opt-pill opt-pill--dim", text: String(list.length) }) : null,
      ]),
    );
    if (list.length > 0) {
      sel.appendChild(h("hr", { class: "select-sep", "aria-hidden": true }));
    }
    for (const p of list) {
      const iconKey = healthIconKey(p);
      const score = Math.round(Number(p.health_score ?? 0));
      const label = iconKey === "unknown" ? "—/100" : `${score}/100`;
      sel.appendChild(
        h("option", { value: p.slug, selected: p.slug === state.activeSlug }, [
          h("span", { class: "opt-label", text: p.slug }),
          " ",
          h("span", { class: `opt-pill${score >= 60 && iconKey !== "unknown" ? " opt-pill--hi" : ""}` }, [
            h("img", {
              class: "opt-health-img",
              src: HEALTH_ICONS[iconKey],
              alt: "",
              width: 15,
              height: 15,
              draggable: "false",
              "aria-hidden": true,
            }),
            label,
          ]),
        ]),
      );
    }
    sel.value = state.activeSlug;
  }

  const tabs = document.getElementById("tabbar");
  if (tabs) {
    ensureTabDock(tabs);
    const expanded = state.navMode === "expanded";
    const dock = tabs.querySelector(".tab-dock") as HTMLElement | null;
    if (dock) dock.dataset.navMode = state.navMode;
    const modeBtn = tabs.querySelector("#btn-nav-mode") as HTMLButtonElement | null;
    if (modeBtn) {
      const tip =
        state.lang === "th"
          ? expanded
            ? "ยุบแถบเมนูเป็นไอคอน"
            : "แสดงชื่อเมนูทั้งหมด"
          : expanded
            ? "Compact pill tabs"
            : "Expand all tab labels";
      modeBtn.setAttribute("aria-pressed", expanded ? "true" : "false");
      modeBtn.setAttribute("aria-label", tip);
      modeBtn.title = tip;
    }
    for (const item of VIEWS) {
      const btn = tabs.querySelector(`.tab[data-view="${item.id}"]`) as HTMLButtonElement | null;
      if (!btn) continue;
      const active = !state.activeToolId && state.view === item.id;
      const hasProjects = (state.hub?.projects.length ?? 0) > 0;
      const disabled = item.needsProject && !state.activeSlug && !hasProjects;
      const labelText = t(item.key);
      btn.disabled = disabled;
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.setAttribute("aria-label", labelText);
      btn.title = labelText;
      const labelEl = btn.querySelector(".tab-label");
      if (labelEl) labelEl.textContent = labelText;
      const tailEl = btn.querySelector(".tab-tail");
      if (tailEl) tailEl.setAttribute("aria-hidden", active || expanded ? "false" : "true");
    }
  }
  syncDonateButton();
  syncIssuesButton();
  syncToolsDrawer();
  syncMusicUi();
}

function syncIssuesButton(): void {
  const btn = document.getElementById("btn-issues") as HTMLButtonElement | null;
  if (!btn) return;
  const labelText = t("nav.issues");
  btn.setAttribute("aria-label", `${labelText} (GitHub Issues)`);
  btn.title = `${labelText} — ${GITHUB_ISSUES_URL}`;
  const lbl = btn.querySelector(".issues-tab-label");
  if (lbl) lbl.textContent = labelText;
  const tail = btn.querySelector(".tab-tail");
  if (tail) tail.setAttribute("aria-hidden", state.navMode === "expanded" ? "false" : "true");
}

function syncDonateButton(): void {
  const btn = document.getElementById("btn-donate") as HTMLButtonElement | null;
  if (!btn) return;
  const open = Boolean(document.getElementById("donate-modal-backdrop"));
  const labelText = t("nav.donate");
  btn.setAttribute("data-open", open ? "true" : "false");
  btn.setAttribute("aria-expanded", open ? "true" : "false");
  btn.setAttribute("aria-label", labelText);
  btn.title = labelText;
  const lbl = btn.querySelector(".donate-tab-label");
  if (lbl) lbl.textContent = labelText;
  const tail = btn.querySelector(".tab-tail");
  if (tail) tail.setAttribute("aria-hidden", open || state.navMode === "expanded" ? "false" : "true");
}

async function openExternalUrl(url: string, label = "Ko-fi"): Promise<void> {
  // Guard against unexpected schemes before handing a link to the MCP host or browser.
  if (!url.startsWith("https://")) return;
  if (connected) {
    try {
      const res = await app.openLink({ url });
      if (!res?.isError) return;
    } catch {
      // Host may not implement ui/open-link; fall through to window.open.
    }
  }
  const win = window.open(url, "_blank", "noopener,noreferrer");
  if (!win) {
    const ok = await copyToClipboard(url);
    toast(
      state.lang === "th"
        ? ok
          ? `เปิดลิงก์อัตโนมัติไม่ได้ จึงคัดลอกลิงก์ ${label} ให้แล้วครับ`
          : `กรุณาเปิดลิงก์นี้ด้วยตนเอง: ${url}`
        : ok
          ? `Could not open externally — copied the ${label} link.`
          : `Please open manually: ${url}`,
      !ok,
    );
  }
}

function openDonateModal(): void {
  if (document.getElementById("donate-modal-backdrop")) return;
  playTabClickSfx();
  const isTh = state.lang === "th";

  const close = (): void => {
    window.removeEventListener("keydown", onKey);
    document.getElementById("donate-modal-backdrop")?.remove();
    syncDonateButton();
    document.getElementById("btn-donate")?.focus();
  };

  const onKey = (ev: KeyboardEvent): void => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      close();
    }
  };

  const closeBtn = h(
    "button",
    {
      type: "button",
      id: "btn-donate-close",
      class: "donate-close-btn",
      "aria-label": isTh ? "ปิดหน้าต่างสนับสนุน" : "Close donate dialog",
      title: isTh ? "ปิด (Esc)" : "Close (Esc)",
      onClick: close,
      text: "×",
    },
  );

  const donateLink = h(
    "a",
    {
      id: "btn-donate-kofi",
      class: "btn donate-kofi-btn",
      href: KOFI_DONATE_URL,
      target: "_blank",
      rel: "noopener noreferrer",
      onClick: (ev: Event) => {
        ev.preventDefault();
        void openExternalUrl(KOFI_DONATE_URL);
      },
    },
    [
      h("img", {
        class: "donate-btn-ico",
        src: NAV_ICONS.donate,
        alt: "",
        width: 20,
        height: 20,
        draggable: "false",
      }),
      h("span", {
        text: isTh ? "ร่วมสนับสนุนบน Ko-fi" : "Donate on Ko-fi",
      }),
    ],
  );

  const modal = h(
    "div",
    {
      class: "modal-card donate-modal-card",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": "donate-modal-title",
    },
    [
      closeBtn,
      h("div", { class: "donate-hero", "aria-hidden": true }, [
        h("img", {
          class: "donate-hero-img",
          src: DOG_STAR_ICON,
          alt: "",
          draggable: "false",
        }),
      ]),
      h("div", { class: "donate-head" }, [
        h("span", { class: "donate-eyebrow mono", text: "SUPPORT UNDOCY · KO-FI" }),
        h("h3", {
          id: "donate-modal-title",
          class: "modal-title donate-title",
          text: isTh ? "ขอบคุณที่แวะมาสนับสนุนครับ" : "Thank you for supporting Undocy",
        }),
      ]),
      h("div", { class: "donate-copy-stack" }, [
        h("div", { class: "donate-lang-block", lang: "th" }, [
          h("span", { class: "donate-lang-tag", text: "ภาษาไทย" }),
          h("p", {
            class: "donate-lang-text",
            text: "หาก Undocy ช่วยให้การทำงานของคุณสะดวกหรือประหยัดเวลามากขึ้น คุณสามารถร่วมสนับสนุนการพัฒนาโปรเจกต์ได้ตามความสะดวกเลยนะครับ ไม่มีข้อผูกมัดใด ๆ ทุกกำลังใจมีคุณค่ามาก ขอบคุณมากจริง ๆ ครับ",
          }),
        ]),
        h("div", { class: "donate-lang-block", lang: "en" }, [
          h("span", { class: "donate-lang-tag", text: "English" }),
          h("p", {
            class: "donate-lang-text",
            text: "If Undocy has made your workflow smoother or saved you time, please feel welcome to support its continued development on Ko-fi. No pressure at all — thank you sincerely for using Undocy.",
          }),
        ]),
      ]),
      h("div", { class: "donate-actions" }, [donateLink]),
      h("div", { class: "donate-url-note mono", text: KOFI_DONATE_URL }),
    ],
  );

  const backdrop = h(
    "div",
    {
      id: "donate-modal-backdrop",
      class: "modal-backdrop donate-modal-backdrop",
      onClick: (ev: Event) => {
        if (ev.target === backdrop) close();
      },
    },
    [modal],
  );

  document.body.appendChild(backdrop);
  syncDonateButton();
  window.addEventListener("keydown", onKey);
  closeBtn.focus();
}

function closeSearchPop(): void {
  const pop = document.getElementById("search-pop");
  if (pop) {
    pop.hidden = true;
    clear(pop);
  }
}

function matchProjects(q: string): ProjectSummary[] {
  const needle = q.trim().toLowerCase();
  const list = state.hub?.projects || [];
  if (!needle) return list;
  return list.filter((p) =>
    p.slug.toLowerCase().includes(needle) ||
    (p.original_path || "").toLowerCase().includes(needle) ||
    (p.languages || []).some((l) => l.toLowerCase().includes(needle)),
  );
}

function updateSearchPop(): void {
  const pop = document.getElementById("search-pop");
  const input = document.getElementById("global-search") as HTMLInputElement | null;
  if (!pop || !input) return;
  const q = state.searchQuery.trim();
  if (!q || document.activeElement !== input) {
    closeSearchPop();
    return;
  }
  clear(pop);
  const hits = matchProjects(q);
  for (const p of hits.slice(0, 6)) {
    const iconKey = healthIconKey(p);
    const score = Math.round(Number(p.health_score ?? 0));
    pop.appendChild(
      h("button", {
        type: "button",
        class: "search-pop-item",
        role: "option",
        onMouseDown: (ev: Event) => {
          ev.preventDefault();
          closeSearchPop();
          selectProject(p.slug, "overview");
        },
      }, [
        h("span", { class: "search-pop-main" }, [
          h("span", { class: "mono search-pop-slug", text: p.slug }),
          h("span", { class: "search-pop-sub", text: (p.languages || []).join(", ") || p.original_path }),
        ]),
        h("span", { class: "opt-pill" }, [
          h("img", { class: "opt-health-img", src: HEALTH_ICONS[iconKey], alt: "", width: 14, height: 14, "aria-hidden": true }),
          iconKey === "unknown" ? "—/100" : `${score}/100`,
        ]),
      ]),
    );
  }
  if (state.activeSlug) {
    const auditLbl = state.lang === "th" ? `กรองใน Audit: "${q}"` : `Filter Audit for "${q}"`;
    const contractsLbl = state.lang === "th" ? `กรองใน Contracts: "${q}"` : `Filter Contracts for "${q}"`;
    pop.appendChild(
      h("button", {
        type: "button",
        class: "search-pop-item search-pop-action",
        role: "option",
        onMouseDown: (ev: Event) => {
          ev.preventDefault();
          state.auditQuery = q;
          state.auditPage = 1;
          closeSearchPop();
          go("audit");
        },
      }, [h("span", { text: auditLbl })]),
    );
    pop.appendChild(
      h("button", {
        type: "button",
        class: "search-pop-item search-pop-action",
        role: "option",
        onMouseDown: (ev: Event) => {
          ev.preventDefault();
          state.contractQuery = q;
          state.contractPage = 1;
          closeSearchPop();
          go("contracts");
        },
      }, [h("span", { text: contractsLbl })]),
    );
  }
  if (!pop.firstChild) {
    pop.appendChild(
      h("div", {
        class: "search-pop-empty",
        text: state.lang === "th" ? `ไม่พบโปรเจกต์ที่ตรงกับ "${q}"` : `No projects matching "${q}"`,
      }),
    );
  }
  pop.hidden = false;
}

function toggleLanguage(): void {
  userLockedLang = true;
  state.lang = state.lang === "en" ? "th" : "en";
  syncChrome();
  syncActiveToolFrame();
  scheduleSavePrefs();
  if (!state.activeToolId) {
    if (state.view === "studio" && activeStudioHandle) {
      activeStudioHandle.updateContext({ lang: state.lang });
      return;
    }
    void render();
  } else {
    const barName = document.querySelector(".tool-view-name");
    const backBtn = document.querySelector(".tool-back-btn");
    const noteEl = document.querySelector(".tool-view-note");
    const def = TOOLS_REGISTRY.find((x) => x.id === state.activeToolId);
    if (barName && def) barName.textContent = t(def.nameKey);
    if (backBtn) backBtn.textContent = `← ${t("tools.back")}`;
    if (noteEl) noteEl.textContent = t("tools.sandbox_notice");
  }
}

function toggleSfx(): void {
  state.sfxEnabled = !state.sfxEnabled;
  if (state.sfxEnabled) playSfxEnableChime();
  syncChrome();
  scheduleSavePrefs();
}

function defaultProjectSlug(): string {
  const projects = state.hub?.projects ?? [];
  if (projects.length === 0) return "";
  const valid = new Set(projects.map((p) => p.slug));
  for (const slug of state.pinnedSlugs) {
    if (valid.has(slug)) return slug;
  }
  const realAnalyzed = projects.find((p) => Number(p.files_scanned ?? 0) > 0);
  if (realAnalyzed) return realAnalyzed.slug;
  return projects[0].slug;
}

function go(view: ViewId): void {
  const needsProject = VIEWS.find((v) => v.id === view)?.needsProject ?? true;
  if (needsProject && !state.activeSlug) {
    const fallback = defaultProjectSlug();
    if (!fallback) {
      toast(t("status.pick_project_first"), true);
      return;
    }
    playTabClickSfx();
    selectProject(fallback, view);
    return;
  }
  const switchingFromTool = Boolean(state.activeToolId);
  if (view !== state.view || switchingFromTool) {
    playTabClickSfx();
  }
  state.activeToolId = "";
  state.toolsOpen = false;
  state.view = view;
  syncChrome();
  flushSavePrefs();
  void render();
}

function resetRepoScopedFilters(): void {
  state.selectedNodeId = "";
  state.wiringHistory = [];
  state.auditPage = 1;
  state.auditQuery = "";
  state.contractPage = 1;
  state.contractQuery = "";
  state.logsQuery = "";
  state.logsPage = 1;
  state.reviewQuery = "";
  state.reviewSeverity = "ALL";
  state.reviewSelectedRuleId = "";
  state.reviewPage = 1;
  state.reviewSevCountsCache = {};
  state.reviewSevCountsKey = "";
  state.reviewAllTotalCache = 0;
  state.graphLang = "";
  state.graphStatus = "";
  state.selectedReport = "";
}

function selectProject(slug: string, view: ViewId = "overview"): void {
  const changingRepo = slug !== state.activeSlug;
  state.activeToolId = "";
  state.toolsOpen = false;
  state.activeSlug = slug;
  if (changingRepo) {
    resetRepoScopedFilters();
  } else {
    state.selectedNodeId = "";
    state.auditPage = 1;
    state.contractPage = 1;
    state.selectedReport = "";
  }
  state.view = view;
  syncChrome();
  flushSavePrefs();
  void render();
}

let isRefreshing = false;

function prunePins(): boolean {
  if (!state.hub) return false;
  const valid = new Set(state.hub.projects.map((p) => p.slug));
  const next = state.pinnedSlugs.filter((s) => valid.has(s)).slice(0, MAX_PINS);
  const changed = next.length !== state.pinnedSlugs.length;
  state.pinnedSlugs = next;
  let iconsChanged = false;
  for (const slug of Object.keys(state.repoIcons)) {
    if (!valid.has(slug)) {
      delete state.repoIcons[slug];
      iconsChanged = true;
    }
  }
  let bannersChanged = false;
  for (const slug of Object.keys(state.repoBanners)) {
    if (!valid.has(slug)) {
      delete state.repoBanners[slug];
      bannersChanged = true;
    }
  }
  return changed || iconsChanged || bannersChanged;
}

function buildPcbTraceOverlay(pinned: boolean): SVGElement {
  const children: Node[] = [];
  for (const d of CORNER_BUS_TRACES.silkscreen) {
    children.push(svgEl("path", { d, class: "pcb-silkscreen" }));
  }
  CORNER_BUS_TRACES.traces.forEach((tr, idx) => {
    children.push(
      svgEl("path", {
        d: tr.d,
        class: `pcb-trace-path ${tr.primary ? "is-primary" : "pcb-trace-secondary"}`,
        "stroke-width": tr.width,
        "data-trace-idx": idx,
      }),
    );
  });
  for (const r of CORNER_BUS_TRACES.smd) {
    children.push(svgEl("rect", { x: r.x, y: r.y, width: r.w, height: r.h, rx: 0.8, class: "pcb-smd-pad" }));
  }
  for (const v of CORNER_BUS_TRACES.vias) {
    children.push(svgEl("circle", { cx: v.cx, cy: v.cy, r: v.r, class: "pcb-term-via" }));
  }
  children.push(svgEl("circle", { cx: 102, cy: 15, r: 2.3, class: "pcb-signal-head" }));
  return svgEl(
    "svg",
    {
      class: "pcb-trace-overlay",
      viewBox: "0 0 140 64",
      "aria-hidden": true,
      "data-initial-pinned": pinned ? "true" : "false",
    },
    children,
  );
}

function buildPcbPinButton(slug: string, pinned: boolean): HTMLButtonElement {
  const tip = state.lang === "th"
    ? (pinned ? `ถอนหมุด ${slug}` : `ปักหมุด ${slug} (สูงสุด ${MAX_PINS})`)
    : (pinned ? `Unpin ${slug}` : `Pin ${slug} (max ${MAX_PINS})`);
  const btn = h(
    "button",
    {
      type: "button",
      class: "pcb-pin-btn",
      "data-phase": pinned ? "locked" : "idle",
      "data-pinned": pinned ? "true" : "false",
      "aria-pressed": pinned ? "true" : "false",
      "aria-label": tip,
      title: tip,
    },
    [
      svgEl("svg", { viewBox: "0 0 24 24", fill: "none", "aria-hidden": true }, [
        svgEl("circle", { class: "via-lock-pulse", cx: 12, cy: 12, r: 6.2 }),
        svgEl("circle", { class: "via-outer-ring", cx: 12, cy: 12, r: 4.6 }),
        svgEl("circle", { class: "via-core", cx: 12, cy: 12, r: 2.3 }),
        svgEl("path", { class: "via-clamp clamp-tl", d: "M5.5 9L9 5.5" }),
        svgEl("path", { class: "via-clamp clamp-tr", d: "M15 5.5L18.5 9" }),
        svgEl("path", { class: "via-clamp clamp-bl", d: "M5.5 15L9 18.5" }),
        svgEl("path", { class: "via-clamp clamp-br", d: "M15 18.5L18.5 15" }),
      ]),
    ],
  ) as HTMLButtonElement;
  return btn;
}

interface CardGroupBucket {
  key: string;
  kind: "pinned" | "icon" | "ungrouped";
  rank: number;
  iconId: string;
  label: string;
  items: ProjectSummary[];
}

function compareUnpinned(a: ProjectSummary, b: ProjectSummary, mode: SortMode): number {
  if (mode === "score_desc") {
    const diff = Number(b.health_score ?? 0) - Number(a.health_score ?? 0);
    if (diff !== 0) return diff;
  } else if (mode === "score_asc") {
    const diff = Number(a.health_score ?? 0) - Number(b.health_score ?? 0);
    if (diff !== 0) return diff;
  } else if (mode === "date") {
    const ta = a.last_analyzed_at || "";
    const tb = b.last_analyzed_at || "";
    if (ta !== tb) return tb.localeCompare(ta);
  }
  return a.slug.localeCompare(b.slug);
}

function buildProjectGroups(list: ProjectSummary[]): {
  groups: CardGroupBucket[];
  flat: ProjectSummary[];
} {
  const pinIdx = new Map<string, number>();
  state.pinnedSlugs.forEach((s, i) => pinIdx.set(s, i));
  const pinned: ProjectSummary[] = [];
  const unpinned: ProjectSummary[] = [];
  for (const p of list) {
    if (pinIdx.has(p.slug)) pinned.push(p);
    else unpinned.push(p);
  }
  // HARD INVARIANT: Pinned repos ALWAYS stay first in exact newest-pinned order.
  pinned.sort((a, b) => (pinIdx.get(a.slug) ?? 0) - (pinIdx.get(b.slug) ?? 0));

  const isTh = state.lang === "th";
  if (state.sortMode !== "icon") {
    unpinned.sort((a, b) => compareUnpinned(a, b, state.sortMode));
    const flat = [...pinned, ...unpinned];
    return { groups: [], flat };
  }

  const orderIdx = new Map<string, number>();
  state.iconGroupOrder.forEach((id, i) => orderIdx.set(id, i));
  const byIcon = new Map<string, ProjectSummary[]>();
  const ungrouped: ProjectSummary[] = [];
  for (const p of unpinned) {
    const iconId = state.repoIcons[p.slug] || "";
    if (iconId && orderIdx.has(iconId)) {
      const arr = byIcon.get(iconId) || [];
      arr.push(p);
      byIcon.set(iconId, arr);
    } else {
      ungrouped.push(p);
    }
  }

  const groups: CardGroupBucket[] = [];
  const flat: ProjectSummary[] = [...pinned];
  if (pinned.length > 0) {
    groups.push({
      key: "pinned",
      kind: "pinned",
      rank: 0,
      iconId: "",
      label: isTh ? "ปักหมุดไว้บนสุด" : "PINNED",
      items: pinned,
    });
  }
  let rank = 1;
  for (const iconId of state.iconGroupOrder) {
    const items = byIcon.get(iconId);
    if (!items || items.length === 0) continue;
    items.sort((a, b) => a.slug.localeCompare(b.slug));
    groups.push({
      key: `icon:${iconId}`,
      kind: "icon",
      rank: rank++,
      iconId,
      label: repoIconLabel(iconId),
      items,
    });
    flat.push(...items);
  }
  if (ungrouped.length > 0) {
    ungrouped.sort((a, b) => a.slug.localeCompare(b.slug));
    groups.push({
      key: "ungrouped",
      kind: "ungrouped",
      rank: 0,
      iconId: "",
      label: isTh ? "ยังไม่จัดกลุ่ม" : "Ungrouped",
      items: ungrouped,
    });
    flat.push(...ungrouped);
  }
  return { groups, flat };
}

function sortProjectsForHome(list: ProjectSummary[]): ProjectSummary[] {
  return buildProjectGroups(list).flat;
}

function buildGroupHeaderEl(grp: CardGroupBucket): HTMLElement {
  const isTh = state.lang === "th";
  const countText = isTh ? `${grp.items.length} โปรเจกต์` : `${grp.items.length} ${grp.items.length === 1 ? "repo" : "repos"}`;
  return h("div", { class: `group-header group-header--${grp.kind}`, "data-group-key": grp.key }, [
    grp.kind === "pinned"
      ? h("span", { class: "group-rank group-rank--pinned mono", text: "PIN" })
      : grp.kind === "icon"
        ? h("span", { class: "group-rank mono", text: `#${grp.rank}` })
        : h("span", { class: "group-rank group-rank--muted mono", text: "—" }),
    grp.iconId && REPO_ICONS[grp.iconId]
      ? h("img", {
          class: "group-header-ico",
          src: REPO_ICONS[grp.iconId],
          alt: "",
          width: 20,
          height: 20,
          draggable: "false",
          "aria-hidden": true,
        })
      : null,
    h("span", { class: "group-header-name", text: grp.label }),
    h("span", { class: "group-header-cnt mono", text: `· ${countText}` }),
  ]);
}

function flipReorderGrid(grid: HTMLElement, visibleProjects: ProjectSummary[], reduced: boolean): void {
  const slots = Array.from(grid.querySelectorAll<HTMLElement>(":scope > .dossier-slot"));
  const before = new Map<HTMLElement, DOMRect>();
  for (const el of slots) before.set(el, el.getBoundingClientRect());

  const bySlug = new Map<string, HTMLElement>();
  for (const el of slots) {
    const s = el.getAttribute("data-slug") || "";
    if (s) bySlug.set(s, el);
  }
  for (const oldHead of Array.from(grid.querySelectorAll(":scope > .group-header"))) {
    oldHead.remove();
  }

  const { groups, flat } = buildProjectGroups(visibleProjects);
  const frag = document.createDocumentFragment();
  if (state.sortMode === "icon" && state.showGroupHeaders && groups.length > 0) {
    for (const grp of groups) {
      frag.appendChild(buildGroupHeaderEl(grp));
      for (const p of grp.items) {
        const el = bySlug.get(p.slug);
        if (el) frag.appendChild(el);
      }
    }
  } else {
    for (const p of flat) {
      const el = bySlug.get(p.slug);
      if (el) frag.appendChild(el);
    }
  }
  grid.appendChild(frag);
  // Keep the dashed Add Repo placeholder card anchored at the end after any sort/group pass.
  const addCard = grid.querySelector<HTMLElement>(":scope > .add-repo-card");
  if (addCard) grid.appendChild(addCard);

  if (reduced) return;
  for (const el of slots) {
    const prev = before.get(el);
    if (!prev) continue;
    const next = el.getBoundingClientRect();
    const dx = prev.left - next.left;
    const dy = prev.top - next.top;
    if (Math.abs(dx) < 0.5 && Math.abs(dy) < 0.5) continue;
    el.animate(
      [
        { transform: `translate(${dx}px, ${dy}px)` },
        { transform: "translate(0px, 0px)" },
      ],
      {
        duration: 260,
        easing: "cubic-bezier(0.22, 1, 0.36, 1)",
      },
    );
  }
}

function invalidateProjectCaches(slug?: string): void {
  if (slug) {
    graphLangsCache.delete(slug);
    graphCycleCountCache.delete(slug);
    return;
  }
  graphLangsCache.clear();
  graphCycleCountCache.clear();
}

async function refreshHub(silent = false, options?: { rescanSlug?: string }): Promise<void> {
  if (isRefreshing) return;
  isRefreshing = true;
  const btn = document.getElementById("btn-refresh") as HTMLButtonElement | null;
  const startedAt = performance.now();
  const rescanSlug = !silent ? (options?.rescanSlug ?? "").trim() : "";
  if (btn && !silent) {
    btn.classList.add("is-spinning");
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
  }
  try {
    const args: Record<string, unknown> = rescanSlug ? { rescan_slug: rescanSlug } : {};
    const res = await callAppTool<HubStatusPayload>("undocy_app_hub_status", args);
    if (res.ok) {
      state.hub = res;
      if (!prefsHydrated) applyUiPrefs(res.ui_prefs);
      if (prunePins()) scheduleSavePrefs();
      invalidateProjectCaches(rescanSlug || undefined);
      if (
        state.activeSlug &&
        !res.projects.some((p) => p.slug === state.activeSlug)
      ) {
        state.activeSlug = "";
        state.view = "home";
      }
      syncChrome();
      await render();
      if (!silent) {
        const isTh = state.lang === "th";
        if (res.rescan) {
          if (!res.rescan.ok) {
            toast(
              isTh
                ? `รีเฟรช ${res.rescan.slug} ไม่สำเร็จ: ${res.rescan.error || "error"}`
                : `Rescan failed for ${res.rescan.slug}: ${res.rescan.error || "error"}`,
              true,
            );
          } else {
            const fc = Number(res.rescan.files_scanned ?? 0);
            const warns = (res.rescan.warnings || []).filter(Boolean);
            const msg = isTh
              ? `รีเฟรชและสแกน ${res.rescan.slug} แล้ว (${fmtInt(fc)} ไฟล์)`
              : `Rescanned ${res.rescan.slug} (${fmtInt(fc)} ${fc === 1 ? "file" : "files"})`;
            toast(warns.length ? `${msg} — ${warns.join(" · ")}` : msg, warns.length > 0);
          }
        } else {
          toast(t("status.refreshed", { n: res.project_count }));
        }
      }
    } else if (!silent) {
      toast(t("status.refresh_failed", { err: res.error || "error" }), true);
    } else {
      await render();
    }
  } finally {
    if (btn && !silent) {
      const wait = Math.max(0, 420 - (performance.now() - startedAt));
      if (wait > 0) await new Promise((resolve) => window.setTimeout(resolve, wait));
      btn.classList.remove("is-spinning");
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
    isRefreshing = false;
  }
}

function releaseCleanup(): void {
  while (state.cleanup.length) {
    const fn = state.cleanup.pop();
    try {
      fn?.();
    } catch {
      // Ignore cleanup errors on rapid view switches.
    }
  }
}

// ---------------------------------------------------------------------------
// Renderers
// ---------------------------------------------------------------------------

let activeStudioHandle: StudioHandle | null = null;

function disposeActiveStudio(): void {
  if (activeStudioHandle) {
    activeStudioHandle.dispose();
    activeStudioHandle = null;
  }
}

async function render(): Promise<void> {
  const token = ++state.renderToken;
  releaseCleanup();
  const stage = document.getElementById("stage");
  if (!stage) return;

  if (state.activeToolId) {
    disposeActiveStudio();
    const existingShell = stage.querySelector("#tool-view-shell");
    if (existingShell && existingShell.getAttribute("data-tool-id") === state.activeToolId) {
      syncActiveToolFrame();
      return;
    }
    clear(stage);
    const shell = renderToolStage(state.activeToolId);
    shell.setAttribute("data-tool-id", state.activeToolId);
    stage.appendChild(shell);
    return;
  }

  if (state.view !== "studio") {
    disposeActiveStudio();
  }

  clear(stage);

  if (!state.hub) {
    disposeActiveStudio();
    stage.appendChild(
      h("div", { class: "empty" }, [
        h("strong", { text: t("status.connecting") }),
        t("status.waiting"),
      ]),
    );
    return;
  }

  let node: HTMLElement;
  if (state.view === "home") node = renderHome(state.hub);
  else if (state.view === "studio") node = renderStudio(state.hub);
  else if (state.view === "overview") node = await renderOverview(token);
  else if (state.view === "wiring") node = await renderWiring(token);
  else if (state.view === "audit") node = await renderAudit(token);
  else if (state.view === "contracts") node = await renderContracts(token);
  else node = await renderReports(token);

  if (token !== state.renderToken) return;
  clear(stage);
  stage.appendChild(node);
}

let homeFilterUpdater: (() => void) | null = null;

function renderStudio(hub: HubStatusPayload): HTMLElement {
  disposeActiveStudio();
  const host = h("div", { class: "stage-inner studio-mount-host" });
  const projects = (hub.projects || []).map((p) => ({
      slug: p.slug,
      original_path: p.original_path,
      languages: p.languages,
      health_score: p.health_score,
      last_analyzed_at: p.last_analyzed_at,
      files_scanned: p.files_scanned,
      total_loc: p.total_loc,
    }));
  const effectiveStudioTheme: StudioTheme =
    state.theme === "light" && !studioThemeOverriddenInSession
      ? "alabaster"
      : state.studioTheme;
  const initialStudioSlug =
    state.studioSlug && projects.some((p) => p.slug === state.studioSlug)
      ? state.studioSlug
      : state.activeSlug || (projects[0]?.slug ?? null);
  const handle = mountStudio(host, {
    lang: state.lang,
    locales: LOCALES,
    projects,
    activeSlug: initialStudioSlug,
    hubRoot: hub.hub_root,
    studioTheme: effectiveStudioTheme,
    studioHeatmap: state.studioHeatmap,
    studioMotion: state.studioMotion,
    studioAutoReview: state.studioAutoReview,
    initialTab: state.studioTab,
    initialHeatmapRange: state.studioHeatmapRange,
    initialFilePath: state.studioFilePath,
    initialFileMode: state.studioFileMode,
    initialRunnerOpen: state.studioRunnerOpen,
    repoIcons: state.repoIcons,
    getRepoIconSrc: (iconId) => (iconId && REPO_ICONS[iconId]) || REPO_ICONS["blueprint"] || REPO_ICONS["paw-print"] || "",
    h,
    svgEl,
    clear,
    callTool: async <T = Record<string, unknown>>(name: string, args: Record<string, unknown>) => {
      const res = await callAppTool<Record<string, unknown>>(name, args);
      return res as { ok: boolean; error?: string } & T & Record<string, unknown>;
    },
    toast: (msg, kind) => toast(msg, kind === "err"),
    copyToClipboard: async (text, label) => {
      const ok = await copyToClipboard(text);
      if (ok && label) toast(label);
      return ok;
    },
    playSfx: (kind) => {
      if (kind === "tab") playTabClickSfx();
      else if (kind === "pick") playSelectPickSfx();
      else if (kind === "open") playSelectOpenSfx(true);
      else if (kind === "close") playSelectOpenSfx(false);
      else if (kind === "snap") playSnapLockSfx();
    },
    onSelectProject: (slug) => {
      state.activeSlug = slug;
      state.studioSlug = slug;
      syncChrome();
      scheduleSavePrefs();
    },
    openProjectReview: (slug) => {
      const found = (hub.projects || []).find((p) => p.slug === slug);
      if (found) openProjectReview(found);
    },
    saveStudioPrefs: (patch) => {
      if (patch.studio_theme) {
        studioThemeOverriddenInSession = true;
        state.studioTheme = patch.studio_theme;
        if (patch.studio_theme !== "alabaster") {
          lastDarkStudioTheme = patch.studio_theme;
        }
      }
      if (patch.studio_heatmap) state.studioHeatmap = patch.studio_heatmap;
      if (patch.studio_motion) state.studioMotion = patch.studio_motion;
      if (typeof patch.studio_auto_review === "boolean") state.studioAutoReview = patch.studio_auto_review;
      if (typeof patch.studio_slug === "string") state.studioSlug = patch.studio_slug;
      if (patch.studio_tab) state.studioTab = patch.studio_tab;
      if (patch.studio_heatmap_range) state.studioHeatmapRange = patch.studio_heatmap_range;
      if (typeof patch.studio_file_path === "string") state.studioFilePath = patch.studio_file_path;
      if (patch.studio_file_mode) state.studioFileMode = patch.studio_file_mode;
      if (typeof patch.studio_runner_open === "boolean") state.studioRunnerOpen = patch.studio_runner_open;
      scheduleSavePrefs();
    },
  });
  activeStudioHandle = handle;
  state.cleanup.push(() => {
    if (activeStudioHandle === handle) {
      disposeActiveStudio();
    }
  });
  return host;
}

function renderHome(hub: HubStatusPayload): HTMLElement {
  const wrap = h("div", { class: "stage-inner home-stage-inner" });
  const projects = hub.projects || [];
  const analyzedProjects = projects.filter(
    (p) => !(p.issues || []).includes("ir_missing") && healthIconKey(p) !== "unknown",
  );
  const avg = analyzedProjects.length
    ? Math.round(analyzedProjects.reduce((s, p) => s + (Number(p.health_score) || 0), 0) / analyzedProjects.length)
    : 0;
  const totalFiles = projects.reduce((s, p) => s + (p.files_scanned || 0), 0);
  const totalSecrets = projects.reduce((s, p) => s + (p.counts?.secret_findings || 0), 0);
  const litSegments = analyzedProjects.length ? Math.round((Math.max(0, Math.min(100, avg)) / 100) * 20) : 0;
  const avgIconKey = healthIconKeyForScore(avg, analyzedProjects.length > 0);

  const avgNumEl = h("span", { class: "kpi-num-main", text: analyzedProjects.length ? "0" : "—" });
  const avgValEl = h("span", { class: "kpi-val kpi-val--hero" }, [
    h("img", {
      class: "kpi-health-img",
      src: HEALTH_ICONS[avgIconKey],
      alt: "",
      width: 19,
      height: 19,
      draggable: "false",
      "aria-hidden": true,
    }),
    avgNumEl,
    h("span", { class: "kpi-denom", text: "/100" }),
  ]);

  const secretsNumEl = h("span", { class: "kpi-num-main", text: "0" });
  const secretsValEl = h("span", { class: "kpi-val kpi-val--hero" }, [secretsNumEl]);

  const segNodes: HTMLElement[] = [];
  for (let i = 0; i < 20; i++) {
    const isOn = i < litSegments;
    const isTip = isOn && i === litSegments - 1;
    segNodes.push(
      h("span", {
        class: `seg${isOn ? " on" : ""}${isTip ? " tip" : ""}`,
        "aria-hidden": true,
      }),
    );
  }

  const redactBlocks: HTMLElement[] = [];
  for (let i = 0; i < 8; i++) {
    redactBlocks.push(h("span", { class: "redact-blk", "aria-hidden": true }));
  }

  const stampEl = totalSecrets > 0
    ? h("div", { class: "redact-stamp" }, [
        h("div", { class: "redact-blocks" }, [
          ...redactBlocks,
          h("span", { class: "redact-scan", "aria-hidden": true }),
        ]),
        h("span", { class: "redact-tag" }, [
          h("img", {
            class: "redact-shield",
            src: NAV_ICONS.audit,
            alt: "",
            width: 13,
            height: 13,
            draggable: "false",
            "aria-hidden": true,
          }),
          "[REDACTED]",
        ]),
      ])
    : h("div", { class: "redact-stamp redact-stamp--clean" }, [
        h("img", {
          class: "redact-shield",
          src: NAV_ICONS.audit,
          alt: "",
          width: 13,
          height: 13,
          draggable: "false",
          "aria-hidden": true,
        }),
        h("span", { class: "redact-tag", text: "[CLEAN]" }),
      ]);

  const runIntro = !heroIntroPlayed;
  heroIntroPlayed = true;
  const segMeterEl = h("div", {
    class: `seg-meter${runIntro ? " is-intro" : ""}`,
    role: "meter",
    "aria-valuemin": 0,
    "aria-valuemax": 100,
    "aria-valuenow": avg,
  }, segNodes);
  let waveTimer = 0;
  let introTimer = 0;
  if (runIntro) {
    introTimer = window.setTimeout(() => segMeterEl.classList.remove("is-intro"), 1100);
  }
  const healthKpiEl = h("div", { class: "kpi kpi--hero kpi--health" }, [
    h("div", { class: "kpi-head" }, [
      h("div", { class: "kpi-head-left" }, [
        h("span", { class: "kpi-label", text: t("home.avg_health") }),
        h("span", { class: "kpi-sub", text: t("home.files_count", { n: fmtInt(totalFiles) }) }),
      ]),
      avgValEl,
    ]),
    segMeterEl,
  ]);
  healthKpiEl.addEventListener("pointerenter", () => {
    const now = performance.now();
    if (now - lastHealthWaveAt < 5000 || healthKpiEl.classList.contains("is-waving")) return;
    lastHealthWaveAt = now;
    healthKpiEl.classList.add("is-waving");
    waveTimer = window.setTimeout(() => healthKpiEl.classList.remove("is-waving"), 1150);
  });
  state.cleanup.push(() => {
    if (introTimer) window.clearTimeout(introTimer);
    if (waveTimer) window.clearTimeout(waveTimer);
  });

  const counterStyles: Array<"calendar" | "wheel" | "odometer"> = ["calendar", "wheel", "odometer"];
  const buildCounterWidget = (count: number, styleMode: "calendar" | "wheel" | "odometer", animate: boolean): HTMLElement => {
    const safeCount = Math.max(0, Math.round(count));
    if (styleMode === "wheel") {
      const prevTxt = safeCount > 0 ? String(safeCount - 1) : "";
      const curTxt = String(safeCount);
      const nextTxt = String(safeCount + 1);
      return h("span", { class: `wheel-picker${animate ? " is-roll" : ""}`, "aria-hidden": true }, [
        h("span", { class: "wheel-rails", "aria-hidden": true }),
        h("span", { class: "wheel-col" }, [
          h("span", { class: "w-prev", text: prevTxt }),
          h("span", { class: "w-cur", text: curTxt }),
          h("span", { class: "w-next", text: nextTxt }),
        ]),
      ]);
    }
    if (styleMode === "odometer") {
      const digits = String(safeCount).padStart(2, "0");
      let seenNonZero = false;
      const drums: HTMLElement[] = [];
      for (let i = 0; i < digits.length; i++) {
        const ch = digits[i];
        if (ch !== "0" || i === digits.length - 1) seenNonZero = true;
        drums.push(
          h("span", {
            class: `odo-drum${!seenNonZero ? " odo-drum--dim" : ""}${animate ? " is-roll" : ""}`,
            text: ch,
          }),
        );
      }
      return h("span", { class: "odo-bezel", "aria-hidden": true }, [
        h("span", { class: "odo-notch", "aria-hidden": true }),
        ...drums,
        h("span", { class: "odo-notch", "aria-hidden": true }),
      ]);
    }
    return h("span", { class: `desk-cal${animate ? " is-flip" : ""}`, "aria-hidden": true }, [
      h("span", { class: "cal-rings", "aria-hidden": true }, [
        h("span"),
        h("span"),
      ]),
      h("span", { class: "cal-top", text: "REPO" }),
      h("span", { class: "cal-num", text: String(safeCount) }),
    ]);
  };
  const counterIcon = (styleMode: "calendar" | "wheel" | "odometer"): SVGElement => {
    if (styleMode === "wheel") {
      return svgEl("svg", { viewBox: "0 0 16 16", fill: "none", stroke: "currentColor", "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": true }, [
        svgEl("path", { d: "M4.5 6 8 2.5 11.5 6" }),
        svgEl("path", { d: "M4.5 10 8 13.5 11.5 10" }),
      ]);
    }
    if (styleMode === "odometer") {
      return svgEl("svg", { viewBox: "0 0 16 16", fill: "none", stroke: "currentColor", "stroke-width": 1.5, "stroke-linecap": "round", "aria-hidden": true }, [
        svgEl("rect", { x: 2, y: 4, width: 12, height: 8, rx: 2 }),
        svgEl("line", { x1: 8, y1: 4, x2: 8, y2: 12 }),
        svgEl("circle", { cx: 5, cy: 8, r: 0.7, fill: "currentColor", stroke: "none" }),
        svgEl("circle", { cx: 11, cy: 8, r: 0.7, fill: "currentColor", stroke: "none" }),
      ]);
    }
    return svgEl("svg", { viewBox: "0 0 16 16", fill: "none", stroke: "currentColor", "stroke-width": 1.5, "stroke-linecap": "round", "aria-hidden": true }, [
      svgEl("rect", { x: 2.5, y: 3.5, width: 11, height: 10, rx: 1.8 }),
      svgEl("line", { x1: 2.5, y1: 6.5, x2: 13.5, y2: 6.5 }),
      svgEl("line", { x1: 5.5, y1: 2, x2: 5.5, y2: 4.5 }),
      svgEl("line", { x1: 10.5, y1: 2, x2: 10.5, y2: 4.5 }),
    ]);
  };
  const counterLabel = (styleMode: "calendar" | "wheel" | "odometer"): string => {
    if (state.lang === "th") {
      const name = styleMode === "calendar" ? "ปฏิทิน" : styleMode === "wheel" ? "วงล้อเลื่อน" : "มิเตอร์เลขหมุน";
      return `เปลี่ยนสไตล์ตัวนับ (ปัจจุบัน: ${name})`;
    }
    const name = styleMode === "calendar" ? "Calendar" : styleMode === "wheel" ? "Scroll wheel" : "Odometer";
    return `Switch counter style (${name})`;
  };
  const counterSlot = h("span", { class: "counter-slot" }, [
    buildCounterWidget(projects.length, state.counterStyle, runIntro),
  ]);
  const counterToggleBtn = h("button", {
    type: "button",
    id: "btn-counter-style",
    class: "counter-mode-btn",
    title: counterLabel(state.counterStyle),
    "aria-label": counterLabel(state.counterStyle),
  }, [counterIcon(state.counterStyle)]);
  counterToggleBtn.addEventListener("click", () => {
    const idx = counterStyles.indexOf(state.counterStyle);
    state.counterStyle = counterStyles[(idx + 1) % counterStyles.length];
    playCounterStyleSfx(state.counterStyle);
    clear(counterSlot);
    counterSlot.appendChild(buildCounterWidget(projects.length, state.counterStyle, true));
    clear(counterToggleBtn);
    counterToggleBtn.appendChild(counterIcon(state.counterStyle));
    const tip = counterLabel(state.counterStyle);
    counterToggleBtn.title = tip;
    counterToggleBtn.setAttribute("aria-label", tip);
    scheduleSavePrefs();
  });
  const titlePhrase = projects.length
    ? state.lang === "th"
      ? [h("span", { text: "โปรเจกต์" }), " ", h("span", { class: "hero-title-dim", text: "ที่ติดตาม" })]
      : [h("span", { text: projects.length === 1 ? "PROJECT" : "PROJECTS" }), " ", h("span", { class: "hero-title-dim", text: "TRACKED" })]
    : [h("span", { text: t("home.no_projects_title") })];
  const fullTitleAria = projects.length
    ? t(projects.length === 1 ? "home.projects_tracked_one" : "home.projects_tracked_many", { n: fmtInt(projects.length) })
    : t("home.no_projects_title");

  const lakesideHero = mountLakesideHeroBg();
  state.cleanup.push(() => lakesideHero.dispose());

  wrap.appendChild(
    h("section", { class: "hero hero--animated" }, [
      lakesideHero.element,
      h("span", { class: "hero-sheen", "aria-hidden": true }),
      h("div", { class: "hero-head" }, [
        h("div", { class: "hero-meta" }, [
          h("div", { class: "counter-line" }, [
            counterSlot,
            h("h2", { class: "hero-title", "aria-label": fullTitleAria }, titlePhrase),
            counterToggleBtn,
          ]),
          h("div", { class: "eyebrow" }, [
            h("span", { class: "live-dot", "aria-hidden": true }),
            h("span", { text: t("home.eyebrow") }),
            h("span", { class: "hub-path", text: hub.hub_root }),
            hub.hub_fallback ? h("span", { class: "badge tint-warn", text: t("home.fallback") }) : null,
          ]),
        ]),
        h("div", { class: "hero-mascot", "aria-hidden": true }, [
          h("span", { class: "zzz z1", text: "Z" }),
          h("span", { class: "zzz z2", text: "z" }),
          h("span", { class: "zzz z3", text: "z" }),
          h("img", {
            class: "hero-mascot-img",
            src: MASCOT_SLEEP,
            alt: "",
            width: 72,
            height: 72,
            draggable: "false",
          }),
        ]),
      ]),
      h("div", { class: "kpi-grid kpi-grid--hero" }, [
        healthKpiEl,
        h("div", { class: "kpi kpi--hero kpi--secrets" }, [
          h("div", { class: "kpi-secrets-left" }, [
            h("div", { class: "kpi-head-left" }, [
              h("span", { class: "kpi-label", text: t("home.secrets") }),
              h("span", { class: "kpi-sub", text: t("status.redacted_sub") }),
            ]),
            stampEl,
          ]),
          secretsValEl,
        ]),
      ]),
    ]),
  );

  if (analyzedProjects.length) animateCountUp(avgNumEl, avg, "", 760);
  animateCountUp(secretsNumEl, totalSecrets, "", 680);

  if (!projects.length) {
    const emptyHost = h("div", { class: "home-list-host" }, [
      h("div", { class: "home-cards-scroll" }, [
        h("div", { class: "empty home-empty-banner" }, [
          h("strong", { text: t("home.empty_title") }),
          t("home.empty_detail"),
        ]),
        h("div", { class: "card-grid" }, [buildAddRepoCard()]),
      ]),
    ]);
    wrap.appendChild(emptyHost);
    return wrap;
  }

  const homeListHost = h("div", { class: "home-list-host" });
  let listCleanup: Array<() => void> = [];
  const releaseListCleanup = () => {
    for (const fn of listCleanup) {
      try { fn(); } catch { /* ignore */ }
    }
    listCleanup = [];
  };
  state.cleanup.push(() => {
    homeFilterUpdater = null;
    releaseListCleanup();
  });

  const renderHomeList = () => {
    releaseListCleanup();
    clear(homeListHost);
    const visibleProjects = matchProjects(state.searchQuery);
    if (!visibleProjects.length) {
      homeListHost.appendChild(
        h("div", { class: "empty empty-mock-notice" }, [
          h("strong", {
            text: state.lang === "th"
              ? `ไม่พบโปรเจกต์ที่ตรงกับ "${state.searchQuery.trim()}"`
              : `No projects matching "${state.searchQuery.trim()}"`,
          }),
          h("div", { class: "empty-actions-row" }, [
            h("button", {
              type: "button",
              class: "btn primary",
              onClick: () => {
                state.searchQuery = "";
                syncChrome();
                scheduleSavePrefs();
                closeSearchPop();
                renderHomeList();
              },
              text: t("actions.clear"),
            }),
            h("button", {
              type: "button",
              class: "btn",
              onClick: () => openAddProjectModal(),
              text: state.lang === "th" ? "+ เพิ่มโปรเจกต์" : "+ Add Repo",
            }),
          ]),
        ]),
      );
      return;
    }

    const orderedProjects = sortProjectsForHome(visibleProjects);
  const pinCountEl = h("span", {
    class: `pin-limit-chip mono${state.pinnedSlugs.length >= MAX_PINS ? " is-full" : ""}`,
    text: `${state.pinnedSlugs.length}/${MAX_PINS}`,
  });
  const clearPinsBtn = h("button", {
    type: "button",
    class: "btn btn-compact btn-clear-pins",
    hidden: state.pinnedSlugs.length === 0,
  }, [
    h("img", {
      class: "clear-pins-ico",
      src: CLEAR_PINS_ICON,
      alt: "",
      width: 18,
      height: 18,
      draggable: "false",
      "aria-hidden": true,
    }),
    h("span", { text: state.lang === "th" ? "ถอนหมุดทั้งหมด" : "Clear pins" }),
  ]) as HTMLButtonElement;
  const syncPinBar = () => {
    const n = state.pinnedSlugs.length;
    pinCountEl.textContent = `${n}/${MAX_PINS}`;
    pinCountEl.classList.toggle("is-full", n >= MAX_PINS);
    clearPinsBtn.hidden = n === 0;
  };
  const isThBar = state.lang === "th";
  const sortOptions: Array<{ value: SortMode; label: string }> = [
    { value: "default", label: isThBar ? "เรียง: ปกติ" : "Sort: Default" },
    { value: "name", label: isThBar ? "เรียง: ชื่อ (A–Z)" : "Sort: Name (A–Z)" },
    { value: "date", label: isThBar ? "เรียง: ล่าสุดก่อน" : "Sort: Newest" },
    { value: "score_desc", label: isThBar ? "คะแนน: สูง → ต่ำ" : "Score: High → Low" },
    { value: "score_asc", label: isThBar ? "คะแนน: ต่ำ → สูง" : "Score: Low → High" },
    { value: "icon", label: isThBar ? "จัดกลุ่ม: ไอคอน" : "Group: Icon" },
  ];
  const sortSelect = h(
    "select",
    {
      id: "pin-sort-select",
      class: `pin-sort-select${state.sortMode === "icon" ? " is-icon-mode" : ""}`,
      "aria-label": isThBar ? "จัดเรียงหรือจัดกลุ่มโปรเจกต์" : "Sort or group projects",
      title: isThBar ? "ปักหมุดจะอยู่บนสุดเสมอ" : "Pinned repos always stay first",
    },
    sortOptions.map((opt) =>
      h("option", { value: opt.value, selected: state.sortMode === opt.value, text: opt.label }),
    ),
  ) as HTMLSelectElement;
  sortSelect.value = state.sortMode;
  sortSelect.addEventListener("change", () => {
    playSelectPickSfx();
    const next = sortSelect.value as SortMode;
    state.sortMode = next;
    sortSelect.classList.toggle("is-icon-mode", next === "icon");
    orderIconsBtn.classList.toggle("is-icon-mode", next === "icon");
    scheduleSavePrefs();
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    flipReorderGrid(grid, visibleProjects, reduced);
  });
  const orderIconsBtn = h(
    "button",
    {
      type: "button",
      class: `btn btn-compact pin-order-btn${state.sortMode === "icon" ? " is-icon-mode" : ""}`,
      title: isThBar ? "ตั้งลำดับกลุ่มไอคอน" : "Configure icon group order",
      onClick: () => {
        playSelectOpenSfx(true);
        openIconGroupOrderModal(visibleProjects, () => {
          const liveSort = document.getElementById("pin-sort-select") as HTMLSelectElement | null;
          const liveOrderBtn = document.querySelector<HTMLButtonElement>(".pin-order-btn");
          const liveGrid = document.querySelector<HTMLElement>(".card-grid");
          if (!liveGrid) {
            if (homeFilterUpdater) homeFilterUpdater();
            else void render();
            return;
          }
          if (liveSort) {
            liveSort.value = state.sortMode;
            liveSort.classList.toggle("is-icon-mode", state.sortMode === "icon");
          }
          if (liveOrderBtn) {
            liveOrderBtn.classList.toggle("is-icon-mode", state.sortMode === "icon");
          }
          const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
          flipReorderGrid(liveGrid, matchProjects(state.searchQuery), reduced);
        });
      },
      text: isThBar ? "⚙ ลำดับไอคอน" : "⚙ Icon order",
    },
  ) as HTMLButtonElement;
  const dossierToggleBtn = h(
    "button",
    {
      type: "button",
      class: `btn btn-compact pin-dossier-toggle${state.dossierHoverEnabled ? " is-on" : ""}`,
      "aria-pressed": state.dossierHoverEnabled ? "true" : "false",
      title: isThBar
        ? "เปิดหรือปิดแอนิเมชันแฟ้มแยกภาษาตอนวางเมาส์บนการ์ด"
        : "Toggle stacked language dossier hover animation",
    },
    [
      svgEl("svg", { class: "pin-dossier-ico", viewBox: "0 0 16 16", fill: "none", "aria-hidden": true }, [
        svgEl("path", { d: "M8 2L14 5.2L8 8.4L2 5.2L8 2Z", stroke: "currentColor", "stroke-width": 1.35, "stroke-linejoin": "round" }),
        svgEl("path", { d: "M2 8.3L8 11.5L14 8.3", stroke: "currentColor", "stroke-width": 1.25, "stroke-linecap": "round", "stroke-linejoin": "round", opacity: 0.72 }),
        svgEl("path", { d: "M2 11.3L8 14.5L14 11.3", stroke: "currentColor", "stroke-width": 1.25, "stroke-linecap": "round", "stroke-linejoin": "round", opacity: 0.45 }),
      ]),
      h("span", {
        class: "pin-dossier-lbl",
        text: state.dossierHoverEnabled
          ? isThBar ? "แฟ้มภาษา: เปิด" : "Lang stack: ON"
          : isThBar ? "แฟ้มภาษา: ปิด" : "Lang stack: OFF",
      }),
    ],
  ) as HTMLButtonElement;
  const syncDossierToggle = () => {
    dossierToggleBtn.classList.toggle("is-on", state.dossierHoverEnabled);
    dossierToggleBtn.setAttribute("aria-pressed", state.dossierHoverEnabled ? "true" : "false");
    const lbl = dossierToggleBtn.querySelector(".pin-dossier-lbl");
    if (lbl) {
      lbl.textContent = state.dossierHoverEnabled
        ? isThBar ? "แฟ้มภาษา: เปิด" : "Lang stack: ON"
        : isThBar ? "แฟ้มภาษา: ปิด" : "Lang stack: OFF";
    }
    grid.dataset.dossierEnabled = state.dossierHoverEnabled ? "true" : "false";
  };
  const pinBar = h("div", { class: "pin-bar" }, [
    h("span", { class: "panel-title", text: isThBar ? "โปรเจกต์ที่วิเคราะห์" : "TRACKED REPOS" }),
    pinCountEl,
    h("span", { class: "kpi-sub", text: isThBar ? "ปักหมุดไว้บนสุด" : "pinned first" }),
    dossierToggleBtn,
    h("span", { class: "spacer" }),
    sortSelect,
    orderIconsBtn,
    clearPinsBtn,
  ]);

  const grid = h("div", { class: "card-grid", "data-dossier-enabled": state.dossierHoverEnabled ? "true" : "false" });
  dossierToggleBtn.addEventListener("click", () => {
    state.dossierHoverEnabled = !state.dossierHoverEnabled;
    playSelectOpenSfx(state.dossierHoverEnabled);
    syncDossierToggle();
    if (!state.dossierHoverEnabled) {
      clearDossierFocus();
    }
    scheduleSavePrefs();
  });
  const pinRuntime = new Map<string, { timers: number[]; raf: number }>();
  const clearSlugRuntime = (slug: string) => {
    const rt = pinRuntime.get(slug);
    if (!rt) return;
    for (const id of rt.timers) window.clearTimeout(id);
    rt.timers.length = 0;
    if (rt.raf) {
      window.cancelAnimationFrame(rt.raf);
      rt.raf = 0;
    }
  };
  let clearReorderTimer = 0;
  listCleanup.push(() => {
    if (clearReorderTimer) {
      window.clearTimeout(clearReorderTimer);
      clearReorderTimer = 0;
    }
    for (const slug of pinRuntime.keys()) clearSlugRuntime(slug);
    pinRuntime.clear();
  });

  const runReverseUnpin = (
    slug: string,
    card: HTMLElement,
    btn: HTMLButtonElement,
    svg: SVGElement,
    rt: { timers: number[]; raf: number },
    reduced: boolean,
  ) => {
    const tip = state.lang === "th"
      ? `ปักหมุด ${slug} (สูงสุด ${MAX_PINS})`
      : `Pin ${slug} (max ${MAX_PINS})`;
    btn.title = tip;
    btn.setAttribute("aria-label", tip);
    btn.setAttribute("aria-pressed", "false");
    btn.classList.remove("snap-kick");
    card.setAttribute("data-pinned", "false");
    btn.setAttribute("data-pinned", "false");

    const headDot = svg.querySelector<SVGCircleElement>(".pcb-signal-head");
    const paths = Array.from(svg.querySelectorAll<SVGPathElement>(".pcb-trace-path"));
    playUnpinSfx();

    if (reduced) {
      card.setAttribute("data-phase", "idle");
      btn.setAttribute("data-phase", "idle");
      if (headDot) headDot.style.opacity = "0";
      applyTraceVisual(svg, false, true);
      return;
    }

    // Reverse Stage 01: brief tension/release beat (clamps unlock & vias turn hollow)
    const releaseBeatMs = 45;
    const retractMs = 240;
    card.setAttribute("data-phase", "tension");
    btn.setAttribute("data-phase", "tension");

    // Reverse Stage 02: retract traces back into the pin via (secondary first, primary last)
    const count = paths.length;
    paths.forEach((p, idx) => {
      const len = p.getTotalLength();
      const revStagger = (count - 1 - idx) * 24;
      p.style.transition = "none";
      p.style.strokeDasharray = `${len}`;
      p.style.strokeDashoffset = "0";
      p.style.opacity = p.classList.contains("is-primary") ? "0.90" : "0.62";
      void p.getBoundingClientRect();
      p.style.transition = `stroke-dashoffset ${retractMs}ms cubic-bezier(0.4, 0, 0.2, 1) ${revStagger}ms, opacity ${retractMs}ms ease ${revStagger}ms`;
      p.style.strokeDashoffset = `${len}`;
      p.style.opacity = "0";
    });

    // Reverse traveling signal head back along primary path into (102, 15)
    const primaryPath = paths[0];
    if (primaryPath && headDot) {
      const totalLen = primaryPath.getTotalLength();
      const start = performance.now();
      headDot.style.opacity = "1";
      const stepBack = (now: number) => {
        const u = Math.min(1, (now - start) / retractMs);
        const eased = u * u;
        const pt = primaryPath.getPointAtLength((1 - eased) * totalLen);
        headDot.setAttribute("cx", String(pt.x));
        headDot.setAttribute("cy", String(pt.y));
        if (u < 1) rt.raf = window.requestAnimationFrame(stepBack);
        else headDot.style.opacity = "0";
      };
      rt.raf = window.requestAnimationFrame(stepBack);
    }

    // Reverse Stage 03: settle clamps to open idle state
    rt.timers.push(window.setTimeout(() => {
      card.setAttribute("data-phase", "idle");
      btn.setAttribute("data-phase", "idle");
    }, releaseBeatMs));
  };

  const applyTraceVisual = (svg: SVGElement, pinned: boolean, instant: boolean) => {
    const paths = Array.from(svg.querySelectorAll<SVGPathElement>(".pcb-trace-path"));
    for (const p of paths) {
      const len = p.getTotalLength();
      if (instant) {
        p.style.transition = "none";
        p.style.strokeDasharray = `${len}`;
        p.style.strokeDashoffset = pinned ? "0" : `${len}`;
        p.style.opacity = pinned ? (p.classList.contains("is-primary") ? "0.90" : "0.62") : "0";
      } else {
        p.style.strokeDasharray = `${len}`;
      }
    }
  };

  const toggleCardPin = (slug: string, card: HTMLElement, btn: HTMLButtonElement, svg: SVGElement) => {
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    if (clearReorderTimer) {
      window.clearTimeout(clearReorderTimer);
      clearReorderTimer = 0;
    }
    const isPinned = state.pinnedSlugs.includes(slug);
    clearSlugRuntime(slug);
    const rt = { timers: [] as number[], raf: 0 };
    pinRuntime.set(slug, rt);

    const headDot = svg.querySelector<SVGCircleElement>(".pcb-signal-head");
    const paths = Array.from(svg.querySelectorAll<SVGPathElement>(".pcb-trace-path"));
    const updateBtnLabel = (nowPinned: boolean) => {
      const tip = state.lang === "th"
        ? (nowPinned ? `ถอนหมุด ${slug}` : `ปักหมุด ${slug} (สูงสุด ${MAX_PINS})`)
        : (nowPinned ? `Unpin ${slug}` : `Pin ${slug} (max ${MAX_PINS})`);
      btn.title = tip;
      btn.setAttribute("aria-label", tip);
      btn.setAttribute("aria-pressed", nowPinned ? "true" : "false");
    };

    if (isPinned) {
      state.pinnedSlugs = state.pinnedSlugs.filter((s) => s !== slug);
      scheduleSavePrefs();
      runReverseUnpin(slug, card, btn, svg, rt, reduced);
      syncPinBar();
      flipReorderGrid(grid, visibleProjects, reduced);
      return;
    }

    if (state.pinnedSlugs.length >= MAX_PINS) {
      pinCountEl.classList.remove("is-shake");
      void pinCountEl.offsetWidth;
      pinCountEl.classList.add("is-shake");
      toast(
        state.lang === "th"
          ? `ปักหมุดครบ ${MAX_PINS}/${MAX_PINS} แล้ว — ถอนหมุดออกก่อน`
          : `Pin limit reached (${MAX_PINS}/${MAX_PINS}) — unpin one first`,
        true,
      );
      return;
    }

    // Reserve slot immediately as newest-pinned so rapid multi-pins stay strictly ordered.
    state.pinnedSlugs = [slug, ...state.pinnedSlugs.filter((s) => s !== slug)].slice(0, MAX_PINS);
    scheduleSavePrefs();
    syncPinBar();
    updateBtnLabel(true);

    if (reduced) {
      card.setAttribute("data-phase", "locked");
      card.setAttribute("data-pinned", "true");
      btn.setAttribute("data-phase", "locked");
      btn.setAttribute("data-pinned", "true");
      applyTraceVisual(svg, true, true);
      flipReorderGrid(grid, visibleProjects, true);
      return;
    }

    // Stage 01: 340ms Trace Run + traveling signal head
    const runMs = 340;
    const tensionMs = 45;
    card.setAttribute("data-phase", "running");
    btn.setAttribute("data-phase", "running");
    playTraceRunSfx(runMs);
    paths.forEach((p, idx) => {
      const len = p.getTotalLength();
      const stagger = idx * 28;
      p.style.transition = "none";
      p.style.strokeDasharray = `${len}`;
      p.style.strokeDashoffset = `${len}`;
      p.style.opacity = p.classList.contains("is-primary") ? "0.90" : "0.62";
      void p.getBoundingClientRect();
      p.style.transition = `stroke-dashoffset ${runMs}ms cubic-bezier(0.22, 1, 0.36, 1) ${stagger}ms`;
      p.style.strokeDashoffset = "0";
    });
    const primaryPath = paths[0];
    if (primaryPath && headDot) {
      const totalLen = primaryPath.getTotalLength();
      const start = performance.now();
      headDot.style.opacity = "1";
      const stepHead = (now: number) => {
        const u = Math.min(1, (now - start) / runMs);
        const eased = 1 - Math.pow(1 - u, 3);
        const pt = primaryPath.getPointAtLength(eased * totalLen);
        headDot.setAttribute("cx", String(pt.x));
        headDot.setAttribute("cy", String(pt.y));
        if (u < 1) rt.raf = window.requestAnimationFrame(stepHead);
        else headDot.style.opacity = "0";
      };
      rt.raf = window.requestAnimationFrame(stepHead);
    }

    // Stage 02: 45ms Micro-tension beat
    rt.timers.push(window.setTimeout(() => {
      card.setAttribute("data-phase", "tension");
      btn.setAttribute("data-phase", "tension");
    }, runMs));

    // Stage 03: Snap Lock detent kick + smooth FLIP glide to slot #1
    rt.timers.push(window.setTimeout(() => {
      card.setAttribute("data-phase", "locked");
      card.setAttribute("data-pinned", "true");
      btn.setAttribute("data-phase", "locked");
      btn.setAttribute("data-pinned", "true");
      btn.classList.remove("snap-kick");
      void btn.offsetWidth;
      btn.classList.add("snap-kick");
      playSnapLockSfx();
      rt.timers.push(window.setTimeout(() => {
        flipReorderGrid(grid, visibleProjects, false);
      }, 150));
    }, runMs + tensionMs));
  };

  clearPinsBtn.addEventListener("click", () => {
    const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
    if (clearReorderTimer) {
      window.clearTimeout(clearReorderTimer);
      clearReorderTimer = 0;
    }
    const toClear = [...state.pinnedSlugs];
    state.pinnedSlugs = [];
    if (toClear.length > 0) scheduleSavePrefs();
    syncPinBar();

    if (!toClear.length) return;
    if (reduced) {
      for (const slug of pinRuntime.keys()) clearSlugRuntime(slug);
      for (const card of Array.from(grid.querySelectorAll<HTMLElement>(".project-card"))) {
        const slug = card.getAttribute("data-slug") || "";
        if (!toClear.includes(slug)) continue;
        const btn = card.querySelector<HTMLButtonElement>(".pcb-pin-btn");
        const svg = card.querySelector<SVGElement>(".pcb-trace-overlay");
        if (btn && svg) {
          const rt = { timers: [] as number[], raf: 0 };
          runReverseUnpin(slug, card, btn, svg, rt, true);
        }
      }
      flipReorderGrid(grid, visibleProjects, true);
      return;
    }

    const staggerStepMs = 55;
    toClear.forEach((slug, idx) => {
      clearSlugRuntime(slug);
      const rt = { timers: [] as number[], raf: 0 };
      pinRuntime.set(slug, rt);
      const card = Array.from(grid.querySelectorAll<HTMLElement>(".project-card"))
        .find((el) => el.getAttribute("data-slug") === slug);
      if (!card) return;
      const btn = card.querySelector<HTMLButtonElement>(".pcb-pin-btn");
      const svg = card.querySelector<SVGElement>(".pcb-trace-overlay");
      if (!btn || !svg) return;
      const delay = idx * staggerStepMs;
      if (delay === 0) {
        runReverseUnpin(slug, card, btn, svg, rt, false);
      } else {
        rt.timers.push(window.setTimeout(() => {
          runReverseUnpin(slug, card, btn, svg, rt, false);
        }, delay));
      }
    });

    const totalDelay = Math.max(0, toClear.length - 1) * staggerStepMs + 280;
    clearReorderTimer = window.setTimeout(() => {
      clearReorderTimer = 0;
      flipReorderGrid(grid, visibleProjects, false);
    }, totalDelay);
  });

  let activeHoverSlug: string | null = null;
  let hoverOpenTimer = 0;
  const isOverlayActive = (): boolean =>
    Boolean(
      document.getElementById("score-popover") ||
      document.getElementById("card-settings-bar") ||
      document.querySelector(".modal-backdrop"),
    );
  const clearDossierFocus = () => {
    if (hoverOpenTimer) {
      window.clearTimeout(hoverOpenTimer);
      hoverOpenTimer = 0;
    }
    activeHoverSlug = null;
    grid.classList.remove("has-focus");
    for (const el of Array.from(grid.querySelectorAll<HTMLElement>(":scope > .dossier-slot.is-open"))) {
      el.classList.remove("is-open");
    }
  };
  listCleanup.push(() => {
    if (hoverOpenTimer) window.clearTimeout(hoverOpenTimer);
  });

  for (const p of orderedProjects) {
    const c = p.counts || {};
    const isPinned = state.pinnedSlugs.includes(p.slug);
    const traceSvg = buildPcbTraceOverlay(isPinned);
    const pinBtn = buildPcbPinButton(p.slug, isPinned);
    const safeScore = Math.max(0, Math.min(100, Math.round(Number(p.health_score ?? 0))));
    const scoreBand = safeScore >= 100 ? "max" : String(Math.min(19, Math.floor(safeScore / 5)));
    const tierKey = cardTierKey(p);
    const fillPct = tierKey === "unknown" ? 0 : safeScore;
    const segFill = h("i", { class: "card-seg-fill" });
    segFill.style.clipPath = `inset(0 ${100 - fillPct}% 0 0 round 999px)`;
    const segBar = h("div", { class: "card-seg-bar", "aria-hidden": true }, [segFill]);
    const bpRuler = h("span", { class: "card-bp-ruler", "aria-hidden": true });
    const dossier = buildDossierSheets(p, state.lang === "th");
    const langCount = dossier.langCount;
    const card = h(
      "article",
      {
        class: `project-card front-card${p.slug === state.activeSlug ? " active" : ""}`,
        "data-slug": p.slug,
        "data-tier": tierKey,
        "data-phase": isPinned ? "locked" : "idle",
        "data-pinned": isPinned ? "true" : "false",
        onClick: () => selectProject(p.slug, "overview"),
      },
      [
        buildCardWatermark(p),
        traceSvg,
        h("div", { class: "card-top" }, [
          h("span", { class: "dot" }),
          h("span", { class: "slug", text: p.slug }),
          h("span", { class: "pinned-pill", text: "PINNED" }),
          p.duplicate_group
            ? h("span", { class: "badge tint-info", text: `dup ×${p.sibling_count || 2}` })
            : null,
          h("button", {
            type: "button",
            class: "score score-btn",
            "data-tier": tierKey,
            title: state.lang === "th" ? "คลิกเพื่อดูคะแนนย่อยเต็ม 100" : "Click for score breakdown (/100)",
            "aria-label": state.lang === "th"
              ? `ดูคะแนนย่อยของ ${p.slug} (${safeScore}/100)`
              : `View score breakdown for ${p.slug} (${safeScore}/100)`,
            onClick: (ev: Event) => {
              ev.stopPropagation();
              clearDossierFocus();
              openScorePopover(ev.currentTarget as HTMLElement, p);
            },
          }, [
            h("span", { class: "score-num", "data-score-band": scoreBand, text: String(safeScore) }),
            h("span", { class: "score-max", text: "/100" }),
          ]),
          pinBtn,
        ]),
        h("div", { class: "card-path", text: p.original_path || "path unknown" }),
        h("div", { class: "row card-meta" }, [
          h("span", {
            class: "kpi-sub",
            text: state.lang === "th"
              ? `รวม ${fmtInt(p.files_scanned)} ไฟล์`
              : `${fmtInt(p.files_scanned)} ${p.files_scanned === 1 ? "file" : "files"} total`,
          }),
          langCount > 0
            ? h("span", {
                class: "card-stack-hint mono",
                title: state.lang === "th" ? "วางเมาส์เพื่อกางแฟ้มแยกภาษา" : "Hover card to fan out language breakdown",
                text: state.lang === "th" ? `${langCount} ภาษา ▴` : `${langCount} ${langCount === 1 ? "lang" : "langs"} ▴`,
              })
            : null,
        ]),
        segBar,
        buildCardDetailsDrawer(p, c),
        bpRuler,
        h("div", { class: "row card-actions" }, [
          h("div", { class: "card-action-left" }, [
            h("div", { class: "card-overview-col" }, [
              h(
                "button",
                {
                  type: "button",
                  class: "btn btn-card-studio",
                  title: state.lang === "th"
                    ? `เปิด Local Git Studio ของ ${p.slug}`
                    : `Open Local Git Studio for ${p.slug}`,
                  "aria-label": `Studio ${p.slug}`,
                  onClick: (ev: Event) => {
                    ev.stopPropagation();
                    playTabClickSfx();
                    selectProject(p.slug, "studio");
                  },
                },
                [
                  h("img", {
                    class: "card-studio-ico",
                    src: CARD_STUDIO_BOOK_ICON,
                    alt: "",
                    width: 26,
                    height: 26,
                    draggable: "false",
                    "aria-hidden": true,
                  }),
                ],
              ),
              h("button", {
                type: "button",
                class: "btn primary",
                onClick: (ev: Event) => {
                  ev.stopPropagation();
                  selectProject(p.slug, "overview");
                },
                text: t("home.btn_overview"),
              }),
            ]),
            h("button", {
              type: "button",
              class: "btn",
              onClick: (ev: Event) => {
                ev.stopPropagation();
                selectProject(p.slug, "wiring");
              },
              text: t("home.btn_wiring"),
            }),
            h("button", {
              type: "button",
              class: "btn",
              onClick: (ev: Event) => {
                ev.stopPropagation();
                selectProject(p.slug, "audit");
              },
              text: t("home.btn_audit"),
            }),
          ]),
          h("div", { class: "card-action-right" }, [
            h(
              "button",
              {
                type: "button",
                class: "btn btn-wrench",
                title: state.lang === "th"
                  ? (p.has_review ? `เปิดผล Deep Review ของ ${p.slug}` : `รัน Deep Review ให้ ${p.slug} ทันที`)
                  : (p.has_review ? `Open Deep Review for ${p.slug}` : `Run Deep Review on ${p.slug}`),
                "aria-label": `Deep Review ${p.slug}`,
                onClick: (ev: Event) => {
                  ev.stopPropagation();
                  openProjectReview(p);
                },
              },
              [
                h("img", {
                  class: "wrench-ico",
                  src: REVIEW_WRENCH_ICON,
                  alt: "",
                  width: 20,
                  height: 20,
                  draggable: "false",
                  "aria-hidden": true,
                }),
              ],
            ),
            isProtectedProject(p.slug)
              ? h(
                  "button",
                  {
                    type: "button",
                    class: "btn btn-compact btn-card-lock",
                    title: state.lang === "th"
                      ? "ล็อกไว้ — ห้ามลบโปรเจกต์ undocy (ยังไงก็ต้องดู)"
                      : "Locked — undocy cannot be deleted",
                    "aria-label": state.lang === "th" ? "ล็อกไว้ ห้ามลบ undocy" : "Locked undocy repo",
                    onClick: (ev: Event) => {
                      ev.stopPropagation();
                      playSnapLockSfx();
                      toast(
                        state.lang === "th"
                          ? "ล็อกไว้ครับ! โปรเจกต์ undocy ห้ามลบ — ยังไงก็ต้องดู 🔒"
                          : "Locked! The undocy repo cannot be deleted — you have to keep looking at it 🔒",
                      );
                    },
                  },
                  [
                    h("img", {
                      class: "card-lock-ico",
                      src: LOCK_ICON,
                      alt: "",
                      width: 22,
                      height: 22,
                      draggable: "false",
                      "aria-hidden": true,
                    }),
                  ],
                )
              : h("button", {
                  type: "button",
                  class: "btn danger btn-compact",
                  title: state.lang === "th" ? `ลบ ${p.slug} ออกจาก Hub` : `Delete ${p.slug} from hub`,
                  "aria-label": state.lang === "th" ? `ลบ ${p.slug}` : `Delete ${p.slug}`,
                  onClick: (ev: Event) => {
                    ev.stopPropagation();
                    openDeleteModal(p.slug);
                  },
                  text: t("actions.delete"),
                }),
          ]),
        ]),
      ],
    );
    pinBtn.addEventListener("click", (ev: Event) => {
      ev.stopPropagation();
      toggleCardPin(p.slug, card, pinBtn, traceSvg);
    });
    const slot = h(
      "div",
      {
        class: "dossier-slot",
        "data-slug": p.slug,
        "data-stack-dir": "up",
        "data-sheet-count": String(dossier.sheetCount),
      },
      [dossier.el, card],
    );
    slot.addEventListener("mouseenter", () => {
      if (!state.dossierHoverEnabled || isOverlayActive()) return;
      if (hoverOpenTimer) window.clearTimeout(hoverOpenTimer);
      hoverOpenTimer = window.setTimeout(() => {
        hoverOpenTimer = 0;
        if (!state.dossierHoverEnabled || isOverlayActive()) return;
        const scrollEl = slot.closest<HTMLElement>(".home-cards-scroll") ?? document.getElementById("stage");
        const slotRect = slot.getBoundingClientRect();
        const scrollRect = scrollEl ? scrollEl.getBoundingClientRect() : null;
        const visTop = scrollRect ? Math.max(scrollRect.top, 0) : 0;
        const visBottom = scrollRect ? Math.min(scrollRect.bottom, window.innerHeight) : window.innerHeight;
        const roomAbove = slotRect.top - visTop;
        const roomBelow = visBottom - slotRect.bottom;
        const needed = dossier.sheetCount * 31 + 20;
        if (roomAbove >= needed) {
          slot.dataset.stackDir = "up";
        } else if (roomBelow >= needed) {
          slot.dataset.stackDir = "down";
        } else {
          // Prefer fanning downward only when we can scroll the container enough to keep all sheets inside view.
          const deficit = needed - roomBelow;
          const maxScrollDown = scrollEl ? scrollEl.scrollHeight - scrollEl.clientHeight - scrollEl.scrollTop : 0;
          if (scrollEl && maxScrollDown >= deficit) {
            slot.dataset.stackDir = "down";
            scrollEl.scrollBy({ top: deficit + 16, behavior: "auto" });
          } else {
            slot.dataset.stackDir = roomAbove >= roomBelow ? "up" : "down";
          }
        }
        if (activeHoverSlug && activeHoverSlug !== p.slug) {
          for (const el of Array.from(grid.querySelectorAll<HTMLElement>(":scope > .dossier-slot.is-open"))) {
            el.classList.remove("is-open");
          }
        }
        activeHoverSlug = p.slug;
        grid.classList.add("has-focus");
        slot.classList.add("is-open");
      }, 85);
    });
    slot.addEventListener("mouseleave", () => {
      if (hoverOpenTimer) {
        window.clearTimeout(hoverOpenTimer);
        hoverOpenTimer = 0;
      }
      if (activeHoverSlug === p.slug) {
        activeHoverSlug = null;
        slot.classList.remove("is-open");
        grid.classList.remove("has-focus");
      } else {
        slot.classList.remove("is-open");
      }
    });
    grid.appendChild(slot);
  }

  // Always show the dashed "+" placeholder tile after project cards for adding a local repo.
  grid.appendChild(buildAddRepoCard());

  const gridScroll = h("div", { class: "home-cards-scroll" }, [grid]);
  homeListHost.appendChild(pinBar);
  homeListHost.appendChild(gridScroll);
  if (state.sortMode === "icon" && state.showGroupHeaders) {
    flipReorderGrid(grid, visibleProjects, true);
  }
  // Sync SVG dashlengths once the grid is laid out in the document.
  window.requestAnimationFrame(() => {
    for (const svg of Array.from(grid.querySelectorAll<SVGElement>(".pcb-trace-overlay"))) {
      applyTraceVisual(svg, svg.getAttribute("data-initial-pinned") === "true", true);
    }
  });
  };

  renderHomeList();
  homeFilterUpdater = renderHomeList;
  wrap.appendChild(homeListHost);
  return wrap;
}

function renderCoverSlotContent(slotBtn: HTMLButtonElement, iconId: string, isTh: boolean): void {
  clear(slotBtn);
  const src = iconId ? REPO_ICONS[iconId] : "";
  if (src) {
    slotBtn.hidden = false;
    slotBtn.dataset.hasIcon = "true";
    slotBtn.title = isTh
      ? `เปลี่ยนไอคอนจัดกลุ่ม (${repoIconLabel(iconId)})`
      : `Change group icon (${repoIconLabel(iconId)})`;
    slotBtn.appendChild(
      h("img", {
        class: "card-cover-img",
        src,
        alt: "",
        width: 26,
        height: 26,
        draggable: "false",
      }),
    );
  } else {
    slotBtn.hidden = true;
    slotBtn.dataset.hasIcon = "false";
    slotBtn.title = "";
  }
}

let activeCardSettingsBar: HTMLElement | null = null;
let activeCardSettingsGear: HTMLElement | null = null;
let cardSettingsCleanup: (() => void) | null = null;

function closeCardSettingsBar(): void {
  if (cardSettingsCleanup) {
    cardSettingsCleanup();
    cardSettingsCleanup = null;
  }
  if (activeCardSettingsGear) {
    activeCardSettingsGear.classList.remove("is-open");
    activeCardSettingsGear.setAttribute("aria-expanded", "false");
    activeCardSettingsGear = null;
  }
  if (activeCardSettingsBar) {
    activeCardSettingsBar.remove();
    activeCardSettingsBar = null;
  }
}

async function encodeBannerFileToDataUri(file: File): Promise<string> {
  const rawUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("decode_failed"));
      el.src = rawUrl;
    });
    const srcW = Math.max(1, img.naturalWidth || img.width);
    const srcH = Math.max(1, img.naturalHeight || img.height);

    // Preserve the full image aspect ratio (no blind center crop) so wide logos
    // and tall posters remain recognizable when scaled down to fit the card.
    const attempts: Array<{ maxW: number; maxH: number; mime: string; q: number }> = [
      { maxW: 560, maxH: 300, mime: "image/webp", q: 0.78 },
      { maxW: 480, maxH: 260, mime: "image/webp", q: 0.66 },
      { maxW: 420, maxH: 220, mime: "image/webp", q: 0.56 },
      { maxW: 480, maxH: 260, mime: "image/jpeg", q: 0.74 },
      { maxW: 400, maxH: 210, mime: "image/jpeg", q: 0.60 },
    ];
    for (const a of attempts) {
      const scale = Math.min(1, a.maxW / srcW, a.maxH / srcH);
      const dw = Math.max(1, Math.round(srcW * scale));
      const dh = Math.max(1, Math.round(srcH * scale));
      const canvas = document.createElement("canvas");
      canvas.width = dw;
      canvas.height = dh;
      const ctx = canvas.getContext("2d");
      if (!ctx) throw new Error("canvas_unavailable");
      ctx.drawImage(img, 0, 0, dw, dh);
      const uri = canvas.toDataURL(a.mime, a.q);
      if (isSafeBannerDataUri(uri)) {
        return uri;
      }
    }
    throw new Error("too_large");
  } finally {
    URL.revokeObjectURL(rawUrl);
  }
}

function pickAndSaveRepoBanner(p: ProjectSummary, cardEl: HTMLElement | null): void {
  const isTh = state.lang === "th";
  const input = document.createElement("input");
  input.type = "file";
  input.accept = "image/png,image/jpeg,image/webp,image/gif";
  input.style.display = "none";
  input.addEventListener("change", () => {
    const file = input.files?.[0];
    input.remove();
    if (!file) return;
    void encodeBannerFileToDataUri(file)
      .then((uri) => {
        playSelectPickSfx();
        state.repoBanners[p.slug] = uri;
        syncCardWatermark(cardEl, p);
        scheduleSavePrefs();
      })
      .catch(() => {
        toast(
          isTh
            ? "ไม่สามารถใช้รูปนี้ได้ (รองรับ PNG/JPG/WebP และขนาดไม่เกินขีดจำกัด)"
            : "Could not use this image (PNG/JPG/WebP within size limit).",
          true,
        );
      });
  });
  document.body.appendChild(input);
  input.click();
}

function openCardSettingsBar(
  gearBtn: HTMLButtonElement,
  p: ProjectSummary,
  iconSlotBtn: HTMLButtonElement,
): void {
  const sameSlug = activeCardSettingsBar?.getAttribute("data-slug") === p.slug;
  closeScorePopover();
  closeCardSettingsBar();
  if (sameSlug) {
    playSelectOpenSfx(false);
    return;
  }
  playSelectOpenSfx(true);

  const isTh = state.lang === "th";
  const currentIconId = state.repoIcons[p.slug] || "";
  const hasBanner = Boolean(state.repoBanners[p.slug]);
  const cardEl = gearBtn.closest(".project-card") as HTMLElement | null;

  const iconPreview = currentIconId && REPO_ICONS[currentIconId]
    ? h("img", { class: "csb-ico-preview", src: REPO_ICONS[currentIconId], alt: "", width: 15, height: 15 })
    : svgEl("svg", { class: "csb-svg", viewBox: "0 0 16 16", fill: "none", stroke: "currentColor", "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": true }, [
        svgEl("rect", { x: 2.2, y: 2.2, width: 4.6, height: 4.6, rx: 1 }),
        svgEl("rect", { x: 9.2, y: 2.2, width: 4.6, height: 4.6, rx: 1 }),
        svgEl("rect", { x: 2.2, y: 9.2, width: 4.6, height: 4.6, rx: 1 }),
        svgEl("path", { d: "M11.5 9.2v4.6M9.2 11.5h4.6" }),
      ]);

  const bannerIcon = svgEl("svg", { class: "csb-svg", viewBox: "0 0 16 16", fill: "none", stroke: "currentColor", "stroke-width": 1.5, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": true }, [
    svgEl("rect", { x: 1.8, y: 3.1, width: 12.4, height: 9.8, rx: 1.8 }),
    svgEl("circle", { cx: 5.5, cy: 6.4, r: 1.15 }),
    svgEl("path", { d: "M2.6 11.6 6 8.3l2.6 2.5 2.1-2.1 2.7 2.9" }),
  ]);

  const bar = h(
    "div",
    {
      id: "card-settings-bar",
      class: "card-settings-bar",
      role: "menu",
      "aria-label": isTh ? `ตั้งค่าการ์ด ${p.slug}` : `Card settings for ${p.slug}`,
      "data-slug": p.slug,
      onClick: (ev: Event) => ev.stopPropagation(),
    },
    [
      h("button", {
        type: "button",
        class: "csb-item",
        role: "menuitem",
        onClick: () => {
          closeCardSettingsBar();
          playSelectOpenSfx(true);
          openRepoIconPicker(p.slug, iconSlotBtn);
        },
      }, [
        iconPreview,
        h("span", {
          text: currentIconId
            ? isTh
              ? "เปลี่ยนไอคอนจัดกลุ่ม"
              : "Change group icon"
            : isTh
              ? "เพิ่มไอคอนจัดกลุ่ม"
              : "Add group icon",
        }),
      ]),
      h("span", { class: "csb-sep", "aria-hidden": true }),
      h("button", {
        type: "button",
        class: "csb-item",
        role: "menuitem",
        onClick: () => {
          closeCardSettingsBar();
          pickAndSaveRepoBanner(p, cardEl);
        },
      }, [
        bannerIcon,
        h("span", {
          text: hasBanner
            ? isTh
              ? "เปลี่ยนรูปแบนเนอร์"
              : "Change banner"
            : isTh
              ? "เพิ่มรูปแบนเนอร์"
              : "Add banner",
        }),
      ]),
      hasBanner
        ? h("button", {
            type: "button",
            class: "csb-item csb-item--clear",
            role: "menuitem",
            title: isTh ? "ลบรูปแบนเนอร์ออกจากโปรเจกต์นี้" : "Remove banner image",
            onClick: () => {
              playSelectOpenSfx(false);
              delete state.repoBanners[p.slug];
              syncCardWatermark(cardEl, p);
              scheduleSavePrefs();
              closeCardSettingsBar();
            },
          }, [
            h("span", { text: isTh ? "ลบแบนเนอร์" : "Clear" }),
          ])
        : null,
    ],
  );

  document.body.appendChild(bar);
  activeCardSettingsBar = bar;
  activeCardSettingsGear = gearBtn;
  gearBtn.classList.add("is-open");
  gearBtn.setAttribute("aria-expanded", "true");

  // Slide out to the right of the gear; flip left when near viewport right edge.
  const ar = gearBtn.getBoundingClientRect();
  const br = bar.getBoundingClientRect();
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  let left = ar.right + 8;
  let flipped = false;
  if (left + br.width > vw - 10) {
    left = Math.max(10, ar.left - br.width - 8);
    flipped = true;
  }
  bar.dataset.side = flipped ? "left" : "right";
  const top = Math.max(10, Math.min(vh - br.height - 10, Math.round(ar.top + (ar.height - br.height) / 2)));
  bar.style.left = `${Math.round(left)}px`;
  bar.style.top = `${Math.round(top)}px`;

  const onDocClick = (ev: MouseEvent) => {
    const target = ev.target as Node | null;
    if (target && (bar.contains(target) || gearBtn.contains(target))) return;
    closeCardSettingsBar();
  };
  const onKey = (ev: KeyboardEvent) => {
    if (ev.key === "Escape") closeCardSettingsBar();
  };
  const onScroll = () => closeCardSettingsBar();
  window.setTimeout(() => {
    document.addEventListener("click", onDocClick, true);
    document.addEventListener("keydown", onKey);
    document.getElementById("stage")?.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll);
  }, 0);
  cardSettingsCleanup = () => {
    document.removeEventListener("click", onDocClick, true);
    document.removeEventListener("keydown", onKey);
    document.getElementById("stage")?.removeEventListener("scroll", onScroll);
    window.removeEventListener("resize", onScroll);
  };
}

function openRepoIconPicker(slug: string, slotBtn: HTMLButtonElement): void {
  const existing = document.getElementById("repo-icon-picker-backdrop");
  if (existing) existing.remove();
  const isTh = state.lang === "th";
  const currentId = state.repoIcons[slug] || "";

  const close = () => {
    window.removeEventListener("keydown", onKey);
    backdrop.remove();
  };
  const onKey = (ev: KeyboardEvent) => {
    if (ev.key === "Escape") close();
  };

  const applyPick = (nextId: string) => {
    playSelectPickSfx();
    if (nextId && REPO_ICONS[nextId]) {
      state.repoIcons[slug] = nextId;
    } else {
      delete state.repoIcons[slug];
    }
    const liveSlot = slotBtn.isConnected
      ? slotBtn
      : Array.from(document.querySelectorAll<HTMLElement>(".project-card"))
          .find((el) => el.getAttribute("data-slug") === slug)
          ?.querySelector<HTMLButtonElement>(".card-cover-slot") ?? null;
    if (liveSlot) {
      renderCoverSlotContent(liveSlot, state.repoIcons[slug] || "", state.lang === "th");
    }
    scheduleSavePrefs();
    close();
    if (state.sortMode === "icon") {
      if (state.view === "home" && homeFilterUpdater) homeFilterUpdater();
      else void render();
    }
  };

  const gridEl = h(
    "div",
    { class: "icon-picker-grid", role: "listbox", "aria-label": isTh ? "เลือกไอคอนโปรเจกต์" : "Built-in repo icons" },
    REPO_ICON_ORDER.map((id) =>
      h(
        "button",
        {
          type: "button",
          class: `icon-picker-cell${currentId === id ? " is-selected" : ""}`,
          role: "option",
          "aria-selected": currentId === id ? "true" : "false",
          title: repoIconLabel(id),
          onClick: () => applyPick(id),
        },
        [
          h("img", {
            class: "icon-picker-img",
            src: REPO_ICONS[id],
            alt: repoIconLabel(id),
            width: 52,
            height: 52,
            draggable: "false",
          }),
          h("span", { class: "icon-picker-name", text: repoIconLabel(id) }),
        ],
      ),
    ),
  );

  const modal = h(
    "div",
    {
      class: "modal-card icon-picker-card",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": "icon-picker-title",
    },
    [
      h("div", { class: "icon-picker-head" }, [
        h("div", { class: "icon-picker-titles" }, [
          h("h3", {
            id: "icon-picker-title",
            class: "modal-title",
            text: isTh ? `เลือกไอคอนให้ "${slug}"` : `Pick icon for "${slug}"`,
          }),
          h("span", {
            class: "kpi-sub",
            text: isTh ? "เลือกจากชุดไอคอนในเครื่อง 30 แบบ (1:1)" : "30 built-in icons (1:1 square)",
          }),
        ]),
        h("button", {
          type: "button",
          class: "btn btn-sm",
          onClick: close,
          text: t("actions.close"),
        }),
      ]),
      gridEl,
      h("div", { class: "modal-actions" }, [
        currentId
          ? h("button", {
              type: "button",
              class: "btn",
              onClick: () => applyPick(""),
              text: isTh ? "ล้างไอคอน" : "Clear icon",
            })
          : null,
        h("button", {
          type: "button",
          class: "btn primary",
          onClick: close,
          text: isTh ? "เสร็จสิ้น" : "Done",
        }),
      ]),
    ],
  );

  const backdrop = h(
    "div",
    {
      id: "repo-icon-picker-backdrop",
      class: "modal-backdrop",
      onClick: (ev: Event) => {
        if (ev.target === backdrop) close();
      },
    },
    [modal],
  );
  document.body.appendChild(backdrop);
  window.addEventListener("keydown", onKey);
}

function openIconGroupOrderModal(visibleProjects: ProjectSummary[], onApply: () => void): void {
  const existing = document.getElementById("icon-group-modal-backdrop");
  if (existing) existing.remove();
  const isTh = state.lang === "th";
  const draftOrder: string[] = [...state.iconGroupOrder.filter((id) => Boolean(REPO_ICONS[id]))];
  let draftHeaders = state.showGroupHeaders;

  const usageCount = new Map<string, number>();
  for (const p of visibleProjects) {
    const ic = state.repoIcons[p.slug];
    if (ic && REPO_ICONS[ic]) usageCount.set(ic, (usageCount.get(ic) || 0) + 1);
  }

  const close = () => {
    window.removeEventListener("keydown", onKey);
    backdrop.remove();
  };
  const onKey = (ev: KeyboardEvent) => {
    if (ev.key === "Escape") close();
  };

  const orderedBox = h("div", { class: "igo-list" });
  const poolBox = h("div", { class: "igo-pool" });

  const renderDraft = () => {
    clear(orderedBox);
    if (draftOrder.length === 0) {
      orderedBox.appendChild(
        h("div", {
          class: "igo-empty",
          text: isTh
            ? "ยังไม่ได้กำหนดลำดับ — คลิกไอคอนฝั่งขวาเพื่อเพิ่มเข้าลำดับกลุ่ม"
            : "No icons ordered yet — click any icon on the right to add it.",
        }),
      );
    } else {
      draftOrder.forEach((id, idx) => {
        const cnt = usageCount.get(id) || 0;
        orderedBox.appendChild(
          h("div", { class: "igo-row" }, [
            h("span", { class: "igo-num mono", text: String(idx + 1) }),
            h("img", { class: "igo-ico", src: REPO_ICONS[id], alt: "", width: 26, height: 26, draggable: "false" }),
            h("span", { class: "igo-name", text: repoIconLabel(id) }),
            h("span", { class: "igo-cnt mono", text: `(${cnt})` }),
            h("div", { class: "igo-btns" }, [
              h("button", {
                type: "button",
                class: "igo-mv",
                disabled: idx === 0,
                title: isTh ? "เลื่อนขึ้น" : "Move up",
                text: "↑",
                onClick: () => {
                  playTabClickSfx();
                  [draftOrder[idx - 1], draftOrder[idx]] = [draftOrder[idx], draftOrder[idx - 1]];
                  renderDraft();
                },
              }),
              h("button", {
                type: "button",
                class: "igo-mv",
                disabled: idx === draftOrder.length - 1,
                title: isTh ? "เลื่อนลง" : "Move down",
                text: "↓",
                onClick: () => {
                  playTabClickSfx();
                  [draftOrder[idx], draftOrder[idx + 1]] = [draftOrder[idx + 1], draftOrder[idx]];
                  renderDraft();
                },
              }),
              h("button", {
                type: "button",
                class: "igo-mv igo-rm",
                title: isTh ? "นำออกจากลำดับ (กลับเป็นยังไม่จัดกลุ่ม)" : "Remove from order (moves to Ungrouped)",
                text: "×",
                onClick: () => {
                  playSelectOpenSfx(false);
                  draftOrder.splice(idx, 1);
                  renderDraft();
                },
              }),
            ]),
          ]),
        );
      });
    }

    clear(poolBox);
    const orderedSet = new Set(draftOrder);
    const avail = REPO_ICON_ORDER.filter((id) => !orderedSet.has(id)).sort((a, b) => {
      const ca = usageCount.get(a) || 0;
      const cb = usageCount.get(b) || 0;
      if (ca !== cb) return cb - ca;
      return a.localeCompare(b);
    });
    for (const id of avail) {
      const cnt = usageCount.get(id) || 0;
      poolBox.appendChild(
        h(
          "button",
          {
            type: "button",
            class: `igo-pool-cell${cnt > 0 ? " is-used" : ""}`,
            title: isTh ? `เพิ่ม ${repoIconLabel(id)} เข้าลำดับ` : `Add ${repoIconLabel(id)} to order`,
            onClick: () => {
              playSelectPickSfx();
              draftOrder.push(id);
              renderDraft();
            },
          },
          [
            h("img", { src: REPO_ICONS[id], alt: "", width: 32, height: 32, draggable: "false" }),
            h("span", { class: "igo-pool-name", text: cnt > 0 ? `+ ${repoIconLabel(id)} (${cnt})` : `+ ${repoIconLabel(id)}` }),
          ],
        ),
      );
    }
  };
  renderDraft();

  const headerCheck = h("input", {
    type: "checkbox",
    checked: draftHeaders ? "checked" : undefined,
  }) as HTMLInputElement;
  headerCheck.checked = draftHeaders;
  headerCheck.addEventListener("change", () => {
    draftHeaders = headerCheck.checked;
  });

  const modal = h(
    "div",
    {
      class: "modal-card igo-modal-card",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": "igo-title",
    },
    [
      h("div", { class: "icon-picker-head" }, [
        h("div", { class: "icon-picker-titles" }, [
          h("h3", {
            id: "igo-title",
            class: "modal-title",
            text: isTh ? "จัดลำดับกลุ่มไอคอน" : "Icon Group Priority Order",
          }),
          h("span", {
            class: "kpi-sub",
            text: isTh
              ? "โปรเจกต์ที่ปักหมุดจะอยู่บนสุดเสมอ · ไอคอนที่ไม่ได้อยู่ในลำดับจะไปรวมที่ \"ยังไม่จัดกลุ่ม\""
              : "Pinned repos always stay first · Unlisted or blank icons fall into \"Ungrouped\"",
          }),
        ]),
        h("button", { type: "button", class: "btn btn-sm", onClick: close, text: t("actions.close") }),
      ]),
      h("div", { class: "igo-cols" }, [
        h("div", { class: "igo-col" }, [
          h("div", { class: "igo-col-title", text: isTh ? "ลำดับที่แสดง (บน → ล่าง)" : "Display order (top → bottom)" }),
          orderedBox,
        ]),
        h("div", { class: "igo-col" }, [
          h("div", { class: "igo-col-title", text: isTh ? "ไอคอนที่ยังไม่จัดกลุ่ม (คลิกเพิ่ม)" : "Available icons (click to add)" }),
          poolBox,
        ]),
      ]),
      h("div", { class: "igo-foot" }, [
        h("label", { class: "igo-check" }, [
          headerCheck,
          h("span", { text: isTh ? "แสดงเส้นหัวข้อคั่นกลุ่ม" : "Show group divider headers" }),
        ]),
        h("span", { class: "spacer" }),
        h("button", {
          type: "button",
          class: "btn",
          onClick: () => {
            playSelectOpenSfx(false);
            draftOrder.length = 0;
            renderDraft();
          },
          text: isTh ? "รีเซ็ตลำดับ" : "Reset order",
        }),
        h("button", {
          type: "button",
          class: "btn",
          onClick: close,
          text: t("actions.cancel"),
        }),
        h("button", {
          type: "button",
          class: "btn primary",
          onClick: () => {
            playSnapLockSfx();
            state.iconGroupOrder = [...draftOrder];
            state.showGroupHeaders = draftHeaders;
            if (draftOrder.length > 0) state.sortMode = "icon";
            scheduleSavePrefs();
            close();
            onApply();
          },
          text: isTh ? "บันทึกและจัดกลุ่ม" : "Save & Group",
        }),
      ]),
    ],
  );

  const backdrop = h(
    "div",
    {
      id: "icon-group-modal-backdrop",
      class: "modal-backdrop",
      onClick: (ev: Event) => {
        if (ev.target === backdrop) close();
      },
    },
    [modal],
  );
  document.body.appendChild(backdrop);
  window.addEventListener("keydown", onKey);
}

const SCORE_DIMS: Array<{ key: string; weight: number; en: string; th: string }> = [
  { key: "wiring_score", weight: 25, en: "Wiring", th: "การเชื่อมโยง" },
  { key: "quality_score", weight: 20, en: "Quality", th: "คุณภาพโค้ด" },
  { key: "safety_score", weight: 20, en: "Safety", th: "ความปลอดภัย" },
  { key: "coupling_score", weight: 15, en: "Coupling", th: "การผูกติด" },
  { key: "test_coverage_score", weight: 10, en: "Tests", th: "เทสต์" },
  { key: "doc_score", weight: 10, en: "Docs", th: "เอกสาร" },
];

let activeScorePopover: HTMLElement | null = null;
let scorePopoverCleanup: (() => void) | null = null;

function closeScorePopover(): void {
  if (scorePopoverCleanup) {
    scorePopoverCleanup();
    scorePopoverCleanup = null;
  }
  if (activeScorePopover) {
    activeScorePopover.remove();
    activeScorePopover = null;
  }
}

function tierColorForScore(score: number): string {
  if (score >= 76) return "#2fb36c";
  if (score >= 50) return "#dfb945";
  if (score >= 26) return "#e4813b";
  return "#e25a4d";
}

function openScorePopover(anchor: HTMLElement, p: ProjectSummary): void {
  const sameSlug = activeScorePopover?.getAttribute("data-slug") === p.slug;
  closeCardSettingsBar();
  closeScorePopover();
  if (sameSlug) {
    playSelectOpenSfx(false);
    return;
  }
  playSelectOpenSfx(true);

  const isTh = state.lang === "th";
  const safeTotal = Math.max(0, Math.min(100, Math.round(Number(p.health_score ?? 0))));
  const analyzerScore = Math.max(0, Math.min(100, Math.round(Number(p.analyzer_score ?? safeTotal))));
  const hasReview = Boolean(p.has_review && typeof p.review_score === "number");
  const reviewScore = hasReview ? Math.max(0, Math.min(100, Math.round(Number(p.review_score)))) : 0;
  const healthMap = p.health || {};
  const hasRealDims = SCORE_DIMS.some((d) => typeof healthMap[d.key] === "number" && Number.isFinite(healthMap[d.key]));
  const scoreBand = safeTotal >= 100 ? "max" : String(Math.min(19, Math.floor(safeTotal / 5)));
  const tierKey = cardTierKey(p);

  const bodyNodes: Array<HTMLElement | null> = [];

  if (hasReview) {
    const verdict = (p.review_verdict || "").toUpperCase();
    const verdictCls = verdict === "PASS" ? "is-ok" : verdict === "WARN" ? "is-warn" : "is-err";
    bodyNodes.push(
      h("div", { class: "sp-blend" }, [
        h("div", { class: "sp-blend-title", text: isTh ? "สูตรคะแนนรวม (50% + 50%)" : "Blended Score (50% + 50%)" }),
        h("div", { class: "sp-blend-row" }, [
          h("span", { class: "sp-dim-label", text: "Analyzer (50%)" }),
          h("span", { class: "mono sp-raw", text: `${analyzerScore}/100` }),
          h("span", { class: "mono sp-pts", text: `${(analyzerScore * 0.5).toFixed(1)} / 50` }),
        ]),
        h("div", { class: "sp-blend-row" }, [
          h("span", { class: "sp-dim-label sp-dim-with-pill" }, [
            h("span", { text: "Deep Review (50%)" }),
            verdict ? h("span", { class: `sp-verdict mono ${verdictCls}`, text: verdict }) : null,
          ]),
          h("span", { class: "mono sp-raw", text: `${reviewScore}/100` }),
          h("span", { class: "mono sp-pts", text: `${(reviewScore * 0.5).toFixed(1)} / 50` }),
        ]),
        h("div", { class: "sp-formula mono", text: `ceil((${analyzerScore} + ${reviewScore}) / 2) = ${safeTotal}/100` }),
      ]),
    );
  }

  if (hasRealDims) {
    let weightedSum = 0;
    const rows = SCORE_DIMS.map((d) => {
      const raw = Math.max(0, Math.min(100, Math.round(Number(healthMap[d.key] ?? 0))));
      weightedSum += raw * d.weight;
      const pts = (raw * d.weight) / 100;
      const bar = h("i", { class: "sp-bar-fill" });
      bar.style.width = `${raw}%`;
      bar.style.background = tierColorForScore(raw);
      return h("div", { class: "sp-row" }, [
        h("div", { class: "sp-name-col" }, [
          h("span", { class: "sp-dim-label", text: isTh ? d.th : d.en }),
          h("span", { class: "sp-weight mono", text: `${d.weight}%` }),
        ]),
        h("div", { class: "sp-bar-track" }, [bar]),
        h("span", { class: "mono sp-raw", text: String(raw) }),
        h("span", { class: "mono sp-pts", text: `${pts.toFixed(1)}/${d.weight}` }),
      ]);
    });
    const computedAnalyzer = Math.floor(weightedSum / 100);
    bodyNodes.push(
      h("div", { class: "sp-section" }, [
        h("div", { class: "sp-sec-head" }, [
          h("span", { text: isTh ? "คะแนนย่อย Analyzer (เต็ม 100)" : "Analyzer Sub-Scores (out of 100)" }),
          h("span", { class: "mono", text: `${computedAnalyzer}/100` }),
        ]),
        ...rows,
      ]),
    );
  } else {
    const mockKeys = Object.entries(healthMap).filter(([, v]) => typeof v === "number" && Number.isFinite(v));
    if (mockKeys.length > 0) {
      bodyNodes.push(
        h("div", { class: "sp-section" }, [
          h("div", { class: "sp-sec-head" }, [
            h("span", { text: isTh ? "คะแนนตัวอย่าง (Mockup)" : "Preview Sub-Scores (Mockup)" }),
            h("span", { class: "mono", text: "/100" }),
          ]),
          ...mockKeys.map(([k, v]) => {
            const raw = Math.max(0, Math.min(100, Math.round(Number(v))));
            const bar = h("i", { class: "sp-bar-fill" });
            bar.style.width = `${raw}%`;
            bar.style.background = tierColorForScore(raw);
            return h("div", { class: "sp-row sp-row--mock" }, [
              h("span", { class: "sp-dim-label", text: k }),
              h("div", { class: "sp-bar-track" }, [bar]),
              h("span", { class: "mono sp-pts", text: `${raw}/100` }),
            ]);
          }),
          h("div", {
            class: "sp-note",
            text: isTh
              ? "โปรเจกต์จริงจะแสดงน้ำหนัก 6 มิติ (25/20/20/15/10/10 = 100)"
              : "Real analyzed repos show exact 6-axis weights (25/20/20/15/10/10 = 100).",
          }),
        ]),
      );
    } else {
      bodyNodes.push(
        h("div", {
          class: "sp-note",
          text: isTh ? "ยังไม่มีข้อมูลคะแนนย่อยสำหรับโปรเจกต์นี้" : "No sub-score breakdown available yet.",
        }),
      );
    }
  }

  const pop = h(
    "div",
    {
      id: "score-popover",
      class: "score-popover",
      role: "dialog",
      "aria-label": isTh ? `รายละเอียดคะแนน ${p.slug}` : `Score breakdown for ${p.slug}`,
      "data-slug": p.slug,
      onClick: (ev: Event) => ev.stopPropagation(),
    },
    [
      h("div", { class: "sp-head" }, [
        h("span", { class: "sp-slug mono", text: p.slug }),
        h("span", { class: "score", "data-tier": tierKey }, [
          h("span", { class: "score-num", "data-score-band": scoreBand, text: String(safeTotal) }),
          h("span", { class: "score-max", text: "/100" }),
        ]),
        h("button", {
          type: "button",
          class: "sp-close",
          "aria-label": t("actions.close"),
          text: "×",
          onClick: () => {
            playSelectOpenSfx(false);
            closeScorePopover();
          },
        }),
      ]),
      ...bodyNodes,
    ],
  );

  document.body.appendChild(pop);
  activeScorePopover = pop;

  // Position anchored cleanly to the clicked score pill, flipping above if near bottom.
  const ar = anchor.getBoundingClientRect();
  const pr = pop.getBoundingClientRect();
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  let left = ar.right - pr.width;
  if (left < 10) left = Math.min(vw - pr.width - 10, Math.max(10, ar.left));
  let top = ar.bottom + 8;
  if (top + pr.height > vh - 10) {
    top = Math.max(10, ar.top - pr.height - 8);
  }
  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = `${Math.round(top)}px`;

  const onDocClick = (ev: MouseEvent) => {
    const target = ev.target as Node | null;
    if (target && (pop.contains(target) || anchor.contains(target))) return;
    closeScorePopover();
  };
  const onKey = (ev: KeyboardEvent) => {
    if (ev.key === "Escape") closeScorePopover();
  };
  const onScroll = () => closeScorePopover();
  const homeScrollEl = anchor.closest<HTMLElement>(".home-cards-scroll") ?? document.querySelector<HTMLElement>(".home-cards-scroll");
  const stageEl = document.getElementById("stage");
  window.setTimeout(() => {
    document.addEventListener("click", onDocClick, true);
    document.addEventListener("keydown", onKey);
    stageEl?.addEventListener("scroll", onScroll, { passive: true });
    homeScrollEl?.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll);
  }, 0);
  scorePopoverCleanup = () => {
    document.removeEventListener("click", onDocClick, true);
    document.removeEventListener("keydown", onKey);
    stageEl?.removeEventListener("scroll", onScroll);
    homeScrollEl?.removeEventListener("scroll", onScroll);
    window.removeEventListener("resize", onScroll);
  };
}

function langDisplayName(lang: string): string {
  const k = lang.trim().toLowerCase();
  const map: Record<string, string> = {
    python: "Python",
    rust: "Rust",
    typescript: "TypeScript",
    javascript: "JavaScript",
    go: "Go",
    cpp: "C++",
    c: "C",
    html: "HTML",
    css: "CSS",
    other: "Other",
  };
  return map[k] || (k ? k.charAt(0).toUpperCase() + k.slice(1) : "Other");
}

function langSheetVariant(lang: string): string {
  const k = lang.trim().toLowerCase();
  if (k === "python") return "sheet-lang-python";
  if (k === "rust") return "sheet-lang-rust";
  if (k === "typescript") return "sheet-lang-ts";
  if (k === "javascript") return "sheet-lang-js";
  return "sheet-lang-other";
}

function langDotColor(lang: string): string {
  const k = lang.trim().toLowerCase();
  if (k === "python") return "#93C5FD";
  if (k === "rust") return "#FFF7ED";
  if (k === "typescript") return "#67E8F9";
  if (k === "javascript") return "#FDE68A";
  return "#94A3B8";
}

function resolveLangStatsForDossier(p: ProjectSummary): {
  mode: "loc" | "files" | "names" | "none";
  rows: LangStat[];
  totalLoc: number;
  totalFiles: number;
} {
  if (Array.isArray(p.lang_stats) && p.lang_stats.length > 0) {
    const locSum =
      typeof p.total_loc === "number" && p.total_loc > 0
        ? p.total_loc
        : p.lang_stats.reduce((acc, r) => acc + Math.max(0, Number(r.loc || 0)), 0);
    const fileSum = p.lang_stats.reduce((acc, r) => acc + Math.max(0, Number(r.files || 0)), 0);
    return {
      mode: locSum > 0 ? "loc" : "files",
      rows: p.lang_stats,
      totalLoc: locSum,
      totalFiles: fileSum || p.files_scanned,
    };
  }

  const langs = (p.languages || []).map((l) => l.trim().toLowerCase()).filter(Boolean);
  if (langs.length > 0) {
    return {
      mode: "names",
      rows: langs.map((language) => ({ language, files: 0, loc: 0 })),
      totalLoc: 0,
      totalFiles: p.files_scanned,
    };
  }

  return { mode: "none", rows: [], totalLoc: 0, totalFiles: p.files_scanned };
}

function buildDossierSheets(p: ProjectSummary, isTh: boolean): { el: HTMLElement; sheetCount: number; langCount: number } {
  const info = resolveLangStatsForDossier(p);
  const stack = h("div", {
    class: "sheets-stack",
    "aria-label": isTh ? `แยกภาษาของ ${p.slug}` : `Language breakdown for ${p.slug}`,
  });

  // Layer 0 (front-most frosted smoky silver glass): Summary header sheet.
  const summaryTitle = info.mode === "loc"
    ? isTh ? "สรุปแยกภาษา" : "LOC BREAKDOWN"
    : info.mode === "files"
      ? isTh ? "แยกตามไฟล์" : "FILE BREAKDOWN"
      : info.mode === "names"
        ? isTh ? "ภาษาในโปรเจกต์" : "LANGUAGES"
        : isTh ? "สถานะโปรเจกต์" : "PROJECT STATUS";

  const summaryRight = info.mode === "loc"
    ? `${fmtInt(info.totalLoc)} LOC`
    : info.mode === "files"
      ? isTh ? `${fmtInt(info.totalFiles)} ไฟล์` : `${fmtInt(info.totalFiles)} files`
      : info.mode === "names"
        ? isTh ? `${fmtInt(info.rows.length)} ภาษา` : `${fmtInt(info.rows.length)} langs`
        : isTh ? "ยังไม่ได้วิเคราะห์" : "UNANALYZED";

  const totalBarFill = h("div", { class: "sheet-bar-fill" });
  totalBarFill.style.width = info.mode === "none" ? "0%" : "100%";

  const sheetNodes: HTMLElement[] = [];
  sheetNodes.push(
    h("div", { class: "inner-sheet sheet-total sheet-idx-0" }, [
      h("div", { class: "sheet-head" }, [
        h("div", { class: "sheet-left" }, [
          svgEl("svg", { class: "sheet-stack-ico", viewBox: "0 0 16 16", fill: "none", "aria-hidden": true }, [
            svgEl("path", { d: "M8 2L14 5.2L8 8.4L2 5.2L8 2Z", stroke: "currentColor", "stroke-width": 1.3, "stroke-linejoin": "round" }),
            svgEl("path", { d: "M2 8.2L8 11.4L14 8.2", stroke: "currentColor", "stroke-width": 1.2, "stroke-linecap": "round", "stroke-linejoin": "round", opacity: 0.72 }),
            svgEl("path", { d: "M2 11.2L8 14.4L14 11.2", stroke: "currentColor", "stroke-width": 1.2, "stroke-linecap": "round", "stroke-linejoin": "round", opacity: 0.45 }),
          ]),
          h("span", { class: "sheet-title", text: summaryTitle }),
        ]),
        h("div", { class: "sheet-right mono", text: summaryRight }),
        h("div", { class: "sheet-bar-track" }, [totalBarFill]),
      ]),
    ]),
  );

  // Merge >3 languages into top 2 + "other"; keep exact 1..3 when <=3.
  let displayRows: LangStat[] = info.rows;
  if (info.rows.length > 3) {
    const rest = info.rows.slice(2);
    displayRows = [
      info.rows[0],
      info.rows[1],
      {
        language: "other",
        files: rest.reduce((acc, r) => acc + r.files, 0),
        loc: rest.reduce((acc, r) => acc + r.loc, 0),
      },
    ];
  }

  const denom = info.mode === "loc" ? Math.max(1, info.totalLoc) : info.mode === "files" ? Math.max(1, info.totalFiles) : 0;
  displayRows.forEach((row, idx) => {
    const sheetIdx = idx + 1;
    const variant = langSheetVariant(row.language);
    const val = info.mode === "loc" ? row.loc : row.files;
    const pct = denom > 0 ? Math.max(0, Math.min(100, Math.round((val / denom) * 100))) : 0;
    const barFill = h("div", { class: "sheet-bar-fill" });
    barFill.style.width = info.mode === "names" ? "100%" : `${pct}%`;

    const rightContent: HTMLElement =
      info.mode === "names"
        ? h("div", { class: "sheet-right mono", text: isTh ? "ยังไม่มี IR" : "no IR" })
        : row.language === "python"
          ? h("div", { class: "sheet-right mono" }, [
              h("span", { class: "py-pill" }, [
                h("span", { text: fmtInt(val) }),
                h("span", { class: "pct", text: `${pct}%` }),
              ]),
            ])
          : h("div", { class: "sheet-right mono" }, [
              h("span", { text: fmtInt(val) }),
              h("span", { class: row.language === "rust" ? "rust-pct" : "other-pct", text: `${pct}%` }),
            ]);

    const dotEl = h("span", { class: "lang-dot" });
    dotEl.style.background = langDotColor(row.language);

    sheetNodes.push(
      h("div", { class: `inner-sheet ${variant} sheet-idx-${sheetIdx}` }, [
        h("div", { class: "sheet-head" }, [
          h("div", { class: "sheet-left" }, [
            dotEl,
            h("span", { class: "sheet-title", text: langDisplayName(row.language) }),
          ]),
          rightContent,
          h("div", { class: "sheet-bar-track" }, [barFill]),
        ]),
      ]),
    );
  });

  // DOM order back-to-front so paint order matches z-index cleanly.
  for (let i = sheetNodes.length - 1; i >= 0; i--) {
    stack.appendChild(sheetNodes[i]);
  }
  return { el: stack, sheetCount: sheetNodes.length, langCount: info.rows.length };
}

function buildCardDetailsDrawer(p: ProjectSummary, c: Record<string, number>): HTMLElement {
  const isTh = state.lang === "th";
  const badges: HTMLElement[] = [];

  const jumpAudit = (cat: string) => (ev: Event) => {
    ev.stopPropagation();
    playTabClickSfx();
    state.auditCat = cat;
    state.auditQuery = "";
    state.auditPage = 1;
    selectProject(p.slug, "audit");
  };

  if (c.cycles) {
    badges.push(h("button", {
      type: "button",
      class: "badge tint-err badge-link",
      title: isTh ? "ดูวงจร Import/Dependency วนซ้ำในหน้า Audit" : "View circular dependencies in Audit",
      text: `cycles:${c.cycles}`,
      onClick: jumpAudit("cycles"),
    }));
  }
  if (c.orphans) {
    badges.push(h("button", {
      type: "button",
      class: "badge tint-warn badge-link",
      title: isTh ? "ดูไฟล์กำพร้าในหน้า Audit" : "View orphan files in Audit",
      text: `orphans:${c.orphans}`,
      onClick: jumpAudit("orphans"),
    }));
  }
  if (c.god_files) {
    badges.push(h("button", {
      type: "button",
      class: "badge tint-warn badge-link",
      title: isTh ? "ดูไฟล์ใหญ่เกิน (God files) ในหน้า Audit" : "View god files in Audit",
      text: `god:${c.god_files}`,
      onClick: jumpAudit("god_files"),
    }));
  }
  if (c.secret_findings) {
    badges.push(h("button", {
      type: "button",
      class: "badge tint-err badge-link",
      title: isTh ? "ดูจุดความลับที่ปิดบังค่าแล้วในหน้า Audit" : "View redacted secret findings in Audit",
      text: `secrets:${c.secret_findings}`,
      onClick: jumpAudit("secret_findings"),
    }));
  }
  if ((p.issues || []).includes("ir_missing")) {
    badges.push(h("span", {
      class: "badge tint-info",
      title: isTh ? "ยังไม่มีไฟล์กราฟ project_graph_ir.json" : "Missing project_graph_ir.json",
      text: "no IR",
    }));
  }
  if (p.has_review && typeof p.review_score === "number") {
    const rs = Math.round(p.review_score);
    const sev = rs >= 70 ? "ok" : rs >= 40 ? "warn" : "err";
    badges.push(h("button", {
      type: "button",
      class: "badge mono badge-link badge-review",
      "data-sev": sev,
      title: isTh ? "คะแนนรวม 50% Analyzer + 50% Deep Review (คลิกเพื่อดูรีวิว)" : "50% Analyzer + 50% Deep Review (click to open)",
      text: `A:${Math.round(Number(p.analyzer_score ?? p.health_score))} · R:${rs}`,
      onClick: (ev: Event) => {
        ev.stopPropagation();
        openProjectReview(p);
      },
    }));
  }

  const coverBtn = h("button", {
    type: "button",
    class: "card-cover-slot",
    "aria-label": isTh ? `เปลี่ยนไอคอนจัดกลุ่มให้ ${p.slug}` : `Change group icon for ${p.slug}`,
    onClick: (ev: Event) => {
      ev.stopPropagation();
      closeCardSettingsBar();
      playSelectOpenSfx(true);
      openRepoIconPicker(p.slug, coverBtn);
    },
  }) as HTMLButtonElement;
  renderCoverSlotContent(coverBtn, state.repoIcons[p.slug] || "", isTh);

  const gearBtn = h("button", {
    type: "button",
    class: "card-gear-btn",
    title: isTh ? "ตั้งค่าการ์ด (ไอคอนจัดกลุ่ม / แบนเนอร์)" : "Card settings (group icon / banner)",
    "aria-label": isTh ? `ตั้งค่าการ์ด ${p.slug}` : `Card settings for ${p.slug}`,
    "aria-haspopup": "menu",
    "aria-expanded": "false",
    onClick: (ev: Event) => {
      ev.stopPropagation();
      const slot = gearBtn.closest(".dossier-slot") as HTMLElement | null;
      if (slot) {
        slot.classList.remove("is-open");
        slot.closest(".card-grid")?.classList.remove("has-focus");
      }
      openCardSettingsBar(gearBtn, p, coverBtn);
    },
  }, [
    svgEl("svg", { class: "card-gear-svg", viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 1.85, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": true }, [
      svgEl("circle", { cx: 12, cy: 12, r: 3.1 }),
      svgEl("path", { d: "M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.08a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1Z" }),
    ]),
  ]) as HTMLButtonElement;

  const rightControls = h("div", { class: "card-right-controls" }, [coverBtn, gearBtn]);

  const count = badges.length;
  const isUnanalyzed = cardTierKey(p) === "unknown";
  const trayBadges =
    badges.length > 0
      ? badges
      : [
          h("span", {
            class: `badge ${isUnanalyzed ? "tint-info" : "tint-ok"}`,
            title: isUnanalyzed
              ? isTh
                ? "โปรเจกต์นี้ยังไม่ได้รัน analyze เพื่อสร้างรายงานและกราฟ"
                : "This project has not been analyzed yet"
              : isTh
                ? "ไม่พบปัญหาในหมวดที่แสดง"
                : "No findings in summary categories",
            text: isUnanalyzed
              ? isTh
                ? "ยังไม่ได้วิเคราะห์"
                : "not analyzed"
              : isTh
                ? "ไม่พบปัญหา"
                : "no issues",
          }),
        ];

  const isExpanded = state.expandedDetailSlugs.has(p.slug);
  const wrap = h("div", {
    class: "card-details-wrap",
    "data-expanded": isExpanded ? "true" : "false",
  });

  const triggerBtn = h("button", {
    type: "button",
    class: "card-details-trigger",
    "aria-expanded": isExpanded ? "true" : "false",
    title: isTh ? "คลิกเพื่อดูรายละเอียดปัญหา" : "Click to view details",
    onClick: (ev: Event) => {
      ev.stopPropagation();
      playTabClickSfx();
      state.expandedDetailSlugs.add(p.slug);
      wrap.dataset.expanded = "true";
      triggerBtn.setAttribute("aria-expanded", "true");
      scheduleSavePrefs();
    },
  }, [
    h("span", { text: isTh ? "รายละเอียด" : "Details" }),
    h("span", { class: "card-details-count mono", text: String(count) }),
    h("span", { class: "card-details-chev", "aria-hidden": true, text: "▸" }),
  ]);

  const backBtn = h("button", {
    type: "button",
    class: "card-details-back",
    title: isTh ? "ยุบกลับเป็นปุ่มรายละเอียด" : "Collapse back to Details",
    "aria-label": isTh ? "ยุบรายละเอียด" : "Collapse details",
    onClick: (ev: Event) => {
      ev.stopPropagation();
      playSelectOpenSfx(false);
      state.expandedDetailSlugs.delete(p.slug);
      wrap.dataset.expanded = "false";
      triggerBtn.setAttribute("aria-expanded", "false");
      scheduleSavePrefs();
    },
  }, [
    svgEl("svg", { viewBox: "0 0 16 16", fill: "none", stroke: "currentColor", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": true }, [
      svgEl("path", { d: "M6.5 3.5 3 7l3.5 3.5" }),
      svgEl("path", { d: "M3 7h6a4 4 0 0 1 0 8H7" }),
    ]),
  ]);

  const tray = h("div", { class: "card-details-tray" }, [
    h("div", { class: "card-details-items" }, [
      backBtn,
      h("div", { class: "card-details-badges" }, trayBadges),
    ]),
  ]);

  wrap.appendChild(triggerBtn);
  wrap.appendChild(tray);
  wrap.appendChild(rightControls);
  return wrap;
}

function buildRadar(health: Record<string, number>): SVGElement {
  const size = 260;
  const cx = size / 2;
  const cy = size / 2;
  const r = size * 0.34;
  const pt = (i: number, ratio: number): [number, number] => {
    const a = (Math.PI * 2 * i) / DIMENSIONS.length - Math.PI / 2;
    return [cx + Math.cos(a) * r * ratio, cy + Math.sin(a) * r * ratio];
  };
  const rings = [0.25, 0.5, 0.75, 1].map((ratio) =>
    svgEl("polygon", {
      points: DIMENSIONS.map((_, i) => pt(i, ratio).map((n) => n.toFixed(1)).join(",")).join(" "),
      fill: "none",
      stroke: "rgba(160,160,160,0.26)",
      "stroke-width": 1,
    }),
  );
  const spokes = DIMENSIONS.map((_, i) => {
    const [x, y] = pt(i, 1);
    return svgEl("line", { x1: cx, y1: cy, x2: x, y2: y, stroke: "rgba(160,160,160,0.18)" });
  });
  const vals = DIMENSIONS.map((d) => Math.max(0, Math.min(100, Number(health[d.key] ?? 0))) / 100);
  const poly = svgEl("polygon", {
    points: vals.map((v, i) => pt(i, Math.max(0.05, v)).map((n) => n.toFixed(1)).join(",")).join(" "),
    fill: "rgba(184,184,184,0.20)",
    stroke: "currentColor",
    "stroke-width": 1.8,
  });
  const dots = vals.map((v, i) => {
    const [x, y] = pt(i, Math.max(0.05, v));
    return svgEl("circle", { cx: x, cy: y, r: 2.8, fill: "currentColor" });
  });
  const labels = DIMENSIONS.map((d, i) => {
    const [x, y] = pt(i, 1.24);
    return svgEl("text", {
      x,
      y,
      "text-anchor": x < cx - 4 ? "end" : x > cx + 4 ? "start" : "middle",
      "dominant-baseline": "middle",
      fill: "currentColor",
      opacity: "0.78",
      "font-size": 9.5,
      "font-family": "var(--font-mono)",
      text: `${t(d.labelKey)} ${Math.round(Number(health[d.key] ?? 0))}`,
    });
  });
  return svgEl("svg", { viewBox: `0 0 ${size} ${size}`, role: "img", "aria-label": t("overview.dimensions") }, [
    ...rings,
    ...spokes,
    poly,
    ...dots,
    ...labels,
  ]);
}

type OvTier = "ok" | "warn" | "bad" | "crit";

interface OvPillarMeta {
  key: string;
  labelKey: string;
  weightPct: number;
  iconId: string;
  targetView: "wiring" | "audit";
  auditCat?: string;
  noteEn: (val: number) => string;
  noteTh: (val: number) => string;
}

function openPillarTarget(meta: OvPillarMeta, counts?: Record<string, number>): void {
  if (meta.targetView === "audit") {
    let cat = meta.auditCat || "code_smells";
    if (meta.key === "quality_score" && Number(counts?.god_files ?? 0) > 0 && Number(counts?.code_smells ?? 0) === 0) {
      cat = "god_files";
    }
    state.auditCat = cat;
    state.auditPage = 1;
    state.auditQuery = "";
  }
  go(meta.targetView);
}

// Weights mirror crates/undocy-discover/src/health_score.rs exactly (sum = 100%).
const OV_PILLARS: readonly OvPillarMeta[] = [
  {
    key: "doc_score",
    labelKey: "overview.doc",
    weightPct: 10,
    iconId: "code-tome",
    targetView: "audit",
    auditCat: "code_smells",
    noteEn: (v) => (v >= 75 ? "Well documented" : v >= 50 ? "Partial docs" : "Missing docs"),
    noteTh: (v) => (v >= 75 ? "เอกสารครบถ้วน" : v >= 50 ? "เอกสารปานกลาง" : "ขาดเอกสารอธิบาย"),
  },
  {
    key: "wiring_score",
    labelKey: "overview.wiring",
    weightPct: 25,
    iconId: "patch-cables",
    targetView: "wiring",
    noteEn: (v) => (v >= 75 ? "Clean graph" : v >= 50 ? "Moderate cycles" : "Broken wiring"),
    noteTh: (v) => (v >= 75 ? "เชื่อมโยงสะอาด" : v >= 50 ? "มี cycle/orphan บ้าง" : "โครงสร้างพันกันมาก"),
  },
  {
    key: "coupling_score",
    labelKey: "overview.coupling",
    weightPct: 15,
    iconId: "git-branch",
    targetView: "wiring",
    noteEn: (v) => (v >= 75 ? "Loosely coupled" : v >= 50 ? "Watch hubs" : "Tightly coupled"),
    noteTh: (v) => (v >= 75 ? "แยกโมดูลดี" : v >= 50 ? "ระวังไฟล์ศูนย์กลาง" : "พึ่งพากันแน่นเกิน"),
  },
  {
    key: "quality_score",
    labelKey: "overview.quality",
    weightPct: 20,
    iconId: "microscope",
    targetView: "audit",
    auditCat: "duplicate_blocks",
    noteEn: (v) => (v >= 75 ? "Healthy structure" : v >= 50 ? "Minor smells" : "Smells & size"),
    noteTh: (v) => (v >= 75 ? "โครงสร้างดีเยี่ยม" : v >= 50 ? "มี smell เล็กน้อย" : "ต้องปรับปรุงโครงสร้าง"),
  },
  {
    key: "safety_score",
    labelKey: "overview.safety",
    weightPct: 20,
    iconId: "shield-lock",
    targetView: "audit",
    auditCat: "secret_findings",
    noteEn: (v) => (v >= 75 ? "Low risk surface" : v >= 50 ? "Review findings" : "Priority fix!"),
    noteTh: (v) => (v >= 75 ? "ความเสี่ยงต่ำ" : v >= 50 ? "ควรตรวจความปลอดภัย" : "ต้องรีบแก้ไข!"),
  },
  {
    key: "test_coverage_score",
    labelKey: "overview.tests",
    weightPct: 10,
    iconId: "radar-scope",
    targetView: "audit",
    auditCat: "untested_hotspots",
    noteEn: (v) => (v >= 75 ? "Strong coverage" : v >= 50 ? "Needs more tests" : "Low coverage"),
    noteTh: (v) => (v >= 75 ? "มีเทสต์ครอบคลุมดี" : v >= 50 ? "ควรเพิ่มเทสต์" : "เทสต์ยังน้อย"),
  },
];

interface ParsedHotspot {
  raw: string;
  path: string;
  fanIn: number;
  fanOut: number;
  complexity: number;
  heat: number;
  risk: "CRIT" | "HIGH" | "MED";
}

function ovTier(score: number): OvTier {
  if (score >= 75) return "ok";
  if (score >= 50) return "warn";
  if (score >= 35) return "bad";
  return "crit";
}

function parseHotspotLine(raw: string): ParsedHotspot {
  const m = /^(.+?)\s*\(([^)]*)\)\s*$/.exec(raw.trim());
  const path = m ? m[1].trim() : raw.trim();
  const meta = m ? m[2] : "";
  const fanIn = Number(/fan_in\s*=\s*(\d+)/i.exec(meta)?.[1] ?? 0);
  const fanOut = Number(/fan_out\s*=\s*(\d+)/i.exec(meta)?.[1] ?? 0);
  const complexity = Number(/complexity\s*=\s*(\d+)/i.exec(meta)?.[1] ?? 0);
  const heat = Math.min(100, Math.round(complexity * 1.3 + fanIn * 0.7 + fanOut * 0.9));
  const risk: "CRIT" | "HIGH" | "MED" =
    complexity >= 45 || fanIn >= 50
      ? "CRIT"
      : complexity >= 30 || fanOut >= 20 || fanIn >= 25
        ? "HIGH"
        : "MED";
  return { raw, path, fanIn, fanOut, complexity, heat, risk };
}

function buildPolarRoseSvg(
  items: Array<{ meta: OvPillarMeta; label: string; score: number; tier: OvTier }>,
  avgScore: number,
  isTh: boolean,
  counts: Record<string, number>,
): SVGElement {
  const size = 340;
  const cx = size / 2;
  const cy = size / 2;
  const rMax = 118;
  const rMin = 32;
  const step = (Math.PI * 2) / items.length;
  const gap = 0.055;

  const svg = svgEl("svg", {
    class: "ov-rose-svg",
    viewBox: `0 0 ${size} ${size}`,
    role: "img",
    "aria-label": t("overview.dimensions"),
  });

  // Dashed guide rings (33 / 66 / 100)
  for (const [frac, tick] of [[0.33, "33"], [0.66, "66"], [1.0, "100"]] as const) {
    const rr = rMin + (rMax - rMin) * frac;
    svg.appendChild(
      svgEl("circle", {
        class: "ov-rose-guide",
        cx,
        cy,
        r: rr.toFixed(1),
        fill: "none",
      }),
    );
    svg.appendChild(
      svgEl("text", {
        class: "ov-rose-tick",
        x: cx,
        y: (cy - rr + 11).toFixed(1),
        "text-anchor": "middle",
        text: tick,
      }),
    );
  }

  const centerVal = svgEl("text", {
    class: "ov-rose-hub-val",
    x: cx,
    y: cy - 3,
    "text-anchor": "middle",
    text: String(Math.round(avgScore)),
  });
  const centerSub = svgEl("text", {
    class: "ov-rose-hub-sub",
    x: cx,
    y: cy + 13,
    "text-anchor": "middle",
    text: isTh ? "เฉลี่ย" : "AVG",
  });

  items.forEach((item, i) => {
    const a0 = -Math.PI / 2 + i * step + gap;
    const a1 = -Math.PI / 2 + (i + 1) * step - gap;
    const mid = (a0 + a1) / 2;
    const rOut = rMin + (rMax - rMin) * Math.max(0.08, Math.min(1, item.score / 100));
    const x0 = cx + Math.cos(a0) * rMin;
    const y0 = cy + Math.sin(a0) * rMin;
    const x1 = cx + Math.cos(a0) * rOut;
    const y1 = cy + Math.sin(a0) * rOut;
    const x2 = cx + Math.cos(a1) * rOut;
    const y2 = cy + Math.sin(a1) * rOut;
    const x3 = cx + Math.cos(a1) * rMin;
    const y3 = cy + Math.sin(a1) * rMin;
    const d = `M${x0.toFixed(1)},${y0.toFixed(1)} L${x1.toFixed(1)},${y1.toFixed(1)} A${rOut.toFixed(1)},${rOut.toFixed(1)} 0 0,1 ${x2.toFixed(1)},${y2.toFixed(1)} L${x3.toFixed(1)},${y3.toFixed(1)} A${rMin.toFixed(1)},${rMin.toFixed(1)} 0 0,0 ${x0.toFixed(1)},${y0.toFixed(1)} Z`;

    const petal = svgEl("path", {
      class: `ov-rose-petal is-${item.tier} is-p${i}`,
      d,
      tabindex: "0",
      role: "button",
      "aria-label": `${item.label}: ${item.score}/100`,
    });
    const setFocus = (focused: boolean) => {
      petal.classList.toggle("is-hot", focused);
      if (focused) {
        centerVal.textContent = String(item.score);
        // Never slice mid-word/mid-grapheme (e.g. Thai combining marks).
        centerSub.textContent = isTh ? item.label : item.label.toUpperCase();
        centerSub.classList.toggle("is-long", item.label.length > 7);
      } else {
        centerVal.textContent = String(Math.round(avgScore));
        centerSub.textContent = isTh ? "เฉลี่ย" : "AVG";
        centerSub.classList.remove("is-long");
      }
    };
    petal.addEventListener("mouseenter", () => setFocus(true));
    petal.addEventListener("mouseleave", () => setFocus(false));
    petal.addEventListener("focus", () => setFocus(true));
    petal.addEventListener("blur", () => setFocus(false));
    petal.addEventListener("click", () => openPillarTarget(item.meta, counts));
    petal.addEventListener("keydown", (ev) => {
      if ((ev as KeyboardEvent).key === "Enter" || (ev as KeyboardEvent).key === " ") {
        ev.preventDefault();
        openPillarTarget(item.meta, counts);
      }
    });
    svg.appendChild(petal);

    const lx = cx + Math.cos(mid) * (rMax + 24);
    const ly = cy + Math.sin(mid) * (rMax + 24);
    const anchor = Math.abs(Math.cos(mid)) < 0.2 ? "middle" : Math.cos(mid) > 0 ? "start" : "end";
    svg.appendChild(
      svgEl("text", {
        class: `ov-rose-lbl is-l${i}`,
        x: lx.toFixed(1),
        y: (ly - 2).toFixed(1),
        "text-anchor": anchor,
        text: item.label,
      }),
    );
    svg.appendChild(
      svgEl("text", {
        class: `ov-rose-val is-${item.tier} is-l${i}`,
        x: lx.toFixed(1),
        y: (ly + 13).toFixed(1),
        "text-anchor": anchor,
        text: String(item.score),
      }),
    );
  });

  svg.appendChild(svgEl("circle", { class: "ov-rose-hub", cx, cy, r: rMin - 1 }));
  svg.appendChild(centerVal);
  svg.appendChild(centerSub);
  return svg;
}

let overviewRefreshSpinUntil = 0;

function isIrMissingError(err: string | undefined, slug: string): boolean {
  if (err && /ir not found/i.test(err)) return true;
  const proj = state.hub?.projects.find((p) => p.slug === slug);
  return Boolean(proj && (proj.issues || []).includes("ir_missing") && !proj.files_scanned);
}

function renderIrMissingState(slug: string, viewName: string): HTMLElement {
  const isTh = state.lang === "th";
  const proj = state.hub?.projects.find((p) => p.slug === slug);
  const pathTxt = proj?.original_path || "";
  return h("div", { class: "stage-inner" }, [
    h("div", { class: "empty empty-mock-notice" }, [
      h("strong", {
        text: isTh
          ? `ยังไม่มีข้อมูลวิเคราะห์สำหรับ "${slug}"`
          : `No analysis IR yet for "${slug}"`,
      }),
      h("span", {
        text: isTh
          ? `โปรเจกต์นี้ยังไม่มีไฟล์ซอร์สที่รองรับหรือยังไม่ได้สร้าง IR สำหรับหน้า${viewName} — เพิ่มไฟล์โค้ดแล้วกดวิเคราะห์ใหม่ หรือสลับกลับไปเลือกโปรเจกต์อื่น`
          : `This repository has no supported source files scanned yet for ${viewName}. Add code files and re-analyze, or return Home to pick another project.`,
      }),
      h("div", { class: "empty-actions-row" }, [
        pathTxt
          ? h("button", {
              type: "button",
              class: "btn primary",
              onClick: async () => {
                const res = await callAppTool<AnyPayload>("undocy_app_add_project", {
                  path: pathTxt,
                  run_scan: true,
                });
                if (!res.ok) {
                  toast(res.error || t("status.unavailable"), true);
                  return;
                }
                const nextHub = res.hub as HubStatusPayload | undefined;
                if (nextHub && Array.isArray(nextHub.projects)) {
                  state.hub = nextHub;
                }
                invalidateProjectCaches(slug);
                const warnings = Array.isArray(res.warnings)
                  ? (res.warnings as unknown[]).map((w) => String(w)).filter(Boolean)
                  : [];
                toast(
                  warnings.length
                    ? `${slug}: ${warnings.join(" · ")}`
                    : isTh ? `วิเคราะห์ ${slug} เรียบร้อยแล้ว` : `Analyzed ${slug}`,
                  warnings.length > 0,
                );
                syncChrome();
                await render();
              },
              text: isTh ? "วิเคราะห์ใหม่" : "Analyze Now",
            })
          : null,
        h("button", {
          type: "button",
          class: "btn",
          onClick: () => go("home"),
          text: isTh ? "กลับหน้าแรก" : "Back to Home",
        }),
      ]),
    ]),
  ]);
}

async function renderOverview(token: number): Promise<HTMLElement> {
  const res = await callAppTool<AnyPayload>("undocy_app_project_data", {
    slug: state.activeSlug,
    section: "overview",
  });
  if (token !== state.renderToken) return h("div");
  if (!res.ok) {
    if (isIrMissingError(res.error, state.activeSlug)) {
      return renderIrMissingState(state.activeSlug, state.lang === "th" ? "ภาพรวม" : "Overview");
    }
    return errBox(res.error || t("status.unavailable"));
  }

  const isTh = state.lang === "th";
  const slug = state.activeSlug;
  const health = (res.health || {}) as Record<string, number>;
  const counts = (res.counts || {}) as Record<string, number>;
  const rawHotspots = (res.hotspots || []) as string[];
  const hotspots = rawHotspots
    .map(parseHotspotLine)
    .sort((a, b) => {
      const rank = (r: ParsedHotspot["risk"]) => (r === "CRIT" ? 0 : r === "HIGH" ? 1 : 2);
      return rank(a.risk) - rank(b.risk) || b.complexity - a.complexity || b.fanIn - a.fanIn;
    });
  const langs = ((res.languages as string[]) || []).filter(Boolean);
  const hubProj = state.hub?.projects.find((x) => x.slug === slug);
  const analyzerScore = Math.max(0, Math.min(100, Math.round(Number(hubProj?.analyzer_score ?? health.overall_score ?? 0))));
  const hasReview = Boolean(hubProj?.has_review && typeof hubProj?.review_score === "number");
  const reviewScore = hasReview ? Math.max(0, Math.min(100, Math.round(Number(hubProj?.review_score ?? 0)))) : 0;
  const overall = hasReview
    ? Math.round((analyzerScore + reviewScore) / 2)
    : Math.max(0, Math.min(100, Math.round(Number(health.overall_score ?? 0))));
  const overallTier = ovTier(overall);

  const pillarItems = OV_PILLARS.map((meta) => {
    const score = Math.max(0, Math.min(100, Math.round(Number(health[meta.key] ?? 0))));
    return { meta, label: t(meta.labelKey), score, tier: ovTier(score) };
  });
  const avgPillar =
    pillarItems.reduce((sum, it) => sum + it.score, 0) / Math.max(1, pillarItems.length);
  const sortedDesc = [...pillarItems].sort((a, b) => b.score - a.score || a.meta.weightPct - b.meta.weightPct);
  const weakest = [...pillarItems].sort((a, b) => {
    const dragA = (100 - a.score) * a.meta.weightPct;
    const dragB = (100 - b.score) * b.meta.weightPct;
    return dragB - dragA || a.score - b.score;
  })[0];
  const strongCount = pillarItems.filter((x) => x.score >= 75).length;
  const watchCount = pillarItems.filter((x) => x.score >= 50 && x.score < 75).length;
  const riskCount = pillarItems.filter((x) => x.score < 50).length;
  const secretCount = Number(counts.secret_findings ?? hubProj?.counts?.secret_findings ?? 0);
  const filesScanned = Number(res.files_scanned ?? hubProj?.files_scanned ?? 0);
  const totalLoc = Number(res.total_loc ?? hubProj?.total_loc ?? 0);

  const root = h("div", { class: "stage-inner ov-root" });

  // --- Hero Banner (Dual-Ring 50/50 Gauge + Quick Stats + Refresh + Mascot) ---
  const outerC = 2 * Math.PI * 65;
  const innerC = 2 * Math.PI * 51;
  const gaugeSvg = svgEl("svg", { viewBox: "0 0 154 154", width: 152, height: 152, class: "ov-gauge-svg", "aria-hidden": true }, [
    svgEl("circle", { cx: 77, cy: 77, r: 65, fill: "none", class: "ov-ring-track", "stroke-width": 10 }),
    svgEl("circle", {
      cx: 77,
      cy: 77,
      r: 65,
      fill: "none",
      class: `ov-ring-arc is-${hasReview ? ovTier(analyzerScore) : overallTier}`,
      "stroke-width": 10,
      "stroke-linecap": "round",
      "stroke-dasharray": outerC.toFixed(1),
      "stroke-dashoffset": (outerC * (1 - (hasReview ? analyzerScore : overall) / 100)).toFixed(1),
      transform: "rotate(-90 77 77)",
    }),
    ...(hasReview
      ? [
          svgEl("circle", { cx: 77, cy: 77, r: 51, fill: "none", class: "ov-ring-track-in", "stroke-width": 7 }),
          svgEl("circle", {
            cx: 77,
            cy: 77,
            r: 51,
            fill: "none",
            class: `ov-ring-arc is-${ovTier(reviewScore)}`,
            "stroke-width": 7,
            "stroke-linecap": "round",
            "stroke-dasharray": innerC.toFixed(1),
            "stroke-dashoffset": (innerC * (1 - reviewScore / 100)).toFixed(1),
            transform: "rotate(-90 77 77)",
          }),
        ]
      : []),
  ]);

  const repoIconId = state.repoIcons[slug] && REPO_ICONS[state.repoIcons[slug]] ? state.repoIcons[slug] : "blueprint";
  const refreshBtn = h(
    "button",
    {
      type: "button",
      id: "btn-overview-refresh",
      class: "ov-refresh-btn",
      title: isTh ? "รีเฟรชข้อมูลภาพรวมโปรเจกต์" : "Refresh project overview",
      "aria-label": isTh ? "รีเฟรชภาพรวม" : "Refresh overview",
      onClick: () => {
        playTabClickSfx();
        overviewRefreshSpinUntil = performance.now() + 560;
        refreshBtn.classList.add("is-spinning");
        void refreshHub(false, { rescanSlug: state.activeSlug }).finally(() => {
          const remain = Math.max(0, overviewRefreshSpinUntil - performance.now());
          const liveBtn = document.getElementById("btn-overview-refresh") ?? refreshBtn;
          if (remain > 0) {
            liveBtn.classList.add("is-spinning");
            window.setTimeout(() => liveBtn.classList.remove("is-spinning"), remain);
          } else {
            liveBtn.classList.remove("is-spinning");
          }
        });
      },
    },
    [
      svgEl("svg", { viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2.1, "stroke-linecap": "round", "stroke-linejoin": "round", width: 14, height: 14, "aria-hidden": true }, [
        svgEl("path", { d: "M21 12a9 9 0 1 1-2.64-6.36" }),
        svgEl("path", { d: "M21 4v5h-5" }),
      ]),
      h("span", { text: isTh ? "รีเฟรช" : "Refresh" }),
    ],
  );
  const ovSpinRemain = overviewRefreshSpinUntil - performance.now();
  if (ovSpinRemain > 0) {
    refreshBtn.classList.add("is-spinning");
    window.setTimeout(() => refreshBtn.classList.remove("is-spinning"), ovSpinRemain);
  }

  root.appendChild(
    h("section", { class: "ov-hero" }, [
      h("div", { class: "ov-gauge-box" }, [
        gaugeSvg,
        h("div", { class: "ov-gauge-center" }, [
          h("div", { class: `ov-gauge-num mono is-${overallTier}`, text: String(overall) }),
          h("div", { class: "ov-gauge-denom mono", text: isTh ? "/100 สุขภาพ" : "/100 HEALTH" }),
          hasReview
            ? h("div", { class: "ov-gauge-split mono", text: `A:${analyzerScore} · R:${reviewScore}` })
            : null,
        ]),
      ]),
      h("div", { class: "ov-hero-mid" }, [
        h("div", { class: "ov-repo-row" }, [
          REPO_ICONS[repoIconId]
            ? h("img", { class: "ov-repo-ico", src: REPO_ICONS[repoIconId], alt: "", draggable: "false" })
            : null,
          h("h2", { class: "ov-repo-name", text: slug }),
          ...langs.map((lg) => h("span", { class: "ov-lang-pill mono", text: lg.toUpperCase() })),
          hasReview
            ? h("span", { class: "ov-blend-pill mono", text: isTh ? "รวม 50/50" : "50/50 COMPOSITE" })
            : null,
        ]),
        h("div", { class: "ov-quick-stats" }, [
          h("span", { class: "ov-qstat mono" }, [
            isTh ? "ไฟล์ " : "Files ",
            h("b", { text: totalLoc > 0 ? `${fmtInt(filesScanned)} · ${fmtInt(totalLoc)} LOC` : fmtInt(filesScanned) }),
          ]),
          h("span", { class: "ov-qstat mono" }, [isTh ? "โหนด " : "Nodes ", h("b", { text: fmtInt(counts.nodes) })]),
          h("span", { class: "ov-qstat mono" }, [isTh ? "เส้นเชื่อม " : "Edges ", h("b", { text: fmtInt(counts.edges) })]),
          h("span", { class: "ov-qstat is-warn mono" }, [isTh ? "จุดเสี่ยง " : "Hotspots ", h("b", { text: fmtInt(hotspots.length) })]),
          weakest
            ? h("span", { class: `ov-qstat mono is-${weakest.tier}` }, [
                isTh ? "ฉุดสุด " : "Top Drag ",
                h("b", { text: `${weakest.label} ${weakest.score}` }),
              ])
            : null,
          h("span", { class: "ov-qstat mono" }, [
            isTh ? "ความลับ " : "Secrets ",
            h("b", { text: secretCount > 0 ? `${fmtInt(secretCount)} [REDACTED]` : "[REDACTED]" }),
          ]),
        ]),
        h("div", { class: "ov-actions" }, [
          h("button", { type: "button", class: "ov-btn is-pri", onClick: () => go("wiring"), text: t("nav.wiring") }),
          h("button", { type: "button", class: "ov-btn", onClick: () => go("audit"), text: t("nav.audit") }),
          h("button", {
            type: "button",
            class: "ov-btn",
            onClick: () => {
              state.reportsSubtab = "review";
              state.reviewPage = 1;
              go("reports");
            },
            text: isTh ? "รีวิวเชิงลึก" : "Deep Review",
          }),
          h("button", { type: "button", class: "ov-btn", onClick: () => go("studio"), text: isTh ? "สตูดิโอ" : "Local Studio" }),
          h("button", {
            type: "button",
            class: "ov-btn",
            onClick: () => {
              state.reportsSubtab = "logs";
              state.logsPage = 1;
              go("reports");
            },
            text: isTh ? "ดู Log" : "Logs",
          }),
          refreshBtn,
          h("button", {
            type: "button",
            class: "ov-btn is-dng",
            onClick: () => openDeleteModal(slug),
            text: t("actions.delete"),
          }),
        ]),
      ]),
      h("div", { class: "ov-hero-right", "aria-hidden": true }, [
        h("img", { class: "ov-mascot", src: DOG_INSPECT_ICON, alt: "", draggable: "false" }),
        h("span", { class: "ov-mascot-cap mono", text: isTh ? "โหมดวิเคราะห์" : "DIAGNOSTIC MODE" }),
      ]),
    ]),
  );

  // --- Middle Grid: Enlarged A3 Coxcomb Polar Rose + Expanding-Fold Score Rows ---
  const rosePanel = h("section", { class: "ov-panel ov-hd-rose" }, [
    h("div", { class: "ov-phead" }, [
      h("span", { class: "ov-ptitle" }, [
        REPO_ICONS["system-vitals"] ? h("img", { src: REPO_ICONS["system-vitals"], alt: "", width: 17, height: 17, draggable: "false" }) : null,
        h("span", { text: t("overview.dimensions") }),
      ]),
      h("span", { class: "ov-hd-tag mono", text: "POLAR ROSE" }),
    ]),
    h("div", { class: "ov-rose-stage" }, [buildPolarRoseSvg(pillarItems, avgPillar, isTh, counts)]),
    h("div", { class: "ov-hd-foot" }, [
      h("div", { class: "ov-hf-chip" }, [
        h("small", { text: isTh ? "แข็งแรง" : "STRONG" }),
        h("b", { class: "mono is-ok", text: isTh ? `${strongCount} มิติ` : `${strongCount} pillar${strongCount === 1 ? "" : "s"}` }),
      ]),
      h("div", { class: "ov-hf-chip" }, [
        h("small", { text: isTh ? "เฝ้าระวัง" : "WATCH" }),
        h("b", { class: "mono is-warn", text: isTh ? `${watchCount} มิติ` : `${watchCount} pillar${watchCount === 1 ? "" : "s"}` }),
      ]),
      h("div", { class: "ov-hf-chip" }, [
        h("small", { text: isTh ? "เสี่ยง" : "RISK" }),
        h("b", { class: "mono is-crit", text: isTh ? `${riskCount} มิติ` : `${riskCount} pillar${riskCount === 1 ? "" : "s"}` }),
      ]),
    ]),
  ]);

  const scoreRows = sortedDesc.map((it) => {
    const row = h("button", {
      type: "button",
      class: `ov-srow is-${it.tier}`,
      onClick: () => openPillarTarget(it.meta, counts),
    }, [
      REPO_ICONS[it.meta.iconId]
        ? h("img", { class: "ov-srow-ico", src: REPO_ICONS[it.meta.iconId], alt: "", draggable: "false" })
        : h("span", { class: "ov-srow-ico" }),
      h("div", { class: "ov-sname-col" }, [
        h("span", { class: "ov-sname", text: it.label }),
        h("span", { class: "ov-smeta", text: isTh ? it.meta.noteTh(it.score) : it.meta.noteEn(it.score) }),
      ]),
      h(
        "div",
        { class: "ov-segs", "aria-hidden": true },
        Array.from({ length: 20 }, (_, idx) =>
          h("i", { class: idx < Math.round(it.score / 5) ? `ov-seg is-${it.tier}` : "ov-seg" }),
        ),
      ),
      h("span", { class: `ov-sval mono is-${it.tier}`, text: String(it.score) }),
      h("span", { class: "ov-swt mono", text: `w ${it.meta.weightPct}%` }),
    ]);
    return row;
  });

  const outerInnerMeta = hasReview
    ? h("span", { class: "ov-oi-meta mono" }, [
        isTh ? "วงนอก: " : "Outer: ",
        h("b", { class: "is-outer", text: `Analyzer (${analyzerScore})` }),
        " · ",
        isTh ? "วงใน: " : "Inner: ",
        h("b", { class: "is-inner", text: `Review (${reviewScore})` }),
      ])
    : h("span", { class: "ov-oi-meta mono" }, [
        isTh ? "ค่าน้ำหนักรวม " : "Total weight ",
        h("b", { class: "is-outer", text: "100%" }),
      ]);

  const scoresPanel = h("section", { class: "ov-panel ov-scores-panel" }, [
    h("div", { class: "ov-phead" }, [
      h("span", { class: "ov-ptitle", text: isTh ? "คะแนนและน้ำหนัก 6 มิติ" : "Dimension Scores & Weights" }),
      outerInnerMeta,
    ]),
    h("div", { class: "ov-score-list" }, scoreRows),
    weakest
      ? h("div", { class: "ov-fix-callout" }, [
          h("span", { class: "ov-fix-copy" }, [
            h("b", { class: "is-crit", text: isTh ? "จุดอ่อนที่สุด: " : "Weakest Link: " }),
            isTh
              ? `${weakest.label} (${weakest.score})${hasReview ? ` + รีวิวเชิงลึก (${reviewScore})` : ""} เป็นตัวฉุดคะแนนหลัก`
              : `${weakest.label} (${weakest.score})${hasReview ? ` + Deep Review (${reviewScore})` : ""} pulls overall score down`,
          ]),
          h("button", {
            type: "button",
            class: "ov-btn is-dng ov-btn-sm",
            onClick: () => {
              if (hasReview && reviewScore < analyzerScore) {
                state.reportsSubtab = "review";
                state.reviewPage = 1;
                go("reports");
              } else {
                openPillarTarget(weakest.meta, counts);
              }
            },
            text: isTh ? `ไปแก้ ${weakest.label} →` : `Inspect ${weakest.label} →`,
          }),
        ])
      : null,
  ]);

  root.appendChild(h("div", { class: "ov-mid-grid" }, [rosePanel, scoresPanel]));

  // --- Bottom: Risk-Ranked Hotspot Table with Filter Chips ---
  let hsFilter: "all" | "cx" | "fi" = "all";
  const tbodyEl = h("tbody");
  const chipBtns: Array<{ id: "all" | "cx" | "fi"; btn: HTMLButtonElement }> = [];

  const renderHotspotRows = () => {
    clear(tbodyEl);
    const filtered = hotspots.filter((hs) => {
      if (hsFilter === "cx") return hs.complexity >= 30;
      if (hsFilter === "fi") return hs.fanIn >= 25;
      return true;
    });
    if (!filtered.length) {
      tbodyEl.appendChild(
        h("tr", {}, [
          h("td", {
            colspan: 7,
            class: "ov-hs-empty",
            text: isTh ? "ไม่มีไฟล์ที่ตรงเงื่อนไขนี้" : "No hotspots match this filter.",
          }),
        ]),
      );
      return;
    }
    for (const hs of filtered.slice(0, 15)) {
      const heatFill = h("i", { class: `ov-heat-fill is-${hs.risk.toLowerCase()}` });
      heatFill.style.width = `${Math.max(8, hs.heat)}%`;
      tbodyEl.appendChild(
        h("tr", {}, [
          h("td", {}, [h("span", { class: `ov-risk-pill mono is-${hs.risk.toLowerCase()}`, text: hs.risk })]),
          h("td", { class: "mono ov-hs-path", text: hs.path }),
          h("td", { class: `mono ov-hs-num${hs.fanIn >= 25 ? " is-warn" : ""}`, text: String(hs.fanIn) }),
          h("td", { class: `mono ov-hs-num${hs.fanOut >= 20 ? " is-warn" : ""}`, text: String(hs.fanOut) }),
          h("td", { class: `mono ov-hs-num${hs.complexity >= 40 ? " is-crit" : ""}`, text: String(hs.complexity) }),
          h("td", {}, [h("div", { class: "ov-bar-mini" }, [heatFill])]),
          h("td", {}, [
            h("div", { class: "ov-row-acts" }, [
              h("button", {
                type: "button",
                class: "ov-mini-btn",
                onClick: () => {
                  state.selectedNodeId = hs.path;
                  state.graphLang = "";
                  state.graphStatus = "";
                  go("wiring");
                },
                text: isTh ? "ผัง" : "Wiring",
              }),
              h("button", {
                type: "button",
                class: "ov-mini-btn",
                onClick: () => {
                  state.studioSlug = slug;
                  state.studioTab = "files";
                  state.studioFilePath = hs.path;
                  state.studioFileMode = "plain";
                  go("studio");
                },
                text: isTh ? "สตูดิโอ" : "Studio",
              }),
            ]),
          ]),
        ]),
      );
    }
  };

  const makeFilterChip = (id: "all" | "cx" | "fi", label: string) => {
    const btn = h("button", {
      type: "button",
      class: `ov-chip${id === hsFilter ? " is-on" : ""}`,
      onClick: () => {
        hsFilter = id;
        for (const item of chipBtns) item.btn.classList.toggle("is-on", item.id === hsFilter);
        renderHotspotRows();
      },
      text: label,
    }) as HTMLButtonElement;
    chipBtns.push({ id, btn });
    return btn;
  };

  renderHotspotRows();

  root.appendChild(
    h("section", { class: "ov-panel ov-hs-panel" }, [
      h("div", { class: "ov-phead" }, [
        h("span", { class: "ov-ptitle" }, [
          REPO_ICONS["alarm-bell"] ? h("img", { src: REPO_ICONS["alarm-bell"], alt: "", width: 17, height: 17, draggable: "false" }) : null,
          h("span", { text: t("overview.hotspots") }),
          h("span", { class: "ov-count-pill mono", text: fmtInt(hotspots.length) }),
        ]),
        hotspots.length
          ? h("div", { class: "ov-hs-chips" }, [
              makeFilterChip("all", isTh ? `ทั้งหมด (${hotspots.length})` : `All (${hotspots.length})`),
              makeFilterChip("cx", isTh ? "ซับซ้อน ≥ 30" : "Complexity ≥ 30"),
              makeFilterChip("fi", "Fan-In ≥ 25"),
            ])
          : null,
      ]),
      hotspots.length
        ? h("div", { class: "ov-table-wrap" }, [
            h("table", { class: "ov-table" }, [
              h("thead", {}, [
                h("tr", {}, [
                  h("th", { text: isTh ? "ระดับ" : "Risk" }),
                  h("th", { text: isTh ? "ไฟล์" : "File" }),
                  h("th", { text: "Fan-In" }),
                  h("th", { text: "Fan-Out" }),
                  h("th", { text: isTh ? "ความซับซ้อน" : "Complexity" }),
                  h("th", { text: isTh ? "ความร้อน" : "Heat" }),
                  h("th", { class: "ov-th-right", text: isTh ? "ทางลัด" : "Quick Action" }),
                ]),
              ]),
              tbodyEl,
            ]),
          ])
        : h("div", { class: "kpi-sub", text: t("overview.no_hotspots") }),
    ]),
  );

  return root;
}

const graphLangsCache = new Map<string, string[]>();
const graphCycleCountCache = new Map<string, number>();

async function renderWiring(token: number): Promise<HTMLElement> {
  const graphReq: Record<string, unknown> = {
    slug: state.activeSlug,
    section: "graph",
    page: 1,
    page_size: 400,
  };
  if (state.graphLang) graphReq.language = state.graphLang;
  if (state.graphStatus) graphReq.status = state.graphStatus;
  const res = await callAppTool<GraphPayload & AnyPayload>("undocy_app_project_data", graphReq);
  if (token !== state.renderToken) return h("div");
  if (!res.ok) {
    if (isIrMissingError(res.error, state.activeSlug)) {
      return renderIrMissingState(state.activeSlug, state.lang === "th" ? "ผังการเชื่อมโยง" : "Wiring");
    }
    return errBox(res.error || t("status.unavailable"));
  }

  const detectedLangs = [...new Set(res.nodes.map((n) => n.language).filter(Boolean))].sort(
    (a, b) => a.localeCompare(b),
  );
  if (!state.graphLang && !state.graphStatus && detectedLangs.length) {
    graphLangsCache.set(state.activeSlug, detectedLangs);
  }
  const langs = [...new Set([...(graphLangsCache.get(state.activeSlug) ?? detectedLangs), ...(state.graphLang ? [state.graphLang] : [])])].sort(
    (a, b) => a.localeCompare(b),
  );
  const cycleNodeSet = new Set<string>();
  for (const ring of res.cycles || []) {
    if (Array.isArray(ring)) {
      for (const id of ring) cycleNodeSet.add(id);
    }
  }
  for (const e of res.edges || []) {
    if (e.in_cycle) {
      cycleNodeSet.add(e.from);
      cycleNodeSet.add(e.to);
    }
  }
  const rawStatusCounts = res.raw_status_counts || {};
  const backendCycleCount =
    typeof rawStatusCounts.cycle === "number"
      ? rawStatusCounts.cycle
      : typeof res.cycle_count === "number"
        ? res.cycle_count
        : null;
  if (backendCycleCount !== null) {
    graphCycleCountCache.set(state.activeSlug, backendCycleCount);
  } else if (!state.graphLang && !state.graphStatus) {
    graphCycleCountCache.set(state.activeSlug, cycleNodeSet.size);
  }
  const displayCycleCount =
    backendCycleCount ?? graphCycleCountCache.get(state.activeSlug) ?? cycleNodeSet.size;
  const displayTotalNodes = Number(res.total_nodes || res.nodes.length);

  const filteredNodes = res.nodes.filter((n) => {
    if (state.graphLang && n.language !== state.graphLang) return false;
    if (state.graphStatus === "cycle") return cycleNodeSet.has(n.id);
    // Server maps `ir.dead_exports` (<file>:<symbol>) onto owning file nodes without mutating wiring_status.
    if (state.graphStatus === "dead_export") return true;
    if (state.graphStatus && n.wiring_status !== state.graphStatus) return false;
    return true;
  });
  const kept = new Set(filteredNodes.map((n) => n.id));
  const filteredEdges = res.edges.filter((e) => kept.has(e.from) && kept.has(e.to));
  const filteredCycles = (res.cycles || []).filter((ring) => ring.some((id) => kept.has(id)));

  const isTh = state.lang === "th";
  const root = h("div", { class: "stage-inner wiring-stage-inner" });
  const chips = h("div", { class: "chips wc-chips" });
  chips.appendChild(
    h("button", {
      type: "button",
      class: "chip",
      "aria-pressed": !state.graphLang && !state.graphStatus ? "true" : "false",
      onClick: () => {
        state.graphLang = "";
        state.graphStatus = "";
        scheduleSavePrefs();
        void render();
      },
      text: `${t("wiring.all")} ${fmtInt(displayTotalNodes)}`,
    }),
  );
  for (const lang of langs) {
    chips.appendChild(
      h("button", {
        type: "button",
        class: "chip",
        "aria-pressed": state.graphLang === lang ? "true" : "false",
        onClick: () => {
          state.graphLang = state.graphLang === lang ? "" : lang;
          scheduleSavePrefs();
          void render();
        },
        text: lang,
      }),
    );
  }
  for (const [key, labelKey] of [
    ["wired", "wiring.wired"],
    ["cycle", "wiring.cycle"],
    ["orphan_file", "wiring.orphan"],
    ["dead_export", "wiring.dead"],
    ["test_only", "wiring.test"],
  ]) {
    chips.appendChild(
      h("button", {
        type: "button",
        class: `chip${key === "cycle" ? " wc-chip-cyc" : ""}`,
        "aria-pressed": state.graphStatus === key ? "true" : "false",
        onClick: () => {
          state.graphStatus = state.graphStatus === key ? "" : key;
          scheduleSavePrefs();
          void render();
        },
        text: key === "cycle" ? `${t(labelKey)} ${fmtInt(displayCycleCount)}` : t(labelKey),
      }),
    );
  }

  root.appendChild(chips);

  // Default Option C: Ultra-thin orthogonal Trunk-Bus Circuit Cockpit.
  if (state.graphViewMode === "circuit") {
    const circuit = buildWiringCircuitCockpit(filteredNodes, filteredEdges, {
      h,
      svgEl,
      clear,
      t,
      lang: state.lang,
      projectRoot: res.project_root,
      loadedNodesCount: res.nodes.length,
      totalNodesRaw: res.total_nodes,
      truncated: Boolean(res.truncated || (typeof res.filtered_nodes === "number" && res.filtered_nodes > res.nodes.length)),
      cycles: filteredCycles,
      initialNodeId: state.selectedNodeId,
      initialHistory: state.wiringHistory,
      onHistoryChange: (nextHist) => {
        state.wiringHistory = nextHist;
      },
      onBackUnavailable: (targetId) => {
        state.selectedNodeId = targetId;
        state.graphLang = "";
        state.graphStatus = "";
        scheduleSavePrefs();
        void render();
      },
      hasActiveFilters: Boolean(state.graphLang || state.graphStatus),
      onResetFilters: () => {
        state.graphLang = "";
        state.graphStatus = "";
        scheduleSavePrefs();
        void render();
      },
      onOpenFile: (projRoot, file, line) => void openSourceFile(projRoot, file, line),
      onCopy: (txt, lbl) => void copyReviewText(txt, lbl),
      onSelectionChange: (nodeId) => {
        state.selectedNodeId = nodeId;
        scheduleSavePrefs();
      },
      onSwitchToFullCanvas: () => {
        state.graphViewMode = "canvas";
        scheduleSavePrefs();
        void render();
      },
    });
    root.appendChild(circuit);
    return root;
  }

  // Module-level Conduit dependency map (replaces legacy 2D spaghetti canvas).
  const conduit = buildConduitMap(filteredNodes, filteredEdges, {
    h,
    svgEl,
    clear,
    lang: state.lang,
    projectRoot: res.project_root,
    loadedNodesCount: res.nodes.length,
    totalNodesRaw: res.total_nodes,
    truncated: Boolean(res.truncated || (typeof res.filtered_nodes === "number" && res.filtered_nodes > res.nodes.length)),
    cycles: filteredCycles,
    initialNodeId: state.selectedNodeId,
    initialColorway: state.conduitColorway,
    onColorwayChange: (next) => {
      state.conduitColorway = next;
      scheduleSavePrefs();
    },
    hasActiveFilters: Boolean(state.graphLang || state.graphStatus),
    onResetFilters: () => {
      state.graphLang = "";
      state.graphStatus = "";
      scheduleSavePrefs();
      void render();
    },
    onBackToCircuit: () => {
      state.graphViewMode = "circuit";
      scheduleSavePrefs();
      void render();
    },
    onJumpToNode: (nodeId) => {
      state.selectedNodeId = nodeId;
      state.graphViewMode = "circuit";
      scheduleSavePrefs();
      void render();
    },
    onOpenFile: (projRoot, file, line) => void openSourceFile(projRoot, file, line),
    onCopy: (txt, lbl) => void copyReviewText(txt, lbl),
  });
  state.cleanup.push(() => conduit.dispose());
  root.appendChild(conduit.element);
  return root;
}

async function renderAudit(token: number): Promise<HTMLElement> {
  const res = await callAppTool<AnyPayload>("undocy_app_project_data", {
    slug: state.activeSlug,
    section: "audit",
    category: state.auditCat,
    query: state.auditQuery,
    page: state.auditPage,
    page_size: 25,
  });
  if (token !== state.renderToken) return h("div");
  if (!res.ok) return errBox(res.error || t("status.unavailable"));

  const isTh = state.lang === "th";
  const counts = (res.counts || {}) as Record<string, number>;
  const items = (res.items || []) as Array<Record<string, unknown>>;
  const root = h("div", { class: "stage-inner audit-stage-inner" });

  const chips = h("div", { class: "chips" });
  for (const cat of AUDIT_CATS) {
    const cnt = fmtInt(counts[cat.id] ?? 0);
    chips.appendChild(
      h("button", {
        type: "button",
        class: "chip",
        "aria-pressed": state.auditCat === cat.id ? "true" : "false",
        onClick: () => {
          state.auditCat = cat.id;
          state.auditPage = 1;
          scheduleSavePrefs();
          void render();
        },
        text: cat.id === "duplicate_blocks"
          ? `${t(cat.key)} ${cnt} ${isTh ? "กลุ่ม" : "groups"}`
          : `${t(cat.key)} ${cnt}`,
      }),
    );
  }
  root.appendChild(chips);

  const search = h("input", {
    class: "input",
    type: "search",
    placeholder: t("audit.filter_placeholder"),
    value: state.auditQuery,
    onKeydown: (ev: KeyboardEvent) => {
      if (ev.key === "Enter") {
        state.auditQuery = (ev.target as HTMLInputElement).value;
        state.auditPage = 1;
        scheduleSavePrefs();
        void render();
      }
    },
    onSearch: (ev: Event) => {
      const next = (ev.target as HTMLInputElement).value;
      if (!next && state.auditQuery) {
        state.auditQuery = "";
        state.auditPage = 1;
        scheduleSavePrefs();
        void render();
      }
    },
  });
  root.appendChild(h("div", { class: "row" }, [search]));

  if (state.auditCat === "duplicate_blocks" && Number(counts.duplicate_blocks ?? 0) > 0) {
    root.appendChild(
      h("div", {
        class: "audit-summary-note mono",
        text: isTh
          ? `พบ ${fmtInt(counts.duplicate_blocks)} กลุ่มโค้ดซ้ำ (${fmtInt(res.total || 0)} แถวตำแหน่งที่พบ)`
          : `${fmtInt(counts.duplicate_blocks)} duplicate groups (${fmtInt(res.total || 0)} occurrence rows)`,
      }),
    );
  }

  if (!items.length) {
    if (state.auditQuery.trim()) {
      root.appendChild(
        h("div", { class: "empty empty-mock-notice" }, [
          h("strong", { text: isTh ? "ไม่พบรายการที่ตรงคำค้น" : "No findings match your search" }),
          h("span", {
            text: isTh
              ? `ไม่พบข้อมูลที่ตรงกับ "${state.auditQuery.trim()}"`
              : `No items match "${state.auditQuery.trim()}".`,
          }),
          h("button", {
            type: "button",
            class: "btn btn-sm",
            onClick: () => {
              state.auditQuery = "";
              state.auditPage = 1;
              scheduleSavePrefs();
              void render();
            },
            text: t("actions.clear"),
          }),
        ]),
      );
      return root;
    }
    root.appendChild(h("div", { class: "empty" }, [h("strong", { text: t("audit.clean_title") }), t("audit.clean_detail")]));
    return root;
  }

  const keys =
    state.auditCat === "secret_findings"
      ? ["rule_id", "variable_name", "file", "line", "length", "masked_hint"]
      : Object.keys(items[0]).length <= 7
        ? Object.keys(items[0])
        : Object.keys(items[0]).slice(0, 6);
  root.appendChild(
    h("div", { class: "table-wrap" }, [
      h("table", {}, [
        h("thead", {}, [h("tr", {}, keys.map((k) => h("th", { text: k })))]),
        h(
          "tbody",
          {},
          items.map((row) =>
            h(
              "tr",
              {},
              keys.map((k) => {
                const raw = row[k];
                const txt = Array.isArray(raw) ? raw.join(" → ") : String(raw ?? "");
                if (k === "masked_hint") {
                  return h("td", {}, [h("span", { class: "badge tint-err", text: "[REDACTED]" })]);
                }
                if (k === "severity") {
                  const tone = txt === "high" || txt === "critical" ? "err" : txt === "medium" ? "warn" : "info";
                  return h("td", {}, [h("span", { class: `badge tint-${tone}`, text: txt })]);
                }
                return h("td", { class: "mono", text: txt });
              }),
            ),
          ),
        ),
      ]),
    ]),
  );

  const auditPager = pager(Number(res.page || 1), Number(res.pages || 1), Number(res.total || 0), (p) => {
    state.auditPage = p;
    scheduleSavePrefs();
    void render();
  });
  auditPager.classList.add("audit-pager");
  root.appendChild(auditPager);
  return root;
}

async function renderContracts(token: number): Promise<HTMLElement> {
  const res = await callAppTool<AnyPayload>("undocy_app_project_data", {
    slug: state.activeSlug,
    section: "contracts",
    category: state.contractCat,
    query: state.contractQuery,
    page: state.contractPage,
    page_size: 25,
  });
  if (token !== state.renderToken) return h("div");
  if (!res.ok) return errBox(res.error || t("status.unavailable"));

  const isTh = state.lang === "th";
  const counts = (res.counts || {}) as Record<string, number>;
  const items = (res.items || []) as Array<Record<string, unknown>>;
  const drift = (res.config_drift || {}) as Record<string, string[]>;
  const root = h("div", { class: "stage-inner contracts-stage-inner" });

  const combinedContractTotal =
    typeof counts.all === "number"
      ? counts.all
      : Number(counts.entities || 0) +
        Number(counts.routes || 0) +
        Number(counts.config_keys || 0) +
        Number(counts.external_systems || 0);
  const chips = h("div", { class: "chips" });
  for (const cat of CONTRACT_CATS) {
    const catCount = cat.id === "all" ? combinedContractTotal : Number(counts[cat.id] ?? 0);
    chips.appendChild(
      h("button", {
        type: "button",
        class: "chip",
        "aria-pressed": state.contractCat === cat.id ? "true" : "false",
        onClick: () => {
          state.contractCat = cat.id;
          state.contractPage = 1;
          scheduleSavePrefs();
          void render();
        },
        text: `${t(cat.key)} ${fmtInt(catCount)}`,
      }),
    );
  }
  root.appendChild(chips);

  const contractSearch = h("input", {
    class: "input",
    type: "search",
    placeholder: t("contracts.filter_placeholder"),
    value: state.contractQuery,
    onKeydown: (ev: KeyboardEvent) => {
      if (ev.key === "Enter") {
        state.contractQuery = (ev.target as HTMLInputElement).value;
        state.contractPage = 1;
        scheduleSavePrefs();
        void render();
      }
    },
    onSearch: (ev: Event) => {
      const next = (ev.target as HTMLInputElement).value;
      if (!next && state.contractQuery) {
        state.contractQuery = "";
        state.contractPage = 1;
        scheduleSavePrefs();
        void render();
      }
    },
  });
  root.appendChild(h("div", { class: "row" }, [contractSearch]));

  if (items.length) {
    root.appendChild(
      h("div", { class: "table-wrap" }, [
        h("table", {}, [
          h("thead", {}, [
            h("tr", {}, [h("th", { text: t("contracts.col_name") }), h("th", { text: t("contracts.col_kind") }), h("th", { text: t("contracts.col_location") })]),
          ]),
          h(
            "tbody",
            {},
            items.map((row) => {
              const detectedIn = Array.isArray(row.detected_in)
                ? row.detected_in.join(", ")
                : typeof row.detected_in === "string"
                  ? row.detected_in
                  : "";
              const location = row.file
                ? `${row.file}:${row.line || 0}`
                : Array.isArray(row.read_in_files) && row.read_in_files.length
                  ? row.read_in_files.join(", ")
                  : detectedIn;
              const kindText = String(
                row.kind ??
                  row.method ??
                  row.category ??
                  (row.in_env_template === true ? "in .env.example" : row.in_env_template === false ? "missing .env" : ""),
              );
              const contractKind = String(row.contract_kind || "").trim();
              return h("tr", {}, [
                h("td", { class: "mono", text: String(row.name ?? row.key ?? row.path ?? row.id ?? "") }),
                h("td", {}, [
                  state.contractCat === "all" && contractKind
                    ? h("span", { class: "badge tint-info mono contract-kind-pill", text: contractKind })
                    : null,
                  kindText,
                ]),
                h("td", {
                  class: "mono",
                  text: location,
                }),
              ]);
            }),
          ),
        ]),
      ]),
    );
    const contractsPager = pager(Number(res.page || 1), Number(res.pages || 1), Number(res.total || 0), (p) => {
      state.contractPage = p;
      scheduleSavePrefs();
      void render();
    });
    contractsPager.classList.add("contracts-pager");
    root.appendChild(contractsPager);
  } else if (state.contractQuery.trim()) {
    root.appendChild(
      h("div", { class: "empty empty-mock-notice" }, [
        h("strong", { text: isTh ? "ไม่พบรายการที่ตรงคำค้น" : "No contracts match your search" }),
        h("span", {
          text: isTh
            ? `ไม่พบข้อมูลที่ตรงกับ "${state.contractQuery.trim()}"`
            : `No items match "${state.contractQuery.trim()}".`,
        }),
        h("button", {
          type: "button",
          class: "btn btn-sm",
          onClick: () => {
            state.contractQuery = "";
            state.contractPage = 1;
            scheduleSavePrefs();
            void render();
          },
          text: t("actions.clear"),
        }),
      ]),
    );
  } else {
    root.appendChild(h("div", { class: "empty" }, [h("strong", { text: t("contracts.empty_title") }), t("contracts.empty_detail")]));
  }

  root.appendChild(
    h("section", { class: "panel" }, [
      h("h3", { class: "panel-title", text: t("contracts.drift") }),
      h("div", { class: "row" }, [
        h("span", { class: "badge tint-warn", text: t("contracts.missing_env", { n: (drift.missing_in_env_example || []).length }) }),
        h("span", { class: "badge tint-info", text: t("contracts.unused_env", { n: (drift.unused_in_env_example || []).length }) }),
        h("span", { class: "badge tint-warn", text: t("contracts.unused_deps", { n: (drift.declared_unused_deps || []).length }) }),
        h("span", { class: "badge tint-err", text: t("contracts.ports", { n: (drift.exposed_ports || []).length }) }),
      ]),
    ]),
  );
  return root;
}

function buildAddRepoCard(): HTMLElement {
  const isTh = state.lang === "th";
  const btn = h(
    "button",
    {
      type: "button",
      class: "add-repo-card",
      "aria-label": isTh ? "เพิ่มโปรเจกต์ในเครื่องเข้า Undocy Hub" : "Add local repository to Undocy Hub",
      title: isTh ? "เลือกหรือวางพาธโฟลเดอร์โปรเจกต์ในเครื่อง" : "Pick or paste a local repository folder path",
      onClick: () => {
        playTabClickSfx();
        openAddProjectModal();
      },
    },
    [
      h("span", { class: "add-repo-plus", "aria-hidden": "true" }, [
        svgEl("svg", { viewBox: "0 0 28 28", fill: "none", stroke: "currentColor", "stroke-width": 2.2, "stroke-linecap": "round" }, [
          svgEl("path", { d: "M14 5v18" }),
          svgEl("path", { d: "M5 14h18" }),
        ]),
      ]),
      h("span", { class: "add-repo-title", text: isTh ? "เพิ่มโปรเจกต์ในเครื่อง" : "Add Local Repo" }),
      h("span", {
        class: "add-repo-sub",
        text: isTh ? "สร้างโฟลเดอร์วิเคราะห์ใน Hub และสแกนทันที" : "Register workspace in Hub & scan now",
      }),
    ],
  );
  return btn;
}

function openAddProjectModal(): void {
  const existing = document.getElementById("add-project-modal-backdrop");
  if (existing) existing.remove();
  const isTh = state.lang === "th";
  let busy = false;

  const close = () => {
    window.removeEventListener("keydown", onKey);
    backdrop.remove();
  };
  const onKey = (ev: KeyboardEvent) => {
    if (ev.key === "Escape" && !busy) close();
  };

  const pathInput = h("input", {
    type: "text",
    id: "add-repo-path-input",
    class: "add-repo-input mono",
    placeholder: isTh ? "เช่น L:\\Tool\\MyRepo" : "e.g. L:\\Tool\\MyRepo",
    autocomplete: "off",
    spellcheck: "false",
  }) as HTMLInputElement;

  const scanCheck = h("input", {
    type: "checkbox",
    id: "add-repo-scan-check",
    checked: true,
  }) as HTMLInputElement;

  const statusLine = h("div", { class: "kpi-sub modal-err", hidden: true });
  const hintLine = h("div", {
    class: "add-repo-hint",
    text: isTh
      ? "ไม่แก้ไขไฟล์ต้นฉบับ — Undocy จะสร้างโฟลเดอร์ cache / reports / logs / history ไว้ใต้ Hub เท่านั้น"
      : "Source repo is never modified — Undocy creates cache / reports / logs / history strictly under Hub.",
  });

  const browseBtn = h("button", {
    type: "button",
    class: "btn",
    text: isTh ? "เลือกโฟลเดอร์…" : "Browse…",
  }) as HTMLButtonElement;

  const cancelBtn = h("button", {
    type: "button",
    class: "btn",
    onClick: () => { if (!busy) close(); },
    text: t("actions.cancel"),
  }) as HTMLButtonElement;

  const submitBtn = h("button", {
    type: "submit",
    class: "btn primary",
    text: isTh ? "เพิ่มโปรเจกต์" : "Add Repository",
  }) as HTMLButtonElement;

  browseBtn.addEventListener("click", async () => {
    if (busy) return;
    browseBtn.disabled = true;
    const origTxt = browseBtn.textContent;
    browseBtn.textContent = isTh ? "กำลังเปิด…" : "Opening…";
    statusLine.hidden = true;
    const res = await callAppTool<AnyPayload>("undocy_app_pick_folder", {});
    browseBtn.disabled = false;
    browseBtn.textContent = origTxt;
    if (!res.ok) {
      statusLine.textContent = res.error || (isTh ? "เปิดหน้าต่างเลือกโฟลเดอร์ไม่ได้ กรุณาวางพาธโดยตรง" : "Could not open folder picker; paste the path directly.");
      statusLine.hidden = false;
      pathInput.focus();
      return;
    }
    const picked = String(res.path || "").trim();
    if (picked) {
      pathInput.value = picked;
      pathInput.focus();
    }
  });

  const setBusy = (next: boolean) => {
    busy = next;
    pathInput.disabled = next;
    scanCheck.disabled = next;
    browseBtn.disabled = next;
    cancelBtn.disabled = next;
    submitBtn.disabled = next;
    submitBtn.textContent = next
      ? (scanCheck.checked ? (isTh ? "กำลังเพิ่มและสแกน…" : "Adding & scanning…") : (isTh ? "กำลังเพิ่ม…" : "Adding…"))
      : (isTh ? "เพิ่มโปรเจกต์" : "Add Repository");
  };

  const form = h("form", { class: "add-repo-form" }, [
    h("label", { class: "add-repo-label", for: "add-repo-path-input", text: isTh ? "พาธโฟลเดอร์โปรเจกต์ในเครื่อง" : "Local repository folder path" }),
    h("div", { class: "add-repo-path-row" }, [pathInput, browseBtn]),
    h("label", { class: "add-repo-check" }, [
      scanCheck,
      h("span", {
        text: isTh
          ? "วิเคราะห์โครงสร้างทันที (เติมข้อมูล Overview / Wiring / Audit / Contracts)"
          : "Scan structure immediately (populate Overview / Wiring / Audit / Contracts)",
      }),
    ]),
    hintLine,
    statusLine,
    h("div", { class: "modal-actions" }, [cancelBtn, submitBtn]),
  ]);

  form.addEventListener("submit", async (ev: Event) => {
    ev.preventDefault();
    if (busy) return;
    const raw = pathInput.value.trim();
    if (!raw) {
      statusLine.textContent = isTh ? "กรุณาเลือกหรือกรอกพาธโฟลเดอร์โปรเจกต์ก่อนครับ" : "Please choose or enter a repository folder path.";
      statusLine.hidden = false;
      pathInput.focus();
      return;
    }
    statusLine.hidden = true;
    setBusy(true);
    const res = await callAppTool<AnyPayload>("undocy_app_add_project", {
      path: raw,
      run_scan: scanCheck.checked,
    });
    if (!res.ok) {
      setBusy(false);
      statusLine.textContent = res.error || t("status.unavailable");
      statusLine.hidden = false;
      return;
    }
    const nextHub = res.hub as HubStatusPayload | undefined;
    if (nextHub && Array.isArray(nextHub.projects)) {
      state.hub = nextHub;
    }
    const addedSlug = String(res.slug || "");
    const filesScanned = Number(res.files_scanned || 0);
    const alreadyExists = Boolean(res.already_exists);
    const warnings = Array.isArray(res.warnings)
      ? (res.warnings as unknown[]).map((w) => String(w)).filter(Boolean)
      : [];
    if (addedSlug) {
      invalidateProjectCaches(addedSlug);
      if (addedSlug !== state.activeSlug) {
        resetRepoScopedFilters();
      }
      state.activeSlug = addedSlug;
      if (state.searchQuery.trim() && !matchProjects(state.searchQuery).some((p) => p.slug === addedSlug)) {
        state.searchQuery = "";
        if (globalSearch) globalSearch.value = "";
      }
    }
    close();
    syncChrome();
    flushSavePrefs();
    const fileWordEn = filesScanned === 1 ? "file" : "files";
    const baseMsg = alreadyExists
      ? (isTh ? `อัปเดตโปรเจกต์ที่มีอยู่แล้ว: ${addedSlug} (${filesScanned} ไฟล์)` : `Refreshed existing repo: ${addedSlug} (${filesScanned} ${fileWordEn})`)
      : (isTh ? `เพิ่ม ${addedSlug} เข้า Hub แล้ว (${filesScanned} ไฟล์)` : `Added ${addedSlug} to Hub (${filesScanned} ${fileWordEn})`);
    toast(warnings.length ? `${baseMsg} — ${warnings.join(" · ")}` : baseMsg, warnings.length > 0);
    void render();
  });

  const modal = h(
    "div",
    {
      class: "modal-card add-repo-modal-card",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": "add-repo-modal-title",
    },
    [
      h("div", { class: "modal-title", id: "add-repo-modal-title", text: isTh ? "เพิ่มโปรเจกต์ในเครื่อง (Local Repo)" : "Add Local Repository" }),
      form,
    ],
  );

  const backdrop = h(
    "div",
    {
      id: "add-project-modal-backdrop",
      class: "modal-backdrop",
      onClick: (ev: Event) => {
        if (ev.target === backdrop && !busy) close();
      },
    },
    [modal],
  );
  document.body.appendChild(backdrop);
  window.addEventListener("keydown", onKey);
  pathInput.focus();
}

function openDeleteModal(slug: string): void {
  if (isProtectedProject(slug)) {
    playSnapLockSfx();
    toast(
      state.lang === "th"
        ? "ล็อกไว้ครับ! โปรเจกต์ undocy ห้ามลบ — ยังไงก็ต้องดู 🔒"
        : "Locked! The undocy repo cannot be deleted — you have to keep looking at it 🔒",
    );
    return;
  }
  const existing = document.getElementById("delete-modal-backdrop");
  if (existing) existing.remove();
  const isTh = state.lang === "th";
  const hubRoot = (state.hub?.hub_root || "workspaces").replace(/\/+$/, "");
  const workspaceDir = `${hubRoot}/${slug}`;
  let busy = false;

  const close = () => {
    window.removeEventListener("keydown", onKey);
    backdrop.remove();
  };
  const onKey = (ev: KeyboardEvent) => {
    if (ev.key === "Escape" && !busy) close();
  };

  const cancelBtn = h("button", {
    type: "button",
    class: "btn",
    onClick: () => { if (!busy) close(); },
    text: t("actions.cancel"),
  }) as HTMLButtonElement;
  const confirmBtn = h("button", {
    type: "button",
    class: "btn danger danger-solid",
    text: isTh ? "ยืนยัน" : "Confirm Delete",
  }) as HTMLButtonElement;

  const statusLine = h("div", { class: "kpi-sub modal-err", hidden: true });

  confirmBtn.addEventListener("click", async () => {
    if (busy) return;
    busy = true;
    cancelBtn.disabled = true;
    confirmBtn.disabled = true;
    confirmBtn.textContent = isTh ? "กำลังลบ…" : "Deleting…";
    statusLine.hidden = true;
    const res = await callAppTool<AnyPayload>("undocy_app_delete_project", {
      slug,
      confirm: true,
    });
    if (!res.ok) {
      busy = false;
      cancelBtn.disabled = false;
      confirmBtn.disabled = false;
      confirmBtn.textContent = isTh ? "ยืนยัน" : "Confirm Delete";
      const errMsg = res.error || t("status.unavailable");
      statusLine.textContent = errMsg;
      statusLine.hidden = false;
      toast(isTh ? `ลบไม่สำเร็จ: ${errMsg}` : `Delete failed: ${errMsg}`, true);
      return;
    }
    const nextHub = res.hub as HubStatusPayload | undefined;
    if (nextHub && Array.isArray(nextHub.projects)) {
      state.hub = nextHub;
    } else if (state.hub) {
      state.hub.projects = state.hub.projects.filter((p) => p.slug !== slug);
      state.hub.project_count = state.hub.projects.length;
    }
    invalidateProjectCaches(slug);
    if (prunePins()) scheduleSavePrefs();
    if (state.activeSlug === slug) {
      state.activeSlug = "";
      state.selectedReport = "";
      state.logsQuery = "";
      state.logsPage = 1;
      state.view = "home";
    }
    close();
    syncChrome();
    toast(isTh ? `ลบ ${slug} และ Log เรียบร้อยแล้ว` : `Deleted ${slug} and its logs`);
    void render();
  });

  const modal = h("div", { class: "modal-card", role: "alertdialog", "aria-modal": "true", "aria-labelledby": "del-modal-title" }, [
    h("div", { class: "modal-hero-32", "aria-hidden": "true" }, [
      h("img", {
        class: "modal-hero-img",
        src: DOG_DELETE_ICON,
        alt: "",
        draggable: "false",
      }),
    ]),
    h("div", { class: "modal-head" }, [
      h("h3", { id: "del-modal-title", class: "modal-title", text: isTh ? `ลบโปรเจกต์ "${slug}"` : `Delete "${slug}"` }),
    ]),
    h("p", {
      class: "modal-desc",
      text: isTh
        ? "ระบบจะลบโฟลเดอร์วิเคราะห์ทั้งหมดของโปรเจกต์นี้ออกจาก Undocy Hub รวมถึง cache, reports, history และ logs/analysis.jsonl"
        : "This permanently removes the analyzed workspace folder from Undocy Hub, including cache, reports, history, and logs/analysis.jsonl.",
    }),
    h("div", { class: "modal-rows" }, [
      h("div", { class: "modal-row" }, [
        h("span", { class: "badge tint-err", text: isTh ? "ที่จะลบ" : "Will delete" }),
        h("span", { class: "mono modal-path", text: workspaceDir }),
      ]),
    ]),
    statusLine,
    h("div", { class: "modal-actions" }, [cancelBtn, confirmBtn]),
  ]);

  const backdrop = h("div", {
    id: "delete-modal-backdrop",
    class: "modal-backdrop",
    onClick: (ev: Event) => {
      if (ev.target === backdrop && !busy) close();
    },
  }, [modal]);

  document.body.appendChild(backdrop);
  window.addEventListener("keydown", onKey);
  cancelBtn.focus();
}

async function renderReports(token: number): Promise<HTMLElement> {
  const isTh = state.lang === "th";
  const root = h("div", { class: "stage-inner" });

  const subtabs = h("div", { class: "chips subtabs", role: "tablist" }, [
    h("button", {
      type: "button",
      class: "chip",
      role: "tab",
      "aria-selected": state.reportsSubtab === "docs" ? "true" : "false",
      "aria-pressed": state.reportsSubtab === "docs" ? "true" : "false",
      onClick: () => {
        state.reportsSubtab = "docs";
        scheduleSavePrefs();
        void render();
      },
      text: isTh ? "ไฟล์รายงาน" : "Reports",
    }),
    h("button", {
      type: "button",
      class: "chip",
      role: "tab",
      "aria-selected": state.reportsSubtab === "logs" ? "true" : "false",
      "aria-pressed": state.reportsSubtab === "logs" ? "true" : "false",
      onClick: () => {
        state.reportsSubtab = "logs";
        scheduleSavePrefs();
        void render();
      },
      text: isTh ? "ประวัติการวิเคราะห์ (Log)" : "Analysis Logs",
    }),
    h("button", {
      type: "button",
      class: "chip",
      role: "tab",
      "aria-selected": state.reportsSubtab === "review" ? "true" : "false",
      "aria-pressed": state.reportsSubtab === "review" ? "true" : "false",
      onClick: () => {
        state.reportsSubtab = "review";
        state.reviewPage = 1;
        scheduleSavePrefs();
        void render();
      },
      text: t("review.tab"),
    }),
  ]);
  root.appendChild(subtabs);

  if (state.reportsSubtab === "review") {
    return renderDeepReviewTab(token, root);
  }

  if (state.reportsSubtab === "logs") {
    root.classList.add("logs-stage-inner");
    const logRes = await callAppTool<AnyPayload>("undocy_app_read_logs", {
      slug: state.activeSlug,
      query: state.logsQuery,
      page: state.logsPage,
      page_size: 25,
    });
    if (token !== state.renderToken) return h("div");
    if (!logRes.ok) {
      root.appendChild(errBox(logRes.error || t("status.unavailable")));
      return root;
    }
    const items = (logRes.items || []) as Array<Record<string, unknown>>;
    const logPath = String(logRes.log_path || `workspaces/${state.activeSlug}/logs/analysis.jsonl`);
    const exists = Boolean(logRes.exists);

    const search = h("input", {
      class: "input",
      type: "search",
      placeholder: t("reports.logs_filter_placeholder"),
      value: state.logsQuery,
      onKeydown: (ev: KeyboardEvent) => {
        if (ev.key === "Enter") {
          state.logsQuery = (ev.target as HTMLInputElement).value;
          state.logsPage = 1;
          scheduleSavePrefs();
          void render();
        }
      },
      onSearch: (ev: Event) => {
        const next = (ev.target as HTMLInputElement).value;
        if (!next && state.logsQuery) {
          state.logsQuery = "";
          state.logsPage = 1;
          scheduleSavePrefs();
          void render();
        }
      },
    });
    root.appendChild(
      h("section", { class: "panel" }, [
        h("div", { class: "panel-head" }, [
          h("h3", { class: "panel-title", text: isTh ? `บันทึก (${fmtInt(logRes.total || 0)})` : `Events (${fmtInt(logRes.total || 0)})` }),
          h("span", { class: "mono kpi-sub log-path-pill", text: logPath }),
          h("span", { class: "spacer" }),
          h("button", { type: "button", class: "btn btn-compact", onClick: () => void render(), text: t("actions.refresh") }),
        ]),
        h("div", { class: "row" }, [search]),
      ]),
    );

    if (!items.length) {
      root.appendChild(
        h("div", { class: "empty" }, [
          h("strong", { text: exists ? (isTh ? "ไม่พบรายการที่ตรงกับคำค้น" : "No matching log events") : (isTh ? "ยังไม่มีไฟล์ Log สำหรับโปรเจกต์นี้" : "No analysis log yet") }),
          exists
            ? (isTh ? "ลองล้างคำค้นเพื่อดูประวัติทั้งหมด" : "Clear the filter to view all recorded events.")
            : (isTh ? "รันสแกนหรือ export report โปรเจกต์นี้อีกครั้งเพื่อเริ่มบันทึก Log ลง logs/analysis.jsonl" : "Run a scan or export report on this repo to start recording events into logs/analysis.jsonl."),
        ]),
      );
      return root;
    }

    root.appendChild(
      h("div", { class: "table-wrap" }, [
        h("table", {}, [
          h("thead", {}, [
            h("tr", {}, [
              h("th", { class: "nowrap-cell", text: isTh ? "เวลา (UTC)" : "Time (UTC)" }),
              h("th", { class: "nowrap-cell", text: isTh ? "เหตุการณ์" : "Event" }),
              h("th", { class: "nowrap-cell", text: isTh ? "เครื่องมือ" : "Tool" }),
              h("th", { class: "num", text: isTh ? "คะแนน" : "Score" }),
              h("th", { class: "num", text: isTh ? "ไฟล์" : "Files" }),
              h("th", { class: "num", text: isTh ? "ใช้เวลา" : "Dur" }),
              h("th", { class: "nowrap-cell", text: isTh ? "สถานะ" : "Status" }),
              h("th", { text: isTh ? "รายละเอียด" : "Details" }),
            ]),
          ]),
          h(
            "tbody",
            {},
            items.map((row) => {
              const st = String(row.status || "ok");
              const stLower = st.toLowerCase();
              const tone =
                stLower === "error" || stLower === "err" || stLower === "fail" || stLower === "failed"
                  ? "err"
                  : stLower === "warn" || stLower === "warning"
                    ? "warn"
                    : stLower === "info" || stLower === "running"
                      ? "info"
                      : "ok";
              const delta = row.health_delta;
              const scoreTxt = delta === null || delta === undefined
                ? `${Number(row.health_score ?? 0)}`
                : `${Number(row.health_score ?? 0)} (${Number(delta) >= 0 ? "+" : ""}${Number(delta)})`;
              return h("tr", {}, [
                h("td", { class: "mono nowrap-cell", text: String(row.ts || "").replace("T", " ").replace("Z", "") }),
                h("td", { class: "mono nowrap-cell", text: String(row.event || "") }),
                h("td", { class: "mono nowrap-cell", text: String(row.tool || "") }),
                h("td", { class: "num", text: scoreTxt }),
                h("td", { class: "num", text: fmtInt(row.files_scanned ?? 0) }),
                h("td", { class: "num", text: `${fmtInt(row.duration_ms ?? 0)}ms` }),
                h("td", { class: "nowrap-cell" }, [h("span", { class: `badge log-status-badge is-${tone}`, text: st })]),
                h("td", { class: "mono", text: String(row.message || "") }),
              ]);
            }),
          ),
        ]),
      ]),
    );
    const logsPager = pager(Number(logRes.page || 1), Number(logRes.pages || 1), Number(logRes.total || 0), (p) => {
      state.logsPage = p;
      scheduleSavePrefs();
      void render();
    });
    logsPager.classList.add("logs-pager");
    root.appendChild(logsPager);
    return root;
  }

  const res = await callAppTool<AnyPayload>("undocy_app_project_data", {
    slug: state.activeSlug,
    section: "reports",
  });
  if (token !== state.renderToken) return h("div");
  if (!res.ok) {
    root.appendChild(errBox(res.error || t("status.unavailable")));
    return root;
  }

  const list = (res.reports || []) as Array<{ name: string; size: number; kind: string }>;
  const docs = list.filter((r) => r.kind === "doc");

  if (!docs.length) {
    root.appendChild(h("div", { class: "empty" }, [h("strong", { text: t("reports.empty_title") }), t("reports.empty_detail")]));
    return root;
  }
  if (!state.selectedReport || !docs.some((d) => d.name === state.selectedReport)) {
    state.selectedReport = docs.find((d) => d.name === "AI_CONTEXT.md")?.name || docs[0].name;
  }

  const listEl = h(
    "div",
    { class: "report-list" },
    docs.map((d) =>
      h(
        "button",
        {
          type: "button",
          class: "report-item",
          "aria-current": d.name === state.selectedReport ? "true" : "false",
          onClick: () => {
            state.selectedReport = d.name;
            scheduleSavePrefs();
            void render();
          },
        },
        [h("span", { text: d.name }), h("span", { text: fmtBytes(d.size) })],
      ),
    ),
  );
  root.appendChild(h("section", { class: "panel" }, [h("h3", { class: "panel-title", text: t("reports.heading", { n: docs.length }) }), listEl]));

  const fileRes = await callAppTool<AnyPayload>("undocy_app_read_report", {
    slug: state.activeSlug,
    name: state.selectedReport,
  });
  if (token !== state.renderToken) return h("div");
  if (!fileRes.ok) {
    root.appendChild(errBox(fileRes.error || t("status.unavailable")));
    return root;
  }
  const text = String(fileRes.text || "");
  root.appendChild(
    h("section", { class: "panel" }, [
      h("div", { class: "panel-head" }, [
        h("span", { class: "mono", text: String(fileRes.name || "") }),
        h("span", { class: "badge tint-accent", text: fmtBytes(fileRes.size) }),
        fileRes.name === "AI_CONTEXT.md"
          ? h("span", {
              class: `badge ${Number(fileRes.size) > 10240 ? "tint-warn" : "tint-ok"}`,
              text: `${fmtBytes(fileRes.size)} / 10 KB`,
            })
          : null,
        h("span", { class: "spacer" }),
        h("button", {
          type: "button",
          class: "btn primary",
          onClick: async () => {
            const ok = await copyToClipboard(text);
            toast(ok ? t("status.copied", { name: String(fileRes.name || "") }) : t("status.clipboard_unavailable"), !ok);
          },
          text: t("actions.copy"),
        }),
      ]),
      h("pre", { class: "pre", text }),
    ]),
  );
  return root;
}

function openProjectReview(p: ProjectSummary): void {
  playTabClickSfx();
  const changingRepo = p.slug !== state.activeSlug;
  state.activeSlug = p.slug;
  if (changingRepo) {
    resetRepoScopedFilters();
  } else {
    state.selectedNodeId = "";
    state.auditPage = 1;
    state.contractPage = 1;
    state.selectedReport = "";
    state.reviewPage = 1;
  }
  state.reportsSubtab = "review";
  state.view = "reports";
  syncChrome();
  scheduleSavePrefs();

  if (!p.has_review && !state.reviewRunning) {
    void runDeepReviewNow();
    return;
  }
  void render();
}

async function runDeepReviewNow(): Promise<void> {
  if (!state.activeSlug || state.reviewRunning) return;
  state.reviewRunning = true;
  toast(state.lang === "th" ? "กำลังรัน undocy-review…" : "Running undocy-review…");
  void render();
  try {
    const res = await callAppTool<AnyPayload>("undocy_app_run_review", {
      slug: state.activeSlug,
      mode: state.reviewMode,
    });
    if (!res.ok) {
      toast(res.error || t("status.unavailable"), true);
      return;
    }
    const nextHub = res.hub as HubStatusPayload | undefined;
    if (nextHub && Array.isArray(nextHub.projects)) {
      state.hub = nextHub;
      syncChrome();
    }
    const v = (res.verdict || {}) as Record<string, unknown>;
    const score = v.final_score ?? "—";
    const label = String(v.verdict || "DONE");
    const ms = fmtInt(res.duration_ms || 0);
    toast(
      state.lang === "th"
        ? `รีวิวเสร็จ (${ms} ms) · ${label} · ${score}/100`
        : `Review done (${ms} ms) · ${label} · ${score}/100`,
      Number(res.exit_code ?? 0) >= 2,
    );
  } finally {
    state.reviewRunning = false;
    state.reviewPage = 1;
    void render();
  }
}

interface ReviewGroupPinned {
  loc: string;
  tag: string;
  entropy?: string | null;
}
interface ReviewGroupCluster {
  fp: string;
  count: number;
  lines: string[];
  entropy?: string | null;
}
interface ReviewGroupSample {
  loc: string;
  entropy?: string | null;
}
interface ReviewRuleGroup {
  rule_id: string;
  severity: string;
  count: number;
  summary: string;
  sample_messages?: string[];
  pinned: ReviewGroupPinned[];
  clusters: ReviewGroupCluster[];
  cluster_total_hits: number;
  samples: ReviewGroupSample[];
  remaining_count: number;
}

function reviewSevClass(sev: string): string {
  const s = sev.toUpperCase();
  if (s === "CRITICAL" || s === "CRIT") return "crit";
  if (s === "HIGH") return "high";
  if (s === "MEDIUM" || s === "MED") return "med";
  if (s === "LOW") return "low";
  return "info";
}

function reviewSevRank(sev: string): number {
  const c = reviewSevClass(sev);
  return c === "crit" ? 0 : c === "high" ? 1 : c === "med" ? 2 : c === "low" ? 3 : 4;
}

function reviewPillarColorClass(score: number): string {
  if (score >= 75) return "is-ok";
  if (score >= 50) return "is-info";
  if (score >= 30) return "is-warn";
  return "is-crit";
}

function buildGuillocheRoseSvg(finalScore: number, verdictLabel: string, caption: string): SVGElement {
  const svg = svgEl("svg", {
    class: "rv-rose-svg",
    viewBox: "0 0 240 190",
    role: "img",
    "aria-label": `${finalScore}/100 ${verdictLabel}`,
  });
  const defs = svgEl("defs");
  const glow = svgEl("filter", { id: "rvGlowSoft" });
  glow.appendChild(svgEl("feGaussianBlur", { stdDeviation: "2.3", result: "b" }));
  const merge = svgEl("feMerge");
  merge.appendChild(svgEl("feMergeNode", { in: "b" }));
  merge.appendChild(svgEl("feMergeNode", { in: "SourceGraphic" }));
  glow.appendChild(merge);
  defs.appendChild(glow);

  const hubGlow = svgEl("radialGradient", { id: "rvHubGlow" });
  hubGlow.appendChild(svgEl("stop", { offset: "0%", "stop-color": "#44f2d8", "stop-opacity": "0.38" }));
  hubGlow.appendChild(svgEl("stop", { offset: "100%", "stop-color": "#44f2d8", "stop-opacity": "0" }));
  defs.appendChild(hubGlow);
  svg.appendChild(defs);

  const cx = 120;
  const cy = 90;
  svg.appendChild(svgEl("circle", { class: "rv-rose-ring", cx, cy, r: 76, fill: "none" }));
  svg.appendChild(svgEl("circle", { cx, cy, r: 52, fill: "url(#rvHubGlow)" }));

  const layers = [
    { cls: "rv-guilloche-1", petals: 5, amp: 18, phase: 0.0 },
    { cls: "rv-guilloche-2", petals: 6, amp: 14, phase: 0.42 },
    { cls: "rv-guilloche-3", petals: 5, amp: 16, phase: 0.78 },
  ];
  const baseR = 42 + (Math.max(0, Math.min(100, finalScore)) / 100) * 6;
  for (const lyr of layers) {
    const pts: string[] = [];
    const steps = 180;
    for (let i = 0; i <= steps; i++) {
      const ang = (i / steps) * Math.PI * 2;
      const r =
        baseR +
        lyr.amp * Math.cos(lyr.petals * ang + lyr.phase) +
        lyr.amp * 0.34 * Math.sin((lyr.petals - 2) * ang - lyr.phase * 1.6);
      const x = cx + r * Math.cos(ang);
      const y = cy + r * Math.sin(ang);
      pts.push(`${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`);
    }
    svg.appendChild(
      svgEl("path", {
        class: `rv-guilloche ${lyr.cls}`,
        d: `${pts.join(" ")} Z`,
        fill: "none",
        filter: "url(#rvGlowSoft)",
      }),
    );
  }

  svg.appendChild(
    svgEl("text", {
      class: "rv-rose-score",
      x: cx,
      y: cy + 2,
      "text-anchor": "middle",
      text: String(Math.round(finalScore)),
    }),
  );
  svg.appendChild(
    svgEl("text", {
      class: `rv-rose-verdict is-${verdictLabel.toUpperCase() === "BLOCK" ? "crit" : finalScore >= 75 ? "ok" : "warn"}`,
      x: cx,
      y: cy + 19,
      "text-anchor": "middle",
      text: verdictLabel,
    }),
  );
  svg.appendChild(
    svgEl("text", {
      class: "rv-rose-cap",
      x: cx,
      y: 180,
      "text-anchor": "middle",
      text: caption,
    }),
  );
  return svg;
}

function clientGroupThreads(
  items: Array<Record<string, unknown>>,
): { groups: ReviewRuleGroup[]; severityCounts: Record<string, number>; totalFindings: number; dedupPct: number } {
  const sevCounts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const map = new Map<string, ReviewRuleGroup>();
  const fpMaps = new Map<string, Map<string, ReviewGroupCluster>>();
  for (const item of items) {
    const sev = String(item.severity || "INFO").toUpperCase();
    if (sev in sevCounts) sevCounts[sev] += 1;
    const ruleId = String(item.rule_id || "UNCLASSIFIED");
    const msg = String(item.message || item.title || "");
    const span = (item.span || {}) as Record<string, unknown>;
    const file = String(span.file || "");
    const line = Number(span.start_line || 0);
    const loc = file ? `${file}:${line}` : "";
    const low = msg.toLowerCase();
    const fpMatch = /fp=([0-9a-zA-Z_-]{4,24})/.exec(`${loc} ${msg}`);
    const entMatch = /entropy=([0-9.]{1,8})/.exec(msg);
    const entropy = entMatch ? `H=${entMatch[1]}` : null;
    let bucket = map.get(ruleId);
    if (!bucket) {
      const short = msg.split(";")[0].trim();
      bucket = {
        rule_id: ruleId,
        severity: sev,
        count: 0,
        summary: short.length > 140 ? `${short.slice(0, 137)}...` : short,
        pinned: [],
        clusters: [],
        cluster_total_hits: 0,
        samples: [],
        remaining_count: 0,
      };
      map.set(ruleId, bucket);
      fpMaps.set(ruleId, new Map());
    }
    bucket.count += 1;
    if (reviewSevRank(sev) < reviewSevRank(bucket.severity)) bucket.severity = sev;
    const pinTag =
      low.includes("private key") || low.includes("pem")
        ? "private key"
        : low.includes("prefix '") || low.includes('prefix "')
          ? "prefix match"
          : low.includes("password") || low.includes("passwd")
            ? "credential"
            : null;
    if (pinTag && bucket.pinned.length < 12) {
      bucket.pinned.push({ loc, tag: pinTag, entropy });
    } else if (fpMatch) {
      const cm = fpMaps.get(ruleId)!;
      let c = cm.get(fpMatch[1]);
      if (!c) {
        c = { fp: fpMatch[1], count: 0, lines: [], entropy };
        cm.set(fpMatch[1], c);
      }
      c.count += 1;
      bucket.cluster_total_hits += 1;
      const ltag = line > 0 ? `L${line}` : loc;
      if (ltag && c.lines.length < 12 && !c.lines.includes(ltag)) c.lines.push(ltag);
    } else if (loc && bucket.samples.length < 24) {
      bucket.samples.push({ loc, entropy });
    }
  }
  const groups = [...map.values()].map((b) => {
    const clusters = [...(fpMaps.get(b.rule_id)?.values() ?? [])].sort((a, z) => z.count - a.count);
    const shown = b.pinned.length + b.cluster_total_hits + b.samples.length;
    return { ...b, clusters: clusters.slice(0, 24), remaining_count: Math.max(0, b.count - shown) };
  });
  groups.sort((a, z) => reviewSevRank(a.severity) - reviewSevRank(z.severity) || z.count - a.count);
  const totalFindings = items.length;
  const dedupPct = totalFindings ? Math.floor(((totalFindings - groups.length) * 100) / totalFindings) : 0;
  return { groups, severityCounts: sevCounts, totalFindings, dedupPct };
}

async function copyReviewText(text: string, label: string): Promise<void> {
  const ok = await copyToClipboard(text);
  if (ok) {
    toast(state.lang === "th" ? `คัดลอก ${label} แล้ว` : `Copied ${label}`);
  } else {
    toast(t("status.clipboard_unavailable"), true);
  }
}

type BadgeStyleOpt = "seal" | "flat" | "pill";
type BadgeScoreSourceOpt = "review" | "combined";

function openBadgeModal(slug: string): void {
  const existing = document.getElementById("badge-modal-backdrop");
  if (existing) existing.remove();
  const isTh = state.lang === "th";
  const proj = state.hub?.projects.find((p) => p.slug === slug);
  const hasAnalyzerScore = proj !== undefined && Number.isFinite(Number(proj.analyzer_score)) && Number(proj.files_scanned || 0) > 0;

  let badgeStyle: BadgeStyleOpt = "seal";
  let scoreSource: BadgeScoreSourceOpt = "review";
  let includePaw = true;
  let showDigest = true;
  let includeHtml = true;
  let busy = false;
  let previewSeq = 0;
  let lastSvg = "";
  let lastMarkdown = "";
  let debounceTimer: number | null = null;

  const close = () => {
    if (debounceTimer !== null) {
      window.clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    window.removeEventListener("keydown", onKey);
    backdrop.remove();
  };
  const onKey = (ev: KeyboardEvent) => {
    if (ev.key === "Escape" && !busy) close();
  };

  const previewImg = h("img", {
    class: "badge-preview-img",
    alt: "Undocy badge preview",
    hidden: true,
  }) as HTMLImageElement;
  const previewStatus = h("span", {
    class: "kpi-sub",
    text: t("badge.preview_loading"),
  });
  const previewMeta = h("div", { class: "badge-preview-meta mono kpi-sub" });

  const pathInput = h("input", {
    type: "text",
    id: "badge-output-input",
    class: "add-repo-input mono",
    value: "docs/undocy-report",
    placeholder: "docs/undocy-report",
    autocomplete: "off",
    spellcheck: "false",
  }) as HTMLInputElement;

  const pawCheck = h("input", { type: "checkbox", checked: true }) as HTMLInputElement;
  const digestCheck = h("input", { type: "checkbox", checked: true }) as HTMLInputElement;
  const htmlCheck = h("input", { type: "checkbox", checked: true }) as HTMLInputElement;

  const snippetPre = h("pre", { class: "badge-snippet mono" });
  const warnBox = h("div", { class: "badge-warn", hidden: true });
  const statusLine = h("div", { class: "kpi-sub modal-err", hidden: true });
  const resultBox = h("div", { class: "badge-result-box", hidden: true });

  const styleBtns: Array<{ key: BadgeStyleOpt; btn: HTMLButtonElement }> = (
    [
      ["seal", t("badge.style_seal")],
      ["flat", t("badge.style_flat")],
      ["pill", t("badge.style_pill")],
    ] as Array<[BadgeStyleOpt, string]>
  ).map(([key, label]) => {
    const btn = h("button", {
      type: "button",
      class: `btn btn-compact${key === badgeStyle ? " active" : ""}`,
      "aria-pressed": key === badgeStyle ? "true" : "false",
      text: label,
    }) as HTMLButtonElement;
    btn.addEventListener("click", () => {
      if (busy) return;
      badgeStyle = key;
      syncChipState();
      void refreshPreview();
    });
    return { key, btn };
  });

  const sourceReviewBtn = h("button", {
    type: "button",
    class: "btn btn-compact active",
    "aria-pressed": "true",
    text: t("badge.source_review"),
  }) as HTMLButtonElement;
  const sourceCombinedBtn = h("button", {
    type: "button",
    class: "btn btn-compact",
    "aria-pressed": "false",
    disabled: !hasAnalyzerScore,
    title: hasAnalyzerScore
      ? ""
      : (isTh ? "ยังไม่มีผล Analyzer สำหรับคำนวณ Combined 50/50" : "Run Analyzer scan first to use Combined 50/50"),
    text: t("badge.source_combined"),
  }) as HTMLButtonElement;

  sourceReviewBtn.addEventListener("click", () => {
    if (busy) return;
    scoreSource = "review";
    syncChipState();
    void refreshPreview();
  });
  sourceCombinedBtn.addEventListener("click", () => {
    if (busy || !hasAnalyzerScore) return;
    scoreSource = "combined";
    syncChipState();
    void refreshPreview();
  });

  const syncChipState = () => {
    for (const item of styleBtns) {
      const on = item.key === badgeStyle;
      item.btn.classList.toggle("active", on);
      item.btn.setAttribute("aria-pressed", on ? "true" : "false");
    }
    sourceReviewBtn.classList.toggle("active", scoreSource === "review");
    sourceReviewBtn.setAttribute("aria-pressed", scoreSource === "review" ? "true" : "false");
    sourceCombinedBtn.classList.toggle("active", scoreSource === "combined");
    sourceCombinedBtn.setAttribute("aria-pressed", scoreSource === "combined" ? "true" : "false");
  };

  const browseBtn = h("button", {
    type: "button",
    class: "btn",
    text: t("badge.browse"),
  }) as HTMLButtonElement;
  const copyMdBtn = h("button", {
    type: "button",
    class: "btn btn-compact",
    disabled: true,
    text: t("badge.copy_md"),
  }) as HTMLButtonElement;
  const copySvgBtn = h("button", {
    type: "button",
    class: "btn btn-compact",
    disabled: true,
    text: t("badge.copy_svg"),
  }) as HTMLButtonElement;
  const cancelBtn = h("button", {
    type: "button",
    class: "btn",
    onClick: () => { if (!busy) close(); },
    text: t("actions.close"),
  }) as HTMLButtonElement;
  const generateBtn = h("button", {
    type: "button",
    class: "btn primary",
    text: t("badge.generate"),
  }) as HTMLButtonElement;

  const setBusy = (next: boolean) => {
    busy = next;
    pathInput.disabled = next;
    pawCheck.disabled = next;
    digestCheck.disabled = next;
    htmlCheck.disabled = next;
    browseBtn.disabled = next;
    cancelBtn.disabled = next;
    generateBtn.disabled = next;
    generateBtn.textContent = next ? t("badge.generating") : t("badge.generate");
    for (const item of styleBtns) item.btn.disabled = next;
    sourceReviewBtn.disabled = next;
    sourceCombinedBtn.disabled = next || !hasAnalyzerScore;
  };

  const applyPreviewPayload = (res: AnyPayload) => {
    lastSvg = String(res.badge_svg || "");
    lastMarkdown = String(res.readme_markdown || "");
    if (lastSvg) {
      previewImg.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(lastSvg)}`;
      previewImg.hidden = false;
      previewStatus.hidden = true;
    } else {
      previewImg.hidden = true;
      previewStatus.hidden = false;
    }
    snippetPre.textContent = lastMarkdown || "";
    copyMdBtn.disabled = !lastMarkdown;
    copySvgBtn.disabled = !lastSvg;

    const ver = String(res.tool_version || "0.1.0");
    const sc = Number(res.display_score ?? 0);
    const dig = String(res.short_digest || "");
    const commit = res.git_commit ? ` · git ${String(res.git_commit).slice(0, 7)}${res.git_dirty ? "*" : ""}` : "";
    previewMeta.textContent = `undocy v${ver.replace(/^v/, "")} · ${sc}/100 (${String(res.score_source || "review")}) · #${dig}${commit}`;

    const insideRepo = res.inside_repo !== false;
    warnBox.hidden = insideRepo;
    if (!insideRepo) {
      warnBox.textContent = t("badge.outside_warn");
    }
    const htmlAvail = res.html_available !== false;
    htmlCheck.disabled = busy || !htmlAvail;
    if (!htmlAvail) {
      htmlCheck.checked = false;
      includeHtml = false;
    }
  };

  const refreshPreview = async () => {
    const seq = ++previewSeq;
    statusLine.hidden = true;
    const res = await callAppTool<AnyPayload>("undocy_app_generate_badge", {
      slug,
      style: badgeStyle,
      score_source: scoreSource,
      include_paw: includePaw,
      show_digest: showDigest,
      include_html: includeHtml,
      output_dir: pathInput.value.trim() || undefined,
      dry_run: true,
    });
    if (seq !== previewSeq || !backdrop.isConnected) return;
    if (!res.ok) {
      previewImg.hidden = true;
      previewStatus.hidden = false;
      previewStatus.textContent = res.error || t("status.unavailable");
      statusLine.textContent = res.error || t("status.unavailable");
      statusLine.hidden = false;
      copyMdBtn.disabled = true;
      copySvgBtn.disabled = true;
      return;
    }
    applyPreviewPayload(res);
  };

  const schedulePreview = () => {
    if (debounceTimer !== null) window.clearTimeout(debounceTimer);
    debounceTimer = window.setTimeout(() => {
      debounceTimer = null;
      void refreshPreview();
    }, 180);
  };

  pawCheck.addEventListener("change", () => {
    includePaw = pawCheck.checked;
    void refreshPreview();
  });
  digestCheck.addEventListener("change", () => {
    showDigest = digestCheck.checked;
    void refreshPreview();
  });
  htmlCheck.addEventListener("change", () => {
    includeHtml = htmlCheck.checked;
    void refreshPreview();
  });
  pathInput.addEventListener("input", schedulePreview);

  browseBtn.addEventListener("click", async () => {
    if (busy) return;
    browseBtn.disabled = true;
    const orig = browseBtn.textContent;
    browseBtn.textContent = isTh ? "กำลังเปิด…" : "Opening…";
    const res = await callAppTool<AnyPayload>("undocy_app_pick_folder", {});
    browseBtn.disabled = false;
    browseBtn.textContent = orig;
    if (!res.ok) {
      statusLine.textContent = res.error || t("status.unavailable");
      statusLine.hidden = false;
      return;
    }
    const picked = String(res.path || "").trim();
    if (picked) {
      pathInput.value = picked;
      void refreshPreview();
    }
  });

  copyMdBtn.addEventListener("click", () => {
    if (lastMarkdown) void copyReviewText(lastMarkdown, "README Markdown");
  });
  copySvgBtn.addEventListener("click", () => {
    if (lastSvg) void copyReviewText(lastSvg, "badge.svg");
  });

  generateBtn.addEventListener("click", async () => {
    if (busy) return;
    setBusy(true);
    statusLine.hidden = true;
    resultBox.hidden = true;
    const res = await callAppTool<AnyPayload>("undocy_app_generate_badge", {
      slug,
      style: badgeStyle,
      score_source: scoreSource,
      include_paw: includePaw,
      show_digest: showDigest,
      include_html: includeHtml,
      output_dir: pathInput.value.trim() || undefined,
      dry_run: false,
    });
    setBusy(false);
    if (!res.ok) {
      statusLine.textContent = res.error || t("status.unavailable");
      statusLine.hidden = false;
      toast(res.error || t("status.unavailable"), true);
      return;
    }
    applyPreviewPayload(res);
    const written = Array.isArray(res.files_written)
      ? (res.files_written as unknown[]).map((f) => String(f))
      : [];
    const dig = String(res.short_digest || "");
    const outDir = String(res.output_dir || "");
    resultBox.replaceChildren(
      h("div", {
        class: "badge-result-head",
        text: t("badge.manifest_title", { n: written.length, digest: dig }),
      }),
      h("div", { class: "mono kpi-sub badge-result-path", text: outDir }),
      h(
        "ul",
        { class: "badge-manifest-list mono" },
        written.map((name) => h("li", { text: name })),
      ),
    );
    resultBox.hidden = false;
    playSnapLockSfx();
    toast(t("badge.done_toast", { n: written.length, digest: dig }));
  });

  const backdrop = h(
    "div",
    {
      class: "modal-backdrop",
      id: "badge-modal-backdrop",
      role: "dialog",
      "aria-modal": "true",
      "aria-label": t("badge.modal_title"),
      onClick: (ev: Event) => {
        if (ev.target === backdrop && !busy) close();
      },
    },
    [
      h("div", { class: "modal-card badge-modal-card" }, [
        h("div", { class: "modal-head" }, [
          h("div", { class: "badge-head-stack" }, [
            h("h3", { class: "modal-title", text: t("badge.modal_title") }),
            h("div", { class: "kpi-sub", text: t("badge.modal_sub") }),
          ]),
          h("button", {
            type: "button",
            class: "btn btn-compact",
            "aria-label": t("actions.close"),
            onClick: () => { if (!busy) close(); },
            text: "×",
          }),
        ]),
        h("div", { class: "badge-preview-stage" }, [
          previewImg,
          previewStatus,
          previewMeta,
        ]),
        h("div", { class: "badge-grid" }, [
          h("div", { class: "badge-field" }, [
            h("span", { class: "add-repo-label", text: t("badge.style_label") }),
            h("div", { class: "badge-chip-group" }, styleBtns.map((i) => i.btn)),
          ]),
          h("div", { class: "badge-field" }, [
            h("span", { class: "add-repo-label", text: t("badge.source_label") }),
            h("div", { class: "badge-chip-group" }, [sourceReviewBtn, sourceCombinedBtn]),
          ]),
        ]),
        h("div", { class: "badge-checks" }, [
          h("label", { class: "add-repo-check" }, [pawCheck, h("span", { text: t("badge.opt_paw") })]),
          h("label", { class: "add-repo-check" }, [digestCheck, h("span", { text: t("badge.opt_digest") })]),
          h("label", { class: "add-repo-check" }, [htmlCheck, h("span", { text: t("badge.opt_html") })]),
        ]),
        h("div", { class: "badge-field" }, [
          h("label", { class: "add-repo-label", for: "badge-output-input", text: t("badge.output_label") }),
          h("div", { class: "add-repo-path-row" }, [pathInput, browseBtn]),
          h("div", { class: "add-repo-hint", text: t("badge.output_hint") }),
        ]),
        warnBox,
        h("div", { class: "badge-field" }, [
          h("div", { class: "row badge-snippet-head" }, [
            h("span", { class: "add-repo-label", text: t("badge.readme_label") }),
            h("span", { class: "spacer" }),
            copyMdBtn,
            copySvgBtn,
          ]),
          snippetPre,
        ]),
        resultBox,
        statusLine,
        h("div", { class: "modal-actions" }, [cancelBtn, generateBtn]),
      ]),
    ],
  );

  document.body.appendChild(backdrop);
  window.addEventListener("keydown", onKey);
  void refreshPreview();
}

async function renderDeepReviewTab(token: number, root: HTMLElement): Promise<HTMLElement> {
  const isTh = state.lang === "th";
  const wantsGrouped = state.reviewViewMode === "grouped";
  const [summaryRes, dataRes] = await Promise.all([
    callAppTool<AnyPayload>("undocy_app_review_data", {
      slug: state.activeSlug,
      section: "summary",
    }),
    callAppTool<AnyPayload>("undocy_app_review_data", {
      slug: state.activeSlug,
      section: wantsGrouped ? "grouped" : "threads",
      query: state.reviewQuery,
      severity: state.reviewSeverity,
      page: wantsGrouped ? 1 : state.reviewPage,
      page_size: wantsGrouped ? 200 : 20,
    }),
  ]);
  if (token !== state.renderToken) return h("div");

  // Graceful fallback if running against an older undocy-mcp binary before restart.
  let threadsRes = dataRes;
  let clientGroupedFallback = false;
  if (wantsGrouped && (!dataRes.ok || !Array.isArray(dataRes.groups))) {
    const fb = await callAppTool<AnyPayload>("undocy_app_review_data", {
      slug: state.activeSlug,
      section: "threads",
      query: state.reviewQuery,
      severity: state.reviewSeverity,
      page: 1,
      page_size: 200,
    });
    if (token !== state.renderToken) return h("div");
    threadsRes = fb;
    clientGroupedFallback = true;
  }

  root.classList.add("rv-root");

  const modeBtn = h("button", {
    type: "button",
    class: "btn btn-compact mono",
    disabled: state.reviewRunning,
    onClick: () => {
      state.reviewMode = state.reviewMode === "deep" ? "pr" : "deep";
      scheduleSavePrefs();
      void render();
    },
    text: `mode:${state.reviewMode}`,
  });
  const runBtn = h("button", {
    type: "button",
    class: "rv-btn-glow",
    disabled: state.reviewRunning,
    onClick: () => void runDeepReviewNow(),
    text: state.reviewRunning ? t("review.running") : t("review.run"),
  });

  const verdict = (summaryRes.verdict || null) as Record<string, unknown> | null;
  const hasVerdict = Boolean(summaryRes.ok && summaryRes.exists && verdict);
  const badgeBtn = h("button", {
    type: "button",
    class: "btn btn-compact rv-badge-btn",
    disabled: !hasVerdict || state.reviewRunning,
    title: hasVerdict ? t("badge.modal_sub") : t("badge.btn_disabled_tip"),
    onClick: () => {
      if (hasVerdict) openBadgeModal(state.activeSlug);
    },
    text: t("badge.btn"),
  });

  root.appendChild(
    h("section", { class: "rv-topbar-card" }, [
      h("div", { class: "row" }, [
        h("h3", { class: "panel-title", text: t("review.title") }),
        h("span", {
          class: "mono kpi-sub log-path-pill",
          text: String(summaryRes.review_dir || `workspaces/${state.activeSlug}/review`),
        }),
        h("span", { class: "spacer" }),
        modeBtn,
        badgeBtn,
        runBtn,
        h("button", { type: "button", class: "btn btn-compact", onClick: () => void render(), text: t("actions.refresh") }),
      ]),
    ]),
  );

  if (!summaryRes.ok) {
    root.appendChild(errBox(summaryRes.error || t("status.unavailable")));
    return root;
  }

  if (!summaryRes.exists || !verdict) {
    root.appendChild(
      h("div", { class: "empty" }, [
        h("strong", { text: t("review.empty_title") }),
        t("review.empty_detail"),
      ]),
    );
    return root;
  }

  const finalScore = Number(verdict.final_score ?? 0);
  const rawScore = Number(verdict.raw_score ?? finalScore).toFixed(1);
  const capApplied = Number(verdict.cap_applied ?? 100);
  const verdictLabel = String(verdict.verdict || "UNKNOWN");
  const pillars = (verdict.pillars || []) as Array<Record<string, unknown>>;
  const hotspots = (summaryRes.hotspots || []) as Array<Record<string, unknown>>;

  let groups: ReviewRuleGroup[] = [];
  let sevCounts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  let totalGroupedFindings = Number(verdict.findings_count ?? 0);
  let dedupPct = 0;

  if (wantsGrouped) {
    if (!clientGroupedFallback && Array.isArray(threadsRes.groups)) {
      groups = threadsRes.groups as ReviewRuleGroup[];
      const rawSevCounts =
        threadsRes.raw_severity_counts && typeof threadsRes.raw_severity_counts === "object"
          ? (threadsRes.raw_severity_counts as Record<string, number>)
          : null;
      sevCounts = rawSevCounts
        ? { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, ...rawSevCounts }
        : ((threadsRes.severity_counts || sevCounts) as Record<string, number>);
      totalGroupedFindings =
        typeof threadsRes.raw_all_total === "number"
          ? threadsRes.raw_all_total
          : Number(threadsRes.total_findings ?? groups.reduce((s, g) => s + g.count, 0));
      dedupPct = Number(threadsRes.dedup_pct ?? 0);
    } else {
      const cg = clientGroupThreads((threadsRes.items || []) as Array<Record<string, unknown>>);
      groups = cg.groups;
      sevCounts = cg.severityCounts;
      totalGroupedFindings = cg.totalFindings;
      dedupPct = cg.dedupPct;
    }
    state.reviewSevCountsCache = { ...sevCounts };
    state.reviewSevCountsKey = `${state.activeSlug}|${state.reviewQuery}`;
    if (typeof threadsRes.raw_all_total === "number" || state.reviewSeverity === "ALL") {
      state.reviewAllTotalCache = totalGroupedFindings;
    }
  } else {
    const cacheKey = `${state.activeSlug}|${state.reviewQuery}`;
    if (state.reviewSevCountsKey === cacheKey && Object.keys(state.reviewSevCountsCache).length > 0) {
      sevCounts = { ...state.reviewSevCountsCache };
      totalGroupedFindings = state.reviewAllTotalCache > 0
        ? state.reviewAllTotalCache
        : Object.values(sevCounts).reduce((a, b) => a + Number(b || 0), 0);
    } else {
      const bySev = (verdict.by_severity && typeof verdict.by_severity === "object"
        ? verdict.by_severity
        : {}) as Record<string, unknown>;
      const pickSev = (upper: string, lower: string, legacy: unknown): number => {
        if (upper in bySev) return Number(bySev[upper] ?? 0);
        if (lower in bySev) return Number(bySev[lower] ?? 0);
        return Number(legacy ?? 0);
      };
      sevCounts.CRITICAL = pickSev("CRITICAL", "critical", verdict.critical_count);
      sevCounts.HIGH = pickSev("HIGH", "high", verdict.high_count);
      sevCounts.MEDIUM = pickSev("MEDIUM", "medium", verdict.medium_count);
      sevCounts.LOW = pickSev("LOW", "low", verdict.low_count);
      sevCounts.INFO = pickSev("INFO", "info", verdict.info_count);
      const sevSum = Object.values(sevCounts).reduce((a, b) => a + Number(b || 0), 0);
      totalGroupedFindings =
        state.reviewSeverity === "ALL"
          ? Number(threadsRes.total ?? (sevSum || verdict.findings_count) ?? 0)
          : Number(verdict.findings_count ?? sevSum ?? threadsRes.total ?? 0);
    }
  }

  // --- Option C Top Hybrid Spectral Bento Grid ---
  const pillarRows = pillars.map((p) => {
    const name = String(p.pillar || "");
    const score = Math.max(0, Math.min(100, Math.round(Number(p.score ?? 0))));
    const cls = reviewPillarColorClass(score);
    const fill = h("div", { class: `rv-meter-fill ${cls}` });
    const tick = h("div", { class: `rv-meter-tick ${cls}` });
    fill.style.width = `${Math.max(score, 2)}%`;
    tick.style.left = `${Math.max(score, 2)}%`;
    return h("div", {
      class: "rv-meter-row",
      role: "meter",
      "aria-label": name,
      "aria-valuemin": "0",
      "aria-valuemax": "100",
      "aria-valuenow": String(score),
      title: `${name}: ${score}/100 (${isTh ? "ตัววัดแบบอ่านอย่างเดียว" : "read-only meter"})`,
    }, [
      h("span", { class: "rv-meter-lbl", text: name }),
      h("div", { class: "rv-meter-track" }, [fill, tick]),
      h("span", { class: `rv-meter-val mono ${cls}`, text: String(score) }),
    ]);
  });

  const sevKeys: Array<{ key: string; short: string; cls: string }> = [
    { key: "ALL", short: isTh ? "ทั้งหมด" : "ALL", cls: "all" },
    { key: "CRITICAL", short: "CRIT", cls: "crit" },
    { key: "HIGH", short: "HIGH", cls: "high" },
    { key: "MEDIUM", short: "MED", cls: "med" },
    { key: "LOW", short: "LOW", cls: "low" },
    { key: "INFO", short: "INFO", cls: "info" },
  ];
  const sevFilterRow = h(
    "div",
    { class: "rv-sev-chips" },
    sevKeys.map((s) => {
      const n = s.key === "ALL" ? totalGroupedFindings : Number(sevCounts[s.key] ?? 0);
      const active = state.reviewSeverity === s.key;
      return h(
        "button",
        {
          type: "button",
          class: `rv-sev-chip is-${s.cls}${active ? " is-active" : ""}`,
          onClick: () => {
            if (state.reviewSeverity === s.key) return;
            state.reviewSeverity = s.key;
            state.reviewPage = 1;
            state.reviewSelectedRuleId = "";
            scheduleSavePrefs();
            void render();
          },
          text: `${s.short} ${n > 999 ? `${(n / 1000).toFixed(1)}k` : fmtInt(n)}`,
        },
      );
    }),
  );

  root.appendChild(
    h("section", { class: "rv-bento-top" }, [
      h("div", { class: "rv-glass rv-glass-cyan rv-rose-card" }, [
        buildGuillocheRoseSvg(
          finalScore,
          verdictLabel,
          `raw ${rawScore} · cap ${capApplied} · ${fmtInt(verdict.sloc)} SLOC`,
        ),
      ]),
      h("div", { class: "rv-glass rv-pillars-card" }, [
        h("div", { class: "rv-card-head" }, [
          h("span", { class: "rv-dot-tag is-cyan", text: isTh ? "5 เสารีวิว (อ่านอย่างเดียว)" : "5 REVIEW PILLARS" }),
          h("span", {
            class: "mono rv-meta-line",
            text: `files:${fmtInt(verdict.files_scanned)} · cycles:${fmtInt(verdict.cycles_count)} · clones:${fmtInt(verdict.clones_count)} · hotspots:${fmtInt(verdict.hotspots_count)}`,
          }),
        ]),
        h("div", { class: "rv-meters-list" }, pillarRows),
        h("div", { class: "rv-spectrum-line", "aria-hidden": true }),
      ]),
    ]),
  );

  // --- Shared Search & View-Mode Toolbar ---
  const search = h("input", {
    class: "input rv-search",
    type: "search",
    placeholder: t("review.filter_placeholder"),
    value: state.reviewQuery,
    onKeydown: (ev: KeyboardEvent) => {
      if (ev.key === "Enter") {
        state.reviewQuery = (ev.target as HTMLInputElement).value;
        state.reviewPage = 1;
        state.reviewSelectedRuleId = "";
        scheduleSavePrefs();
        void render();
      }
    },
    onSearch: (ev: Event) => {
      const next = (ev.target as HTMLInputElement).value;
      if (!next && state.reviewQuery) {
        state.reviewQuery = "";
        state.reviewPage = 1;
        state.reviewSelectedRuleId = "";
        scheduleSavePrefs();
        void render();
      }
    },
  });
  const modeToggle = h("div", { class: "rv-view-toggle" }, [
    h("button", {
      type: "button",
      class: `rv-vt-btn${wantsGrouped ? " is-active" : ""}`,
      onClick: () => {
        if (state.reviewViewMode === "grouped") return;
        state.reviewViewMode = "grouped";
        state.reviewPage = 1;
        scheduleSavePrefs();
        void render();
      },
      text: isTh ? "จัดกลุ่ม (Grouped)" : "Grouped",
    }),
    h("button", {
      type: "button",
      class: `rv-vt-btn${!wantsGrouped ? " is-active" : ""}`,
      onClick: () => {
        if (state.reviewViewMode === "flat") return;
        state.reviewViewMode = "flat";
        state.reviewPage = 1;
        scheduleSavePrefs();
        void render();
      },
      text: isTh ? "รายการดิบ (Flat)" : "Flat",
    }),
  ]);

  if (wantsGrouped) {
    if (!groups.length) {
      root.appendChild(
        h("section", { class: "rv-glass rv-empty-band" }, [
          h("div", { class: "row" }, [search, h("span", { class: "spacer" }), modeToggle]),
          sevFilterRow,
          h("div", { class: "kpi-sub", text: isTh ? "ไม่พบรายการตามตัวกรองนี้" : "No findings match this filter." }),
        ]),
      );
    } else {
      let activeGroup =
        groups.find((g) => g.rule_id === state.reviewSelectedRuleId) ?? groups[0];
      state.reviewSelectedRuleId = activeGroup.rule_id;

      const inspectorBox = h("div", { class: "rv-glass rv-inspector" });
      const ruleRowEls = new Map<string, HTMLButtonElement>();

      const renderInspector = (g: ReviewRuleGroup): void => {
        inspectorBox.replaceChildren();
        const sevCls = reviewSevClass(g.severity);
        const clusterTotal = g.clusters.length + (g.pinned.length ? 1 : 0) + (g.samples.length ? 1 : 0);
        const compactPayload = JSON.stringify(
          {
            rule: g.rule_id,
            sev: g.severity,
            count: g.count,
            pinned: g.pinned.map((p) => `${p.loc} (${p.tag})`),
            fp_clusters: g.clusters.slice(0, 8).map((c) => `${c.fp} x${c.count} [${c.lines.slice(0, 4).join(",")}]`),
            samples: g.samples.slice(0, 8).map((s) => s.loc),
          },
          null,
          0,
        );

        inspectorBox.appendChild(
          h("div", { class: "rv-insp-head" }, [
            h("div", { class: "row" }, [
              h("span", { class: `rv-sev is-${sevCls}`, text: g.severity }),
              h("strong", { class: "mono rv-insp-rule", text: g.rule_id }),
            ]),
            h("span", {
              class: `rv-cnt-chip${sevCls === "crit" ? " is-crit" : ""}`,
              text: `${fmtInt(g.count)} hits → ${Math.max(1, clusterTotal)} clusters`,
            }),
          ]),
        );

        inspectorBox.appendChild(
          h("p", {
            class: "rv-insp-summary",
            text: g.summary || (isTh ? "ไม่มีคำอธิบายเพิ่มเติม" : "No additional summary."),
          }),
        );

        const msgVariants = Array.isArray(g.sample_messages)
          ? [...new Set(g.sample_messages.map((m) => String(m || "").trim()).filter(Boolean))]
          : [];
        if (msgVariants.length > 1) {
          inspectorBox.appendChild(
            h("div", { class: "rv-cluster-box" }, [
              h("div", { class: "rv-cluster-head" }, [
                h("strong", { text: isTh ? "รูปแบบข้อความที่พบ" : "Distinct Message Variants" }),
                h("span", { class: "rv-cnt-chip", text: String(msgVariants.length) }),
              ]),
              h(
                "ul",
                { class: "rv-msg-variants" },
                msgVariants.map((mv) => h("li", { text: mv })),
              ),
            ]),
          );
        }

        if (g.pinned.length > 0) {
          inspectorBox.appendChild(
            h("div", { class: "rv-cluster-box is-pin" }, [
              h("div", { class: "rv-cluster-head" }, [
                h("strong", { text: isTh ? "① ปักหมุดด่วน: คีย์ / Prefix ชัดเจน" : "① Pinned High-Signal Hits" }),
                h("span", { class: "rv-sub-tag is-key", text: isTh ? `${g.pinned.length} จุด` : `${g.pinned.length} hits` }),
              ]),
              h(
                "div",
                { class: "rv-chip-wrap" },
                g.pinned.map((p) =>
                  h("span", {
                    class: "rv-loc-pill mono",
                    text: `${p.loc || "[REDACTED]"} (${p.tag})`,
                  }),
                ),
              ),
            ]),
          );
        }

        if (g.clusters.length > 0) {
          inspectorBox.appendChild(
            h("div", { class: "rv-cluster-box" }, [
              h("div", { class: "rv-cluster-head" }, [
                h("strong", { text: isTh ? "② Fingerprint ซ้ำ ([REDACTED])" : "② Repeated Fingerprints ([REDACTED])" }),
                h("span", {
                  class: "rv-sub-tag",
                  text: isTh ? `${fmtInt(g.cluster_total_hits)} จุด` : `${fmtInt(g.cluster_total_hits)} hits`,
                }),
              ]),
              h(
                "div",
                { class: "rv-chip-wrap" },
                g.clusters.slice(0, 14).map((c) =>
                  h("span", {
                    class: "rv-loc-pill mono",
                    title: c.entropy || "",
                    text: `fp=${c.fp} ×${c.count}${c.lines.length ? ` (${c.lines.slice(0, 4).join(", ")}${c.lines.length > 4 ? ", …" : ""})` : ""}`,
                  }),
                ),
              ),
            ]),
          );
        }

        if (g.samples.length > 0) {
          inspectorBox.appendChild(
            h("div", { class: "rv-cluster-box" }, [
              h("div", { class: "rv-cluster-head" }, [
                h("strong", { text: isTh ? "③ ตำแหน่งไฟล์อื่นที่พบ" : "③ Source Locations" }),
                h("span", { class: "rv-cnt-chip", text: String(g.samples.length) }),
              ]),
              h(
                "div",
                { class: "rv-chip-wrap" },
                g.samples.slice(0, 14).map((s) =>
                  h("span", {
                    class: "rv-loc-pill mono",
                    text: s.entropy ? `${s.loc} (${s.entropy})` : s.loc,
                  }),
                ),
              ),
            ]),
          );
        }

        if (g.remaining_count > 0) {
          inspectorBox.appendChild(
            h("span", {
              class: "mono rv-more-note",
              text: isTh
                ? `+ อีก ${fmtInt(g.remaining_count)} จุด (สลับเป็นโหมด Flat เพื่อเปิดทีละบรรทัด)`
                : `+ ${fmtInt(g.remaining_count)} more occurrences (switch to Flat mode to browse line-by-line)`,
            }),
          );
        }

        inspectorBox.appendChild(
          h("pre", {
            class: "rv-agent-pre mono",
            text: `// Compact Agent JSON\n${compactPayload}`,
          }),
        );

        inspectorBox.appendChild(
          h("div", { class: "rv-insp-foot" }, [
            h("button", {
              type: "button",
              class: "btn btn-compact",
              onClick: () => {
                state.reviewQuery = g.rule_id;
                state.reviewViewMode = "flat";
                state.reviewPage = 1;
                scheduleSavePrefs();
                void render();
              },
              text: isTh ? "ดูรายการดิบกฎนี้" : "Open Raw Rows",
            }),
            h("button", {
              type: "button",
              class: "rv-btn-glow",
              onClick: () => void copyReviewText(compactPayload, g.rule_id),
              text: isTh ? "คัดลอกย่อให้ Agent" : "Copy Compact for Agent",
            }),
          ]),
        );
      };

      const rulesList = h(
        "div",
        { class: "rv-rules-list" },
        groups.map((g) => {
          const sevCls = reviewSevClass(g.severity);
          const btn = h(
            "button",
            {
              type: "button",
              class: `rv-rule-row${g.rule_id === activeGroup.rule_id ? " is-active" : ""}`,
              onClick: () => {
                activeGroup = g;
                state.reviewSelectedRuleId = g.rule_id;
                scheduleSavePrefs();
                for (const [rid, el] of ruleRowEls.entries()) {
                  el.classList.toggle("is-active", rid === g.rule_id);
                }
                renderInspector(g);
              },
            },
            [
              h("span", { class: `rv-sev is-${sevCls}`, text: g.severity }),
              h("div", { class: "rv-rule-meta" }, [
                h("strong", { class: "mono", text: g.rule_id }),
                h("span", {
                  text:
                    g.pinned.length > 0
                      ? isTh
                        ? `ปักหมุด ${g.pinned.length} จุด · ${g.summary}`
                        : `${g.pinned.length} pinned · ${g.summary}`
                      : g.summary,
                }),
              ]),
              h("span", {
                class: `rv-cnt-chip${sevCls === "crit" ? " is-crit" : ""}`,
                text: `×${fmtInt(g.count)}`,
              }),
            ],
          ) as HTMLButtonElement;
          ruleRowEls.set(g.rule_id, btn);
          return btn;
        }),
      );

      renderInspector(activeGroup);

      root.appendChild(
        h("section", { class: "rv-explorer" }, [
          h("div", { class: "rv-glass rv-exp-left" }, [
            h("div", { class: "rv-card-head" }, [
              h("div", { class: "row" }, [
                h("strong", {
                  class: "rv-sec-title",
                  text: isTh
                    ? `กฎที่จัดกลุ่มแล้ว (${fmtInt(groups.length)} กลุ่ม)`
                    : `Grouped Rules (${fmtInt(groups.length)})`,
                }),
                h("span", {
                  class: "rv-cnt-chip mono",
                  text: isTh ? `ลดซ้ำ ~${dedupPct}%` : `-${dedupPct}%`,
                  title: clientGroupedFallback
                    ? isTh ? "คำนวณจาก 200 รายการแรก" : "Grouped from first 200 rows"
                    : "",
                }),
              ]),
              modeToggle,
            ]),
            sevFilterRow,
            search,
            rulesList,
          ]),
          inspectorBox,
        ]),
      );
    }
  } else {
    // Classic Flat line-by-line table with solid colored severity badges.
    const threadsPanel = h("section", { class: "rv-glass rv-flat-panel" }, [
      h("div", { class: "rv-card-head" }, [
        h("strong", { class: "rv-sec-title", text: `${t("review.findings")} (${fmtInt(threadsRes.total || 0)})` }),
        modeToggle,
      ]),
      sevFilterRow,
      search,
    ]);
    const items = (threadsRes.items || []) as Array<Record<string, unknown>>;
    if (!items.length) {
      threadsPanel.appendChild(h("div", { class: "kpi-sub", text: isTh ? "ไม่พบรายการตามตัวกรองนี้" : "No findings match this filter." }));
    } else {
      const tbody = h("tbody");
      for (const f of items) {
        const span = (f.span || {}) as Record<string, unknown>;
        const loc = `${String(span.file || "")}:${String(span.start_line || 0)}`;
        const sev = String(f.severity || "");
        tbody.appendChild(h("tr", {}, [
          h("td", { class: "nowrap-cell" }, [h("span", { class: `rv-sev is-${reviewSevClass(sev)}`, text: sev })]),
          h("td", { class: "mono nowrap-cell", text: String(f.rule_id || "") }),
          h("td", { class: "mono nowrap-cell", text: loc }),
          h("td", { text: String(f.message || f.title || "") }),
        ]));
      }
      threadsPanel.appendChild(
        h("div", { class: "table-wrap rv-flat-wrap" }, [
          h("table", { class: "table" }, [
            h("thead", {}, [
              h("tr", {}, [
                h("th", { class: "nowrap-cell", text: "Sev" }),
                h("th", { class: "nowrap-cell", text: "Rule" }),
                h("th", { text: "Location" }),
                h("th", { text: "Message" }),
              ]),
            ]),
            tbody,
          ]),
        ]),
      );
      threadsPanel.appendChild(
        pager(
          Number(threadsRes.page || 1),
          Number(threadsRes.pages || 1),
          Number(threadsRes.total || 0),
          (next) => {
            state.reviewPage = next;
            scheduleSavePrefs();
            void render();
          },
        ),
      );
    }
    root.appendChild(threadsPanel);
  }

  if (hotspots.length) {
    const hBody = h("tbody");
    for (const hs of hotspots) {
      hBody.appendChild(h("tr", {}, [
        h("td", { class: "mono", text: String(hs.file || "") }),
        h("td", { class: "mono nowrap-cell", text: fmtInt(hs.hotspot_index) }),
        h("td", { class: "mono nowrap-cell", text: fmtInt(hs.cognitive_complexity) }),
        h("td", { class: "mono nowrap-cell", text: fmtInt(hs.commit_frequency) }),
      ]));
    }
    root.appendChild(
      h("section", { class: "rv-glass rv-hotspots-card" }, [
        h("h3", { class: "panel-title", text: t("review.hotspots") }),
        h("div", { class: "table-wrap" }, [
          h("table", { class: "table" }, [
            h("thead", {}, [
              h("tr", {}, [
                h("th", { text: "File" }),
                h("th", { class: "nowrap-cell", text: "Index" }),
                h("th", { class: "nowrap-cell", text: "Complexity" }),
                h("th", { class: "nowrap-cell", text: "Commits" }),
              ]),
            ]),
            hBody,
          ]),
        ]),
      ]),
    );
  }

  return root;
}

function pager(page: number, pages: number, total: number, onGo: (p: number) => void): HTMLElement {
  return h("div", { class: "row" }, [
    h("span", { class: "kpi-sub mono", text: t("status.page_info", { page, pages, total: fmtInt(total) }) }),
    h("span", { class: "spacer" }),
    h("button", { type: "button", class: "btn", disabled: page <= 1, onClick: () => onGo(page - 1), text: t("actions.prev") }),
    h("button", { type: "button", class: "btn", disabled: page >= pages, onClick: () => onGo(page + 1), text: t("actions.next") }),
  ]);
}

function errBox(msg: string): HTMLElement {
  return h("div", { class: "empty" }, [h("strong", { text: t("status.unavailable") }), msg]);
}

// ---------------------------------------------------------------------------
// Boot & MCP Apps lifecycle (handlers MUST be registered before connect())
// ---------------------------------------------------------------------------

document.getElementById("btn-lang")?.addEventListener("click", toggleLanguage);
document.getElementById("btn-sfx")?.addEventListener("click", toggleSfx);
document.getElementById("btn-theme")?.addEventListener("click", toggleTheme);
document.getElementById("btn-refresh")?.addEventListener("click", () => {
  void refreshHub(false, state.activeSlug ? { rescanSlug: state.activeSlug } : undefined);
});
window.addEventListener("keydown", (ev: KeyboardEvent) => {
  if (
    ev.key === "Escape" &&
    state.toolsOpen &&
    !document.getElementById("delete-modal-backdrop") &&
    !document.getElementById("add-project-modal-backdrop") &&
    !document.getElementById("donate-modal-backdrop")
  ) {
    state.toolsOpen = false;
    syncToolsDrawer();
  }
});

const globalSearch = document.getElementById("global-search") as HTMLInputElement | null;
globalSearch?.addEventListener("input", () => {
  state.searchQuery = globalSearch.value;
  const hasQ = state.searchQuery.trim().length > 0;
  const cb = document.getElementById("btn-search-clear") as HTMLButtonElement | null;
  if (cb) cb.hidden = !hasQ;
  updateSearchPop();
  scheduleSavePrefs();
  if (state.view === "home") {
    if (homeFilterUpdater) homeFilterUpdater();
    else void render();
  }
});
globalSearch?.addEventListener("focus", updateSearchPop);
globalSearch?.addEventListener("blur", () => {
  window.setTimeout(closeSearchPop, 120);
});
globalSearch?.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") {
    if (state.searchQuery) {
      state.searchQuery = "";
      globalSearch.value = "";
      syncChrome();
      scheduleSavePrefs();
      if (state.view === "home") {
        if (homeFilterUpdater) homeFilterUpdater();
        else void render();
      }
    }
    closeSearchPop();
    globalSearch.blur();
    return;
  }
  if (ev.key === "Enter") {
    const q = state.searchQuery.trim();
    if (!q) return;
    if (state.view === "audit") {
      state.auditQuery = q;
      state.auditPage = 1;
      scheduleSavePrefs();
      closeSearchPop();
      void render();
    } else if (state.view === "contracts") {
      state.contractQuery = q;
      state.contractPage = 1;
      scheduleSavePrefs();
      closeSearchPop();
      void render();
    } else {
      const hits = matchProjects(q);
      if (hits.length) {
        closeSearchPop();
        selectProject(hits[0].slug, "overview");
      } else if (state.activeSlug) {
        state.auditQuery = q;
        state.auditPage = 1;
        scheduleSavePrefs();
        closeSearchPop();
        go("audit");
      }
    }
  }
});
document.getElementById("btn-search-clear")?.addEventListener("click", () => {
  state.searchQuery = "";
  if (globalSearch) {
    globalSearch.value = "";
    globalSearch.focus();
  }
  syncChrome();
  scheduleSavePrefs();
  closeSearchPop();
  if (state.view === "home") {
    if (homeFilterUpdater) homeFilterUpdater();
    else void render();
  }
});

const switchBtn = document.getElementById("btn-theme") as HTMLButtonElement | null;
const switchCanvas = document.getElementById("theme-switch-canvas") as HTMLCanvasElement | null;
if (switchBtn && switchCanvas) {
  themeSwitch = attachDotMatrixThemeToggle(switchBtn, switchCanvas, state.theme);
}
const projectSelectEl = document.getElementById("project-select") as HTMLSelectElement | null;
if (projectSelectEl) {
  projectSelectEl.addEventListener("pointerdown", (ev) => {
    const tgt = ev.target as Element | null;
    if (tgt?.closest?.("option")) return;
    let isOpen = false;
    try {
      isOpen = projectSelectEl.matches(":open");
    } catch {
      isOpen = false;
    }
    playSelectOpenSfx(!isOpen);
  });
  projectSelectEl.addEventListener("change", (ev) => {
    playSelectPickSfx();
    const val = (ev.target as HTMLSelectElement).value;
    if (val) selectProject(val, state.view === "home" ? "overview" : state.view);
    else {
      state.activeSlug = "";
      state.view = "home";
      syncChrome();
      flushSavePrefs();
      void render();
    }
  });
}

app.ontoolinput = ({ arguments: args }) => {
  const a = (args || {}) as Record<string, unknown>;
  if (typeof a.slug === "string" && a.slug) {
    explicitToolArgs = true;
    state.activeSlug = a.slug;
  }
  if (typeof a.view === "string" && VIEWS.some((v) => v.id === a.view)) {
    explicitToolArgs = true;
    state.view = a.view as ViewId;
  }
};

app.ontoolresult = (result) => {
  const sc = result?.structuredContent as (HubStatusPayload & { active_slug?: string; initial_view?: string }) | undefined;
  if (sc?.ok && Array.isArray(sc.projects)) {
    state.hub = sc;
    if (!prefsHydrated) applyUiPrefs(sc.ui_prefs);
    if (prunePins()) scheduleSavePrefs();
    // Validate saved last_slug against live project list; fall back cleanly if deleted.
    if (state.activeSlug && !sc.projects.some((p) => p.slug === state.activeSlug)) {
      state.activeSlug = "";
      if (state.view !== "home") state.view = "home";
    }
    if (sc.active_slug && sc.projects.some((p) => p.slug === sc.active_slug)) {
      state.activeSlug = sc.active_slug;
    }
    if (sc.initial_view && VIEWS.some((v) => v.id === sc.initial_view)) {
      if (sc.initial_view === "home" || state.activeSlug) state.view = sc.initial_view as ViewId;
    }
    syncChrome();
    void render();
  }
};

app.onhostcontextchanged = (ctx) => {
  // Default theme is strictly dark; never allow host light theme to override unless user toggles.
  if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
};

let userLockedTheme = true;
let userLockedLang = false;
let explicitToolArgs = false;
let prefsHydrated = false;
let savePrefsTimer = 0;

function applyUiPrefs(prefs?: UiPrefsPayload): void {
  prefsHydrated = true;
  if (!prefs || typeof prefs !== "object") return;
  if (prefs.lang === "en" || prefs.lang === "th") {
    state.lang = prefs.lang;
    userLockedLang = true;
  }
  if (prefs.theme === "dark" || prefs.theme === "light") {
    userLockedTheme = true;
    applyTheme(prefs.theme, false);
  }
  if (prefs.nav_mode === "expanded" || prefs.nav_mode === "compact") {
    state.navMode = prefs.nav_mode;
  }
  if (
    prefs.counter_style === "calendar" ||
    prefs.counter_style === "wheel" ||
    prefs.counter_style === "odometer"
  ) {
    state.counterStyle = prefs.counter_style;
  }
  if (typeof prefs.sfx_enabled === "boolean") {
    state.sfxEnabled = prefs.sfx_enabled;
  }
  if (Array.isArray(prefs.pinned_slugs)) {
    const seen = new Set<string>();
    const clean: string[] = [];
    for (const s of prefs.pinned_slugs) {
      if (typeof s === "string" && s.length > 0 && !seen.has(s)) {
        seen.add(s);
        clean.push(s);
        if (clean.length >= MAX_PINS) break;
      }
    }
    state.pinnedSlugs = clean;
  }
  if (prefs.repo_icons && typeof prefs.repo_icons === "object" && !Array.isArray(prefs.repo_icons)) {
    const cleanIcons: Record<string, string> = {};
    for (const [slug, id] of Object.entries(prefs.repo_icons)) {
      if (typeof slug === "string" && typeof id === "string" && REPO_ICONS[id]) {
        cleanIcons[slug] = id;
      }
    }
    state.repoIcons = cleanIcons;
  }
  if (prefs.repo_banners && typeof prefs.repo_banners === "object" && !Array.isArray(prefs.repo_banners)) {
    const cleanBanners: Record<string, string> = {};
    for (const [slug, uri] of Object.entries(prefs.repo_banners)) {
      if (typeof slug === "string" && isSafeBannerDataUri(uri)) {
        cleanBanners[slug] = uri;
      }
    }
    state.repoBanners = cleanBanners;
  }
  if (
    prefs.sort_mode === "default" ||
    prefs.sort_mode === "name" ||
    prefs.sort_mode === "date" ||
    prefs.sort_mode === "score_desc" ||
    prefs.sort_mode === "score_asc" ||
    prefs.sort_mode === "icon"
  ) {
    state.sortMode = prefs.sort_mode;
  }
  if (Array.isArray(prefs.icon_group_order)) {
    const seenIc = new Set<string>();
    const cleanOrd: string[] = [];
    for (const id of prefs.icon_group_order) {
      if (typeof id === "string" && REPO_ICONS[id] && !seenIc.has(id)) {
        seenIc.add(id);
        cleanOrd.push(id);
      }
    }
    state.iconGroupOrder = cleanOrd;
  }
  if (typeof prefs.show_group_headers === "boolean") {
    state.showGroupHeaders = prefs.show_group_headers;
  }
  if (typeof prefs.dossier_hover_enabled === "boolean") {
    state.dossierHoverEnabled = prefs.dossier_hover_enabled;
  }
  if (
    prefs.studio_theme === "onyx" ||
    prefs.studio_theme === "brass" ||
    prefs.studio_theme === "steel" ||
    prefs.studio_theme === "ember" ||
    prefs.studio_theme === "alabaster"
  ) {
    state.studioTheme = prefs.studio_theme;
    if (prefs.studio_theme !== "alabaster") {
      lastDarkStudioTheme = prefs.studio_theme;
    }
  }
  if (
    prefs.studio_heatmap === "velocity" ||
    prefs.studio_heatmap === "ember" ||
    prefs.studio_heatmap === "ribbon" ||
    prefs.studio_heatmap === "radial"
  ) {
    state.studioHeatmap = prefs.studio_heatmap;
  }
  if (
    prefs.studio_motion === "full" ||
    prefs.studio_motion === "subtle" ||
    prefs.studio_motion === "off"
  ) {
    state.studioMotion = prefs.studio_motion;
  }
  if (typeof prefs.studio_auto_review === "boolean") {
    state.studioAutoReview = prefs.studio_auto_review;
  }
  const ls = prefs.last_state;
  if (ls && typeof ls === "object") {
    if (!explicitToolArgs && typeof ls.last_slug === "string") {
      const exists = !state.hub || state.hub.projects.some((p) => p.slug === ls.last_slug);
      if (ls.last_slug && exists) state.activeSlug = ls.last_slug;
    }
    if (!explicitToolArgs && typeof ls.last_view === "string" && VIEWS.some((v) => v.id === ls.last_view)) {
      const v = ls.last_view as ViewId;
      const needsProj = VIEWS.find((item) => item.id === v)?.needsProject ?? true;
      if (!needsProj || state.activeSlug) {
        state.view = v;
      }
    }
    if (!explicitToolArgs && ls.active_tool_id === "code-radar") {
      state.activeToolId = "code-radar";
    }
    if (ls.last_report_subtab === "docs" || ls.last_report_subtab === "logs" || ls.last_report_subtab === "review") {
      state.reportsSubtab = ls.last_report_subtab;
    }
    if (typeof ls.home_search === "string") {
      state.searchQuery = ls.home_search;
      if (globalSearch) globalSearch.value = ls.home_search;
    }
    if (typeof ls.audit_cat === "string" && AUDIT_CATS.some((c) => c.id === ls.audit_cat)) {
      state.auditCat = ls.audit_cat;
    }
    if (typeof ls.audit_query === "string") state.auditQuery = ls.audit_query;
    if (typeof ls.contract_cat === "string" && CONTRACT_CATS.some((c) => c.id === ls.contract_cat)) {
      state.contractCat = ls.contract_cat;
    }
    if (typeof ls.contract_query === "string") state.contractQuery = ls.contract_query;
    if (typeof ls.logs_query === "string") state.logsQuery = ls.logs_query;
    if (typeof ls.selected_report === "string") state.selectedReport = ls.selected_report;
    if (ls.review_mode === "deep" || ls.review_mode === "pr") state.reviewMode = ls.review_mode;
    if (ls.review_view_mode === "grouped" || ls.review_view_mode === "flat") {
      state.reviewViewMode = ls.review_view_mode;
    }
    if (
      ls.review_severity === "ALL" ||
      ls.review_severity === "CRITICAL" ||
      ls.review_severity === "HIGH" ||
      ls.review_severity === "MEDIUM" ||
      ls.review_severity === "LOW" ||
      ls.review_severity === "INFO"
    ) {
      state.reviewSeverity = ls.review_severity;
    }
    if (typeof ls.review_query === "string") state.reviewQuery = ls.review_query;
    if (ls.wiring_mode === "circuit" || ls.wiring_mode === "canvas") {
      state.graphViewMode = ls.wiring_mode;
    }
    if (
      ls.conduit_colorway === "aurora" ||
      ls.conduit_colorway === "ember" ||
      ls.conduit_colorway === "cobalt" ||
      ls.conduit_colorway === "orchid"
    ) {
      state.conduitColorway = ls.conduit_colorway;
    }
    if (typeof ls.wiring_node_id === "string") state.selectedNodeId = ls.wiring_node_id;
    if (typeof ls.wiring_lang === "string") state.graphLang = ls.wiring_lang;
    if (typeof ls.wiring_status === "string") state.graphStatus = ls.wiring_status;
    if (typeof ls.audit_page === "number" && Number.isFinite(ls.audit_page)) {
      state.auditPage = Math.max(1, Math.min(10_000, Math.floor(ls.audit_page)));
    }
    if (typeof ls.contract_page === "number" && Number.isFinite(ls.contract_page)) {
      state.contractPage = Math.max(1, Math.min(10_000, Math.floor(ls.contract_page)));
    }
    if (typeof ls.logs_page === "number" && Number.isFinite(ls.logs_page)) {
      state.logsPage = Math.max(1, Math.min(10_000, Math.floor(ls.logs_page)));
    }
    if (typeof ls.review_page === "number" && Number.isFinite(ls.review_page)) {
      state.reviewPage = Math.max(1, Math.min(10_000, Math.floor(ls.review_page)));
    }
    if (typeof ls.review_selected_rule_id === "string") {
      state.reviewSelectedRuleId = ls.review_selected_rule_id;
    }
    if (Array.isArray(ls.expanded_detail_slugs)) {
      const validSet = new Set((state.hub?.projects ?? []).map((p) => p.slug));
      const cleanExp = new Set<string>();
      for (const s of ls.expanded_detail_slugs) {
        if (typeof s === "string" && s.length > 0 && (!state.hub || validSet.has(s))) {
          cleanExp.add(s);
        }
      }
      state.expandedDetailSlugs = cleanExp;
    }
    if (typeof ls.music_volume === "number" && Number.isFinite(ls.music_volume)) {
      playerState.volume = Math.max(0, Math.min(100, Math.round(ls.music_volume)));
      syncMusicUi();
    }
    if (typeof ls.studio_slug === "string") state.studioSlug = ls.studio_slug;
    if (
      ls.studio_tab === "activity" ||
      ls.studio_tab === "commits" ||
      ls.studio_tab === "diff" ||
      ls.studio_tab === "prs" ||
      ls.studio_tab === "journal" ||
      ls.studio_tab === "files"
    ) {
      state.studioTab = ls.studio_tab;
    }
    if (
      ls.studio_heatmap_range === "today" ||
      ls.studio_heatmap_range === "7d" ||
      ls.studio_heatmap_range === "30d" ||
      ls.studio_heatmap_range === "all"
    ) {
      state.studioHeatmapRange = ls.studio_heatmap_range;
    }
    if (typeof ls.studio_file_path === "string") state.studioFilePath = ls.studio_file_path;
    if (
      ls.studio_file_mode === "plain" ||
      ls.studio_file_mode === "edit" ||
      ls.studio_file_mode === "preview"
    ) {
      state.studioFileMode = ls.studio_file_mode;
    }
    if (typeof ls.studio_runner_open === "boolean") {
      state.studioRunnerOpen = ls.studio_runner_open;
    }
  }
}

function buildPrefsPayload(): Record<string, unknown> {
  return {
    lang: userLockedLang ? state.lang : null,
    theme: state.theme,
    nav_mode: state.navMode,
    counter_style: state.counterStyle,
    sfx_enabled: state.sfxEnabled,
    pinned_slugs: state.pinnedSlugs.slice(0, MAX_PINS),
    repo_icons: state.repoIcons,
    repo_banners: state.repoBanners,
    sort_mode: state.sortMode,
    icon_group_order: state.iconGroupOrder,
    show_group_headers: state.showGroupHeaders,
    dossier_hover_enabled: state.dossierHoverEnabled,
    studio_theme: state.studioTheme,
    studio_heatmap: state.studioHeatmap,
    studio_motion: state.studioMotion,
    studio_auto_review: state.studioAutoReview,
    last_state: {
      last_view: state.view,
      active_tool_id: state.activeToolId,
      last_slug: state.activeSlug,
      last_report_subtab: state.reportsSubtab,
      home_search: state.searchQuery,
      audit_cat: state.auditCat,
      audit_query: state.auditQuery,
      contract_cat: state.contractCat,
      contract_query: state.contractQuery,
      logs_query: state.logsQuery,
      selected_report: state.selectedReport,
      review_mode: state.reviewMode,
      review_view_mode: state.reviewViewMode,
      review_severity: state.reviewSeverity,
      review_query: state.reviewQuery,
      wiring_mode: state.graphViewMode,
      conduit_colorway: state.conduitColorway,
      wiring_node_id: state.selectedNodeId,
      wiring_lang: state.graphLang,
      wiring_status: state.graphStatus,
      audit_page: state.auditPage,
      contract_page: state.contractPage,
      logs_page: state.logsPage,
      review_page: state.reviewPage,
      review_selected_rule_id: state.reviewSelectedRuleId,
      expanded_detail_slugs: Array.from(state.expandedDetailSlugs).slice(0, 64),
      music_volume: playerState.volume,
      studio_slug: state.studioSlug,
      studio_tab: state.studioTab,
      studio_heatmap_range: state.studioHeatmapRange,
      studio_file_path: state.studioFilePath,
      studio_file_mode: state.studioFileMode,
      studio_runner_open: state.studioRunnerOpen,
    },
  };
}

function flushSavePrefs(): void {
  if (!connected || !prefsHydrated) return;
  if (savePrefsTimer) {
    window.clearTimeout(savePrefsTimer);
    savePrefsTimer = 0;
  }
  void callAppTool<AnyPayload>("undocy_app_save_prefs", buildPrefsPayload()).then((res) => {
    if (!res.ok) {
      console.warn("[undocy] failed to save ui_prefs:", res.error || "unknown error");
    }
  });
}

function scheduleSavePrefs(): void {
  if (!connected || !prefsHydrated) return;
  if (savePrefsTimer) window.clearTimeout(savePrefsTimer);
  savePrefsTimer = window.setTimeout(() => {
    savePrefsTimer = 0;
    flushSavePrefs();
  }, 140);
}

window.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden" && savePrefsTimer) {
    flushSavePrefs();
  }
});
window.addEventListener("pagehide", () => {
  if (savePrefsTimer) flushSavePrefs();
});

function toggleTheme(): void {
  userLockedTheme = true;
  const next = state.theme === "dark" ? "light" : "dark";
  playThemeSwitchSfx(next === "light");
  if (next === "light") {
    if (state.studioTheme !== "alabaster") {
      lastDarkStudioTheme = state.studioTheme;
    }
    state.studioTheme = "alabaster";
    studioThemeOverriddenInSession = false;
  } else {
    state.studioTheme = lastDarkStudioTheme;
    studioThemeOverriddenInSession = false;
  }
  applyTheme(next, true);
  activeStudioHandle?.updateContext({ studioTheme: state.studioTheme });
  scheduleSavePrefs();
  if (state.activeToolId) return;
  if (state.view === "studio" && activeStudioHandle) return;
  if (state.view === "home") return;
  if (state.view === "wiring") return;
  void render();
}

async function boot(): Promise<void> {
  // Always initialize in Dark theme unless saved ui_prefs explicitly selects Light.
  applyTheme("dark", false);
  syncChrome();
  await app.connect();
  connected = true;
  const ctx = app.getHostContext();
  if (!userLockedLang && ctx?.locale?.toLowerCase().startsWith("th")) state.lang = "th";
  if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
  syncChrome();
  if (!state.hub) await refreshHub(true);
}

boot().catch((err) => {
  const stage = document.getElementById("stage");
  if (stage) {
    clear(stage);
    stage.appendChild(errBox(t("status.connect_failed", { err: String(err) })));
  }
});
