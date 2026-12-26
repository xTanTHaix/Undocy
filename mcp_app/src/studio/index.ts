// =============================================================================
// UNDOCY LOCAL GIT STUDIO — Root Controller & Public Exports
// Self-contained, DOM-only construction, zero style attrs, full lifecycle disposal.
// =============================================================================

import { createCommitGraphPane, type CommitGraphController } from "./commit_graph_svg";
import { createDiffViewerPane, type DiffViewerController } from "./diff_viewer";
import { createFilesPane, type FilesPaneController } from "./files_pane";
import { createHeatmapCard, type HeatmapController } from "./heatmap";
import { registerStudioLocales, st } from "./i18n";
import { UiLruCache } from "./lru";
import {
  StudioCleanupBag,
  animatePaneEnter,
  createSlidingPill,
  effectiveMotion,
  fmtCompactBytes,
  fmtShortTime,
  sanitizeStudioMotion,
  studioIcon,
  triggerSfx,
  type StudioIconName,
} from "./motion";
import { createPrBoardPane, type PrBoardController } from "./pr_board";
import { createRunnerDrawer } from "./runner_drawer";
import { createStandupPane, type StandupPaneController } from "./standup_pane";
import {
  STUDIO_THEMES,
  STUDIO_THEME_ORDER,
  applyStudioTheme,
  sanitizeStudioTheme,
  themeDisplayName,
} from "./theme_tokens";
import type {
  AutoReviewOutcome,
  BranchActionResult,
  CacheClearPayload,
  CacheInfoPayload,
  CacheReport,
  CommandPaletteItem,
  CommandPresetId,
  CommitEntry,
  CommitResult,
  DiffNavigationRequest,
  DiskLruReport,
  FileViewMode,
  GitInitResult,
  HeatmapPayload,
  HeatmapRange,
  LruStats,
  RepoOverview,
  StudioHandle,
  StudioHeatmap,
  StudioHostContext,
  StudioMotion,
  StudioOverviewResponse,
  StudioTabId,
  StudioTheme,
} from "./types";

export type { StudioTheme, StudioHeatmap, StudioMotion, StudioHostContext, StudioHandle } from "./types";

const TABS: ReadonlyArray<{ id: StudioTabId; icon: StudioIconName; key: string }> = [
  { id: "activity", icon: "activity", key: "studio.tab_activity" },
  { id: "commits", icon: "git-commit", key: "studio.tab_commits" },
  { id: "diff", icon: "diff", key: "studio.tab_diff" },
  { id: "prs", icon: "pr", key: "studio.tab_prs" },
  { id: "journal", icon: "journal", key: "studio.tab_journal" },
  { id: "files", icon: "folder", key: "studio.tab_files" },
];

const HEATMAP_IDS: readonly StudioHeatmap[] = ["velocity", "ember", "ribbon", "radial"] as const;
const MOTION_IDS: readonly StudioMotion[] = ["full", "subtle", "off"] as const;
const RUNNER_PRESETS: ReadonlyArray<{ id: CommandPresetId; label: string }> = [
  { id: "git_status", label: "git status" },
  { id: "git_diff_stat", label: "git diff --stat" },
  { id: "git_log_oneline", label: "git log --oneline" },
  { id: "cargo_check", label: "cargo check" },
  { id: "cargo_test", label: "cargo test" },
  { id: "cargo_clippy", label: "cargo clippy" },
  { id: "pytest", label: "pytest" },
  { id: "ruff_check", label: "ruff check" },
];

function sanitizeHeatmap(raw: string | null | undefined): StudioHeatmap {
  if (raw === "velocity" || raw === "ember" || raw === "ribbon" || raw === "radial") return raw;
  return "velocity";
}

export function mountStudio(container: HTMLElement, initialCtx: StudioHostContext): StudioHandle {
  registerStudioLocales(initialCtx.locales);
  const bag = new StudioCleanupBag();
  let ctx: StudioHostContext = {
    ...initialCtx,
    studioTheme: sanitizeStudioTheme(initialCtx.studioTheme),
    studioHeatmap: sanitizeHeatmap(initialCtx.studioHeatmap),
    studioMotion: sanitizeStudioMotion(initialCtx.studioMotion),
  };

  let activeTab: StudioTabId = initialCtx.initialTab ?? "activity";
  let activeSlug: string | null = ctx.activeSlug ?? ctx.projects[0]?.slug ?? null;
  let heatmapRange: HeatmapRange = initialCtx.initialHeatmapRange ?? "all";
  let savedFilePath: string = initialCtx.initialFilePath ?? "";
  let savedFileMode: FileViewMode = initialCtx.initialFileMode ?? "plain";
  let railFilter = "";

  let overview: RepoOverview | null = null;
  let heatmap: HeatmapPayload | null = null;
  let prCount = 0;
  let lastCheckedAt: string | null = null;
  let overviewLoading = false;
  let overviewError: string | null = null;
  let overviewSeq = 0;
  let refreshingSpin = false;

  // Command palette state.
  let paletteOpen = false;
  let paletteQuery = "";
  let paletteIdx = 0;

  // Phase 5 safe local Git modal state (strictly confirmation-gated).
  type GitModalMode = "init" | "commit" | "branch-create" | "branch-switch" | null;
  let gitModalMode: GitModalMode = null;
  let gitBusy = false;
  let initBranchDraft = "main";
  let commitMsgDraft = "";
  let commitSecretHits = 0;
  let commitAllowSecrets = false;
  let branchNameDraft = "";
  let branchCheckoutDraft = true;
  let switchTargetBranch = "";
  let lastAutoReview: { sha?: string | null; branch?: string | null; outcome: AutoReviewOutcome } | null = null;

  // Zero-dependency in-memory O(1) LRU cache for instant repo switching.
  const overviewLru = new UiLruCache<StudioOverviewResponse>(12, 20_000);

  // Confirm-gated Clear Cache modal state.
  let cacheModalOpen = false;
  let cacheLoading = false;
  let cacheBusy = false;
  let cacheInspectSeq = 0;
  let cacheReport: CacheReport | null = null;
  let cacheMemLru: LruStats | null = null;
  let cacheHubDisk: DiskLruReport | null = null;
  let clearHeatmapChk = true;
  let clearSecretsChk = true;
  let clearRunsChk = false;
  let clearMemLruChk = true;
  let sweepHubLruChk = false;

  const railMetaBySlug = new Map<
    string,
    { branch?: string; dirty?: number; isGit?: boolean; venvReady?: boolean; venvSource?: string }
  >();

  // Active sub-pane controllers (disposed whenever replaced).
  let heatmapCtrl: HeatmapController | null = null;
  let commitCtrl: CommitGraphController | null = null;
  let diffCtrl: DiffViewerController | null = null;
  let prCtrl: PrBoardController | null = null;
  let journalCtrl: StandupPaneController | null = null;
  let filesCtrl: FilesPaneController | null = null;
  let pendingDiffReq: DiffNavigationRequest | null = null;
  let pendingJournalDate: string | null = null;

  function disposeActivePane(): void {
    heatmapCtrl?.dispose();
    heatmapCtrl = null;
    commitCtrl?.dispose();
    commitCtrl = null;
    diffCtrl?.dispose();
    diffCtrl = null;
    prCtrl?.dispose();
    prCtrl = null;
    journalCtrl?.dispose();
    journalCtrl = null;
    filesCtrl?.dispose();
    filesCtrl = null;
  }

  // Root DOM skeleton.
  const root = ctx.h("div", { class: "st-root" });
  const rail = ctx.h("aside", { class: "st-rail", "aria-label": "Hub repositories" });
  const railHead = ctx.h("div", { class: "st-rail-head" });
  const railSearch = ctx.h("input", {
    type: "search",
    class: "st-rail-search",
    placeholder: st(ctx.lang, "studio.filter_repos_placeholder"),
    "aria-label": st(ctx.lang, "studio.filter_repos_aria"),
  }) as HTMLInputElement;
  const railList = ctx.h("div", { class: "st-rail-list" });
  rail.append(railHead, railSearch, railList);

  const workspace = ctx.h("div", { class: "st-workspace" });
  const topbar = ctx.h("div", { class: "st-topbar" });
  const mainEl = ctx.h("div", { class: "st-main" });
  const runner = createRunnerDrawer(ctx, {
    slug: activeSlug,
    initialOpen: Boolean(initialCtx.initialRunnerOpen),
    onOpenChange: (isOpen) => {
      ctx.saveStudioPrefs?.({ studio_runner_open: isOpen });
    },
    onVenvChanged: (targetSlug, source, ready) => {
      const prev = railMetaBySlug.get(targetSlug) ?? {};
      railMetaBySlug.set(targetSlug, { ...prev, venvSource: source, venvReady: ready });
      renderRail();
    },
  });
  const paletteBackdrop = ctx.h("div", {
    class: "st-palette-backdrop",
    role: "dialog",
    "aria-modal": "true",
    "aria-label": "Studio Command Palette",
  });
  const gitModalBackdrop = ctx.h("div", {
    class: "st-modal-backdrop",
    role: "dialog",
    "aria-modal": "true",
    "aria-label": "Local Git action confirmation",
  });
  gitModalBackdrop.addEventListener("click", (ev) => {
    if (ev.target === gitModalBackdrop && !gitBusy) {
      gitModalMode = null;
      renderGitModal();
    }
  });
  const cacheModalBackdrop = ctx.h("div", {
    class: "st-modal-backdrop",
    role: "dialog",
    "aria-modal": "true",
    "aria-label": "Clear Studio cache confirmation",
  });
  cacheModalBackdrop.addEventListener("click", (ev) => {
    if (ev.target === cacheModalBackdrop && !cacheBusy) {
      cacheModalOpen = false;
      renderCacheModal();
    }
  });

  workspace.append(topbar, mainEl);
  root.append(
    rail,
    workspace,
    runner.element,
    runner.modalElement,
    gitModalBackdrop,
    cacheModalBackdrop,
    paletteBackdrop,
  );

  // Persistent sliding tab bar so ResizeObserver is allocated once.
  const tabBar = createSlidingPill(ctx, bag, "st-pill-bar st-tab-bar", "st-tab-thumb", () => ctx.studioMotion);
  const tabButtons = new Map<StudioTabId, HTMLButtonElement>();
  const tabPrBadges = new Map<StudioTabId, HTMLElement>();

  for (const tab of TABS) {
    const labelSpan = ctx.h("span", { text: st(ctx.lang, tab.key) });
    const badge = tab.id === "prs" ? ctx.h("span", { class: "st-tab-count st-mono", text: "0" }) : null;
    if (badge) tabPrBadges.set(tab.id, badge);
    const btn = ctx.h(
      "button",
      {
        type: "button",
        role: "tab",
        class: `st-pill-btn${activeTab === tab.id ? " is-active" : ""}`,
        onClick: () => switchTab(tab.id),
      },
      [studioIcon(ctx, tab.icon, 13), labelSpan, badge],
    ) as HTMLButtonElement;
    tabButtons.set(tab.id, btn);
    tabBar.container.append(btn);
  }

  railSearch.addEventListener("input", () => {
    railFilter = railSearch.value;
    renderRail();
  });

  function applyThemeAndMotion(): void {
    applyStudioTheme(root, ctx.studioTheme);
    const eff = effectiveMotion(ctx.studioMotion);
    root.dataset.stMotion = eff;
    root.dataset.stMotionPref = ctx.studioMotion;
  }

  function syncTabBar(): void {
    const prBadge = tabPrBadges.get("prs");
    if (prBadge) {
      prBadge.textContent = String(prCount);
      prBadge.classList.toggle("is-nonzero", prCount > 0);
    }
    tabButtons.forEach((btn, id) => {
      const isAct = id === activeTab;
      btn.classList.toggle("is-active", isAct);
      btn.setAttribute("aria-selected", String(isAct));
      const spec = TABS.find((t) => t.id === id);
      const lbl = btn.querySelector("span");
      if (lbl && spec) lbl.textContent = st(ctx.lang, spec.key);
    });
    tabBar.sync(tabButtons.get(activeTab) ?? null);
  }

  function setTheme(next: StudioTheme): void {
    if (ctx.studioTheme === next) return;
    triggerSfx(ctx, "pick");
    ctx = { ...ctx, studioTheme: next };
    applyThemeAndMotion();
    ctx.saveStudioPrefs?.({ studio_theme: next });
    renderTopbar();
    heatmapCtrl?.update({ theme: next });
    commitCtrl?.update({ theme: next });
  }

  function setHeatmapStyle(next: StudioHeatmap): void {
    ctx = { ...ctx, studioHeatmap: next };
    ctx.saveStudioPrefs?.({ studio_heatmap: next });
    heatmapCtrl?.update({ style: next });
  }

  function setMotion(next: StudioMotion): void {
    if (ctx.studioMotion === next) return;
    triggerSfx(ctx, "tick");
    ctx = { ...ctx, studioMotion: next };
    applyThemeAndMotion();
    ctx.saveStudioPrefs?.({ studio_motion: next });
    renderTopbar();
    heatmapCtrl?.update({ motion: next });
    commitCtrl?.update({ motion: next });
    diffCtrl?.update({ motion: next });
    prCtrl?.update({ motion: next });
    journalCtrl?.update({ motion: next });
    syncTabBar();
  }

  function selectProject(slug: string): void {
    if (slug === activeSlug) return;
    if (filesCtrl && !filesCtrl.confirmDiscard()) return;
    if (journalCtrl && !journalCtrl.confirmDiscard()) return;
    triggerSfx(ctx, "pick");
    activeSlug = slug;
    savedFilePath = "";
    ctx.saveStudioPrefs?.({ studio_slug: slug, studio_file_path: "" });
    ctx.onSelectProject?.(slug);
    runner.updateSlug(slug);
    renderRail();
    void loadOverview(true);
  }

  function switchTab(next: StudioTabId, animate = true): void {
    if (next === activeTab && !pendingDiffReq && !pendingJournalDate) return;
    if (next !== activeTab) {
      if (filesCtrl && !filesCtrl.confirmDiscard()) return;
      if (journalCtrl && !journalCtrl.confirmDiscard()) return;
    }
    if (next !== activeTab) triggerSfx(ctx, "tab");
    activeTab = next;
    ctx.saveStudioPrefs?.({ studio_tab: next });
    syncTabBar();
    renderMain(animate);
  }

  function renderRail(): void {
    ctx.clear(railHead);
    ctx.clear(railList);
    railSearch.placeholder = st(ctx.lang, "studio.filter_repos_placeholder");
    railSearch.setAttribute("aria-label", st(ctx.lang, "studio.filter_repos_aria"));

    railHead.append(
      ctx.h("span", { class: "st-rail-title st-mono", text: st(ctx.lang, "studio.rail_title") }),
      ctx.h("span", { class: "st-badge st-mono", text: String(ctx.projects.length) }),
    );

    const q = railFilter.trim().toLowerCase();
    const list = q
      ? ctx.projects.filter(
          (p) =>
            p.slug.toLowerCase().includes(q) ||
            (p.original_path ?? "").toLowerCase().includes(q),
        )
      : ctx.projects;

    if (list.length === 0) {
      railList.append(
        ctx.h("div", {
          class: "st-muted st-xs st-rail-empty",
          text: st(ctx.lang, "studio.no_repos_found"),
        }),
      );
      return;
    }

    for (const p of list.slice(0, 60)) {
      const isAct = p.slug === activeSlug;
      const score = Number.isFinite(p.health_score) ? Math.round(Number(p.health_score)) : null;
      const scoreCls =
        score === null ? "" : score >= 75 ? " is-hi" : score >= 45 ? " is-mid" : " is-lo";
      const meta = railMetaBySlug.get(p.slug);
      const iconSrc = ctx.getRepoIconSrc?.(ctx.repoIcons?.[p.slug] || "blueprint") ?? "";
      const iconNode = iconSrc
        ? ctx.h("img", {
            class: "st-rail-ico",
            src: iconSrc,
            alt: "",
            width: 22,
            height: 22,
            draggable: "false",
          })
        : studioIcon(ctx, "folder", 18, "st-rail-ico-svg st-accent");

      const topRow = ctx.h("div", { class: "st-rail-top" }, [
        ctx.h("span", { class: "st-rail-name st-mono", text: p.slug }),
        meta?.venvReady
          ? ctx.h("span", {
              class: "st-venv-pill is-ready st-mono",
              text: "venv",
              title: st(ctx.lang, "studio.venv_ready_title", {
                source:
                  meta.venvSource === "repo"
                    ? st(ctx.lang, "studio.venv_source_repo")
                    : st(ctx.lang, "studio.venv_source_studio"),
              }),
            })
          : null,
      ]);

      let subNode: HTMLElement;
      if (meta && meta.isGit === false) {
        subNode = ctx.h("span", {
          class: "st-rail-sub st-mono",
          text: st(ctx.lang, "studio.no_git"),
        });
      } else if (meta?.branch) {
        const dirtyCount = meta.dirty ?? 0;
        subNode = ctx.h("span", { class: "st-rail-sub st-mono" }, [
          dirtyCount > 0 ? ctx.h("i", { class: "st-rail-dirty-dot", "aria-hidden": "true" }) : null,
          dirtyCount > 0
            ? st(ctx.lang, "studio.branch_changed", { branch: meta.branch, count: dirtyCount })
            : `${meta.branch} · clean`,
        ]);
      } else {
        const langStr = (p.languages ?? []).slice(0, 2).join(", ");
        subNode = ctx.h("span", {
          class: "st-rail-sub st-mono",
          text: langStr || st(ctx.lang, "studio.select_to_inspect"),
        });
      }

      railList.append(
        ctx.h(
          "button",
          {
            type: "button",
            class: `st-rail-item${isAct ? " is-active" : ""}`,
            title: p.original_path || p.slug,
            onClick: () => selectProject(p.slug),
          },
          [
            iconNode,
            ctx.h("div", { class: "st-rail-meta" }, [topRow, subNode]),
            score !== null
              ? ctx.h("span", { class: `st-rail-score st-mono${scoreCls}`, text: String(score) })
              : null,
          ],
        ),
      );
    }
  }

  function renderTopbar(): void {
    ctx.clear(topbar);

    const swatches = ctx.h(
      "div",
      { class: "st-swatches", role: "group", "aria-label": st(ctx.lang, "studio.theme_aria") },
      STUDIO_THEME_ORDER.map((id) => {
        const spec = STUDIO_THEMES[id];
        const btn = ctx.h("button", {
          type: "button",
          class: `st-swatch${ctx.studioTheme === id ? " is-active" : ""}`,
          title: themeDisplayName(id, ctx.lang),
          "aria-label": themeDisplayName(id, ctx.lang),
          "aria-pressed": String(ctx.studioTheme === id),
          onClick: () => setTheme(id),
        });
        btn.style.setProperty("--st-sw-col", spec.swatch);
        return btn;
      }),
    );

    const nextMotion = (): StudioMotion => {
      if (ctx.studioMotion === "full") return "subtle";
      if (ctx.studioMotion === "subtle") return "off";
      return "full";
    };
    const motionLbl =
      ctx.studioMotion === "full"
        ? st(ctx.lang, "studio.motion_full")
        : ctx.studioMotion === "subtle"
          ? st(ctx.lang, "studio.motion_subtle")
          : st(ctx.lang, "studio.motion_off");

    const refreshBtn = ctx.h(
      "button",
      {
        type: "button",
        class: `st-btn st-btn--xs st-btn--icon${refreshingSpin ? " is-spin" : ""}`,
        title: lastCheckedAt
          ? st(ctx.lang, "studio.refresh_checked", { time: fmtShortTime(lastCheckedAt, ctx.lang) })
          : st(ctx.lang, "studio.refresh"),
        "aria-label": st(ctx.lang, "studio.refresh"),
        onClick: () => {
          triggerSfx(ctx, "tick");
          void refreshAll();
        },
      },
      [studioIcon(ctx, "refresh", 13)],
    );

    const controls = ctx.h("div", { class: "st-topbar-ctrls" }, [
      swatches,
      ctx.h(
        "button",
        {
          type: "button",
          class: "st-btn st-btn--xs st-btn--ghost st-mono",
          title: st(ctx.lang, "studio.motion_cycle_title"),
          onClick: () => setMotion(nextMotion()),
        },
        [motionLbl],
      ),
      lastCheckedAt
        ? ctx.h("span", {
            class: "st-checked-at st-mono st-xs st-muted",
            text: fmtShortTime(lastCheckedAt, ctx.lang),
          })
        : null,
      refreshBtn,
      ctx.h(
        "button",
        {
          type: "button",
          class: "st-btn st-btn--xs st-btn--ghost",
          title: st(ctx.lang, "studio.cache_title"),
          disabled: !activeSlug,
          onClick: () => void openCacheModal(),
        },
        [studioIcon(ctx, "layers", 12), ctx.h("span", { class: "st-hide-sm", text: st(ctx.lang, "studio.cache_btn") })],
      ),
      ctx.h(
        "button",
        {
          type: "button",
          class: "st-btn st-btn--xs st-btn--ghost",
          title: st(ctx.lang, "studio.palette_title"),
          onClick: () => setPaletteOpen(true),
        },
        [studioIcon(ctx, "command", 12), ctx.h("span", { class: "st-mono st-hide-sm", text: "Ctrl+K" })],
      ),
      ctx.h(
        "button",
        {
          type: "button",
          class: `st-btn st-btn--xs${runner.isOpen() ? " st-btn--accent" : ""}`,
          title: st(ctx.lang, "studio.runner_title"),
          onClick: () => {
            runner.toggle();
            renderTopbar();
          },
        },
        [studioIcon(ctx, "terminal", 12), ctx.h("span", { class: "st-hide-sm", text: st(ctx.lang, "studio.runner_btn") })],
      ),
    ]);

    topbar.append(tabBar.container, controls);
    syncTabBar();
    bag.raf(() => tabBar.sync(tabButtons.get(activeTab) ?? null, true));
  }

  async function openCacheModal(): Promise<void> {
    if (!activeSlug) return;
    triggerSfx(ctx, "open");
    cacheModalOpen = true;
    cacheLoading = true;
    const mySeq = ++cacheInspectSeq;
    cacheReport = null;
    cacheMemLru = null;
    cacheHubDisk = null;
    clearHeatmapChk = true;
    clearSecretsChk = true;
    clearRunsChk = false;
    clearMemLruChk = true;
    sweepHubLruChk = false;
    renderCacheModal();
    const targetSlug = activeSlug;
    try {
      const res = await ctx.callTool<CacheInfoPayload>("undocy_app_studio_cache_info", {
        slug: targetSlug,
      });
      if (bag.isDisposed || activeSlug !== targetSlug || !cacheModalOpen || mySeq !== cacheInspectSeq) return;
      if (res.ok && res.report) {
        cacheReport = res.report;
        cacheMemLru = res.mem_lru ?? null;
        cacheHubDisk = res.hub_disk ?? null;
      } else {
        ctx.toast(res.error || st(ctx.lang, "studio.cache_inspect_failed"), "err");
      }
    } catch (err) {
      if (!bag.isDisposed && cacheModalOpen && mySeq === cacheInspectSeq) {
        ctx.toast(String(err), "err");
      }
    } finally {
      if (!bag.isDisposed && cacheModalOpen && mySeq === cacheInspectSeq) {
        cacheLoading = false;
        renderCacheModal();
      }
    }
  }

  async function executeClearCache(): Promise<void> {
    if (!activeSlug || cacheBusy) return;
    if (!clearHeatmapChk && !clearSecretsChk && !clearRunsChk && !clearMemLruChk && !sweepHubLruChk) {
      ctx.toast(st(ctx.lang, "studio.cache_select_one"), "warn");
      return;
    }
    const targetSlug = activeSlug;
    cacheBusy = true;
    renderCacheModal();
    try {
      const res = await ctx.callTool<CacheClearPayload>("undocy_app_studio_cache_clear", {
        slug: targetSlug,
        clear_heatmap: clearHeatmapChk,
        clear_secrets: clearSecretsChk,
        clear_runs: clearRunsChk,
        clear_mem_cache: clearMemLruChk,
        sweep_hub_lru: sweepHubLruChk,
        confirm: true,
      });
      if (bag.isDisposed || activeSlug !== targetSlug) return;
      if (!res.ok || !res.result) {
        ctx.toast(res.error || st(ctx.lang, "studio.cache_clear_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        cacheReport = res.result.report;
        cacheMemLru = res.mem_lru ?? null;
        cacheHubDisk = res.hub_disk ?? null;
        const uiCleared = clearMemLruChk ? overviewLru.clear() : 0;
        const freedDisk = res.result.freed_bytes + (res.hub_sweep?.freed_bytes ?? 0);
        const freedRam = res.mem_freed_bytes ?? 0;
        triggerSfx(ctx, "snap");
        ctx.toast(
          st(ctx.lang, "studio.cache_cleared_toast", {
            disk: fmtCompactBytes(freedDisk),
            ram: fmtCompactBytes(freedRam),
            entries: (res.mem_removed_entries ?? 0) + uiCleared,
          }),
          "ok",
        );
        cacheModalOpen = false;
        await loadOverview(false, true);
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        cacheBusy = false;
        renderCacheModal();
      }
    }
  }

  function renderCacheModal(): void {
    ctx.clear(cacheModalBackdrop);
    cacheModalBackdrop.classList.toggle("is-open", cacheModalOpen);
    if (!cacheModalOpen || !activeSlug) return;

    const selectedBytes = cacheReport
      ? cacheReport.items.reduce((acc, item) => {
          const on =
            (item.id === "heatmap" && clearHeatmapChk) ||
            (item.id === "secrets" && clearSecretsChk) ||
            (item.id === "runs" && clearRunsChk);
          return acc + (on ? item.bytes : 0);
        }, 0)
      : 0;

    const itemLabel = (id: string) => {
      if (id === "heatmap") return st(ctx.lang, "studio.cache_item_heatmap");
      if (id === "secrets") return st(ctx.lang, "studio.cache_item_secrets");
      return st(ctx.lang, "studio.cache_item_runs");
    };

    const bodyChildren: Array<Node | null> = [
      ctx.h("p", {
        class: "st-xs",
        text: st(ctx.lang, "studio.cache_desc"),
      }),
    ];

    if (cacheLoading && !cacheReport) {
      bodyChildren.push(
        ctx.h("div", { class: "st-state-box" }, [
          ctx.h("span", { class: "st-shimmer-dot" }),
          ctx.h("span", { text: st(ctx.lang, "studio.cache_measuring") }),
        ]),
      );
    } else if (cacheReport) {
      const uiLruSt = overviewLru.stats();
      const ramChk = ctx.h("input", { type: "checkbox" }) as HTMLInputElement;
      ramChk.checked = clearMemLruChk;
      ramChk.disabled = cacheBusy;
      ramChk.addEventListener("change", () => {
        clearMemLruChk = ramChk.checked;
        renderCacheModal();
      });

      const sweepChk = ctx.h("input", { type: "checkbox" }) as HTMLInputElement;
      sweepChk.checked = sweepHubLruChk;
      sweepChk.disabled = cacheBusy;
      sweepChk.addEventListener("change", () => {
        sweepHubLruChk = sweepChk.checked;
        renderCacheModal();
      });

      bodyChildren.push(
        ctx.h("div", { class: "st-lru-strip" }, [
          ctx.h("div", { class: "st-lru-kpi" }, [
            ctx.h("span", { class: "st-kpi-lbl st-mono", text: "RAM LRU" }),
            ctx.h("strong", {
              class: "st-kpi-val st-mono",
              text: cacheMemLru
                ? `${cacheMemLru.hit_rate_pct}% · ${cacheMemLru.entries}/${cacheMemLru.max_entries}`
                : "0% · 0/120",
            }),
            ctx.h("span", {
              class: "st-xs st-muted st-mono",
              text: cacheMemLru
                ? `${fmtCompactBytes(cacheMemLru.bytes)} · evict ${cacheMemLru.evictions}`
                : "0 B",
            }),
          ]),
          ctx.h("div", { class: "st-lru-kpi" }, [
            ctx.h("span", { class: "st-kpi-lbl st-mono", text: "UI LRU" }),
            ctx.h("strong", {
              class: "st-kpi-val st-mono",
              text: `${uiLruSt.hitRatePct}% · ${uiLruSt.entries}/${uiLruSt.maxEntries}`,
            }),
            ctx.h("span", {
              class: "st-xs st-muted st-mono",
              text: `${uiLruSt.hits} hit · evict ${uiLruSt.evictions}`,
            }),
          ]),
          ctx.h("div", { class: "st-lru-kpi" }, [
            ctx.h("span", { class: "st-kpi-lbl st-mono", text: "HUB DISK LRU" }),
            ctx.h("strong", {
              class: "st-kpi-val st-mono",
              text: cacheHubDisk
                ? `${cacheHubDisk.repos_with_cache}/${cacheHubDisk.max_repos} repos`
                : "—",
            }),
            ctx.h("span", {
              class: "st-xs st-muted st-mono",
              text: cacheHubDisk
                ? `${fmtCompactBytes(cacheHubDisk.total_bytes)} / ${fmtCompactBytes(cacheHubDisk.max_total_bytes)}`
                : "—",
            }),
          ]),
        ]),
        ctx.h("div", { class: "st-field" }, [
          ctx.h("span", { class: "st-field-lbl", text: st(ctx.lang, "studio.cache_dir_label") }),
          ctx.h("code", { class: "st-venv-path st-mono", text: cacheReport.studio_dir }),
        ]),
        ctx.h(
          "div",
          { class: "st-cache-list" },
          cacheReport.items.map((item) => {
            const chk = ctx.h("input", { type: "checkbox" }) as HTMLInputElement;
            chk.checked =
              item.id === "heatmap"
                ? clearHeatmapChk
                : item.id === "secrets"
                  ? clearSecretsChk
                  : clearRunsChk;
            chk.disabled = cacheBusy || !item.exists;
            chk.addEventListener("change", () => {
              if (item.id === "heatmap") clearHeatmapChk = chk.checked;
              else if (item.id === "secrets") clearSecretsChk = chk.checked;
              else clearRunsChk = chk.checked;
              renderCacheModal();
            });
            return ctx.h("label", { class: `st-cache-row${item.exists ? "" : " is-empty"}` }, [
              chk,
              ctx.h("div", { class: "st-cache-meta" }, [
                ctx.h("span", { class: "st-xs", text: itemLabel(item.id) }),
                ctx.h("code", { class: "st-cache-path st-mono st-muted", text: item.filename }),
              ]),
              ctx.h("span", {
                class: "st-badge st-mono",
                text: item.exists ? fmtCompactBytes(item.bytes) : "0 B",
              }),
            ]);
          }),
        ),
        ctx.h("label", { class: "st-check-row" }, [
          ramChk,
          ctx.h("span", {
            class: "st-xs",
            text: st(ctx.lang, "studio.cache_flush_ram", {
              entries: (cacheMemLru?.entries ?? 0) + uiLruSt.entries,
            }),
          }),
        ]),
        ctx.h("label", { class: "st-check-row" }, [
          sweepChk,
          ctx.h("span", {
            class: "st-xs",
            text: st(ctx.lang, "studio.cache_sweep_hub", {
              max_repos: cacheHubDisk?.max_repos ?? 20,
            }),
          }),
        ]),
        ctx.h("div", { class: "st-cache-summary st-mono" }, [
          ctx.h("span", {
            text: st(ctx.lang, "studio.cache_disk_to_clear", { size: fmtCompactBytes(selectedBytes) }),
          }),
          ctx.h("span", {
            class: "st-muted st-xs",
            text: st(ctx.lang, "studio.cache_venv_separate", { size: fmtCompactBytes(cacheReport.venv_bytes) }),
          }),
        ]),
      );
    }

    cacheModalBackdrop.append(
      ctx.h("div", { class: "st-modal-card st-card" }, [
        ctx.h("div", { class: "st-modal-head" }, [
          ctx.h("div", { class: "st-inline-group" }, [
            studioIcon(ctx, "layers", 16, "st-ico st-accent"),
            ctx.h("strong", { text: st(ctx.lang, "studio.cache_modal_title") }),
          ]),
          ctx.h(
            "button",
            {
              type: "button",
              class: "st-btn st-btn--xs st-btn--ghost",
              disabled: cacheBusy,
              onClick: () => {
                cacheInspectSeq += 1;
                cacheLoading = false;
                cacheModalOpen = false;
                renderCacheModal();
              },
            },
            [studioIcon(ctx, "close", 13)],
          ),
        ]),
        ctx.h("div", { class: "st-modal-body" }, bodyChildren),
        ctx.h("div", { class: "st-modal-foot" }, [
          ctx.h(
            "button",
            {
              type: "button",
              class: "st-btn st-btn--sm st-btn--ghost",
              disabled: cacheBusy,
              onClick: () => {
                cacheInspectSeq += 1;
                cacheLoading = false;
                cacheModalOpen = false;
                renderCacheModal();
              },
            },
            [st(ctx.lang, "studio.cancel")],
          ),
          ctx.h(
            "button",
            {
              type: "button",
              class: `st-btn st-btn--sm st-btn--danger${cacheBusy ? " is-busy" : ""}`,
              disabled: cacheBusy || cacheLoading || (selectedBytes === 0 && !clearMemLruChk && !sweepHubLruChk),
              onClick: () => void executeClearCache(),
            },
            [
              studioIcon(ctx, "check", 12),
              cacheBusy ? st(ctx.lang, "studio.cache_clearing") : st(ctx.lang, "studio.cache_confirm"),
            ],
          ),
        ]),
      ]),
    );
  }

  function setAutoReview(next: boolean): void {
    ctx = { ...ctx, studioAutoReview: next };
    ctx.saveStudioPrefs?.({ studio_auto_review: next });
  }

  function renderGitModal(): void {
    ctx.clear(gitModalBackdrop);
    gitModalBackdrop.classList.toggle("is-open", Boolean(gitModalMode));
    if (!gitModalMode || !activeSlug) return;
    const slug = activeSlug;
    const projPath = ctx.projects.find((p) => p.slug === slug)?.original_path || slug;

    const closeBtn = ctx.h(
      "button",
      {
        type: "button",
        class: "st-btn st-btn--xs st-btn--ghost",
        disabled: gitBusy,
        onClick: () => {
          triggerSfx(ctx, "close");
          gitModalMode = null;
          renderGitModal();
        },
      },
      [studioIcon(ctx, "close", 13)],
    );

    if (gitModalMode === "init") {
      const brIn = ctx.h("input", {
        type: "text",
        class: "st-input st-mono",
        value: initBranchDraft,
        placeholder: "main",
      }) as HTMLInputElement;
      const cmdPreview = ctx.h("code", {
        class: "st-venv-cmd-line",
        text: `git init -b ${initBranchDraft.trim() || "main"}`,
      });
      brIn.addEventListener("input", () => {
        initBranchDraft = brIn.value;
        cmdPreview.textContent = `git init -b ${initBranchDraft.trim() || "main"}`;
      });
      gitModalBackdrop.append(
        ctx.h("div", { class: "st-modal-card st-card" }, [
          ctx.h("div", { class: "st-modal-head" }, [
            ctx.h("div", { class: "st-inline-group" }, [
              studioIcon(ctx, "branch", 16, "st-ico st-accent"),
              ctx.h("strong", {
                text: st(ctx.lang, "studio.git_init_title"),
              }),
            ]),
            closeBtn,
          ]),
          ctx.h("div", { class: "st-modal-body" }, [
            ctx.h("p", {
              class: "st-xs",
              text: st(ctx.lang, "studio.git_init_desc"),
            }),
            ctx.h("div", { class: "st-field" }, [
              ctx.h("span", { class: "st-field-lbl", text: st(ctx.lang, "studio.git_target_folder") }),
              ctx.h("code", { class: "st-venv-path st-mono", text: projPath }),
            ]),
            ctx.h("label", { class: "st-field" }, [
              ctx.h("span", { class: "st-field-lbl", text: st(ctx.lang, "studio.git_init_branch_label") }),
              brIn,
            ]),
            ctx.h("div", { class: "st-field" }, [
              ctx.h("span", { class: "st-field-lbl", text: st(ctx.lang, "studio.git_cmd_preview_label") }),
              ctx.h("div", { class: "st-venv-cmd-box st-mono" }, [cmdPreview]),
            ]),
          ]),
          ctx.h("div", { class: "st-modal-foot" }, [
            ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--sm st-btn--ghost",
                disabled: gitBusy,
                onClick: () => {
                  gitModalMode = null;
                  renderGitModal();
                },
              },
              [st(ctx.lang, "studio.cancel")],
            ),
            ctx.h(
              "button",
              {
                type: "button",
                class: `st-btn st-btn--sm st-btn--accent${gitBusy ? " is-busy" : ""}`,
                disabled: gitBusy,
                onClick: () => void runGitInit(slug),
              },
              [
                studioIcon(ctx, "check", 12),
                gitBusy ? st(ctx.lang, "studio.git_creating") : st(ctx.lang, "studio.git_init_confirm"),
              ],
            ),
          ]),
        ]),
      );
      bag.raf(() => brIn.focus());
      return;
    }

    if (gitModalMode === "commit") {
      const stagedCount = overview?.status.staged ?? 0;
      const msgIn = ctx.h("textarea", {
        class: "st-textarea st-mono",
        rows: 3,
        placeholder: st(ctx.lang, "studio.git_commit_msg_placeholder"),
      }) as HTMLTextAreaElement;
      msgIn.value = commitMsgDraft;
      msgIn.addEventListener("input", () => {
        commitMsgDraft = msgIn.value;
      });
      const autoChk = ctx.h("input", { type: "checkbox" }) as HTMLInputElement;
      autoChk.checked = ctx.studioAutoReview ?? true;
      autoChk.addEventListener("change", () => setAutoReview(autoChk.checked));

      const secretChk =
        commitSecretHits > 0
          ? (ctx.h("input", { type: "checkbox" }) as HTMLInputElement)
          : null;
      if (secretChk) {
        secretChk.checked = commitAllowSecrets;
        secretChk.addEventListener("change", () => {
          commitAllowSecrets = secretChk.checked;
        });
      }

      gitModalBackdrop.append(
        ctx.h("div", { class: "st-modal-card st-card" }, [
          ctx.h("div", { class: "st-modal-head" }, [
            ctx.h("div", { class: "st-inline-group" }, [
              studioIcon(ctx, "git-commit", 16, "st-ico st-accent"),
              ctx.h("strong", {
                text: st(ctx.lang, "studio.git_commit_title", { count: stagedCount }),
              }),
            ]),
            closeBtn,
          ]),
          ctx.h("div", { class: "st-modal-body" }, [
            commitSecretHits > 0
              ? ctx.h("div", { class: "st-banner is-warn" }, [
                  studioIcon(ctx, "warning", 14),
                  ctx.h("span", {
                    text: st(ctx.lang, "studio.git_commit_secret_warn", { count: commitSecretHits }),
                  }),
                ])
              : null,
            secretChk
              ? ctx.h("label", { class: "st-check-row" }, [
                  secretChk,
                  ctx.h("span", {
                    class: "st-xs st-warn",
                    text: st(ctx.lang, "studio.git_commit_allow_secrets"),
                  }),
                ])
              : null,
            ctx.h("label", { class: "st-field" }, [
              ctx.h("span", { class: "st-field-lbl", text: st(ctx.lang, "studio.git_commit_msg_label") }),
              msgIn,
            ]),
            ctx.h("label", { class: "st-check-row" }, [
              autoChk,
              studioIcon(ctx, "shield", 13, "st-ico st-ok"),
              ctx.h("span", {
                class: "st-xs",
                text: st(ctx.lang, "studio.git_commit_auto_review"),
              }),
            ]),
          ]),
          ctx.h("div", { class: "st-modal-foot" }, [
            ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--sm st-btn--ghost",
                disabled: gitBusy,
                onClick: () => {
                  gitModalMode = null;
                  commitSecretHits = 0;
                  commitAllowSecrets = false;
                  renderGitModal();
                },
              },
              [st(ctx.lang, "studio.cancel")],
            ),
            ctx.h(
              "button",
              {
                type: "button",
                class: `st-btn st-btn--sm st-btn--accent${gitBusy ? " is-busy" : ""}`,
                disabled: gitBusy || stagedCount === 0,
                onClick: () => void runGitCommit(slug),
              },
              [
                studioIcon(ctx, "check", 12),
                gitBusy ? st(ctx.lang, "studio.git_committing") : st(ctx.lang, "studio.git_commit_confirm"),
              ],
            ),
          ]),
        ]),
      );
      bag.raf(() => msgIn.focus());
      return;
    }

    if (gitModalMode === "branch-create") {
      const brIn = ctx.h("input", {
        type: "text",
        class: "st-input st-mono",
        value: branchNameDraft,
        placeholder: "feat/my-branch",
      }) as HTMLInputElement;
      brIn.addEventListener("input", () => {
        branchNameDraft = brIn.value;
      });
      const coChk = ctx.h("input", { type: "checkbox" }) as HTMLInputElement;
      coChk.checked = branchCheckoutDraft;
      coChk.addEventListener("change", () => {
        branchCheckoutDraft = coChk.checked;
      });
      gitModalBackdrop.append(
        ctx.h("div", { class: "st-modal-card st-card" }, [
          ctx.h("div", { class: "st-modal-head" }, [
            ctx.h("div", { class: "st-inline-group" }, [
              studioIcon(ctx, "branch", 16, "st-ico st-accent"),
              ctx.h("strong", { text: st(ctx.lang, "studio.git_branch_create_title") }),
            ]),
            closeBtn,
          ]),
          ctx.h("div", { class: "st-modal-body" }, [
            ctx.h("label", { class: "st-field" }, [
              ctx.h("span", { class: "st-field-lbl", text: st(ctx.lang, "studio.git_branch_name_label") }),
              brIn,
            ]),
            ctx.h("label", { class: "st-check-row" }, [
              coChk,
              ctx.h("span", {
                class: "st-xs",
                text: st(ctx.lang, "studio.git_branch_checkout_label"),
              }),
            ]),
          ]),
          ctx.h("div", { class: "st-modal-foot" }, [
            ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--sm st-btn--ghost",
                disabled: gitBusy,
                onClick: () => {
                  gitModalMode = null;
                  renderGitModal();
                },
              },
              [st(ctx.lang, "studio.cancel")],
            ),
            ctx.h(
              "button",
              {
                type: "button",
                class: `st-btn st-btn--sm st-btn--accent${gitBusy ? " is-busy" : ""}`,
                disabled: gitBusy,
                onClick: () => void runCreateBranch(slug),
              },
              [studioIcon(ctx, "plus", 12), st(ctx.lang, "studio.git_branch_create_btn")],
            ),
          ]),
        ]),
      );
      bag.raf(() => brIn.focus());
      return;
    }

    if (gitModalMode === "branch-switch") {
      gitModalBackdrop.append(
        ctx.h("div", { class: "st-modal-card st-card" }, [
          ctx.h("div", { class: "st-modal-head" }, [
            ctx.h("div", { class: "st-inline-group" }, [
              studioIcon(ctx, "branch", 16, "st-ico st-accent"),
              ctx.h("strong", { text: st(ctx.lang, "studio.git_branch_switch_title") }),
            ]),
            closeBtn,
          ]),
          ctx.h("div", { class: "st-modal-body" }, [
            ctx.h("p", {
              class: "st-xs",
              text: st(ctx.lang, "studio.git_branch_switch_desc"),
            }),
            ctx.h("code", { class: "st-venv-path st-mono", text: `git switch -- ${switchTargetBranch}` }),
          ]),
          ctx.h("div", { class: "st-modal-foot" }, [
            ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--sm st-btn--ghost",
                disabled: gitBusy,
                onClick: () => {
                  gitModalMode = null;
                  renderGitModal();
                },
              },
              [st(ctx.lang, "studio.cancel")],
            ),
            ctx.h(
              "button",
              {
                type: "button",
                class: `st-btn st-btn--sm st-btn--accent${gitBusy ? " is-busy" : ""}`,
                disabled: gitBusy,
                onClick: () => void runSwitchBranch(slug, switchTargetBranch),
              },
              [studioIcon(ctx, "check", 12), st(ctx.lang, "studio.git_branch_switch_btn")],
            ),
          ]),
        ]),
      );
    }
  }

  async function runGitInit(slug: string): Promise<void> {
    if (gitBusy) return;
    gitBusy = true;
    renderGitModal();
    try {
      const res = await ctx.callTool<{ result?: GitInitResult }>("undocy_app_studio_git_init", {
        slug,
        branch: initBranchDraft.trim() || "main",
        confirm: true,
      });
      if (bag.isDisposed) return;
      if (!res.ok) {
        ctx.toast(res.error || st(ctx.lang, "studio.git_init_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        gitModalMode = null;
        triggerSfx(ctx, "snap");
        ctx.toast(st(ctx.lang, "studio.git_init_ok", { branch: res.result?.branch ?? "main" }), "ok");
        await loadOverview(false, true);
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        gitBusy = false;
        renderGitModal();
      }
    }
  }

  async function runGitStage(slug: string, paths: string[], all: boolean, unstage: boolean): Promise<void> {
    try {
      const res = await ctx.callTool("undocy_app_studio_git_stage", { slug, paths, all, unstage });
      if (bag.isDisposed) return;
      if (!res.ok) {
        ctx.toast(res.error || st(ctx.lang, "studio.git_stage_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        triggerSfx(ctx, "pick");
        await loadOverview(false, true);
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    }
  }

  async function runGitCommit(slug: string): Promise<void> {
    if (gitBusy) return;
    if (!commitMsgDraft.trim()) {
      ctx.toast(st(ctx.lang, "studio.git_commit_msg_required"), "warn");
      return;
    }
    gitBusy = true;
    renderGitModal();
    try {
      const res = await ctx.callTool<{ result?: CommitResult; auto_review?: AutoReviewOutcome }>(
        "undocy_app_studio_git_commit",
        {
          slug,
          message: commitMsgDraft.trim(),
          confirm: true,
          allow_secrets: commitAllowSecrets,
          auto_review: ctx.studioAutoReview ?? true,
        },
      );
      if (bag.isDisposed) return;
      if (!res.ok || !res.result) {
        ctx.toast(res.error || st(ctx.lang, "studio.git_commit_failed"), "err");
        triggerSfx(ctx, "error");
      } else if (res.result.blocked_by_secrets) {
        commitSecretHits = res.result.secret_hits;
        commitAllowSecrets = false;
        triggerSfx(ctx, "error");
        ctx.toast(res.result.message, "warn");
      } else {
        gitModalMode = null;
        commitMsgDraft = "";
        commitSecretHits = 0;
        commitAllowSecrets = false;
        if (res.auto_review && res.auto_review.ran) {
          lastAutoReview = { sha: res.result.short_sha, branch: res.result.branch, outcome: res.auto_review };
        }
        triggerSfx(ctx, "snap");
        ctx.toast(st(ctx.lang, "studio.git_commit_ok", { sha: res.result.short_sha ?? "" }), "ok");
        await loadOverview(false, true);
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        gitBusy = false;
        renderGitModal();
      }
    }
  }

  async function runCreateBranch(slug: string): Promise<void> {
    if (gitBusy || !branchNameDraft.trim()) return;
    gitBusy = true;
    renderGitModal();
    try {
      const res = await ctx.callTool<{ result?: BranchActionResult }>("undocy_app_studio_git_branch_create", {
        slug,
        name: branchNameDraft.trim(),
        checkout: branchCheckoutDraft,
      });
      if (bag.isDisposed) return;
      if (!res.ok) {
        ctx.toast(res.error || st(ctx.lang, "studio.git_branch_create_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        gitModalMode = null;
        branchNameDraft = "";
        triggerSfx(ctx, "snap");
        ctx.toast(res.result?.message || "Branch created", "ok");
        await loadOverview(false, true);
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        gitBusy = false;
        renderGitModal();
      }
    }
  }

  async function runSwitchBranch(slug: string, name: string): Promise<void> {
    if (gitBusy) return;
    gitBusy = true;
    renderGitModal();
    try {
      const res = await ctx.callTool<{ result?: BranchActionResult }>("undocy_app_studio_git_branch_switch", {
        slug,
        name,
        confirm: true,
      });
      if (bag.isDisposed) return;
      if (!res.ok) {
        ctx.toast(res.error || st(ctx.lang, "studio.git_branch_switch_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        gitModalMode = null;
        triggerSfx(ctx, "snap");
        ctx.toast(res.result?.message || `Switched to ${name}`, "ok");
        await loadOverview(false, true);
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        gitBusy = false;
        renderGitModal();
      }
    }
  }

  function renderNonGitBanner(reason: "no-git" | "not-repo" | "error", detail?: string | null): HTMLElement {
    const title =
      reason === "no-git"
        ? st(ctx.lang, "studio.no_git_title")
        : reason === "not-repo"
          ? st(ctx.lang, "studio.not_repo_title")
          : st(ctx.lang, "studio.git_error_title");
    const desc =
      detail ||
      (reason === "no-git"
        ? st(ctx.lang, "studio.no_git_desc")
        : st(ctx.lang, "studio.not_repo_desc"));

    return ctx.h("div", { class: "st-card st-empty-card st-empty-hero" }, [
      studioIcon(ctx, "folder", 28, "st-ico st-accent"),
      ctx.h("h3", { class: "st-card-title", text: title }),
      ctx.h("p", { class: "st-muted st-xs", text: desc }),
      ctx.h("div", { class: "st-inline-group" }, [
        reason === "not-repo" && activeSlug
          ? ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--sm st-btn--accent",
                onClick: () => {
                  triggerSfx(ctx, "open");
                  initBranchDraft = "main";
                  gitModalMode = "init";
                  renderGitModal();
                },
              },
              [studioIcon(ctx, "branch", 13), st(ctx.lang, "studio.git_init_title")],
            )
          : null,
        ctx.h(
          "button",
          { type: "button", class: "st-btn st-btn--sm", onClick: () => switchTab("journal") },
          [studioIcon(ctx, "journal", 13), st(ctx.lang, "studio.open_journal")],
        ),
        ctx.h(
          "button",
          {
            type: "button",
            class: `st-btn st-btn--sm${reason === "not-repo" ? "" : " st-btn--accent"}`,
            onClick: () => switchTab("prs"),
          },
          [studioIcon(ctx, "pr", 13), st(ctx.lang, "studio.open_prs")],
        ),
      ]),
    ]);
  }

  function renderActivityView(slug: string): HTMLElement {
    const wrap = ctx.h("div", { class: "st-activity-pane" });

    if (overviewLoading && !overview) {
      wrap.append(
        ctx.h("div", { class: "st-card st-state-box" }, [
          ctx.h("span", { class: "st-shimmer-dot" }),
          ctx.h("span", { text: st(ctx.lang, "studio.inspecting_repo") }),
        ]),
      );
      return wrap;
    }

    if (overviewError && !overview) {
      wrap.append(renderNonGitBanner("error", overviewError));
      return wrap;
    }

    if (!overview) return wrap;
    if (!overview.git_available) {
      wrap.append(renderNonGitBanner("no-git", overview.error));
      return wrap;
    }
    if (!overview.is_git_repo) {
      wrap.append(renderNonGitBanner("not-repo", overview.error));
      return wrap;
    }

    const status = overview.status;
    const summaryCard = ctx.h("section", { class: "st-card st-repo-hero" }, [
      ctx.h("div", { class: "st-repo-hero-top" }, [
        ctx.h("div", { class: "st-inline-group" }, [
          studioIcon(ctx, "branch", 15, "st-ico st-accent"),
          ctx.h("h2", { class: "st-repo-slug st-mono", text: slug }),
          ctx.h("span", { class: "st-ref-pill is-head st-mono", text: overview.branch || "(unborn)" }),
          overview.detached ? ctx.h("span", { class: "st-badge st-badge--warn st-mono", text: "DETACHED" }) : null,
          overview.is_worktree ? ctx.h("span", { class: "st-badge st-mono", text: "WORKTREE" }) : null,
          overview.head_sha
            ? ctx.h(
                "button",
                {
                  type: "button",
                  class: "st-btn st-btn--xs st-btn--ghost st-mono",
                  title: st(ctx.lang, "studio.copy_head_sha"),
                  onClick: () => {
                    triggerSfx(ctx, "tick");
                    void ctx.copyToClipboard(overview?.head_sha ?? "", "HEAD SHA");
                  },
                },
                [overview.head_sha.slice(0, 7), studioIcon(ctx, "copy", 11)],
              )
            : null,
        ]),
        ctx.h("div", { class: "st-inline-group" }, [
          ctx.h("span", {
            class: "st-badge st-mono",
            text: `${overview.remotes_count} remote${overview.remotes_count === 1 ? "" : "s"}`,
          }),
          ctx.h("span", {
            class: "st-badge st-mono st-muted",
            text: st(ctx.lang, "studio.hero_safety_badge"),
          }),
        ]),
      ]),
      ctx.h("div", { class: "st-status-grid" }, [
        ctx.h("button", {
          type: "button",
          class: `st-stat-tile${status.staged > 0 ? " is-ok" : ""}`,
          onClick: () => {
            pendingDiffReq = { mode: "staged" };
            switchTab("diff");
          },
        }, [
          ctx.h("span", { class: "st-stat-lbl", text: st(ctx.lang, "studio.stat_staged") }),
          ctx.h("strong", { class: "st-stat-val st-mono", text: String(status.staged) }),
        ]),
        ctx.h("button", {
          type: "button",
          class: `st-stat-tile${status.unstaged > 0 ? " is-warn" : ""}`,
          onClick: () => {
            pendingDiffReq = { mode: "unstaged" };
            switchTab("diff");
          },
        }, [
          ctx.h("span", { class: "st-stat-lbl", text: st(ctx.lang, "studio.stat_unstaged") }),
          ctx.h("strong", { class: "st-stat-val st-mono", text: String(status.unstaged) }),
        ]),
        ctx.h("div", { class: "st-stat-tile" }, [
          ctx.h("span", { class: "st-stat-lbl", text: st(ctx.lang, "studio.stat_untracked") }),
          ctx.h("strong", { class: "st-stat-val st-mono", text: String(status.untracked) }),
        ]),
        ctx.h("div", { class: `st-stat-tile${status.conflicted > 0 ? " is-danger" : ""}` }, [
          ctx.h("span", { class: "st-stat-lbl", text: st(ctx.lang, "studio.stat_conflicted") }),
          ctx.h("strong", { class: "st-stat-val st-mono", text: String(status.conflicted) }),
        ]),
        ctx.h("button", {
          type: "button",
          class: "st-stat-tile",
          onClick: () => switchTab("prs"),
        }, [
          ctx.h("span", { class: "st-stat-lbl", text: "LOCAL PRs" }),
          ctx.h("strong", { class: "st-stat-val st-mono", text: String(prCount) }),
        ]),
      ]),
    ]);

    heatmapCtrl = createHeatmapCard(ctx, {
      slug,
      payload: heatmap,
      style: ctx.studioHeatmap,
      theme: ctx.studioTheme,
      motion: ctx.studioMotion,
      initialRange: heatmapRange,
      onStyleChange: setHeatmapStyle,
      onRangeChange: (nextRange) => {
        heatmapRange = nextRange;
        ctx.saveStudioPrefs?.({ studio_heatmap_range: nextRange });
      },
      onJumpDate: (dateIso) => {
        pendingJournalDate = dateIso;
        switchTab("journal");
      },
      onInspectCommit: (commit) => {
        pendingDiffReq = { mode: "commit", sha_a: commit.sha };
        switchTab("diff");
      },
    });

    const autoReviewBanner = lastAutoReview
      ? ctx.h("div", { class: `st-card st-review-banner ${lastAutoReview.outcome.ok ? "is-ok" : "is-warn"}` }, [
          ctx.h("div", { class: "st-inline-group" }, [
            studioIcon(ctx, "shield", 15, `st-ico ${lastAutoReview.outcome.ok ? "st-ok" : "st-warn"}`),
            ctx.h("strong", {
              class: "st-xs",
              text: lastAutoReview.outcome.ok
                ? st(ctx.lang, "studio.auto_review_ok", {
                    sha: lastAutoReview.sha ?? (ctx.lang === "th" ? "" : "HEAD"),
                    verdict: lastAutoReview.outcome.verdict ?? "PASS",
                    score_suffix: lastAutoReview.outcome.score != null ? ` (${lastAutoReview.outcome.score}/100)` : "",
                  })
                : st(ctx.lang, "studio.auto_review_fail", {
                    sha: lastAutoReview.sha ?? "",
                    err: lastAutoReview.outcome.error ?? "unknown",
                  }),
            }),
            lastAutoReview.outcome.updated_pr_numbers && lastAutoReview.outcome.updated_pr_numbers.length > 0
              ? ctx.h("span", {
                  class: "st-badge st-badge--ok st-mono",
                  text: `PR #${lastAutoReview.outcome.updated_pr_numbers.join(", #")}`,
                })
              : null,
          ]),
          ctx.h("div", { class: "st-inline-group" }, [
            ctx.openProjectReview && lastAutoReview.outcome.ok
              ? ctx.h(
                  "button",
                  {
                    type: "button",
                    class: "st-btn st-btn--xs",
                    onClick: () => ctx.openProjectReview?.(slug),
                  },
                  [st(ctx.lang, "studio.open_review")],
                )
              : null,
            ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--xs st-btn--ghost",
                onClick: () => {
                  lastAutoReview = null;
                  renderMain(false);
                },
              },
              [studioIcon(ctx, "close", 11)],
            ),
          ]),
        ])
      : null;

    const bottomGrid = ctx.h("div", { class: "st-activity-grid" });

    // Working Tree Files card with safe Stage / Unstage / Commit controls.
    const filesCard = ctx.h("section", { class: "st-card st-files-card" }, [
      ctx.h("div", { class: "st-card-title-row st-spread" }, [
        ctx.h("div", { class: "st-inline-group" }, [
          studioIcon(ctx, "diff", 14, "st-ico st-accent"),
          ctx.h("h3", {
            class: "st-card-title",
            text: st(ctx.lang, "studio.working_tree_title", { count: status.total }),
          }),
        ]),
        ctx.h("div", { class: "st-inline-group" }, [
          status.total > 0 && status.unstaged + status.untracked > 0
            ? ctx.h(
                "button",
                {
                  type: "button",
                  class: "st-btn st-btn--xs",
                  onClick: () => void runGitStage(slug, [], true, false),
                },
                [st(ctx.lang, "studio.stage_all")],
              )
            : null,
          status.staged > 0
            ? ctx.h(
                "button",
                {
                  type: "button",
                  class: "st-btn st-btn--xs st-btn--ghost",
                  onClick: () => void runGitStage(slug, [], true, true),
                },
                [st(ctx.lang, "studio.unstage_all")],
              )
            : null,
          status.staged > 0
            ? ctx.h(
                "button",
                {
                  type: "button",
                  class: "st-btn st-btn--xs st-btn--accent",
                  onClick: () => {
                    triggerSfx(ctx, "open");
                    commitSecretHits = 0;
                    commitAllowSecrets = false;
                    gitModalMode = "commit";
                    renderGitModal();
                  },
                },
                [studioIcon(ctx, "git-commit", 11), st(ctx.lang, "studio.commit_staged", { count: status.staged })],
              )
            : null,
          status.total > 0
            ? ctx.h(
                "button",
                {
                  type: "button",
                  class: "st-btn st-btn--xs",
                  onClick: () => {
                    pendingDiffReq = { mode: status.unstaged > 0 ? "unstaged" : "staged" };
                    switchTab("diff");
                  },
                },
                [st(ctx.lang, "studio.view_diff")],
              )
            : null,
        ]),
      ]),
      status.files.length === 0
        ? ctx.h("div", { class: "st-muted st-xs", text: st(ctx.lang, "studio.working_tree_clean") })
        : ctx.h(
            "div",
            { class: "st-wt-list" },
            status.files.slice(0, 40).map((f) => {
              const isStaged = Boolean(f.staged);
              const isUnstaged = Boolean(f.unstaged);
              const isStagedOnly = isStaged && !isUnstaged;
              const isPartial = isStaged && isUnstaged;
              return ctx.h("div", { class: "st-wt-row-wrap" }, [
                ctx.h(
                  "button",
                  {
                    type: "button",
                    class: "st-wt-row",
                    onClick: () => {
                      pendingDiffReq = {
                        mode: isStagedOnly ? "staged" : "unstaged",
                        file: f.path,
                      };
                      switchTab("diff");
                    },
                  },
                  [
                    ctx.h("span", {
                      class: "st-badge st-mono st-wt-code",
                      text: (
                        f.xy ||
                        `${f.index_status || ""}${f.worktree_status || ""}`.replace(/\./g, "") ||
                        f.status ||
                        "M"
                      ).slice(0, 2),
                    }),
                    ctx.h("span", { class: "st-wt-path st-mono", text: f.path }),
                  ],
                ),
                isPartial
                  ? ctx.h(
                      "button",
                      {
                        type: "button",
                        class: "st-btn st-btn--xs st-btn--ghost",
                        title: st(ctx.lang, "studio.unstage"),
                        onClick: () => void runGitStage(slug, [f.path], false, true),
                      },
                      ["−"],
                    )
                  : null,
                ctx.h(
                  "button",
                  {
                    type: "button",
                    class: `st-btn st-btn--xs ${isStagedOnly ? "st-btn--ghost" : ""}`,
                    title: isStagedOnly ? st(ctx.lang, "studio.unstage") : st(ctx.lang, "studio.stage"),
                    onClick: () => void runGitStage(slug, [f.path], false, isStagedOnly),
                  },
                  [isStagedOnly ? "−" : "+"],
                ),
              ]);
            }),
          ),
    ]);

    // Branches card with safe Create / Switch actions.
    const branchesCard = ctx.h("section", { class: "st-card st-branches-card" }, [
      ctx.h("div", { class: "st-card-title-row st-spread" }, [
        ctx.h("div", { class: "st-inline-group" }, [
          studioIcon(ctx, "branch", 14, "st-ico st-accent"),
          ctx.h("h3", {
            class: "st-card-title",
            text: st(ctx.lang, "studio.branches_title", { count: overview.branches.length }),
          }),
        ]),
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs",
            onClick: () => {
              triggerSfx(ctx, "open");
              branchNameDraft = "";
              branchCheckoutDraft = true;
              gitModalMode = "branch-create";
              renderGitModal();
            },
          },
          [studioIcon(ctx, "plus", 11), st(ctx.lang, "studio.new_branch")],
        ),
      ]),
      overview.branches.length === 0
        ? ctx.h("div", { class: "st-muted st-xs", text: st(ctx.lang, "studio.no_branches") })
        : ctx.h(
            "div",
            { class: "st-branch-chips" },
            overview.branches.slice(0, 30).map((b) => {
              const cur = Boolean(b.is_current || b.current || b.name === overview?.branch);
              if (cur) {
                return ctx.h("span", {
                  class: "st-ref-pill st-mono is-head",
                  text: b.name,
                });
              }
              return ctx.h(
                "button",
                {
                  type: "button",
                  class: "st-ref-pill st-mono st-branch-pill-btn",
                  title: st(ctx.lang, "studio.switch_to_branch", { name: b.name }),
                  onClick: () => {
                    triggerSfx(ctx, "open");
                    switchTargetBranch = b.name;
                    gitModalMode = "branch-switch";
                    renderGitModal();
                  },
                },
                [b.name],
              );
            }),
          ),
      ctx.h("div", { class: "st-muted st-xs st-mono st-branches-foot", text: `${ctx.hubRoot}/${slug}/studio/` }),
    ]);

    bottomGrid.append(filesCard, branchesCard);
    wrap.append(summaryCard);
    if (autoReviewBanner) wrap.append(autoReviewBanner);
    wrap.append(heatmapCtrl.element, bottomGrid);
    return wrap;
  }

  function renderMain(animate = true): void {
    disposeActivePane();
    ctx.clear(mainEl);

    if (!activeSlug) {
      mainEl.append(
        ctx.h("div", { class: "st-card st-empty-card st-empty-hero" }, [
          studioIcon(ctx, "folder", 28, "st-ico st-accent"),
          ctx.h("h3", { class: "st-card-title", text: st(ctx.lang, "studio.no_tracked_repos_title") }),
          ctx.h("p", {
            class: "st-muted st-xs",
            text: st(ctx.lang, "studio.no_tracked_repos_desc"),
          }),
        ]),
      );
      return;
    }

    let viewNode: HTMLElement;
    if (activeTab === "activity") {
      viewNode = renderActivityView(activeSlug);
    } else if (activeTab === "commits") {
      if (overview && (!overview.git_available || !overview.is_git_repo)) {
        viewNode = renderNonGitBanner(overview.git_available ? "not-repo" : "no-git", overview.error);
      } else {
        commitCtrl = createCommitGraphPane(ctx, {
          slug: activeSlug,
          currentBranch: overview?.branch ?? "",
          branches: overview?.branches ?? [],
          theme: ctx.studioTheme,
          motion: ctx.studioMotion,
          onInspectCommit: (commit) => {
            pendingDiffReq = { mode: "commit", sha_a: commit.sha };
            switchTab("diff");
          },
        });
        viewNode = commitCtrl.element;
      }
    } else if (activeTab === "diff") {
      if (overview && (!overview.git_available || !overview.is_git_repo)) {
        viewNode = renderNonGitBanner(overview.git_available ? "not-repo" : "no-git", overview.error);
      } else {
        const req = pendingDiffReq;
        pendingDiffReq = null;
        diffCtrl = createDiffViewerPane(ctx, {
          slug: activeSlug,
          motion: ctx.studioMotion,
          initialRequest: req,
          onJumpPrs: () => switchTab("prs"),
        });
        viewNode = diffCtrl.element;
      }
    } else if (activeTab === "prs") {
      prCtrl = createPrBoardPane(ctx, {
        slug: activeSlug,
        currentBranch: overview?.branch ?? "",
        branches: overview?.branches ?? [],
        motion: ctx.studioMotion,
        onCountChange: (count) => {
          prCount = count;
          syncTabBar();
        },
        onAutoReviewChange: (enabled) => setAutoReview(enabled),
      });
      viewNode = prCtrl.element;
    } else if (activeTab === "journal") {
      const dateIso = pendingJournalDate ?? undefined;
      pendingJournalDate = null;
      journalCtrl = createStandupPane(ctx, {
        slug: activeSlug,
        initialDate: dateIso,
        motion: ctx.studioMotion,
      });
      viewNode = journalCtrl.element;
    } else {
      filesCtrl = createFilesPane(ctx, {
        slug: activeSlug,
        initialPath: savedFilePath,
        initialMode: savedFileMode,
        onStateChange: (relPath, mode) => {
          savedFilePath = relPath;
          savedFileMode = mode;
          ctx.saveStudioPrefs?.({ studio_file_path: relPath, studio_file_mode: mode });
        },
        onJumpDiff: (relPath) => {
          pendingDiffReq = { mode: "unstaged", file: relPath };
          switchTab("diff");
        },
      });
      viewNode = filesCtrl.element;
    }

    mainEl.append(viewNode);
    if (animate) animatePaneEnter(viewNode, ctx.studioMotion);
  }

  async function loadOverview(resetTabData = false, bypassLru = false): Promise<void> {
    if (!activeSlug) {
      overview = null;
      heatmap = null;
      prCount = 0;
      renderMain(false);
      return;
    }
    const seq = ++overviewSeq;
    const targetSlug = activeSlug;
    overviewError = null;
    if (bypassLru) {
      overviewLru.deletePrefix(targetSlug);
    } else if (resetTabData) {
      const hit = overviewLru.get(targetSlug);
      if (hit) {
        overview = hit.value.overview ?? null;
        heatmap = hit.value.heatmap ?? null;
        prCount = Number(hit.value.pr_count ?? prCount ?? 0);
        overviewLoading = false;
        renderMain(true);
        if (!hit.stale) {
          return;
        }
      } else {
        overview = null;
        heatmap = null;
        overviewLoading = true;
        renderMain(false);
      }
    }
    overviewLoading = !overview;
    try {
      const res = await ctx.callTool<StudioOverviewResponse>("undocy_app_studio_overview", {
        slug: targetSlug,
      });
      if (bag.isDisposed || seq !== overviewSeq) return;
      if (!res.ok) {
        overviewError = res.error || st(ctx.lang, "studio.overview_load_failed");
      } else {
        overview = res.overview ?? null;
        heatmap = res.heatmap ?? null;
        prCount = Number(res.pr_count ?? prCount ?? 0);
        overviewLru.set(targetSlug, {
          overview: res.overview,
          heatmap: res.heatmap,
          pr_count: res.pr_count,
          venv_source: res.venv_source,
          venv_ready: res.venv_ready,
        });
        lastCheckedAt = new Date().toISOString();
        const prev = railMetaBySlug.get(targetSlug) ?? {};
        railMetaBySlug.set(targetSlug, {
          ...prev,
          isGit: Boolean(res.overview?.is_git_repo),
          branch: res.overview?.branch || (res.overview?.is_git_repo ? "HEAD" : undefined),
          dirty: res.overview?.status?.total ?? 0,
          venvReady: res.venv_ready ?? prev.venvReady,
          venvSource: res.venv_source ?? prev.venvSource,
        });
        renderRail();
      }
    } catch (err) {
      if (bag.isDisposed || seq !== overviewSeq) return;
      overviewError = String(err);
    } finally {
      if (!bag.isDisposed && seq === overviewSeq) {
        overviewLoading = false;
        renderTopbar();
        renderMain(true);
      }
    }
  }

  async function refreshAll(): Promise<void> {
    refreshingSpin = true;
    renderTopbar();
    await loadOverview(false, true);
    if (commitCtrl) await commitCtrl.refresh();
    if (diffCtrl) await diffCtrl.refresh();
    if (prCtrl) await prCtrl.refresh();
    if (journalCtrl) await journalCtrl.refresh();
    if (filesCtrl) await filesCtrl.refresh();
    if (!bag.isDisposed) {
      bag.timeout(() => {
        refreshingSpin = false;
        renderTopbar();
      }, 420);
    }
  }

  // ---------------------------------------------------------------------------
  // Command Palette (Ctrl+K)
  // ---------------------------------------------------------------------------

  function buildPaletteItems(): CommandPaletteItem[] {
    const items: CommandPaletteItem[] = [];

    for (const tab of TABS) {
      items.push({
        id: `tab:${tab.id}`,
        group: st(ctx.lang, "studio.pal_group_views"),
        label: st(ctx.lang, tab.key),
        run: () => switchTab(tab.id),
      });
    }
    for (const p of ctx.projects) {
      items.push({
        id: `repo:${p.slug}`,
        group: st(ctx.lang, "studio.pal_group_repos"),
        label: p.slug,
        hint: p.original_path,
        run: () => selectProject(p.slug),
      });
    }
    for (const th of STUDIO_THEME_ORDER) {
      items.push({
        id: `theme:${th}`,
        group: st(ctx.lang, "studio.pal_group_themes"),
        label: themeDisplayName(th, ctx.lang),
        run: () => setTheme(th),
      });
    }
    for (const hm of HEATMAP_IDS) {
      items.push({
        id: `hm:${hm}`,
        group: st(ctx.lang, "studio.pal_group_heatmaps"),
        label: hm.toUpperCase(),
        run: () => {
          setHeatmapStyle(hm);
          switchTab("activity");
        },
      });
    }
    for (const mo of MOTION_IDS) {
      items.push({
        id: `motion:${mo}`,
        group: st(ctx.lang, "studio.pal_group_motion"),
        label: mo.toUpperCase(),
        run: () => setMotion(mo),
      });
    }
    for (const preset of RUNNER_PRESETS) {
      items.push({
        id: `cmd:${preset.id}`,
        group: st(ctx.lang, "studio.pal_group_runner"),
        label: preset.label,
        run: () => {
          void runner.runPreset(preset.id);
          renderTopbar();
        },
      });
    }
    return items;
  }

  function filteredPalette(): CommandPaletteItem[] {
    const q = paletteQuery.trim().toLowerCase();
    const all = buildPaletteItems();
    if (!q) return all;
    return all.filter(
      (i) =>
        i.label.toLowerCase().includes(q) ||
        i.group.toLowerCase().includes(q) ||
        (i.hint ?? "").toLowerCase().includes(q),
    );
  }

  function renderPalette(): void {
    ctx.clear(paletteBackdrop);
    paletteBackdrop.classList.toggle("is-open", paletteOpen);
    if (!paletteOpen) return;

    const items = filteredPalette();
    if (paletteIdx >= items.length) paletteIdx = 0;

    const input = ctx.h("input", {
      type: "search",
      class: "st-palette-input",
      value: paletteQuery,
      placeholder: st(ctx.lang, "studio.pal_placeholder"),
      "aria-label": st(ctx.lang, "studio.pal_aria"),
    }) as HTMLInputElement;

    const listEl = ctx.h("div", { class: "st-palette-list", role: "listbox" });
    const rebuildList = () => {
      ctx.clear(listEl);
      const cur = filteredPalette();
      if (paletteIdx >= cur.length) paletteIdx = 0;
      if (cur.length === 0) {
        listEl.append(ctx.h("div", { class: "st-muted st-xs st-palette-empty", text: st(ctx.lang, "studio.pal_empty") }));
        return;
      }
      cur.slice(0, 40).forEach((item, idx) => {
        listEl.append(
          ctx.h(
            "button",
            {
              type: "button",
              role: "option",
              class: `st-palette-item${idx === paletteIdx ? " is-active" : ""}`,
              onClick: () => {
                setPaletteOpen(false);
                item.run();
              },
            },
            [
              ctx.h("span", { class: "st-palette-grp st-mono", text: item.group }),
              ctx.h("span", { class: "st-palette-lbl", text: item.label }),
              item.hint ? ctx.h("span", { class: "st-palette-hint st-mono", text: item.hint }) : null,
            ],
          ),
        );
      });
    };

    input.addEventListener("input", () => {
      paletteQuery = input.value;
      paletteIdx = 0;
      rebuildList();
    });
    input.addEventListener("keydown", (ev) => {
      const cur = filteredPalette();
      if (ev.key === "Escape") {
        ev.preventDefault();
        setPaletteOpen(false);
      } else if (ev.key === "ArrowDown") {
        ev.preventDefault();
        paletteIdx = cur.length ? (paletteIdx + 1) % cur.length : 0;
        rebuildList();
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        paletteIdx = cur.length ? (paletteIdx - 1 + cur.length) % cur.length : 0;
        rebuildList();
      } else if (ev.key === "Enter" && cur[paletteIdx]) {
        ev.preventDefault();
        const chosen = cur[paletteIdx];
        setPaletteOpen(false);
        chosen.run();
      }
    });

    rebuildList();
    paletteBackdrop.append(
      ctx.h("div", { class: "st-palette-card" }, [
        ctx.h("div", { class: "st-palette-head" }, [studioIcon(ctx, "search", 15, "st-ico st-accent"), input]),
        listEl,
      ]),
    );
    bag.raf(() => input.focus());
  }

  function setPaletteOpen(next: boolean): void {
    paletteOpen = next;
    if (next) {
      paletteQuery = "";
      paletteIdx = 0;
      triggerSfx(ctx, "open");
    } else {
      triggerSfx(ctx, "close");
    }
    renderPalette();
  }

  paletteBackdrop.addEventListener("click", (ev) => {
    if (ev.target === paletteBackdrop) setPaletteOpen(false);
  });

  // Global Studio hotkeys (cleaned up deterministically on dispose).
  bag.on(window, "keydown", (ev) => {
    const ke = ev as KeyboardEvent;
    if ((ke.ctrlKey || ke.metaKey) && ke.key.toLowerCase() === "k") {
      ke.preventDefault();
      setPaletteOpen(!paletteOpen);
    } else if (ke.key === "Escape" && paletteOpen) {
      ke.preventDefault();
      setPaletteOpen(false);
    }
  });

  // Initial mount.
  applyThemeAndMotion();
  ctx.clear(container);
  container.append(root);
  renderRail();
  renderTopbar();
  renderMain(true);
  void loadOverview(false);

  return {
    dispose() {
      disposeActivePane();
      runner.dispose();
      bag.dispose();
      root.remove();
    },
    updateContext(patch: Partial<StudioHostContext>) {
      const prevSlug = activeSlug;
      const prevLang = ctx.lang;
      if (patch.locales) registerStudioLocales(patch.locales);
      ctx = {
        ...ctx,
        ...patch,
        studioTheme: sanitizeStudioTheme(patch.studioTheme ?? ctx.studioTheme),
        studioHeatmap: sanitizeHeatmap(patch.studioHeatmap ?? ctx.studioHeatmap),
        studioMotion: sanitizeStudioMotion(patch.studioMotion ?? ctx.studioMotion),
      };
      if (patch.activeSlug !== undefined && patch.activeSlug !== prevSlug) {
        activeSlug = patch.activeSlug;
        runner.updateSlug(activeSlug);
      }
      applyThemeAndMotion();
      renderRail();
      renderTopbar();
      if (patch.activeSlug !== undefined && patch.activeSlug !== prevSlug) {
        void loadOverview(true);
      } else if (patch.lang !== undefined && patch.lang !== prevLang) {
        syncTabBar();
        runner.updateLang(ctx.lang);
        if (filesCtrl) {
          filesCtrl.updateLang(ctx.lang);
        } else if (journalCtrl) {
          journalCtrl.update({ lang: ctx.lang, motion: ctx.studioMotion });
        } else if (commitCtrl) {
          commitCtrl.update({ lang: ctx.lang, motion: ctx.studioMotion });
        } else if (diffCtrl) {
          diffCtrl.update({ lang: ctx.lang, motion: ctx.studioMotion });
        } else if (prCtrl) {
          prCtrl.update({ lang: ctx.lang, motion: ctx.studioMotion });
        } else {
          renderMain(false);
        }
        if (gitModalMode) renderGitModal();
        if (cacheModalOpen) renderCacheModal();
        if (paletteOpen) renderPalette();
      } else {
        heatmapCtrl?.update({
          theme: ctx.studioTheme,
          style: ctx.studioHeatmap,
          motion: ctx.studioMotion,
        });
        commitCtrl?.update({
          theme: ctx.studioTheme,
          motion: ctx.studioMotion,
        });
        diffCtrl?.update({ motion: ctx.studioMotion });
        prCtrl?.update({ motion: ctx.studioMotion });
        journalCtrl?.update({ motion: ctx.studioMotion });
      }
    },
  };
}
