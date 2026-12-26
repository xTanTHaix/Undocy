// =============================================================================
// UNDOCY STUDIO — Animated SVG Commit DAG Graph & History Secret Scanner
// Lane edges draw in via stroke-dashoffset; nodes pop with capped stagger.
// =============================================================================

import { st } from "./i18n";
import {
  StudioCleanupBag,
  effectiveMotion,
  fmtCompactBytes,
  fmtShortTime,
  staggerDelayMs,
  studioIcon,
  triggerSfx,
} from "./motion";
import { STUDIO_THEMES, sanitizeStudioTheme } from "./theme_tokens";
import type {
  BranchInfo,
  CommitEntry,
  CommitLogPage,
  HistorySecretReport,
  StudioHostContext,
  StudioMotion,
  StudioTheme,
} from "./types";

const PAGE_LIMIT = 40;
const ROW_H = 52;
const LANE_W = 18;
const LANE_PAD = 14;
const NODE_R = 4.2;

export interface CommitGraphOptions {
  slug: string;
  currentBranch: string;
  branches: BranchInfo[];
  theme: StudioTheme;
  motion: StudioMotion;
  onInspectCommit: (commit: CommitEntry) => void;
}

export interface CommitGraphController {
  element: HTMLElement;
  refresh(): Promise<void>;
  update(
    patch: Partial<
      Pick<CommitGraphOptions, "slug" | "currentBranch" | "branches" | "theme" | "motion"> & {
        lang: "en" | "th";
      }
    >,
  ): void;
  dispose(): void;
}

export function createCommitGraphPane(
  ctx: StudioHostContext,
  initial: CommitGraphOptions,
): CommitGraphController {
  const bag = new StudioCleanupBag();
  let opts: CommitGraphOptions = { ...initial };
  let selectedBranch = initial.currentBranch || "";
  let filterText = "";
  let commits: CommitEntry[] = [];
  let totalLanes = 1;
  let hasMore = false;
  let loading = false;
  let errorText: string | null = null;
  let loadSeq = 0;

  let scanning = false;
  let secretReport: HistorySecretReport | null = null;
  let secretExpanded = true;

  const root = ctx.h("div", { class: "st-commits-pane" });
  const toolbar = ctx.h("div", { class: "st-toolbar-row" });
  const scanBanner = ctx.h("div", { class: "st-secret-slot" });
  const body = ctx.h("div", { class: "st-card st-dag-card" });
  const footer = ctx.h("div", { class: "st-dag-footer" });

  root.append(toolbar, scanBanner, body, footer);

  function renderToolbar(): void {
    ctx.clear(toolbar);
    const branchSel = ctx.h("select", {
      class: "st-select st-mono",
      "aria-label": st(ctx.lang, "studio_commits.select_branch_aria"),
    }) as HTMLSelectElement;
    branchSel.append(ctx.h("option", { value: "", text: st(ctx.lang, "studio_commits.head_current") }));
    const seen = new Set<string>();
    for (const b of opts.branches) {
      if (!b.name || seen.has(b.name)) continue;
      seen.add(b.name);
      const opt = ctx.h("option", { value: b.name, text: b.name }) as HTMLOptionElement;
      if (b.name === selectedBranch) opt.selected = true;
      branchSel.append(opt);
    }
    branchSel.addEventListener("change", () => {
      triggerSfx(ctx, "pick");
      selectedBranch = branchSel.value;
      void fetchPage(false);
    });

    const searchInput = ctx.h("input", {
      type: "search",
      class: "st-input st-dag-search",
      value: filterText,
      placeholder: st(ctx.lang, "studio_commits.filter_placeholder"),
      "aria-label": st(ctx.lang, "studio_commits.filter_aria"),
    }) as HTMLInputElement;
    searchInput.addEventListener("input", () => {
      filterText = searchInput.value;
      renderDag(false);
    });

    const scanBtn = ctx.h(
      "button",
      {
        type: "button",
        class: `st-btn st-btn--sm${scanning ? " is-busy" : ""}`,
        disabled: scanning,
        onClick: () => void runSecretScan(),
      },
      [
        studioIcon(ctx, "shield", 13),
        scanning
          ? st(ctx.lang, "studio_commits.scanning")
          : st(ctx.lang, "studio_commits.scan_secrets"),
      ],
    );

    toolbar.append(
      ctx.h("div", { class: "st-inline-group" }, [
        studioIcon(ctx, "branch", 14, "st-ico st-accent"),
        branchSel,
        ctx.h("span", { class: "st-badge st-mono", text: `${commits.length}${hasMore ? "+" : ""}` }),
      ]),
      ctx.h("div", { class: "st-inline-group st-grow-mobile" }, [searchInput, scanBtn]),
    );
  }

  function renderSecretBanner(): void {
    ctx.clear(scanBanner);
    if (!secretReport) return;
    const count = secretReport.findings.length;
    const hasHits = count > 0;
    const header = ctx.h("div", { class: "st-secret-head" }, [
      ctx.h("div", { class: "st-inline-group" }, [
        studioIcon(ctx, hasHits ? "warning" : "shield", 15, `st-ico ${hasHits ? "st-danger" : "st-ok"}`),
        ctx.h("strong", {
          text: hasHits
            ? st(
                ctx.lang,
                count === 1 ? "studio_commits.secret_found_one" : "studio_commits.secret_found_many",
                { count },
              )
            : st(ctx.lang, "studio_commits.secret_clean"),
        }),
        ctx.h("span", {
          class: "st-badge st-mono",
          text: `${secretReport.scanned_commits} commits · ${fmtCompactBytes(secretReport.scanned_bytes)}`,
        }),
        secretReport.truncated
          ? ctx.h("span", {
              class: "st-badge st-badge--warn st-mono",
              text: st(ctx.lang, "studio_commits.budget_cap"),
            })
          : null,
      ]),
      hasHits
        ? ctx.h(
            "button",
            {
              type: "button",
              class: "st-btn st-btn--xs st-btn--ghost",
              onClick: () => {
                secretExpanded = !secretExpanded;
                renderSecretBanner();
              },
            },
            [secretExpanded ? st(ctx.lang, "studio_commits.hide") : st(ctx.lang, "studio_commits.show")],
          )
        : null,
    ]);

    const card = ctx.h("div", { class: `st-secret-banner${hasHits ? " is-alert" : " is-clean"}` }, [header]);
    if (hasHits && secretExpanded) {
      const list = ctx.h(
        "div",
        { class: "st-secret-list" },
        secretReport.findings.slice(0, 60).map((f) =>
          ctx.h("div", { class: "st-secret-row" }, [
            ctx.h("span", { class: "st-badge st-badge--danger st-mono", text: f.severity.toUpperCase() }),
            ctx.h("span", { class: "st-mono st-accent", text: f.sha.slice(0, 7) }),
            ctx.h("span", { class: "st-mono st-secret-file", text: `${f.file}:${f.line}` }),
            ctx.h("span", { class: "st-badge st-mono", text: f.rule_id }),
            ctx.h("code", { class: "st-secret-preview st-mono", text: f.preview_redacted }),
          ]),
        ),
      );
      card.append(list);
    }
    scanBanner.append(card);
  }

  function filteredCommits(): CommitEntry[] {
    const q = filterText.trim().toLowerCase();
    if (!q) return commits;
    return commits.filter(
      (c) =>
        c.subject.toLowerCase().includes(q) ||
        c.author.toLowerCase().includes(q) ||
        c.sha.toLowerCase().includes(q) ||
        c.short_sha.toLowerCase().includes(q) ||
        c.refs.some((r) => r.toLowerCase().includes(q)),
    );
  }

  function renderDag(animate: boolean): void {
    ctx.clear(body);
    ctx.clear(footer);

    if (loading && commits.length === 0) {
      body.append(
        ctx.h("div", { class: "st-state-box" }, [
          ctx.h("span", { class: "st-shimmer-dot" }),
          ctx.h("span", { text: st(ctx.lang, "studio_commits.loading_dag") }),
        ]),
      );
      return;
    }

    if (errorText && commits.length === 0) {
      body.append(
        ctx.h("div", { class: "st-state-box is-err" }, [
          studioIcon(ctx, "warning", 16),
          ctx.h("span", { text: errorText }),
        ]),
      );
      return;
    }

    const visible = filteredCommits();
    if (visible.length === 0) {
      body.append(
        ctx.h("div", { class: "st-state-box" }, [
          studioIcon(ctx, "git-commit", 18),
          ctx.h("span", {
            text:
              commits.length === 0
                ? st(ctx.lang, "studio_commits.empty_branch")
                : st(ctx.lang, "studio_commits.empty_filter"),
          }),
        ]),
      );
      return;
    }

    const themeSpec = STUDIO_THEMES[sanitizeStudioTheme(opts.theme)];
    const laneCount = Math.max(1, totalLanes, ...visible.map((c) => c.lane + 1));
    const svgW = Math.max(46, LANE_PAD * 2 + (laneCount - 1) * LANE_W + 10);
    const svgH = visible.length * ROW_H;
    const eff = effectiveMotion(opts.motion);
    const shouldAnim = animate && eff !== "off";

    const indexBySha = new Map<string, number>();
    const laneBySha = new Map<string, number>();
    visible.forEach((c, idx) => {
      indexBySha.set(c.sha, idx);
      laneBySha.set(c.sha, c.lane);
    });

    const svg = ctx.svgEl("svg", {
      class: "st-dag-svg",
      width: svgW,
      height: svgH,
      viewBox: `0 0 ${svgW} ${svgH}`,
      "aria-hidden": "true",
    });

    // Draw parent connector rails underneath nodes.
    visible.forEach((c, idx) => {
      const x1 = LANE_PAD + c.lane * LANE_W;
      const y1 = idx * ROW_H + ROW_H / 2;
      c.parents.forEach((pSha) => {
        const pIdx = indexBySha.get(pSha);
        if (pIdx === undefined) return;
        const pLane = laneBySha.get(pSha) ?? c.lane;
        const x2 = LANE_PAD + pLane * LANE_W;
        const y2 = pIdx * ROW_H + ROW_H / 2;
        const color = themeSpec.lanePalette[pLane % themeSpec.lanePalette.length];
        let dStr: string;
        if (x1 === x2) {
          dStr = `M ${x1} ${y1} L ${x2} ${y2}`;
        } else {
          const midY = y1 + ROW_H * 0.52;
          dStr = `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${y1 + ROW_H * 0.12}, ${x2} ${y2}`;
        }
        const path = ctx.svgEl("path", {
          class: `st-dag-edge${shouldAnim ? " is-draw" : ""}`,
          d: dStr,
          stroke: color,
          "stroke-width": 2,
          fill: "none",
        });
        if (shouldAnim) {
          const approxLen = Math.hypot(x2 - x1, y2 - y1) + 24;
          path.setAttribute("stroke-dasharray", String(Math.ceil(approxLen)));
          path.style.setProperty("--st-dash-len", String(Math.ceil(approxLen)));
          path.style.animationDelay = `${staggerDelayMs(Math.min(idx, 18), 14, opts.motion)}ms`;
        }
        svg.append(path);
      });
    });

    // Draw commit nodes.
    visible.forEach((c, idx) => {
      const cx = LANE_PAD + c.lane * LANE_W;
      const cy = idx * ROW_H + ROW_H / 2;
      const color = themeSpec.lanePalette[c.lane % themeSpec.lanePalette.length];
      const isMerge = c.parents.length > 1;
      const circle = ctx.svgEl("circle", {
        class: `st-dag-node${shouldAnim ? " is-pop" : ""}`,
        cx,
        cy,
        r: isMerge ? NODE_R + 1.1 : NODE_R,
        fill: isMerge ? themeSpec.vars["--st-bg-surface"] : color,
        stroke: isMerge ? color : themeSpec.vars["--st-bg-surface"],
        "stroke-width": isMerge ? 2.2 : 1.5,
      });
      if (shouldAnim) {
        circle.style.animationDelay = `${staggerDelayMs(Math.min(idx, 20), 18, opts.motion)}ms`;
      }
      circle.style.transformOrigin = `${cx}px ${cy}px`;
      svg.append(circle);
    });

    const rowsEl = ctx.h("div", { class: "st-dag-rows" });
    visible.forEach((c, idx) => {
      const row = ctx.h(
        "button",
        {
          type: "button",
          class: `st-dag-row${shouldAnim ? " is-enter" : ""}`,
          onClick: () => {
            triggerSfx(ctx, "open");
            opts.onInspectCommit(c);
          },
        },
        [
          ctx.h("div", { class: "st-dag-row-main" }, [
            ctx.h("span", { class: "st-dag-subject", text: c.subject || "(empty subject)" }),
            c.refs.length > 0
              ? ctx.h(
                  "span",
                  { class: "st-dag-refs" },
                  c.refs.slice(0, 3).map((r) =>
                    ctx.h("span", {
                      class: `st-ref-pill st-mono${r.includes("HEAD") ? " is-head" : ""}`,
                      text: r,
                    }),
                  ),
                )
              : null,
          ]),
          ctx.h("div", { class: "st-dag-row-meta st-mono" }, [
            ctx.h("span", { class: "st-dag-sha", text: c.short_sha || c.sha.slice(0, 7) }),
            ctx.h("span", { class: "st-dag-author", text: c.author }),
            ctx.h("span", { class: "st-dag-date", text: fmtShortTime(c.date, ctx.lang) }),
          ]),
        ],
      );
      const copyBtn = ctx.h(
        "button",
        {
          type: "button",
          class: "st-btn st-btn--xs st-btn--ghost st-dag-copy",
          title: st(ctx.lang, "studio_commits.copy_sha"),
          "aria-label": st(ctx.lang, "studio_commits.copy_sha"),
          onClick: (ev: Event) => {
            ev.stopPropagation();
            triggerSfx(ctx, "tick");
            void ctx.copyToClipboard(c.sha, c.short_sha || c.sha.slice(0, 7));
          },
        },
        [studioIcon(ctx, "copy", 12)],
      );
      if (shouldAnim) {
        row.style.animationDelay = `${staggerDelayMs(Math.min(idx, 18), 14, opts.motion)}ms`;
      }
      const lineWrap = ctx.h("div", { class: "st-dag-row-wrap" }, [row, copyBtn]);
      rowsEl.append(lineWrap);
    });

    const split = ctx.h("div", { class: "st-dag-split" }, [svg, rowsEl]);
    body.append(split);

    if (hasMore && !filterText.trim()) {
      footer.append(
        ctx.h(
          "button",
          {
            type: "button",
            class: `st-btn st-btn--sm${loading ? " is-busy" : ""}`,
            disabled: loading,
            onClick: () => void fetchPage(true),
          },
          [
            studioIcon(ctx, "chev-down", 13),
            loading
              ? st(ctx.lang, "studio_commits.loading_more")
              : st(ctx.lang, "studio_commits.load_more", { count: PAGE_LIMIT }),
          ],
        ),
      );
    }
  }

  async function fetchPage(append: boolean): Promise<void> {
    const seq = ++loadSeq;
    loading = true;
    errorText = null;
    if (!append) {
      commits = [];
      hasMore = false;
      renderDag(false);
    }
    renderToolbar();

    const args: Record<string, unknown> = {
      slug: opts.slug,
      limit: PAGE_LIMIT,
      offset: append ? commits.length : 0,
    };
    if (selectedBranch) args.branch = selectedBranch;

    try {
      const res = await ctx.callTool<{ page?: CommitLogPage }>("undocy_app_studio_commits", args);
      if (bag.isDisposed || seq !== loadSeq) return;
      if (!res.ok) {
        errorText = res.error || st(ctx.lang, "studio_commits.load_failed");
      } else {
        const page = res.page;
        const incoming = page?.commits ?? [];
        commits = append ? [...commits, ...incoming] : incoming;
        hasMore = Boolean(page?.has_more);
        totalLanes = Math.max(1, Number(page?.total_lanes ?? 1));
      }
    } catch (err) {
      if (bag.isDisposed || seq !== loadSeq) return;
      errorText = String(err);
    } finally {
      if (!bag.isDisposed && seq === loadSeq) {
        loading = false;
        renderToolbar();
        renderDag(!append);
      }
    }
  }

  async function runSecretScan(): Promise<void> {
    if (scanning) return;
    scanning = true;
    triggerSfx(ctx, "open");
    renderToolbar();
    try {
      const res = await ctx.callTool<{ report?: HistorySecretReport }>("undocy_app_studio_secret_scan", {
        slug: opts.slug,
        max_bytes: 16 * 1024 * 1024,
      });
      if (bag.isDisposed) return;
      if (!res.ok || !res.report) {
        ctx.toast(res.error || st(ctx.lang, "studio_commits.scan_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        secretReport = res.report;
        secretExpanded = res.report.findings.length > 0;
        renderSecretBanner();
        const hits = res.report.findings.length;
        ctx.toast(
          hits > 0
            ? st(ctx.lang, "studio_commits.toast_secret_hits", { count: hits })
            : st(ctx.lang, "studio_commits.toast_secret_clean"),
          hits > 0 ? "warn" : "ok",
        );
        triggerSfx(ctx, hits > 0 ? "error" : "snap");
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        scanning = false;
        renderToolbar();
      }
    }
  }

  renderToolbar();
  renderSecretBanner();
  void fetchPage(false);

  return {
    element: root,
    refresh: () => fetchPage(false),
    update(patch) {
      const slugChanged = patch.slug !== undefined && patch.slug !== opts.slug;
      const themeChanged = patch.theme !== undefined && patch.theme !== opts.theme;
      const langChanged = patch.lang !== undefined && patch.lang !== ctx.lang;
      if (patch.lang !== undefined) {
        ctx = { ...ctx, lang: patch.lang };
      }
      opts = { ...opts, ...patch };
      if (slugChanged) {
        selectedBranch = patch.currentBranch || "";
        secretReport = null;
        renderSecretBanner();
        void fetchPage(false);
        return;
      }
      const prevFocus = document.activeElement;
      const hadSearchFocus =
        prevFocus instanceof HTMLInputElement && toolbar.contains(prevFocus) && prevFocus.type === "search";
      const selStart = hadSearchFocus ? prevFocus.selectionStart : null;
      const selEnd = hadSearchFocus ? prevFocus.selectionEnd : null;
      renderToolbar();
      if (hadSearchFocus) {
        const nextSearch = toolbar.querySelector<HTMLInputElement>("input[type='search']");
        if (nextSearch) {
          nextSearch.focus();
          if (selStart !== null && selEnd !== null) {
            nextSearch.setSelectionRange(selStart, selEnd);
          }
        }
      }
      if (langChanged && secretReport) renderSecretBanner();
      if (themeChanged || langChanged) renderDag(false);
    },
    dispose() {
      bag.dispose();
    },
  };
}
