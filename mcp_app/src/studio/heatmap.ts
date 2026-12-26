// =============================================================================
// UNDOCY STUDIO — 4 Real-Data Commit Heatmap Renderers
// #08 Dual-Layer Velocity Ridge | #02 Forge Ember Thermal (<= 18 canvas embers)
// #06 Connected Streak Ribbons  | #07 Radial Year Radar / Disc Dial
// Zero mock data, DOM-only construction, zero style attrs, deterministic RAF cleanup.
// =============================================================================

import { st } from "./i18n";
import {
  StudioCleanupBag,
  effectiveMotion,
  fmtShortTime,
  staggerDelayMs,
  studioIcon,
  triggerSfx,
} from "./motion";
import { STUDIO_THEMES, sanitizeStudioTheme } from "./theme_tokens";
import type {
  CommitEntry,
  DayCommitsResponse,
  HeatmapDay,
  HeatmapPayload,
  StudioHeatmap,
  StudioHostContext,
  StudioMotion,
  StudioTheme,
} from "./types";

interface GridDay extends HeatmapDay {
  idx: number;
  w: number;
  wd: number; // 0 = Mon .. 6 = Sun
  month: number;
  dateLabel: string;
}

interface EmberParticle {
  x: number;
  y: number;
  vx: number;
  vy: number;
  life: number;
  maxLife: number;
  size: number;
}

type HeatmapRange = "today" | "7d" | "30d" | "all";

const MAX_EMBER_PARTICLES = 18;

function getMonthNames(lang: "en" | "th"): string[] {
  const out: string[] = [];
  for (let m = 0; m < 12; m++) {
    out.push(st(lang, `studio_heatmap.month_${m}`));
  }
  return out;
}

function getWeekdayLabels(lang: "en" | "th"): string[] {
  return [
    st(lang, "studio_heatmap.wday_mon"),
    "",
    st(lang, "studio_heatmap.wday_wed"),
    "",
    st(lang, "studio_heatmap.wday_fri"),
    "",
    "",
  ];
}

function getWeekdayShortNames(lang: "en" | "th"): string[] {
  const out: string[] = [];
  for (let d = 0; d < 7; d++) {
    out.push(st(lang, `studio_heatmap.wday_short_${d}`));
  }
  return out;
}

const HEATMAP_RANGES: ReadonlyArray<{ id: HeatmapRange; key: string }> = [
  { id: "today", key: "studio_heatmap.range_today" },
  { id: "7d", key: "studio_heatmap.range_7d" },
  { id: "30d", key: "studio_heatmap.range_30d" },
  { id: "all", key: "studio_heatmap.range_all" },
];

const HEATMAP_STYLES: ReadonlyArray<{ id: StudioHeatmap; icon: "wave" | "flame" | "ribbon" | "radar"; key: string }> = [
  { id: "velocity", icon: "wave", key: "studio_heatmap.style_velocity" },
  { id: "ember", icon: "flame", key: "studio_heatmap.style_ember" },
  { id: "ribbon", icon: "ribbon", key: "studio_heatmap.style_ribbon" },
  { id: "radial", icon: "radar", key: "studio_heatmap.style_radial" },
];

export interface HeatmapMountOptions {
  slug?: string | null;
  payload: HeatmapPayload | null;
  style: StudioHeatmap;
  theme: StudioTheme;
  motion: StudioMotion;
  initialRange?: HeatmapRange;
  onStyleChange: (next: StudioHeatmap) => void;
  onRangeChange?: (next: HeatmapRange) => void;
  onJumpDate?: (dateIso: string) => void;
  onInspectCommit?: (commit: CommitEntry) => void;
}

export interface HeatmapController {
  element: HTMLElement;
  update(opts: Partial<HeatmapMountOptions>): void;
  replay(): void;
  dispose(): void;
}

function isoDateKey(d: Date): string {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function parseIsoLocal(iso: string): Date | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(iso);
  if (!m) return null;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  return Number.isFinite(d.getTime()) ? d : null;
}

function toLocalDateKey(raw: string): string {
  const s = (raw || "").trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
  if (s.includes("T") || /(?:[zZ]|[+-]\d{2}:?\d{2})$/.test(s)) {
    const parsed = new Date(s);
    if (Number.isFinite(parsed.getTime())) return isoDateKey(parsed);
  }
  return s.slice(0, 10);
}

/**
 * Align real `HeatmapPayload.days` onto a 52x7 Mon..Sun matrix without inventing commits.
 */
function buildAlignedGrid(
  payload: HeatmapPayload | null,
  lang: "en" | "th",
): { grid: GridDay[]; weekTotals: number[]; months: Array<{ col: number; label: string }> } {
  const byDate = new Map<string, HeatmapDay>();
  let latest: Date | null = null;
  for (const day of payload?.days ?? []) {
    const key = toLocalDateKey(day.date);
    byDate.set(key, day);
    const parsed = parseIsoLocal(key);
    if (parsed && (!latest || parsed.getTime() > latest.getTime())) {
      latest = parsed;
    }
  }
  const localToday = new Date();
  localToday.setHours(0, 0, 0, 0);
  const endDate = latest && latest.getTime() > localToday.getTime() ? latest : (latest ?? localToday);
  const endDow = (endDate.getDay() + 6) % 7; // Mon=0 .. Sun=6
  const startDate = new Date(endDate);
  startDate.setDate(endDate.getDate() - (51 * 7 + endDow));

  const monthNames = getMonthNames(lang);
  const grid: GridDay[] = [];
  const weekTotals = new Array<number>(52).fill(0);
  const months: Array<{ col: number; label: string }> = [];
  let lastMonth = -1;

  for (let i = 0; i < 364; i++) {
    const cur = new Date(startDate);
    cur.setDate(startDate.getDate() + i);
    const w = Math.floor(i / 7);
    const wd = i % 7;
    const key = isoDateKey(cur);
    const real = byDate.get(key);
    const count = real && Number.isFinite(real.count) ? Math.max(0, Math.round(real.count)) : 0;
    const level = real && Number.isFinite(real.level)
      ? Math.max(0, Math.min(4, Math.round(real.level)))
      : 0;

    if (wd === 0 && cur.getMonth() !== lastMonth) {
      const col = w + 1;
      const prev = months[months.length - 1];
      if (!prev || col - prev.col >= 3) {
        months.push({ col, label: monthNames[cur.getMonth()] });
      } else if (months.length === 1 && prev.col <= 2) {
        months[0] = { col, label: monthNames[cur.getMonth()] };
      }
      lastMonth = cur.getMonth();
    }

    const label = `${cur.getDate()} ${monthNames[cur.getMonth()]} ${cur.getFullYear()}`;
    weekTotals[w] += count;
    grid.push({
      idx: i,
      w,
      wd,
      month: cur.getMonth(),
      dateLabel: label,
      date: key,
      count,
      level,
      top_subjects: real?.top_subjects ?? [],
    });
  }

  return { grid, weekTotals, months };
}

interface RangeStats {
  days: GridDay[];
  total: number;
  activeDays: number;
  maxDay: number;
  longestStreak: number;
  currentStreak: number;
}

/**
 * Slice real `HeatmapPayload.days` over `[today - (span-1) .. today]` using local calendar dates.
 */
function buildRangeStats(
  payload: HeatmapPayload | null,
  range: Exclude<HeatmapRange, "all">,
  lang: "en" | "th",
): RangeStats {
  const byDate = new Map<string, HeatmapDay>();
  let latest: Date | null = null;
  for (const day of payload?.days ?? []) {
    const key = toLocalDateKey(day.date);
    byDate.set(key, day);
    const parsed = parseIsoLocal(key);
    if (parsed && (!latest || parsed.getTime() > latest.getTime())) {
      latest = parsed;
    }
  }
  const span = range === "today" ? 1 : range === "7d" ? 7 : 30;
  const monthNames = getMonthNames(lang);
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  // Keep local date keys aligned with payload dates when a host/backend straddles midnight.
  if (latest && latest.getTime() > today.getTime()) {
    today.setTime(latest.getTime());
  }

  const days: GridDay[] = [];
  let total = 0;
  let activeDays = 0;
  let maxDay = 0;
  let run = 0;
  let longestStreak = 0;

  for (let i = span - 1; i >= 0; i--) {
    const cur = new Date(today);
    cur.setDate(today.getDate() - i);
    const key = isoDateKey(cur);
    const real = byDate.get(key);
    const count = real && Number.isFinite(real.count) ? Math.max(0, Math.round(real.count)) : 0;
    const level = real && Number.isFinite(real.level)
      ? Math.max(0, Math.min(4, Math.round(real.level)))
      : 0;
    total += count;
    if (count > 0) {
      activeDays += 1;
      run += 1;
      if (run > longestStreak) longestStreak = run;
    } else {
      run = 0;
    }
    if (count > maxDay) maxDay = count;

    days.push({
      idx: span - 1 - i,
      w: Math.floor((span - 1 - i) / 7),
      wd: (cur.getDay() + 6) % 7,
      month: cur.getMonth(),
      dateLabel: `${cur.getDate()} ${monthNames[cur.getMonth()]} ${cur.getFullYear()}`,
      date: key,
      count,
      level,
      top_subjects: real?.top_subjects ?? [],
    });
  }

  let currentStreak = 0;
  for (let i = days.length - 1; i >= 0; i--) {
    if (days[i].count > 0) currentStreak += 1;
    else break;
  }

  return { days, total, activeDays, maxDay, longestStreak, currentStreak };
}

export function createHeatmapCard(
  ctx: StudioHostContext,
  initial: HeatmapMountOptions,
): HeatmapController {
  const bag = new StudioCleanupBag();
  let opts: HeatmapMountOptions = { ...initial };
  let activeRange: HeatmapRange = initial.initialRange ?? "all";
  let pinnedDate: string | null = null;
  let dayCommitsLoading = false;
  let dayCommitsError: string | null = null;
  let dayCommitsList: CommitEntry[] | null = null;
  let dayFetchSeq = 0;
  let emberDustOn = true;
  let particleRaf = 0;
  let particleCanvas: HTMLCanvasElement | null = null;
  let activeParticles: EmberParticle[] = [];
  let lv4Anchors: Array<{ x: number; y: number }> = [];
  let lastDustTs = 0;

  const root = ctx.h("section", { class: "st-card st-hm-card", "aria-label": "Commit activity heatmap" });
  const headerEl = ctx.h("div", { class: "st-hm-head" });
  const kpiEl = ctx.h("div", { class: "st-hm-kpis" });
  const bodyEl = ctx.h("div", { class: "st-hm-scroll" });
  const legendEl = ctx.h("div", { class: "st-hm-legend" });
  const inspectorEl = ctx.h("div", { class: "st-hm-inspector" });
  const tooltipEl = ctx.h("div", { class: "st-tooltip", role: "tooltip" });
  tooltipEl.style.opacity = "0";
  tooltipEl.style.pointerEvents = "none";

  root.append(headerEl, kpiEl, bodyEl, legendEl, inspectorEl, tooltipEl);

  let gridCache = buildAlignedGrid(opts.payload, ctx.lang);
  let rangeCache: RangeStats | null = null;

  function findDayByDate(dateIso: string): GridDay | undefined {
    return (
      rangeCache?.days.find((g) => g.date === dateIso) ??
      gridCache.grid.find((g) => g.date === dateIso)
    );
  }

  function stopParticleLoop(): void {
    if (particleRaf) {
      window.cancelAnimationFrame(particleRaf);
      particleRaf = 0;
    }
    particleCanvas = null;
    activeParticles = [];
    lv4Anchors = [];
  }

  function showTooltip(day: GridDay, clientX: number, clientY: number): void {
    ctx.clear(tooltipEl);
    const subjects = day.top_subjects.slice(0, 3);
    tooltipEl.append(
      ctx.h("div", { class: "st-tt-top" }, [
        ctx.h("span", { class: "st-tt-date", text: day.dateLabel }),
        ctx.h("span", { class: "st-tt-lv st-mono", text: `Lv${day.level}` }),
      ]),
      ctx.h("div", {
        class: "st-tt-count st-mono",
        text: st(
          ctx.lang,
          day.count === 1 ? "studio_heatmap.commit_one" : "studio_heatmap.commit_many",
          { n: day.count },
        ),
      }),
    );
    if (subjects.length > 0) {
      tooltipEl.append(
        ctx.h(
          "div",
          { class: "st-tt-subjects" },
          subjects.map((s) => ctx.h("div", { class: "st-tt-subj", text: s })),
        ),
      );
    }

    const rRect = root.getBoundingClientRect();
    let x = clientX - rRect.left + 14;
    let y = clientY - rRect.top + 14;
    if (x + 230 > rRect.width) x = Math.max(8, clientX - rRect.left - 238);
    if (y + 120 > rRect.height) y = Math.max(8, clientY - rRect.top - 116);
    tooltipEl.style.transform = `translate3d(${Math.round(x)}px, ${Math.round(y)}px, 0)`;
    tooltipEl.style.opacity = "1";
  }

  function hideTooltip(): void {
    tooltipEl.style.opacity = "0";
  }

  function renderInspector(): void {
    ctx.clear(inspectorEl);
    if (!pinnedDate) {
      inspectorEl.append(
        ctx.h("span", {
          class: "st-muted st-xs",
          text: st(ctx.lang, "studio_heatmap.pin_hint"),
        }),
      );
      return;
    }
    const day = findDayByDate(pinnedDate);
    if (!day) {
      pinnedDate = null;
      renderInspector();
      return;
    }
    const sw = ctx.h("span", { class: `st-hm-insp-dot st-lv-${day.level}` });
    const subjects = day.top_subjects.slice(0, 4);
    inspectorEl.append(
      ctx.h("div", { class: "st-hm-insp-row" }, [
        sw,
        ctx.h("strong", { class: "st-mono", text: day.date }),
        ctx.h("span", { class: "st-accent st-mono", text: st(ctx.lang, "studio_heatmap.commit_many", { n: day.count }) }),
        ctx.h("span", { class: "st-badge st-mono", text: `Lv${day.level}` }),
        opts.onJumpDate
          ? ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--xs",
                onClick: () => opts.onJumpDate?.(day.date),
              },
              [studioIcon(ctx, "journal", 12), st(ctx.lang, "studio_heatmap.open_journal")],
            )
          : null,
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs st-btn--ghost",
            onClick: () => {
              pinnedDate = null;
              syncPinnedClasses();
              renderInspector();
            },
          },
          [studioIcon(ctx, "close", 11), st(ctx.lang, "studio_heatmap.clear")],
        ),
      ]),
    );
    if (subjects.length > 0 && !dayCommitsList?.length && !dayCommitsLoading) {
      inspectorEl.append(
        ctx.h(
          "div",
          { class: "st-hm-insp-subjs" },
          subjects.map((s) => ctx.h("span", { class: "st-chip st-mono", text: s })),
        ),
      );
    }

    if (dayCommitsLoading) {
      inspectorEl.append(
        ctx.h("div", { class: "st-hm-day-loading st-muted st-xs" }, [
          ctx.h("span", { class: "st-shimmer-dot" }),
          ctx.h("span", {
            text: st(ctx.lang, "studio_heatmap.loading_day"),
          }),
        ]),
      );
      return;
    }

    if (dayCommitsError) {
      inspectorEl.append(
        ctx.h("div", { class: "st-danger st-xs", text: dayCommitsError }),
      );
      return;
    }

    if (dayCommitsList && dayCommitsList.length > 0) {
      inspectorEl.append(
        ctx.h(
          "div",
          { class: "st-hm-commit-list" },
          dayCommitsList.map((c) =>
            ctx.h("div", { class: "st-hm-commit-row" }, [
              ctx.h("div", { class: "st-hm-commit-main" }, [
                ctx.h("div", { class: "st-inline-group" }, [
                  ctx.h(
                    "button",
                    {
                      type: "button",
                      class: "st-badge st-mono st-accent st-hm-sha-btn",
                      title: st(ctx.lang, "studio_heatmap.copy_sha"),
                      onClick: () => void ctx.copyToClipboard(c.sha, c.short_sha),
                    },
                    [c.short_sha],
                  ),
                  ctx.h("span", { class: "st-hm-commit-subj", text: c.subject }),
                  ...(c.refs ?? []).slice(0, 2).map((r) =>
                    ctx.h("span", { class: "st-ref-pill st-mono", text: r }),
                  ),
                ]),
                ctx.h("div", {
                  class: "st-hm-commit-meta st-mono st-muted",
                  text: `${c.author} · ${fmtShortTime(c.date, ctx.lang)}`,
                }),
              ]),
              opts.onInspectCommit
                ? ctx.h(
                    "button",
                    {
                      type: "button",
                      class: "st-btn st-btn--xs",
                      onClick: () => opts.onInspectCommit?.(c),
                    },
                    [studioIcon(ctx, "diff", 11), st(ctx.lang, "studio_heatmap.view_diff")],
                  )
                : null,
            ]),
          ),
        ),
      );
    } else if (dayCommitsList && dayCommitsList.length === 0 && day.count === 0) {
      inspectorEl.append(
        ctx.h("div", {
          class: "st-muted st-xs",
          text: st(ctx.lang, "studio_heatmap.no_commits_day_hint"),
        }),
      );
    }
  }

  async function fetchDayCommits(dateIso: string): Promise<void> {
    if (!opts.slug) {
      dayCommitsList = null;
      dayCommitsError = null;
      dayCommitsLoading = false;
      return;
    }
    const seq = ++dayFetchSeq;
    dayCommitsLoading = true;
    dayCommitsError = null;
    dayCommitsList = null;
    renderInspector();
    try {
      const res = await ctx.callTool<DayCommitsResponse>("undocy_app_studio_day_commits", {
        slug: opts.slug,
        date: dateIso,
        limit: 50,
      });
      if (bag.isDisposed || seq !== dayFetchSeq || pinnedDate !== dateIso) return;
      if (!res.ok) {
        dayCommitsError = res.error || st(ctx.lang, "studio_heatmap.load_commits_failed");
      } else {
        dayCommitsList = res.commits ?? [];
      }
    } catch (err) {
      if (bag.isDisposed || seq !== dayFetchSeq || pinnedDate !== dateIso) return;
      dayCommitsError = String(err);
    } finally {
      if (!bag.isDisposed && seq === dayFetchSeq && pinnedDate === dateIso) {
        dayCommitsLoading = false;
        renderInspector();
      }
    }
  }

  function syncPinnedClasses(): void {
    bodyEl.querySelectorAll("[data-hm-date]").forEach((el) => {
      const d = el.getAttribute("data-hm-date");
      el.classList.toggle("is-pinned", Boolean(pinnedDate && d === pinnedDate));
    });
  }

  function togglePin(day: GridDay): void {
    triggerSfx(ctx, "pick");
    const next = pinnedDate === day.date ? null : day.date;
    pinnedDate = next;
    dayFetchSeq++;
    dayCommitsLoading = false;
    dayCommitsError = null;
    dayCommitsList = null;
    syncPinnedClasses();
    renderInspector();
    if (next) {
      void fetchDayCommits(next);
    }
  }

  function bindCellA11y(el: Element, day: GridDay): void {
    el.setAttribute("data-hm-date", day.date);
    el.setAttribute("tabindex", "0");
    el.setAttribute("role", "button");
    el.setAttribute(
      "aria-label",
      `${day.dateLabel}: ${st(ctx.lang, "studio_heatmap.commit_many", { n: day.count })}`,
    );
    if (pinnedDate === day.date) el.classList.add("is-pinned");
    el.addEventListener("keydown", (ev) => {
      const ke = ev as KeyboardEvent;
      if (ke.key === "Enter" || ke.key === " ") {
        ke.preventDefault();
        togglePin(day);
      }
    });
  }

  function buildShell(matrixEl: HTMLElement): HTMLElement {
    const dayLabels = getWeekdayLabels(ctx.lang);
    const monthsRow = ctx.h("div", { class: "st-hm-months" });
    for (const m of gridCache.months) {
      const span = ctx.h("span", { text: m.label });
      span.style.gridColumn = String(m.col);
      monthsRow.append(span);
    }
    const daysCol = ctx.h(
      "div",
      { class: "st-hm-days" },
      dayLabels.map((lbl) => ctx.h("span", { text: lbl })),
    );
    return ctx.h("div", { class: "st-hm-shell" }, [monthsRow, daysCol, matrixEl]);
  }

  function renderVelocity(animate: boolean): void {
    const eff = effectiveMotion(opts.motion);
    const shouldAnim = animate && eff !== "off";
    const themeSpec = STUDIO_THEMES[sanitizeStudioTheme(opts.theme)];
    const maxW = Math.max(1, ...gridCache.weekTotals);
    const barW = 12;
    const gap = 3;
    const colStep = barW + gap;
    const totalW = 52 * colStep - gap;
    const ridgeH = 60;

    const svg = ctx.svgEl("svg", {
      class: "st-hm-ridge-svg",
      width: totalW,
      height: ridgeH,
      viewBox: `0 0 ${totalW} ${ridgeH}`,
      "aria-hidden": "true",
    });

    const beam = ctx.h("div", { class: "st-hm-beam", "aria-hidden": "true" });
    beam.style.opacity = "0";

    const barEls: SVGElement[] = [];
    for (let w = 0; w < 52; w++) {
      const val = gridCache.weekTotals[w];
      const h = val === 0 ? 2 : Math.max(4, (val / maxW) * (ridgeH - 10));
      const x = w * colStep;
      const y = ridgeH - h;
      const fill =
        val === 0
          ? themeSpec.hm[0]
          : val >= maxW * 0.85
            ? themeSpec.hm[4]
            : val >= maxW * 0.5
              ? themeSpec.hm[3]
              : themeSpec.hm[2];
      const rect = ctx.svgEl("rect", {
        class: `st-hm-ridge-bar${shouldAnim ? " is-anim" : ""}`,
        x,
        y: Number(y.toFixed(1)),
        width: barW,
        height: Number(h.toFixed(1)),
        rx: 2.5,
        fill,
        "data-wbar": w,
      });
      if (shouldAnim) {
        rect.style.animationDelay = `${staggerDelayMs(w, 8, opts.motion)}ms`;
      }
      rect.style.transformOrigin = `${x + barW / 2}px ${ridgeH}px`;
      barEls.push(rect);
      svg.append(rect);
    }

    const matrix = ctx.h("div", { class: "st-hm-matrix" });
    for (let wd = 0; wd < 7; wd++) {
      for (let w = 0; w < 52; w++) {
        const d = gridCache.grid[w * 7 + wd];
        const cell = ctx.h("div", {
          class: `st-hm-cell st-lv-${d.level}${shouldAnim ? " is-wave" : ""}`,
          "data-w": w,
          "data-wd": wd,
          "data-idx": d.idx,
        });
        if (shouldAnim) {
          cell.style.animationDelay = `${staggerDelayMs(w, 7, opts.motion)}ms`;
        }
        bindCellA11y(cell, d);
        matrix.append(cell);
      }
    }

    const dualWrap = ctx.h("div", { class: "st-hm-dual" }, [
      ctx.h("div", { class: "st-hm-dual-ridge" }, [svg]),
      buildShell(matrix),
      beam,
    ]);

    const moveBeam = (w: number) => {
      // Grid has 28px days label + 6px gap before column 0.
      const offsetX = 34 + w * colStep;
      beam.style.transform = `translate3d(${offsetX}px, 0, 0)`;
      beam.style.opacity = "1";
      barEls.forEach((b, i) => b.classList.toggle("is-hot", i === w));
    };

    const clearBeam = () => {
      beam.style.opacity = "0";
      barEls.forEach((b) => b.classList.remove("is-hot"));
      matrix.querySelectorAll(".is-hovered").forEach((c) => c.classList.remove("is-hovered"));
      hideTooltip();
    };

    matrix.addEventListener("mousemove", (ev) => {
      const cell = (ev.target as Element | null)?.closest("[data-idx]");
      if (!cell) return;
      const idx = Number(cell.getAttribute("data-idx"));
      const d = gridCache.grid[idx];
      if (!d) return;
      moveBeam(d.w);
      matrix.querySelectorAll(".is-hovered").forEach((c) => c.classList.remove("is-hovered"));
      cell.classList.add("is-hovered");
      showTooltip(d, ev.clientX, ev.clientY);
    });
    matrix.addEventListener("click", (ev) => {
      const cell = (ev.target as Element | null)?.closest("[data-idx]");
      if (!cell) return;
      const d = gridCache.grid[Number(cell.getAttribute("data-idx"))];
      if (d) togglePin(d);
    });
    svg.addEventListener("mousemove", (ev) => {
      const bar = (ev.target as Element | null)?.closest("[data-wbar]");
      if (!bar) return;
      const w = Number(bar.getAttribute("data-wbar"));
      moveBeam(w);
      const peakDay = gridCache.grid
        .slice(w * 7, w * 7 + 7)
        .reduce((best, cur) => (cur.count > best.count ? cur : best), gridCache.grid[w * 7]);
      if (peakDay) showTooltip(peakDay, ev.clientX, ev.clientY);
    });
    dualWrap.addEventListener("mouseleave", clearBeam);

    // Offset ridge SVG to align cleanly above the 52-column grid (28px + 6px = 34px).
    const ridgeOuter = dualWrap.firstElementChild as HTMLElement | null;
    if (ridgeOuter) ridgeOuter.style.paddingLeft = "34px";
    bodyEl.append(dualWrap);
  }

  function startEmberParticles(shellEl: HTMLElement, matrixEl: HTMLElement): void {
    stopParticleLoop();
    if (!emberDustOn || effectiveMotion(opts.motion) === "off") return;

    const canvas = document.createElement("canvas");
    canvas.className = "st-hm-ember-canvas";
    canvas.setAttribute("aria-hidden", "true");
    shellEl.append(canvas);
    particleCanvas = canvas;

    const syncGeometry = () => {
      if (!particleCanvas || !shellEl.isConnected) return;
      const rect = shellEl.getBoundingClientRect();
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      const w = Math.max(1, Math.round(rect.width));
      const h = Math.max(1, Math.round(rect.height));
      if (particleCanvas.width !== w * dpr || particleCanvas.height !== h * dpr) {
        particleCanvas.width = w * dpr;
        particleCanvas.height = h * dpr;
        particleCanvas.style.width = `${w}px`;
        particleCanvas.style.height = `${h}px`;
      }
      lv4Anchors = [];
      matrixEl.querySelectorAll(".st-lv-4, .st-lv-3").forEach((cell) => {
        const cr = cell.getBoundingClientRect();
        lv4Anchors.push({
          x: cr.left - rect.left + cr.width * 0.5,
          y: cr.top - rect.top + cr.height * 0.35,
        });
      });
    };

    syncGeometry();
    const themeSpec = STUDIO_THEMES[sanitizeStudioTheme(opts.theme)];
    const dustColor = themeSpec.vars["--st-hm-dust"] ?? "rgba(255, 224, 168, 0.85)";
    lastDustTs = performance.now();

    const tick = (now: number) => {
      if (bag.isDisposed || opts.style !== "ember" || !emberDustOn || !particleCanvas) {
        stopParticleLoop();
        return;
      }
      if (document.hidden) {
        particleRaf = window.requestAnimationFrame(tick);
        return;
      }
      const dt = Math.min(0.05, Math.max(0.008, (now - lastDustTs) / 1000));
      lastDustTs = now;
      if (lv4Anchors.length === 0) syncGeometry();

      const ctx2d = particleCanvas.getContext("2d");
      if (!ctx2d) return;
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      ctx2d.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx2d.clearRect(0, 0, particleCanvas.width / dpr, particleCanvas.height / dpr);

      if (lv4Anchors.length > 0 && activeParticles.length < MAX_EMBER_PARTICLES && Math.random() < 0.22) {
        const anchor = lv4Anchors[Math.floor(Math.random() * lv4Anchors.length)];
        activeParticles.push({
          x: anchor.x + (Math.random() - 0.5) * 6,
          y: anchor.y,
          vx: (Math.random() - 0.5) * 10,
          vy: -(14 + Math.random() * 18),
          life: 0,
          maxLife: 1.4 + Math.random() * 1.1,
          size: 1.2 + Math.random() * 1.4,
        });
      }

      for (let i = activeParticles.length - 1; i >= 0; i--) {
        const p = activeParticles[i];
        p.life += dt;
        if (p.life >= p.maxLife) {
          activeParticles.splice(i, 1);
          continue;
        }
        p.x += p.vx * dt;
        p.y += p.vy * dt;
        const alpha = Math.sin((p.life / p.maxLife) * Math.PI) * 0.85;
        ctx2d.globalAlpha = Math.max(0, alpha);
        ctx2d.fillStyle = dustColor;
        ctx2d.beginPath();
        ctx2d.arc(p.x, p.y, p.size, 0, Math.PI * 2);
        ctx2d.fill();
      }
      ctx2d.globalAlpha = 1;
      particleRaf = window.requestAnimationFrame(tick);
    };

    particleRaf = window.requestAnimationFrame(tick);
  }

  function renderEmber(animate: boolean): void {
    const eff = effectiveMotion(opts.motion);
    const shouldAnim = animate && eff !== "off";
    const matrix = ctx.h("div", { class: "st-hm-matrix st-hm-matrix--ember" });
    for (let wd = 0; wd < 7; wd++) {
      for (let w = 0; w < 52; w++) {
        const d = gridCache.grid[w * 7 + wd];
        const cell = ctx.h("div", {
          class: `st-hm-cell st-hm-ember st-lv-${d.level}${shouldAnim ? " is-ignite" : ""}`,
          "data-idx": d.idx,
        });
        if (shouldAnim) {
          cell.style.animationDelay = `${staggerDelayMs(w, 8, opts.motion)}ms`;
        } else if (d.level === 4 && eff !== "off") {
          cell.style.animationDelay = `${((w + wd) % 7) * 0.45}s`;
        }
        bindCellA11y(cell, d);
        matrix.append(cell);
      }
    }

    const shell = buildShell(matrix);
    shell.classList.add("st-hm-shell--ember");
    matrix.addEventListener("mousemove", (ev) => {
      const cell = (ev.target as Element | null)?.closest("[data-idx]");
      if (!cell) return;
      const d = gridCache.grid[Number(cell.getAttribute("data-idx"))];
      if (!d) return;
      matrix.querySelectorAll(".is-hovered").forEach((c) => c.classList.remove("is-hovered"));
      cell.classList.add("is-hovered");
      showTooltip(d, ev.clientX, ev.clientY);
    });
    matrix.addEventListener("mouseleave", () => {
      matrix.querySelectorAll(".is-hovered").forEach((c) => c.classList.remove("is-hovered"));
      hideTooltip();
    });
    matrix.addEventListener("click", (ev) => {
      const cell = (ev.target as Element | null)?.closest("[data-idx]");
      if (!cell) return;
      const d = gridCache.grid[Number(cell.getAttribute("data-idx"))];
      if (d) togglePin(d);
    });

    bodyEl.append(shell);
    if (emberDustOn && eff !== "off") {
      bag.raf(() => startEmberParticles(shell, matrix));
    }
  }

  function renderRibbon(animate: boolean): void {
    const eff = effectiveMotion(opts.motion);
    const shouldAnim = animate && eff !== "off";
    const matrix = ctx.h("div", { class: "st-hm-matrix st-hm-matrix--ribbon" });
    let runSeq = 1;
    for (let wd = 0; wd < 7; wd++) {
      let curRun = "";
      for (let w = 0; w < 52; w++) {
        const d = gridCache.grid[w * 7 + wd];
        const isOn = d.level >= 1;
        const prevOn = w > 0 && gridCache.grid[(w - 1) * 7 + wd].level >= 1;
        const nextOn = w < 51 && gridCache.grid[(w + 1) * 7 + wd].level >= 1;
        if (isOn && !prevOn) curRun = `r${runSeq++}`;
        if (!isOn) curRun = "";
        const cell = ctx.h("div", {
          class: [
            "st-hm-ribbon",
            `st-lv-${d.level}`,
            isOn && prevOn ? "conn-l" : "",
            isOn && nextOn ? "conn-r" : "",
            shouldAnim ? "is-sweep" : "",
          ]
            .filter(Boolean)
            .join(" "),
          "data-idx": d.idx,
          "data-run": curRun,
        });
        if (shouldAnim) {
          cell.style.animationDelay = `${staggerDelayMs(w, 8, opts.motion)}ms`;
        }
        bindCellA11y(cell, d);
        matrix.append(cell);
      }
    }

    matrix.addEventListener("mousemove", (ev) => {
      const cell = (ev.target as Element | null)?.closest("[data-idx]");
      if (!cell) return;
      const runId = cell.getAttribute("data-run");
      const d = gridCache.grid[Number(cell.getAttribute("data-idx"))];
      if (!d) return;
      matrix.querySelectorAll(".st-hm-ribbon").forEach((c) => {
        c.classList.toggle("is-dim", Boolean(runId && c.getAttribute("data-run") !== runId));
        c.classList.toggle("is-hovered", c === cell);
      });
      showTooltip(d, ev.clientX, ev.clientY);
    });
    matrix.addEventListener("mouseleave", () => {
      matrix.querySelectorAll(".is-dim, .is-hovered").forEach((c) => c.classList.remove("is-dim", "is-hovered"));
      hideTooltip();
    });
    matrix.addEventListener("click", (ev) => {
      const cell = (ev.target as Element | null)?.closest("[data-idx]");
      if (!cell) return;
      const d = gridCache.grid[Number(cell.getAttribute("data-idx"))];
      if (d) togglePin(d);
    });

    bodyEl.append(buildShell(matrix));
  }

  function renderRadial(animate: boolean): void {
    const eff = effectiveMotion(opts.motion);
    const themeSpec = STUDIO_THEMES[sanitizeStudioTheme(opts.theme)];
    const cx = 148;
    const cy = 148;
    const rIn = 48;
    const ringW = 11.2;
    const ringGap = 2;
    const stepA = (Math.PI * 2) / 52;
    const totalCommits = opts.payload?.total_commits ?? 0;

    const svg = ctx.svgEl("svg", {
      class: `st-hm-radial-svg${animate && eff !== "off" ? " is-reveal" : ""}`,
      width: 296,
      height: 296,
      viewBox: "0 0 296 296",
      role: "img",
      "aria-label": st(ctx.lang, "studio_heatmap.radial_aria"),
    });

    if (eff !== "off") {
      const sweep = ctx.svgEl("line", {
        class: "st-hm-radar-sweep",
        x1: cx,
        y1: cy,
        x2: cx,
        y2: 14,
        stroke: themeSpec.hm[4],
        "stroke-width": 1.6,
        "stroke-opacity": 0.48,
      });
      sweep.style.transformOrigin = `${cx}px ${cy}px`;
      svg.append(sweep);
    }

    for (let w = 0; w < 52; w++) {
      const a0 = -Math.PI / 2 + w * stepA + 0.012;
      const a1 = -Math.PI / 2 + (w + 1) * stepA - 0.012;
      for (let wd = 0; wd < 7; wd++) {
        const d = gridCache.grid[w * 7 + wd];
        const r0 = rIn + wd * (ringW + ringGap);
        const r1 = r0 + ringW;
        const x0 = cx + Math.cos(a0) * r0;
        const y0 = cy + Math.sin(a0) * r0;
        const x1 = cx + Math.cos(a1) * r0;
        const y1 = cy + Math.sin(a1) * r0;
        const x2 = cx + Math.cos(a1) * r1;
        const y2 = cy + Math.sin(a1) * r1;
        const x3 = cx + Math.cos(a0) * r1;
        const y3 = cy + Math.sin(a0) * r1;
        const pathD = `M${x0.toFixed(1)},${y0.toFixed(1)} A${r0},${r0} 0 0,1 ${x1.toFixed(1)},${y1.toFixed(1)} L${x2.toFixed(1)},${y2.toFixed(1)} A${r1},${r1} 0 0,0 ${x3.toFixed(1)},${y3.toFixed(1)} Z`;
        const seg = ctx.svgEl("path", {
          class: "st-hm-radial-seg",
          d: pathD,
          fill: themeSpec.hm[d.level],
          "data-idx": d.idx,
        });
        bindCellA11y(seg, d);
        svg.append(seg);
      }
    }

    const valText = ctx.svgEl("text", {
      class: "st-hm-radial-val",
      x: cx,
      y: cy - 3,
      "text-anchor": "middle",
      text: String(totalCommits),
    });
    const subText = ctx.svgEl("text", {
      class: "st-hm-radial-sub",
      x: cx,
      y: cy + 14,
      "text-anchor": "middle",
      text: st(ctx.lang, "studio_heatmap.radial_center_sub"),
    });
    svg.append(valText, subText);

    svg.addEventListener("mousemove", (ev) => {
      const seg = (ev.target as Element | null)?.closest("[data-idx]");
      if (!seg) return;
      const d = gridCache.grid[Number(seg.getAttribute("data-idx"))];
      if (!d) return;
      valText.textContent = String(d.count);
      subText.textContent = d.date.slice(5);
      showTooltip(d, ev.clientX, ev.clientY);
    });
    svg.addEventListener("mouseleave", () => {
      valText.textContent = String(totalCommits);
      subText.textContent = st(ctx.lang, "studio_heatmap.radial_center_sub");
      hideTooltip();
    });
    svg.addEventListener("click", (ev) => {
      const seg = (ev.target as Element | null)?.closest("[data-idx]");
      if (!seg) return;
      const d = gridCache.grid[Number(seg.getAttribute("data-idx"))];
      if (d) togglePin(d);
    });

    const wrap = ctx.h("div", { class: "st-hm-radial-wrap" }, [
      svg,
      ctx.h("div", { class: "st-hm-radial-note st-muted st-xs" }, [
        ctx.h("div", { text: st(ctx.lang, "studio_heatmap.radial_note_rings") }),
        ctx.h("div", { text: st(ctx.lang, "studio_heatmap.radial_note_dir") }),
      ]),
    ]);
    bodyEl.append(wrap);
  }

  function renderRangeFocused(range: Exclude<HeatmapRange, "all">): void {
    const stats = buildRangeStats(opts.payload, range, ctx.lang);
    rangeCache = stats;

    if (range === "today") {
      const todayDay = stats.days[0];
      const subjects = todayDay.top_subjects.slice(0, 4);
      const card = ctx.h(
        "button",
        {
          type: "button",
          class: `st-hm-today-card st-lv-border-${todayDay.level}${pinnedDate === todayDay.date ? " is-pinned" : ""}`,
          "data-hm-date": todayDay.date,
          onClick: () => togglePin(todayDay),
        },
        [
          ctx.h("div", { class: "st-hm-today-left" }, [
            ctx.h("span", { class: `st-hm-today-swatch st-lv-${todayDay.level}` }),
            ctx.h("div", { class: "st-hm-today-copy" }, [
              ctx.h("div", { class: "st-hm-today-date st-mono", text: todayDay.dateLabel }),
              ctx.h("div", {
                class: "st-muted st-xs",
                text:
                  todayDay.count > 0
                    ? st(ctx.lang, "studio_heatmap.today_has_commits")
                    : st(ctx.lang, "studio_heatmap.today_no_commits"),
              }),
            ]),
          ]),
          ctx.h("div", { class: "st-hm-today-right" }, [
            ctx.h("span", { class: "st-hm-today-val st-mono", text: String(todayDay.count) }),
            ctx.h("span", {
              class: "st-muted st-xs",
              text: st(
                ctx.lang,
                todayDay.count === 1 ? "studio_heatmap.commit_word_one" : "studio_heatmap.commit_word_many",
              ),
            }),
          ]),
        ],
      );
      const wrap = ctx.h("div", { class: "st-hm-range-wrap" }, [card]);
      if (subjects.length > 0) {
        wrap.append(
          ctx.h(
            "div",
            { class: "st-hm-insp-subjs" },
            subjects.map((s) => ctx.h("span", { class: "st-chip st-mono", text: s })),
          ),
        );
      }
      bodyEl.append(wrap);
      return;
    }

    const wdayNames = getWeekdayShortNames(ctx.lang);
    const maxVal = Math.max(1, stats.maxDay);
    const barGrid = ctx.h("div", {
      class: `st-hm-bar-strip${range === "7d" ? " is-7d" : " is-30d"}`,
    });

    for (const d of stats.days) {
      const parsed = parseIsoLocal(d.date);
      const hPct = d.count === 0 ? 5 : Math.max(14, Math.round((d.count / maxVal) * 100));
      const barFill = ctx.h("span", { class: `st-hm-bar-fill st-lv-${d.level}` });
      barFill.style.height = `${hPct}%`;

      const lblText =
        range === "7d" && parsed
          ? `${wdayNames[parsed.getDay()]} ${parsed.getDate()}`
          : d.idx === 0 || d.idx === stats.days.length - 1 || d.idx % 5 === 0
            ? d.date.slice(8, 10)
            : "";

      const colBtn = ctx.h(
        "button",
        {
          type: "button",
          class: `st-hm-bar-col${pinnedDate === d.date ? " is-pinned" : ""}`,
          "data-hm-date": d.date,
          "aria-label": `${d.dateLabel}: ${st(ctx.lang, "studio_heatmap.commit_many", { n: d.count })}`,
          onClick: () => togglePin(d),
        },
        [
          range === "7d"
            ? ctx.h("span", { class: "st-hm-bar-count st-mono", text: String(d.count) })
            : null,
          ctx.h("div", { class: "st-hm-bar-track" }, [barFill]),
          ctx.h("span", { class: "st-hm-bar-lbl st-mono", text: lblText }),
        ],
      );
      colBtn.addEventListener("mousemove", (ev) => showTooltip(d, ev.clientX, ev.clientY));
      colBtn.addEventListener("mouseleave", hideTooltip);
      barGrid.append(colBtn);
    }

    bodyEl.append(ctx.h("div", { class: "st-hm-range-wrap" }, [barGrid]));
  }

  function renderHeaderAndKpis(): void {
    ctx.clear(headerEl);
    ctx.clear(kpiEl);
    ctx.clear(legendEl);

    const rangePills = ctx.h(
      "div",
      { class: "st-seg st-hm-range-seg", role: "tablist", "aria-label": st(ctx.lang, "studio_heatmap.range_aria") },
      HEATMAP_RANGES.map((r) =>
        ctx.h(
          "button",
          {
            type: "button",
            role: "tab",
            "aria-selected": String(activeRange === r.id),
            class: `st-seg-btn${activeRange === r.id ? " is-active" : ""}`,
            onClick: () => {
              if (activeRange === r.id) return;
              triggerSfx(ctx, "tab");
              activeRange = r.id;
              opts.onRangeChange?.(r.id);
              rangeCache = r.id === "all" ? null : buildRangeStats(opts.payload, r.id, ctx.lang);
              renderHeaderAndKpis();
              renderBody(r.id === "all");
              renderInspector();
            },
          },
          [st(ctx.lang, r.key)],
        ),
      ),
    );

    const stylePills = ctx.h(
      "div",
      { class: "st-seg", role: "tablist", "aria-label": st(ctx.lang, "studio_heatmap.style_aria") },
      HEATMAP_STYLES.map((s) =>
        ctx.h(
          "button",
          {
            type: "button",
            role: "tab",
            "aria-selected": String(activeRange === "all" && opts.style === s.id),
            class: `st-seg-btn${activeRange === "all" && opts.style === s.id ? " is-active" : ""}`,
            onClick: () => {
              if (activeRange === "all" && opts.style === s.id) return;
              triggerSfx(ctx, "tab");
              activeRange = "all";
              opts.onRangeChange?.("all");
              rangeCache = null;
              opts.style = s.id;
              opts.onStyleChange(s.id);
              renderBody(true);
              renderHeaderAndKpis();
            },
          },
          [studioIcon(ctx, s.icon, 12), st(ctx.lang, s.key)],
        ),
      ),
    );

    const actions = ctx.h("div", { class: "st-hm-actions" }, [
      activeRange === "all" && opts.style === "ember"
        ? ctx.h(
            "button",
            {
              type: "button",
              class: `st-btn st-btn--xs${emberDustOn ? " is-active" : " st-btn--ghost"}`,
              onClick: () => {
                triggerSfx(ctx, "tick");
                emberDustOn = !emberDustOn;
                renderBody(false);
                renderHeaderAndKpis();
              },
            },
            [
              studioIcon(ctx, "spark", 11),
              emberDustOn ? st(ctx.lang, "studio_heatmap.embers_on") : st(ctx.lang, "studio_heatmap.embers_off"),
            ],
          )
        : null,
      activeRange === "all"
        ? ctx.h(
            "button",
            {
              type: "button",
              class: "st-btn st-btn--xs st-btn--ghost",
              onClick: () => {
                triggerSfx(ctx, "tick");
                renderBody(true);
              },
            },
            [studioIcon(ctx, "replay", 12), st(ctx.lang, "studio_heatmap.replay")],
          )
        : null,
    ]);

    const titleText =
      activeRange === "today"
        ? st(ctx.lang, "studio_heatmap.title_today")
        : activeRange === "7d"
          ? st(ctx.lang, "studio_heatmap.title_7d")
          : activeRange === "30d"
            ? st(ctx.lang, "studio_heatmap.title_30d")
            : st(ctx.lang, "studio_heatmap.title_all");

    headerEl.append(
      ctx.h("div", { class: "st-card-title-row" }, [
        studioIcon(ctx, "activity", 15, "st-ico st-accent"),
        ctx.h("h3", { class: "st-card-title", text: titleText }),
        opts.payload?.cached
          ? ctx.h("span", { class: "st-badge st-mono", text: st(ctx.lang, "studio_heatmap.cached") })
          : null,
      ]),
      ctx.h("div", { class: "st-hm-ctrl-row" }, [rangePills, stylePills, actions]),
    );

    const p = opts.payload;
    const rangeStats = activeRange === "all" ? null : (rangeCache ?? buildRangeStats(p, activeRange, ctx.lang));
    if (activeRange !== "all") rangeCache = rangeStats;

    const total = rangeStats ? rangeStats.total : (p?.total_commits ?? 0);
    const activeDays = rangeStats ? rangeStats.activeDays : (p?.active_days ?? 0);
    const windowLen = activeRange === "today" ? 1 : activeRange === "7d" ? 7 : activeRange === "30d" ? 30 : 364;
    const maxDay = rangeStats ? rangeStats.maxDay : (p?.max_per_day ?? 0);
    const longest = rangeStats ? rangeStats.longestStreak : (p?.longest_streak ?? 0);
    const current = rangeStats ? rangeStats.currentStreak : (p?.current_streak ?? 0);
    const kpi = (label: string, value: string, highlight = false) =>
      ctx.h("div", { class: `st-kpi${highlight ? " is-accent" : ""}` }, [
        ctx.h("span", { class: "st-kpi-lbl", text: label }),
        ctx.h("strong", { class: "st-kpi-val st-mono", text: value }),
      ]);

    kpiEl.append(
      kpi(st(ctx.lang, "studio_heatmap.kpi_total"), String(total), true),
      kpi(st(ctx.lang, "studio_heatmap.kpi_active_days"), `${activeDays} / ${windowLen}`),
      kpi(st(ctx.lang, "studio_heatmap.kpi_longest_streak"), `${longest}d`),
      kpi(st(ctx.lang, "studio_heatmap.kpi_current_streak"), `${current}d`),
      kpi(st(ctx.lang, "studio_heatmap.kpi_peak_day"), String(maxDay)),
    );

    const emptyText =
      activeRange === "today"
        ? st(ctx.lang, "studio_heatmap.empty_today")
        : activeRange === "7d"
          ? st(ctx.lang, "studio_heatmap.empty_7d")
          : activeRange === "30d"
            ? st(ctx.lang, "studio_heatmap.empty_30d")
            : st(ctx.lang, "studio_heatmap.empty_all");

    legendEl.append(
      ctx.h("span", {
        class: "st-muted st-xs st-mono",
        text: total === 0 ? emptyText : st(ctx.lang, "studio_heatmap.legend_less"),
      }),
      ctx.h("div", { class: "st-hm-leg-swatches" }, [
        ctx.h("span", { class: "st-hm-leg-box st-lv-0" }),
        ctx.h("span", { class: "st-hm-leg-box st-lv-1" }),
        ctx.h("span", { class: "st-hm-leg-box st-lv-2" }),
        ctx.h("span", { class: "st-hm-leg-box st-lv-3" }),
        ctx.h("span", { class: "st-hm-leg-box st-lv-4" }),
      ]),
      ctx.h("span", { class: "st-muted st-xs st-mono", text: st(ctx.lang, "studio_heatmap.legend_more") }),
    );
  }

  function renderBody(animate: boolean): void {
    stopParticleLoop();
    hideTooltip();
    ctx.clear(bodyEl);
    if (activeRange !== "all") {
      renderRangeFocused(activeRange);
      return;
    }
    if (opts.style === "velocity") renderVelocity(animate);
    else if (opts.style === "ember") renderEmber(animate);
    else if (opts.style === "ribbon") renderRibbon(animate);
    else renderRadial(animate);
  }

  bag.on(document, "visibilitychange", () => {
    if (document.hidden && particleRaf) {
      window.cancelAnimationFrame(particleRaf);
      particleRaf = 0;
    } else if (!document.hidden && activeRange === "all" && opts.style === "ember" && emberDustOn && particleCanvas && !particleRaf) {
      renderBody(false);
    }
  });

  renderHeaderAndKpis();
  renderBody(true);
  renderInspector();

  return {
    element: root,
    update(patch: Partial<HeatmapMountOptions>) {
      const payloadChanged = patch.payload !== undefined && patch.payload !== opts.payload;
      const themeChanged = patch.theme !== undefined && patch.theme !== opts.theme;
      const styleChanged = patch.style !== undefined && patch.style !== opts.style;
      opts = { ...opts, ...patch };
      if (payloadChanged) {
        gridCache = buildAlignedGrid(opts.payload, ctx.lang);
        rangeCache = activeRange === "all" ? null : buildRangeStats(opts.payload, activeRange, ctx.lang);
      }
      renderHeaderAndKpis();
      if (payloadChanged || themeChanged || styleChanged) {
        renderBody(styleChanged || payloadChanged);
      }
      renderInspector();
    },
    replay() {
      renderBody(true);
    },
    dispose() {
      stopParticleLoop();
      bag.dispose();
    },
  };
}
