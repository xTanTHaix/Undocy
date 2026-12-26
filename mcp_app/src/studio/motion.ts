// =============================================================================
// UNDOCY STUDIO — Motion Engine, Cleanup Bag, SVG Icons & Safe DOM Helpers
// GPU-composited transforms/opacity/clip-path only; DOM-only, zero style attr.
// =============================================================================

import type { StudioHostContext, StudioMotion, StudioSfxKind } from "./types";

export const MAX_STAGGER_MS = 480;

export function osPrefersReducedMotion(): boolean {
  try {
    return Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches);
  } catch {
    return false;
  }
}

export function effectiveMotion(mode: StudioMotion): StudioMotion {
  if (osPrefersReducedMotion()) return "off";
  if (mode === "subtle" || mode === "off" || mode === "full") return mode;
  return "full";
}

export function staggerDelayMs(index: number, stepMs: number, motion: StudioMotion): number {
  const eff = effectiveMotion(motion);
  if (eff === "off") return 0;
  const scaledStep = eff === "subtle" ? Math.round(stepMs * 0.45) : stepMs;
  return Math.min(MAX_STAGGER_MS, Math.max(0, Math.round(index * scaledStep)));
}

export function triggerSfx(ctx: StudioHostContext, kind: StudioSfxKind): void {
  try {
    ctx.playSfx?.(kind);
  } catch {
    // Host SFX is optional.
  }
}

export function sanitizeStudioMotion(raw: string | null | undefined): StudioMotion {
  if (raw === "full" || raw === "subtle" || raw === "off") return raw;
  return "full";
}

/**
 * Tracks timers, animation frames, observers, and DOM listeners so leaving
 * Studio tears down 100% of background work deterministically.
 */
export class StudioCleanupBag {
  private callbacks: Array<() => void> = [];
  private disposed = false;

  add(fn: () => void): void {
    if (this.disposed) {
      try {
        fn();
      } catch {
        // Ignore teardown failures after disposal.
      }
      return;
    }
    this.callbacks.push(fn);
  }

  on(
    target: EventTarget,
    type: string,
    handler: EventListenerOrEventListenerObject,
    options?: AddEventListenerOptions | boolean,
  ): void {
    target.addEventListener(type, handler, options);
    this.add(() => target.removeEventListener(type, handler, options));
  }

  timeout(fn: () => void, ms: number): number {
    const id = window.setTimeout(fn, ms);
    this.add(() => window.clearTimeout(id));
    return id;
  }

  raf(fn: FrameRequestCallback): number {
    const id = window.requestAnimationFrame(fn);
    this.add(() => window.cancelAnimationFrame(id));
    return id;
  }

  observer(obs: ResizeObserver): ResizeObserver {
    this.add(() => obs.disconnect());
    return obs;
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    const list = this.callbacks.splice(0, this.callbacks.length);
    for (let i = list.length - 1; i >= 0; i--) {
      try {
        list[i]();
      } catch {
        // Continue disposing remaining resources.
      }
    }
  }

  get isDisposed(): boolean {
    return this.disposed;
  }
}

export interface SlidingPillController {
  container: HTMLElement;
  sync(activeEl: HTMLElement | null, immediate?: boolean): void;
}

/**
 * Shared-element sliding capsule indicator positioned exclusively with
 * GPU-composited `transform: translate3d(...) scaleX(...)` — zero layout reflow animations.
 */
export function createSlidingPill(
  ctx: StudioHostContext,
  bag: StudioCleanupBag,
  containerClass: string,
  pillClass: string,
  getMotion: () => StudioMotion,
): SlidingPillController {
  const pill = ctx.h("span", { class: `st-pill-thumb ${pillClass}`, "aria-hidden": true });
  const container = ctx.h("div", { class: containerClass }, [pill]);

  let currentActive: HTMLElement | null = null;
  let baseWidth = 100;

  const measure = (target: HTMLElement | null, immediate = false) => {
    currentActive = target;
    if (!target || !container.isConnected) {
      pill.style.opacity = "0";
      return;
    }
    const cRect = container.getBoundingClientRect();
    const tRect = target.getBoundingClientRect();
    if (cRect.width === 0 || tRect.width === 0) {
      pill.style.opacity = "0";
      return;
    }
    const x = tRect.left - cRect.left;
    const scaleX = Math.max(0.01, tRect.width / baseWidth);
    const eff = effectiveMotion(getMotion());
    if (immediate || eff === "off") {
      pill.style.transition = "none";
    } else if (eff === "subtle") {
      pill.style.transition = "transform 160ms cubic-bezier(0.22, 1, 0.36, 1), opacity 140ms ease";
    } else {
      pill.style.transition = "transform 260ms cubic-bezier(0.22, 1.15, 0.36, 1), opacity 160ms ease";
    }
    pill.style.width = `${baseWidth}px`;
    pill.style.opacity = "1";
    pill.style.transform = `translate3d(${x.toFixed(2)}px, 0, 0) scaleX(${scaleX.toFixed(4)})`;
    pill.style.transformOrigin = "left center";
  };

  if (typeof ResizeObserver !== "undefined") {
    const ro = bag.observer(new ResizeObserver(() => measure(currentActive, true)));
    ro.observe(container);
  }

  return {
    container,
    sync: (activeEl: HTMLElement | null, immediate = false) => {
      if (!container.isConnected) {
        currentActive = activeEl;
        bag.raf(() => measure(currentActive, true));
        return;
      }
      measure(activeEl, immediate);
    },
  };
}

/** Smooth enter trigger for a swapped pane element. */
export function animatePaneEnter(el: HTMLElement, motion: StudioMotion): void {
  const eff = effectiveMotion(motion);
  if (eff === "off") return;
  el.classList.remove("st-pane-enter", "st-pane-enter--subtle");
  void el.offsetWidth;
  el.classList.add(eff === "subtle" ? "st-pane-enter--subtle" : "st-pane-enter");
}

/** Format timestamp compactly for UI badges without mutating source strings. */
export function fmtShortTime(iso: string | null | undefined, lang: "en" | "th"): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (!Number.isFinite(d.getTime())) return iso.slice(0, 16);
  try {
    return d.toLocaleString(lang === "th" ? "th-TH" : "en-US", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  } catch {
    return iso.slice(0, 16);
  }
}

export function fmtCompactBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

export type StudioIconName =
  | "activity"
  | "git-commit"
  | "diff"
  | "pr"
  | "journal"
  | "terminal"
  | "refresh"
  | "search"
  | "shield"
  | "branch"
  | "replay"
  | "spark"
  | "plus"
  | "close"
  | "check"
  | "copy"
  | "play"
  | "warning"
  | "lock"
  | "chev-down"
  | "chev-right"
  | "command"
  | "folder"
  | "columns"
  | "rows"
  | "save"
  | "flame"
  | "radar"
  | "ribbon"
  | "wave"
  | "eye"
  | "edit"
  | "layers";

export function studioIcon(
  ctx: StudioHostContext,
  name: StudioIconName,
  size = 14,
  cls = "st-ico",
): SVGElement {
  const attrs: Record<string, string | number> = {
    class: cls,
    viewBox: "0 0 24 24",
    width: size,
    height: size,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.85,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  };
  const p = (d: string) => ctx.svgEl("path", { d });
  const c = (cx: number, cy: number, r: number) => ctx.svgEl("circle", { cx, cy, r });

  let children: SVGElement[] = [];
  switch (name) {
    case "activity":
      children = [p("M3 12h4l3-7 4 14 3-7h4")];
      break;
    case "git-commit":
      children = [c(12, 12, 3.5), p("M2 12h6.5M15.5 12H22")];
      break;
    case "diff":
      children = [p("M12 3v18M4 8h5M6.5 5.5v5M15 16h5M4 16h5")];
      break;
    case "pr":
      children = [c(6, 6, 2.5), c(6, 18, 2.5), c(18, 18, 2.5), p("M6 8.5v7M18 15.5V9a3 3 0 0 0-3-3h-3M14 4l-2 2 2 2")];
      break;
    case "journal":
      children = [p("M4 5.5A2.5 2.5 0 0 1 6.5 3H19v18H6.5A2.5 2.5 0 0 1 4 18.5Z"), p("M8 8h7M8 12h7M8 16h4")];
      break;
    case "terminal":
      children = [p("m5 7 5 5-5 5M12 17h7")];
      break;
    case "refresh":
      children = [p("M21 12a9 9 0 1 1-2.64-6.36"), p("M21 4v5h-5")];
      break;
    case "search":
      children = [c(11, 11, 7), p("m20 20-3.8-3.8")];
      break;
    case "shield":
      children = [p("M12 3 5 6v6c0 4.5 3 7.8 7 9 4-1.2 7-4.5 7-9V6Z"), p("m9.5 12 1.8 1.8 3.6-3.8")];
      break;
    case "branch":
      children = [c(6, 6, 2.5), c(18, 6, 2.5), c(6, 18, 2.5), p("M6 8.5v7M18 8.5c0 4.5-3 5.5-12 5.5")];
      break;
    case "replay":
      children = [p("M3 12a9 9 0 1 0 3-6.7L3 8"), p("M3 3v5h5")];
      break;
    case "spark":
      children = [p("M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8Z")];
      break;
    case "plus":
      children = [p("M12 5v14M5 12h14")];
      break;
    case "close":
      children = [p("M6 6l12 12M18 6 6 18")];
      break;
    case "check":
      children = [p("m5 12.5 4.2 4.2L19 7")];
      break;
    case "copy":
      children = [
        ctx.svgEl("rect", { x: 9, y: 9, width: 11, height: 11, rx: 2 }),
        p("M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"),
      ];
      break;
    case "play":
      children = [p("M7 5l12 7-12 7Z")];
      break;
    case "warning":
      children = [p("M12 4 3 19h18Z"), p("M12 9.5v4M12 16.5h.01")];
      break;
    case "lock":
      children = [ctx.svgEl("rect", { x: 5, y: 11, width: 14, height: 9, rx: 2 }), p("M8 11V8a4 4 0 0 1 8 0v3")];
      break;
    case "chev-down":
      children = [p("m6 9 6 6 6-6")];
      break;
    case "chev-right":
      children = [p("m9 6 6 6-6 6")];
      break;
    case "command":
      children = [p("M8 3a2.5 2.5 0 0 0-2.5 2.5A2.5 2.5 0 0 0 8 8h8a2.5 2.5 0 0 0 2.5-2.5A2.5 2.5 0 0 0 16 3a2.5 2.5 0 0 0-2.5 2.5v13A2.5 2.5 0 0 0 16 21a2.5 2.5 0 0 0 2.5-2.5A2.5 2.5 0 0 0 16 16H8a2.5 2.5 0 0 0-2.5 2.5A2.5 2.5 0 0 0 8 21a2.5 2.5 0 0 0 2.5-2.5v-13A2.5 2.5 0 0 0 8 3Z")];
      break;
    case "folder":
      children = [p("M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z")];
      break;
    case "columns":
      children = [ctx.svgEl("rect", { x: 3, y: 4, width: 18, height: 16, rx: 2 }), p("M12 4v16")];
      break;
    case "rows":
      children = [ctx.svgEl("rect", { x: 3, y: 4, width: 18, height: 16, rx: 2 }), p("M3 10h18M3 15h18")];
      break;
    case "save":
      children = [p("M5 4h11l3 3v13H5Z"), p("M8 4v5h7V4M8 20v-6h8v6")];
      break;
    case "flame":
      children = [p("M12 3c2 3.2 5 5.2 5 9a5 5 0 0 1-10 0c0-2.2 1.2-4 2.4-5.2.2 1.5 1.1 2.2 1.6 2.2 0-2.4.4-4 1-6Z")];
      break;
    case "radar":
      children = [c(12, 12, 8.5), c(12, 12, 4.5), p("M12 12l5.5-5.5")];
      break;
    case "ribbon":
      children = [p("M3 9h10a3 3 0 0 1 0 6H9a3 3 0 0 0 0 6h12"), p("M3 15h4M15 9h6")];
      break;
    case "wave":
      children = [p("M3 17V9M7 17V5M11 17v-7M15 17V7M19 17v-4")];
      break;
    case "eye":
      children = [p("M2.5 12S6.5 6 12 6s9.5 6 9.5 6-4 6-9.5 6-9.5-6-9.5-6Z"), c(12, 12, 2.5)];
      break;
    case "edit":
      children = [p("M4 20h4l10.5-10.5a2.1 2.1 0 0 0-3-3L5 17Z"), p("M13.5 6.5l4 4")];
      break;
    case "layers":
      children = [
        p("M12 3L3 7.5 12 12l9-4.5L12 3Z"),
        p("M3 12l9 4.5 9-4.5"),
        p("M3 16.5L12 21l9-4.5"),
      ];
      break;
  }
  return ctx.svgEl("svg", attrs, children);
}
