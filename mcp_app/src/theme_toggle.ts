// =============================================================================
// DOT-MATRIX THEME TOGGLE — tactile dark/light switch with pixel-morph canvas.
// Dark  : charcoal-silver thumb, silver glow, dot-matrix white moon + stars.
// Light : white-silver thumb, soft gray shadow, dot-matrix black sun.
// Transition disperses particles and reassembles them smoothly (respects
// prefers-reduced-motion).
// =============================================================================

interface Dot {
  sx: number;
  sy: number;
  tx: number;
  ty: number;
  mx: number;
  my: number;
  a: number;
  r: number;
}

// 11x11 binary dot-matrix grids (1 = bright dot, 2 = soft twinkle star)
const MOON_GRID: number[][] = [
  [0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0],
  [0, 0, 0, 1, 1, 0, 0, 2, 2, 2, 0],
  [0, 0, 1, 1, 1, 0, 0, 0, 2, 0, 0],
  [0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
  [0, 1, 1, 1, 0, 0, 0, 0, 0, 2, 0],
  [0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0],
  [0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0],
  [0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0],
  [0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0],
  [0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0],
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
];

const SUN_GRID: number[][] = [
  [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
  [0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0],
  [0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0],
  [0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0],
  [0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0],
  [1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 1],
  [0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0],
  [0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0],
  [0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0],
  [0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0],
  [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
];

function extractPoints(grid: number[][]): Array<{ x: number; y: number; a: number; r: number }> {
  const pts: Array<{ x: number; y: number; a: number; r: number }> = [];
  const size = grid.length;
  for (let row = 0; row < size; row++) {
    for (let col = 0; col < size; col++) {
      const v = grid[row][col];
      if (!v) continue;
      pts.push({
        x: (col + 0.5) / size,
        y: (row + 0.5) / size,
        a: v === 2 ? 0.58 : 1.0,
        r: v === 2 ? 0.68 : 0.92,
      });
    }
  }
  return pts;
}

const MOON_PTS = extractPoints(MOON_GRID);
const SUN_PTS = extractPoints(SUN_GRID);

function buildMorphDots(fromPts: typeof MOON_PTS, toPts: typeof SUN_PTS): Dot[] {
  const count = Math.max(fromPts.length, toPts.length);
  const out: Dot[] = [];
  for (let i = 0; i < count; i++) {
    const src = fromPts[i % fromPts.length];
    const dst = toPts[i % toPts.length];
    const angle = (i * 2.39996) % (Math.PI * 2);
    const spread = 0.18 + ((i * 37) % 10) * 0.025;
    out.push({
      sx: src.x,
      sy: src.y,
      tx: dst.x,
      ty: dst.y,
      mx: 0.5 + Math.cos(angle) * spread,
      my: 0.5 + Math.sin(angle) * spread,
      a: dst.a,
      r: dst.r,
    });
  }
  return out;
}

const easeOutCubic = (t: number) => 1 - Math.pow(1 - t, 3);

export interface ThemeToggleController {
  sync: (mode: "dark" | "light", animate?: boolean) => void;
  destroy: () => void;
}

export function attachDotMatrixThemeToggle(
  button: HTMLButtonElement,
  canvas: HTMLCanvasElement,
  initialMode: "dark" | "light",
): ThemeToggleController {
  const ctx = canvas.getContext("2d");
  const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)");
  let mode: "dark" | "light" = initialMode;
  let rafId = 0;
  let twinkleTimer = 0;

  const paintStatic = (target: "dark" | "light", twinkle = 0) => {
    if (!ctx) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = 29;
    const h = 29;
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const pts = target === "dark" ? MOON_PTS : SUN_PTS;
    const baseRgb = target === "dark" ? "245, 245, 245" : "18, 18, 18";
    const glowColor = target === "dark" ? "rgba(220, 220, 220, 0.65)" : "rgba(0, 0, 0, 0.28)";
    ctx.shadowColor = glowColor;
    ctx.shadowBlur = target === "dark" ? 4.5 : 2.2;

    for (let i = 0; i < pts.length; i++) {
      const p = pts[i];
      const pad = 2.8;
      const x = pad + p.x * (w - pad * 2);
      const y = pad + p.y * (h - pad * 2);
      let alpha = p.a;
      if (target === "dark" && p.a < 0.9) {
        alpha = 0.35 + 0.55 * (0.5 + 0.5 * Math.sin(twinkle + i * 1.9));
      }
      ctx.fillStyle = `rgba(${baseRgb}, ${alpha.toFixed(2)})`;
      ctx.fillRect(x - 1.02 * p.r, y - 1.02 * p.r, 2.04 * p.r, 2.04 * p.r);
    }
    ctx.shadowBlur = 0;
  };

  const animateMorph = (from: "dark" | "light", to: "dark" | "light") => {
    if (!ctx || reduced?.matches) {
      paintStatic(to);
      return;
    }
    if (rafId) window.cancelAnimationFrame(rafId);
    const dots = buildMorphDots(
      from === "dark" ? MOON_PTS : SUN_PTS,
      to === "dark" ? MOON_PTS : SUN_PTS,
    );
    const start = performance.now();
    const duration = 420;
    const w = 29;
    const h = 29;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }

    const tick = (now: number) => {
      const raw = Math.min(1, (now - start) / duration);
      const t = easeOutCubic(raw);
      // Bell curve: scatter peaks mid-slide then locks crisply into final shape.
      const scatter = Math.sin(raw * Math.PI);
      const inv = 1 - t;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      const isToDark = to === "dark";
      const lum = Math.round(isToDark ? 18 + (245 - 18) * t : 245 + (18 - 245) * t);
      ctx.shadowColor = isToDark ? "rgba(220, 220, 220, 0.78)" : "rgba(0, 0, 0, 0.35)";
      ctx.shadowBlur = 4 + scatter * 3;

      const pad = 2.8;
      for (let i = 0; i < dots.length; i++) {
        const d = dots[i];
        const bx = inv * d.sx + t * d.tx;
        const by = inv * d.sy + t * d.ty;
        const nx = bx + (d.mx - bx) * scatter * 0.72;
        const ny = by + (d.my - by) * scatter * 0.72;
        const x = pad + nx * (w - pad * 2);
        const y = pad + ny * (h - pad * 2);
        const alpha = (0.6 + 0.4 * (1 - scatter)) * d.a;
        ctx.fillStyle = `rgba(${lum}, ${lum}, ${lum}, ${alpha.toFixed(2)})`;
        const s = 2.04 * d.r * (1 - scatter * 0.18);
        ctx.fillRect(x - s * 0.5, y - s * 0.5, s, s);
      }
      ctx.shadowBlur = 0;
      if (raw < 1) {
        rafId = window.requestAnimationFrame(tick);
      } else {
        rafId = 0;
        paintStatic(to);
      }
    };
    rafId = window.requestAnimationFrame(tick);
  };

  const sync = (next: "dark" | "light", animate = false) => {
    const prev = mode;
    mode = next;
    button.setAttribute("aria-checked", next === "light" ? "true" : "false");
    button.dataset.themeState = next;
    if (animate && prev !== next) animateMorph(prev, next);
    else paintStatic(next);
  };

  // Gentle ambient star twinkle only in dark mode (very low frequency).
  twinkleTimer = window.setInterval(() => {
    if (document.hidden || rafId || mode !== "dark" || reduced?.matches) return;
    paintStatic("dark", performance.now() * 0.0022);
  }, 180);

  sync(initialMode, false);

  return {
    sync,
    destroy() {
      if (rafId) window.cancelAnimationFrame(rafId);
      if (twinkleTimer) window.clearInterval(twinkleTimer);
    },
  };
}
