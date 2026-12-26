// =============================================================================
// DOT-MATRIX THEME TOGGLE — tactile dark/light switch with pixel-morph canvas.
// Shared visual design with mcp_app/src/theme_toggle.ts.
// =============================================================================

const MOON_GRID = [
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

const SUN_GRID = [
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

function extractPoints(grid) {
  const pts = [];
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

function buildMorphDots(fromPts, toPts) {
  const count = Math.max(fromPts.length, toPts.length);
  const out = [];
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

const easeOutCubic = (t) => 1 - Math.pow(1 - t, 3);

export function attachDotMatrixThemeToggle(button, canvas, initialMode) {
  const ctx = canvas.getContext("2d");
  const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)");
  let mode = initialMode === "light" ? "light" : "dark";
  let rafId = 0;

  const paintStatic = (target, twinkle = 0) => {
    if (!ctx) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = 22;
    const h = 22;
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    const pts = target === "dark" ? MOON_PTS : SUN_PTS;
    const baseRgb = target === "dark" ? "236, 248, 255" : "24, 24, 28";
    ctx.shadowColor = target === "dark" ? "rgba(125, 211, 252, 0.72)" : "rgba(251, 191, 36, 0.45)";
    ctx.shadowBlur = target === "dark" ? 4 : 2;

    for (let i = 0; i < pts.length; i++) {
      const p = pts[i];
      const pad = 2;
      const x = pad + p.x * (w - pad * 2);
      const y = pad + p.y * (h - pad * 2);
      let alpha = p.a;
      if (target === "dark" && p.a < 0.9) {
        alpha = 0.35 + 0.55 * (0.5 + 0.5 * Math.sin(twinkle + i * 1.9));
      }
      ctx.fillStyle = `rgba(${baseRgb}, ${alpha.toFixed(2)})`;
      ctx.fillRect(x - 0.78 * p.r, y - 0.78 * p.r, 1.56 * p.r, 1.56 * p.r);
    }
    ctx.shadowBlur = 0;
  };

  const animateMorph = (from, to) => {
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
    const w = 22;
    const h = 22;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
      canvas.width = w * dpr;
      canvas.height = h * dpr;
    }

    const tick = (now) => {
      const raw = Math.min(1, (now - start) / duration);
      const t = easeOutCubic(raw);
      const scatter = Math.sin(raw * Math.PI);
      const inv = 1 - t;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      const isToDark = to === "dark";
      const r = Math.round(isToDark ? 24 + 212 * t : 236 - 212 * t);
      const g = Math.round(isToDark ? 24 + 224 * t : 248 - 224 * t);
      const b = Math.round(isToDark ? 28 + 227 * t : 255 - 227 * t);
      ctx.shadowColor = isToDark ? "rgba(56, 189, 248, 0.85)" : "rgba(251, 191, 36, 0.7)";
      ctx.shadowBlur = 4 + scatter * 3;

      const pad = 2;
      for (let i = 0; i < dots.length; i++) {
        const d = dots[i];
        const bx = inv * d.sx + t * d.tx;
        const by = inv * d.sy + t * d.ty;
        const x = pad + (bx + (d.mx - bx) * scatter * 0.72) * (w - pad * 2);
        const y = pad + (by + (d.my - by) * scatter * 0.72) * (h - pad * 2);
        ctx.fillStyle = `rgba(${r}, ${g}, ${b}, ${((0.6 + 0.4 * (1 - scatter)) * d.a).toFixed(2)})`;
        const s = 1.56 * d.r * (1 - scatter * 0.18);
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

  const sync = (next, animate = false) => {
    const clean = next === "light" ? "light" : "dark";
    const prev = mode;
    mode = clean;
    button.setAttribute("aria-checked", clean === "light" ? "true" : "false");
    button.dataset.themeState = clean;
    if (animate && prev !== clean) animateMorph(prev, clean);
    else paintStatic(clean);
  };

  const timer = window.setInterval(() => {
    if (document.hidden || rafId || mode !== "dark" || reduced?.matches) return;
    paintStatic("dark", performance.now() * 0.0022);
  }, 180);

  sync(mode, false);

  return {
    sync,
    destroy() {
      if (rafId) window.cancelAnimationFrame(rafId);
      window.clearInterval(timer);
    },
  };
}
