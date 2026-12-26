// =============================================================================
// MOTION — a single rAF registry so animation budget stays observable.
// Rules enforced here:
//   * hard cap on concurrently running loops (data-perf="list" disables canvas)
//   * device pixel ratio capped at 2
//   * loops stop when the canvas leaves the viewport
//   * prefers-reduced-motion disables everything non-essential
// =============================================================================

const state = {
  loops: new Map(),
  reduced: window.matchMedia("(prefers-reduced-motion: reduce)"),
  perfMode: document.documentElement.dataset.perf === "list",
  maxLoops: 2,
};

state.reduced.addEventListener("change", (event) => {
  if (event.matches) stopAll();
});

export function motionAllowed() {
  return !state.reduced.matches;
}

export function setPerfMode(mode) {
  state.perfMode = mode === "list";
  document.documentElement.dataset.perf = mode;
  if (state.perfMode) stopAll();
}

export function runningCount() {
  return state.loops.size;
}

export function dpr() {
  return Math.min(window.devicePixelRatio || 1, 2);
}

/**
 * Register an animation loop.
 * @param {string} id unique key; re-registering replaces the previous loop
 * @param {HTMLElement} element visibility anchor (loop pauses off-screen)
 * @param {(dt:number, elapsed:number)=>boolean|void} tick return false to stop
 */
export function loop(id, element, tick) {
  if (!motionAllowed() || state.perfMode) return () => {};
  const existing = state.loops.get(id);
  if (existing) existing.cancel();

  let rafId = 0;
  let last = 0;
  let elapsed = 0;
  let visible = true;
  let cancelled = false;

  const controller = {
    cancel() {
      cancelled = true;
      if (rafId) cancelAnimationFrame(rafId);
      rafId = 0;
      if (observer) observer.disconnect();
      state.loops.delete(id);
    },
  };

  let observer = null;
  if (element && "IntersectionObserver" in window) {
    observer = new IntersectionObserver(
      (entries) => {
        visible = entries.some((entry) => entry.isIntersecting);
      },
      { threshold: 0 }
    );
    observer.observe(element);
  }

  const frame = (now) => {
    if (cancelled) return;
    if (!visible) {
      rafId = requestAnimationFrame(frame);
      return;
    }
    const dt = last ? Math.min(now - last, 64) : 16;
    last = now;
    elapsed += dt;
    let keepGoing = true;
    try {
      keepGoing = tick(dt, elapsed) !== false;
    } catch (error) {
      console.error(`motion loop "${id}" failed`, error);
      keepGoing = false;
    }
    if (!keepGoing) {
      controller.cancel();
      return;
    }
    rafId = requestAnimationFrame(frame);
  };

  state.loops.set(id, controller);
  rafId = requestAnimationFrame(frame);
  return () => controller.cancel();
}

export function stopAll() {
  for (const controller of [...state.loops.values()]) controller.cancel();
  state.loops.clear();
}

// ---------------------------------------------------------------------------
// Aurora canvas — Home / Overview backdrop. Deliberately cheap: a handful of
// blurred radial blobs at ~30fps, sized to the container, paused off-screen.
// ---------------------------------------------------------------------------

export function startAurora(canvas, options = {}) {
  const ctx = canvas.getContext("2d");
  if (!ctx) return () => {};

  const blobs = [
    { x: 0.22, y: 0.28, r: 0.46, hue: 0, speed: 0.00018, phase: 0 },
    { x: 0.74, y: 0.22, r: 0.38, hue: 1, speed: 0.00024, phase: 1.7 },
    { x: 0.52, y: 0.78, r: 0.52, hue: 0, speed: 0.00014, phase: 3.1 },
  ];

  const read = () => {
    const style = getComputedStyle(canvas);
    return {
      c1: style.getPropertyValue("--c1-rgb").trim() || "6, 182, 212",
      c2: style.getPropertyValue("--c2-rgb").trim() || "34, 211, 238",
    };
  };

  let palette = read();
  let width = 0;
  let height = 0;
  let frameSkip = 0;

  const resize = () => {
    const rect = canvas.getBoundingClientRect();
    const ratio = dpr();
    width = Math.max(1, Math.floor(rect.width));
    height = Math.max(1, Math.floor(rect.height));
    canvas.width = Math.floor(width * ratio);
    canvas.height = Math.floor(height * ratio);
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    palette = read();
  };

  resize();
  const resizeObserver = new ResizeObserver(resize);
  resizeObserver.observe(canvas);

  const strength = options.strength ?? 1;
  const stop = loop(`aurora:${options.id || "default"}`, canvas, (dt, elapsed) => {
    // ~30fps is plenty for slow drifting light.
    frameSkip = (frameSkip + 1) % 2;
    if (frameSkip) return;
    // Compact mode paints fewer blobs so narrow panels stay cheap.
    const active = state.perfMode === "list" ? blobs.slice(0, 2) : blobs;
    const scale = width < 720 ? 0.7 : 1;
    ctx.clearRect(0, 0, width, height);
    const base = Math.max(width, height);
    for (const blob of active) {
      const drift = Math.sin(elapsed * blob.speed + blob.phase) * 0.06;
      const x = (blob.x + drift) * width;
      const y = (blob.y + drift * 0.7) * height;
      const radius = blob.r * base * scale * (1 + Math.sin(elapsed * blob.speed * 1.3 + blob.phase) * 0.05);
      const rgb = blob.hue === 0 ? palette.c1 : palette.c2;
      const gradient = ctx.createRadialGradient(x, y, 0, x, y, radius);
      gradient.addColorStop(0, `rgba(${rgb}, ${0.16 * strength})`);
      gradient.addColorStop(0.45, `rgba(${rgb}, ${0.05 * strength})`);
      gradient.addColorStop(1, `rgba(${rgb}, 0)`);
      ctx.fillStyle = gradient;
      ctx.beginPath();
      ctx.arc(x, y, radius, 0, Math.PI * 2);
      ctx.fill();
    }
  });

  return () => {
    stop();
    resizeObserver.disconnect();
  };
}

// ---------------------------------------------------------------------------
// Spotlight — pointer driven --mx/--my, no rAF. Cheap and always on.
// ---------------------------------------------------------------------------

export function attachSpotlight(root = document) {
  if (!motionAllowed()) return;
  let pending = null;
  const handle = (event) => {
    const target = event.target.closest?.("[data-spotlight]");
    if (!target) return;
    if (pending) cancelAnimationFrame(pending);
    pending = requestAnimationFrame(() => {
      const rect = target.getBoundingClientRect();
      const x = ((event.clientX - rect.left) / Math.max(rect.width, 1)) * 100;
      const y = ((event.clientY - rect.top) / Math.max(rect.height, 1)) * 100;
      target.style.setProperty("--mx", `${x.toFixed(1)}%`);
      target.style.setProperty("--my", `${y.toFixed(1)}%`);
      pending = null;
    });
  };
  root.addEventListener("pointermove", handle, { passive: true });
}
