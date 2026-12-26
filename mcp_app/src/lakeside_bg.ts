// =============================================================================
// UNDOCY HUB — Auto-Playing Lakeside Cove Dithered Pixel Landscape
// Faithful zero-dependency port of the 3-pass Bayer 4x4 ordered-dither scene.
// Strictly ambient autoplay (no controls, pauses when hidden/offscreen/reduced).
// =============================================================================

type Rgb = readonly [number, number, number];

interface PhaseSpec {
  readonly palette: readonly Rgb[];
  readonly sky: readonly Rgb[];
  readonly bodyType: "sun" | "moon" | "none";
  readonly bodyX: number;
  readonly bodyY: number;
  readonly bodyR: number;
  readonly bodyCore: Rgb;
  readonly bodyHalo: Rgb;
  readonly cloudTop: Rgb;
  readonly cloudBot: Rgb;
  readonly cloudCov: number;
  readonly farMtn: Rgb;
  readonly midMtn: Rgb;
  readonly pine: Rgb;
  readonly pineRim: Rgb;
  readonly rock: Rgb;
  readonly cabinWood: Rgb;
  readonly cabinHi: Rgb;
  readonly roof: Rgb;
  readonly pier: Rgb;
  readonly waterTint: Rgb;
  readonly waterLum: number;
  readonly shimmerCol: Rgb;
  readonly mistAmt: number;
  readonly mistCol: Rgb;
  readonly starAmt: number;
  readonly lanternAmt: number;
  readonly winGlow: number;
  readonly rainAmt: number;
  readonly fireflyAmt: number;
  readonly skySpread: number;
  readonly waterSpread: number;
}

interface BlendedPhase {
  readonly palette: Rgb[];
  readonly sky: Rgb[];
  readonly bodyX: number;
  readonly bodyY: number;
  readonly bodyR: number;
  readonly bodyCore: Rgb;
  readonly bodyHalo: Rgb;
  readonly sunAmt: number;
  readonly moonAmt: number;
  readonly cloudTop: Rgb;
  readonly cloudBot: Rgb;
  readonly cloudCov: number;
  readonly farMtn: Rgb;
  readonly midMtn: Rgb;
  readonly pine: Rgb;
  readonly pineRim: Rgb;
  readonly rock: Rgb;
  readonly cabinWood: Rgb;
  readonly cabinHi: Rgb;
  readonly roof: Rgb;
  readonly pier: Rgb;
  readonly waterTint: Rgb;
  readonly waterLum: number;
  readonly shimmerCol: Rgb;
  readonly mistAmt: number;
  readonly mistCol: Rgb;
  readonly starAmt: number;
  readonly lanternAmt: number;
  readonly winGlow: number;
  readonly rainAmt: number;
  readonly fireflyAmt: number;
  readonly skySpread: number;
  readonly waterSpread: number;
}

export interface LakesideHeroHandle {
  readonly element: HTMLElement;
  dispose(): void;
}

const SCENE_W = 240;
const SCENE_H = 68;
const HORIZON_Y = Math.round(SCENE_H * 0.68);
const HOLD_MS = 10000;
const MORPH_MS = 2800;
// 20 fps keeps ambient pixel art serene while cutting idle CPU usage cleanly.
const MIN_FRAME_INTERVAL_MS = 50;

const BAYER4: readonly (readonly number[])[] = [
  [0 / 16 - 0.5, 8 / 16 - 0.5, 2 / 16 - 0.5, 10 / 16 - 0.5],
  [12 / 16 - 0.5, 4 / 16 - 0.5, 14 / 16 - 0.5, 6 / 16 - 0.5],
  [3 / 16 - 0.5, 11 / 16 - 0.5, 1 / 16 - 0.5, 9 / 16 - 0.5],
  [15 / 16 - 0.5, 7 / 16 - 0.5, 13 / 16 - 0.5, 5 / 16 - 0.5],
];

const hex = (h: string): Rgb => [
  parseInt(h.slice(1, 3), 16),
  parseInt(h.slice(3, 5), 16),
  parseInt(h.slice(5, 7), 16),
];

const clamp = (v: number, lo: number, hi: number): number => (v < lo ? lo : v > hi ? hi : v);
const lerp = (a: number, b: number, t: number): number => a + (b - a) * t;
const easeInOut = (t: number): number => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
const lerpRgb = (a: Rgb, b: Rgb, t: number): Rgb => [
  a[0] + (b[0] - a[0]) * t,
  a[1] + (b[1] - a[1]) * t,
  a[2] + (b[2] - a[2]) * t,
];

const PHASES: readonly PhaseSpec[] = [
  {
    // 0: Dawn Mist
    palette: [
      hex("#211D2B"), hex("#383047"), hex("#564B68"), hex("#7A6680"), hex("#A88088"),
      hex("#CE9B90"), hex("#EBC0A3"), hex("#F8DEC4"), hex("#5A443E"), hex("#E8B165"),
    ],
    sky: [hex("#4A3F5C"), hex("#7A617A"), hex("#B88488"), hex("#E6B298"), hex("#F7DCC1")],
    bodyType: "sun", bodyX: 0.36, bodyY: 0.44, bodyR: 0.068,
    bodyCore: hex("#FFF0D4"), bodyHalo: hex("#F0BE96"),
    cloudTop: hex("#F8DFC6"), cloudBot: hex("#A07A86"), cloudCov: 0.72,
    farMtn: hex("#6E5B75"), midMtn: hex("#4A3D57"), pine: hex("#262133"), pineRim: hex("#9E7A82"),
    rock: hex("#362E40"), cabinWood: hex("#5A403A"), cabinHi: hex("#825C4E"), roof: hex("#282230"),
    pier: hex("#332624"), waterTint: hex("#433852"), waterLum: 0.76,
    shimmerCol: hex("#EAC2A2"),
    mistAmt: 0.55, mistCol: hex("#DFBEAF"),
    starAmt: 0.12, lanternAmt: 0.55, winGlow: 0.52,
    rainAmt: 0, fireflyAmt: 0,
    skySpread: 0.44, waterSpread: 0.24,
  },
  {
    // 1: Crisp Morning
    palette: [
      hex("#182B36"), hex("#294554"), hex("#426B80"), hex("#6894AB"), hex("#98BDC9"),
      hex("#C6DEE0"), hex("#EEF0DF"), hex("#6E513B"), hex("#A87F5A"), hex("#D4AE6A"),
    ],
    sky: [hex("#3E6B8A"), hex("#6895AE"), hex("#9AC0CE"), hex("#CCE0DF"), hex("#EEF0DE")],
    bodyType: "sun", bodyX: 0.48, bodyY: 0.30, bodyR: 0.062,
    bodyCore: hex("#FAF8E6"), bodyHalo: hex("#DCE9DF"),
    cloudTop: hex("#F4F5E8"), cloudBot: hex("#8FB2C4"), cloudCov: 0.78,
    farMtn: hex("#6990A6"), midMtn: hex("#3E6478"), pine: hex("#1C343F"), pineRim: hex("#7AA2A6"),
    rock: hex("#354B57"), cabinWood: hex("#6D503A"), cabinHi: hex("#A07854"), roof: hex("#263844"),
    pier: hex("#443126"), waterTint: hex("#34586E"), waterLum: 0.78,
    shimmerCol: hex("#E2E9DC"),
    mistAmt: 0.42, mistCol: hex("#D4E6E2"),
    starAmt: 0, lanternAmt: 0, winGlow: 0,
    rainAmt: 0, fireflyAmt: 0,
    skySpread: 0.42, waterSpread: 0.22,
  },
  {
    // 2: Midday Breeze
    palette: [
      hex("#122B38"), hex("#1F4659"), hex("#2B6682"), hex("#468FB3"), hex("#75B5CF"),
      hex("#B0DAE6"), hex("#E8F5F5"), hex("#7A5233"), hex("#BA8756"), hex("#2B5C49"),
    ],
    sky: [hex("#286A96"), hex("#4B92BA"), hex("#7FBAD4"), hex("#BBE0EA"), hex("#E4F3F3")],
    bodyType: "sun", bodyX: 0.56, bodyY: 0.20, bodyR: 0.056,
    bodyCore: hex("#FAFCF2"), bodyHalo: hex("#CBE8EE"),
    cloudTop: hex("#F2F9F9"), cloudBot: hex("#7FB2C9"), cloudCov: 0.84,
    farMtn: hex("#568CA6"), midMtn: hex("#2F646B"), pine: hex("#1D4035"), pineRim: hex("#629E7A"),
    rock: hex("#3D5459"), cabinWood: hex("#7A5233"), cabinHi: hex("#B58354"), roof: hex("#233845"),
    pier: hex("#4A3221"), waterTint: hex("#1E536E"), waterLum: 0.76,
    shimmerCol: hex("#D4ECF0"),
    mistAmt: 0.12, mistCol: hex("#D4ECEE"),
    starAmt: 0, lanternAmt: 0, winGlow: 0,
    rainAmt: 0, fireflyAmt: 0,
    skySpread: 0.42, waterSpread: 0.22,
  },
  {
    // 3: Golden Sunset
    palette: [
      hex("#1C1422"), hex("#321E32"), hex("#522A40"), hex("#7F3846"), hex("#B5533E"),
      hex("#DF8647"), hex("#F3BE6B"), hex("#FDE7B0"), hex("#4A2C26"), hex("#281B25"),
    ],
    sky: [hex("#30203A"), hex("#6D3248"), hex("#B2513E"), hex("#E08A48"), hex("#F6C97E")],
    bodyType: "sun", bodyX: 0.69, bodyY: 0.42, bodyR: 0.072,
    bodyCore: hex("#FDEAB6"), bodyHalo: hex("#F09E52"),
    cloudTop: hex("#F5BC76"), cloudBot: hex("#6B3446"), cloudCov: 0.82,
    farMtn: hex("#6B384A"), midMtn: hex("#442436"), pine: hex("#1F1624"), pineRim: hex("#C77145"),
    rock: hex("#311F2A"), cabinWood: hex("#4D2F27"), cabinHi: hex("#995838"), roof: hex("#221621"),
    pier: hex("#301D1A"), waterTint: hex("#3B2135"), waterLum: 0.72,
    shimmerCol: hex("#EBB56B"),
    mistAmt: 0.28, mistCol: hex("#D98E59"),
    starAmt: 0.14, lanternAmt: 0.90, winGlow: 0.95,
    rainAmt: 0, fireflyAmt: 0.22,
    skySpread: 0.46, waterSpread: 0.25,
  },
  {
    // 4: Heavy Rain Dusk
    palette: [
      hex("#0F161D"), hex("#1B2630"), hex("#293845"), hex("#3C4F5C"), hex("#556A75"),
      hex("#768A92"), hex("#9AAEB4"), hex("#2D2624"), hex("#634D3C"), hex("#E5A64E"),
    ],
    sky: [hex("#16212C"), hex("#243340"), hex("#374956"), hex("#4E626E"), hex("#6C8088")],
    bodyType: "none", bodyX: 0.50, bodyY: 0.85, bodyR: 0.055,
    bodyCore: hex("#8B9DA3"), bodyHalo: hex("#556A75"),
    cloudTop: hex("#62757E"), cloudBot: hex("#24323D"), cloudCov: 1.38,
    farMtn: hex("#344550"), midMtn: hex("#23313B"), pine: hex("#121B22"), pineRim: hex("#425661"),
    rock: hex("#1C262E"), cabinWood: hex("#2E2625"), cabinHi: hex("#4E4039"), roof: hex("#141A20"),
    pier: hex("#1E1A1A"), waterTint: hex("#1A2630"), waterLum: 0.72,
    shimmerCol: hex("#6F828A"),
    mistAmt: 0.48, mistCol: hex("#647880"),
    starAmt: 0, lanternAmt: 1.0, winGlow: 1.0,
    rainAmt: 1.0, fireflyAmt: 0,
    skySpread: 0.42, waterSpread: 0.22,
  },
  {
    // 5: Starry Midnight
    palette: [
      hex("#080D18"), hex("#101929"), hex("#1B2A42"), hex("#2C405C"), hex("#475F7C"),
      hex("#7088A3"), hex("#C8D6E3"), hex("#242029"), hex("#4E444D"), hex("#E6A94F"),
    ],
    sky: [hex("#090E1B"), hex("#111B2E"), hex("#1C2C46"), hex("#2C415E"), hex("#435A75")],
    bodyType: "moon", bodyX: 0.66, bodyY: 0.24, bodyR: 0.056,
    bodyCore: hex("#E2E8EE"), bodyHalo: hex("#718CA6"),
    cloudTop: hex("#4B637E"), cloudBot: hex("#121D30"), cloudCov: 0.56,
    farMtn: hex("#203147"), midMtn: hex("#132032"), pine: hex("#0B1320"), pineRim: hex("#435E7A"),
    rock: hex("#151F2E"), cabinWood: hex("#242029"), cabinHi: hex("#453D47"), roof: hex("#0C121E"),
    pier: hex("#191822"), waterTint: hex("#0E1828"), waterLum: 0.70,
    shimmerCol: hex("#A8BED1"),
    mistAmt: 0.18, mistCol: hex("#3F5670"),
    starAmt: 1.0, lanternAmt: 1.0, winGlow: 1.0,
    rainAmt: 0, fireflyAmt: 1.0,
    skySpread: 0.44, waterSpread: 0.24,
  },
];

function blendPhase(a: PhaseSpec, b: PhaseSpec, t: number): BlendedPhase {
  return {
    palette: a.palette.map((c, i) => lerpRgb(c, b.palette[i], t)),
    sky: a.sky.map((c, i) => lerpRgb(c, b.sky[i], t)),
    bodyX: lerp(a.bodyX, b.bodyX, t),
    bodyY: lerp(a.bodyY, b.bodyY, t),
    bodyR: lerp(a.bodyR, b.bodyR, t),
    bodyCore: lerpRgb(a.bodyCore, b.bodyCore, t),
    bodyHalo: lerpRgb(a.bodyHalo, b.bodyHalo, t),
    sunAmt: lerp(a.bodyType === "sun" ? 1 : 0, b.bodyType === "sun" ? 1 : 0, t),
    moonAmt: lerp(a.bodyType === "moon" ? 1 : 0, b.bodyType === "moon" ? 1 : 0, t),
    cloudTop: lerpRgb(a.cloudTop, b.cloudTop, t),
    cloudBot: lerpRgb(a.cloudBot, b.cloudBot, t),
    cloudCov: lerp(a.cloudCov, b.cloudCov, t),
    farMtn: lerpRgb(a.farMtn, b.farMtn, t),
    midMtn: lerpRgb(a.midMtn, b.midMtn, t),
    pine: lerpRgb(a.pine, b.pine, t),
    pineRim: lerpRgb(a.pineRim, b.pineRim, t),
    rock: lerpRgb(a.rock, b.rock, t),
    cabinWood: lerpRgb(a.cabinWood, b.cabinWood, t),
    cabinHi: lerpRgb(a.cabinHi, b.cabinHi, t),
    roof: lerpRgb(a.roof, b.roof, t),
    pier: lerpRgb(a.pier, b.pier, t),
    waterTint: lerpRgb(a.waterTint, b.waterTint, t),
    waterLum: lerp(a.waterLum, b.waterLum, t),
    shimmerCol: lerpRgb(a.shimmerCol, b.shimmerCol, t),
    mistAmt: lerp(a.mistAmt, b.mistAmt, t),
    mistCol: lerpRgb(a.mistCol, b.mistCol, t),
    starAmt: lerp(a.starAmt, b.starAmt, t),
    lanternAmt: lerp(a.lanternAmt, b.lanternAmt, t),
    winGlow: lerp(a.winGlow, b.winGlow, t),
    rainAmt: lerp(a.rainAmt, b.rainAmt, t),
    fireflyAmt: lerp(a.fireflyAmt, b.fireflyAmt, t),
    skySpread: lerp(a.skySpread, b.skySpread, t),
    waterSpread: lerp(a.waterSpread, b.waterSpread, t),
  };
}

function mulberry32(seed: number): () => number {
  let state = seed;
  return () => {
    state |= 0;
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const rng = mulberry32(20261225);
const STARS = Array.from({ length: 42 }, () => ({
  x: rng(),
  y: rng() * 0.42,
  phase: rng() * Math.PI * 2,
  speed: 0.75 + rng() * 1.1,
  bright: 0.45 + rng() * 0.55,
}));
const CLOUDS = [
  { x: 0.14, y: 0.20, w: 0.18, h: 0.065, speed: 0.0042 },
  { x: 0.56, y: 0.16, w: 0.21, h: 0.072, speed: 0.0042 },
  { x: 0.85, y: 0.24, w: 0.16, h: 0.060, speed: 0.0042 },
  { x: 0.30, y: 0.30, w: 0.22, h: 0.075, speed: 0.0068 },
  { x: 0.76, y: 0.33, w: 0.20, h: 0.068, speed: 0.0068 },
];
const SURFACE_DASHES = Array.from({ length: 10 }, (_, i) => ({
  x: ((i * 0.11 + rng() * 0.06) % 0.88) + 0.06,
  yFrac: 0.16 + ((i * 0.17 + rng() * 0.12) % 0.72),
  w: 3 + (i % 4),
  speed: 1.5 + rng() * 0.5,
  sign: i % 2 === 0 ? 1 : -1,
}));
const RAINDROPS = Array.from({ length: 48 }, () => ({
  x: rng(),
  y: rng(),
  speed: 0.78 + rng() * 0.42,
  len: 2 + Math.floor(rng() * 2),
}));
const RAIN_RIPPLES = Array.from({ length: 10 }, () => ({
  x: 0.08 + rng() * 0.84,
  yFrac: 0.10 + rng() * 0.80,
  phase: rng(),
  speed: 0.28 + rng() * 0.18,
}));
const FIREFLIES = Array.from({ length: 7 }, (_, i) => ({
  x: i < 4 ? 0.77 + rng() * 0.19 : 0.03 + rng() * 0.13,
  y: i < 4 ? 0.56 + rng() * 0.26 : 0.74 + rng() * 0.18,
  phase: rng() * Math.PI * 2,
  speed: 0.48 + rng() * 0.45,
}));

function farRidgeY(nx: number): number {
  const leftPeak = 0.23 * Math.exp(-Math.pow((nx - 0.16) / 0.19, 2));
  const midSaddle = 0.08 * Math.exp(-Math.pow((nx - 0.36) / 0.13, 2));
  const rightWall = 0.28 * Math.pow(clamp((nx - 0.57) / 0.46, 0, 1.2), 1.32);
  const ridgeTex = 0.015 * Math.sin(nx * 22 + 0.4) + 0.007 * Math.sin(nx * 49 + 1.7);
  return HORIZON_Y - Math.round((0.09 + leftPeak + midSaddle + rightWall + ridgeTex) * SCENE_H);
}

function midHillY(nx: number): number {
  const leftSlope = 0.14 * Math.exp(-Math.pow((nx - 0.13) / 0.20, 2));
  const rightSlope = 0.16 * Math.exp(-Math.pow((nx - 0.96) / 0.22, 2));
  const bump = 0.008 * Math.sin(nx * 29 + 2.1);
  return HORIZON_Y - Math.round((0.02 + leftSlope + rightSlope + bump) * SCENE_H);
}

function quantizeColor(
  r: number,
  g: number,
  b: number,
  pal: readonly Rgb[],
  spread: number,
  x: number,
  y: number,
): Rgb {
  const d = BAYER4[y & 3][x & 3] * spread * 255;
  const qr = clamp(r + d, 0, 255);
  const qg = clamp(g + d, 0, 255);
  const qb = clamp(b + d, 0, 255);
  let best = pal[0];
  let bestDist = Infinity;
  for (let i = 0; i < pal.length; i++) {
    const p = pal[i];
    const dr = qr - p[0];
    const dg = qg - p[1];
    const db = qb - p[2];
    const dist = dr * dr * 0.299 + dg * dg * 0.587 + db * db * 0.114;
    if (dist < bestDist) {
      bestDist = dist;
      best = p;
    }
  }
  return best;
}

/**
 * Mount the auto-playing dithered pixel lakeside cove backdrop into a hero container.
 * Caller must invoke `dispose()` on unmount/re-render to cancel animation frames.
 */
export function mountLakesideHeroBg(): LakesideHeroHandle {
  const wrap = document.createElement("div");
  wrap.className = "hero-lakeside-bg";
  wrap.setAttribute("aria-hidden", "true");

  const canvas = document.createElement("canvas");
  canvas.className = "hero-lakeside-canvas";
  canvas.width = SCENE_W;
  canvas.height = SCENE_H;
  wrap.appendChild(canvas);

  const ctx = canvas.getContext("2d", { alpha: false });
  if (!ctx) {
    return { element: wrap, dispose() {} };
  }
  ctx.imageSmoothingEnabled = false;

  const colorBuf = new Float32Array(SCENE_W * SCENE_H * 3);
  const fgMask = new Uint8Array(SCENE_W * SCENE_H);
  const imgData = ctx.createImageData(SCENE_W, SCENE_H);
  const outPx = imgData.data;

  const setC = (x: number, y: number, col: Rgb, isFg = false): void => {
    const ix = x | 0;
    const iy = y | 0;
    if (ix < 0 || ix >= SCENE_W || iy < 0 || iy >= SCENE_H) return;
    const idx = iy * SCENE_W + ix;
    const o = idx * 3;
    colorBuf[o] = clamp(col[0], 0, 255);
    colorBuf[o + 1] = clamp(col[1], 0, 255);
    colorBuf[o + 2] = clamp(col[2], 0, 255);
    if (isFg) fgMask[idx] = 1;
  };

  const blendC = (x: number, y: number, col: Rgb, alpha: number, isFg = false): void => {
    const ix = x | 0;
    const iy = y | 0;
    if (ix < 0 || ix >= SCENE_W || iy < 0 || iy >= SCENE_H) return;
    const a = clamp(alpha, 0, 1);
    if (a <= 0.001) return;
    const idx = iy * SCENE_W + ix;
    const o = idx * 3;
    colorBuf[o] += (col[0] - colorBuf[o]) * a;
    colorBuf[o + 1] += (col[1] - colorBuf[o + 1]) * a;
    colorBuf[o + 2] += (col[2] - colorBuf[o + 2]) * a;
    if (isFg && a >= 0.99) fgMask[idx] = 1;
  };

  const getC = (x: number, y: number): Rgb => {
    const ix = clamp(x | 0, 0, SCENE_W - 1);
    const iy = clamp(y | 0, 0, SCENE_H - 1);
    const o = (iy * SCENE_W + ix) * 3;
    return [colorBuf[o], colorBuf[o + 1], colorBuf[o + 2]];
  };

  const fillRectC = (x0: number, y0: number, w: number, h: number, col: Rgb, isFg = false): void => {
    const ix0 = Math.floor(x0);
    const iy0 = Math.floor(y0);
    const ix1 = Math.floor(x0 + w);
    const iy1 = Math.floor(y0 + h);
    for (let y = iy0; y < iy1; y++) {
      for (let x = ix0; x < ix1; x++) setC(x, y, col, isFg);
    }
  };

  const drawLineC = (x0: number, y0: number, x1: number, y1: number, col: Rgb, isFg = false): void => {
    let ix0 = Math.round(x0);
    let iy0 = Math.round(y0);
    const ix1 = Math.round(x1);
    const iy1 = Math.round(y1);
    const dx = Math.abs(ix1 - ix0);
    const dy = Math.abs(iy1 - iy0);
    const sx = ix0 < ix1 ? 1 : -1;
    const sy = iy0 < iy1 ? 1 : -1;
    let err = dx - dy;
    for (;;) {
      setC(ix0, iy0, col, isFg);
      if (ix0 === ix1 && iy0 === iy1) break;
      const e2 = 2 * err;
      if (e2 > -dy) {
        err -= dy;
        ix0 += sx;
      }
      if (e2 < dx) {
        err += dx;
        iy0 += sy;
      }
    }
  };

  const drawPineC = (
    cx: number,
    baseY: number,
    height: number,
    width: number,
    pineCol: Rgb,
    rimCol: Rgb,
    woodCol: Rgb,
    rimRight: boolean,
  ): void => {
    const topY = Math.round(baseY - height);
    for (let y = topY; y <= baseY; y++) {
      const t = (y - topY) / Math.max(1, height);
      const tierMod = 0.62 + 0.38 * ((t * 4) % 1);
      const halfW = Math.max(0, Math.round(width * t * tierMod));
      for (let x = cx - halfW; x <= cx + halfW; x++) {
        const isRim = rimRight ? x === cx + halfW : x === cx - halfW;
        setC(x, y, isRim && t < 0.85 ? rimCol : pineCol, false);
      }
    }
    setC(cx, baseY, woodCol, false);
  };

  const renderScene = (p: BlendedPhase, time: number): void => {
    fgMask.fill(0);
    // Keep foreground architecture proportional to SCENE_H inside the panoramic 240x68 strip.
    const bluffW = Math.round(0.22 * SCENE_W);
    const bluffH = Math.max(4, Math.round(0.08 * SCENE_H));
    const cabX = Math.round(0.115 * SCENE_W);
    const cabW = Math.max(12, Math.round(0.22 * SCENE_H));
    const cabH = Math.max(7, Math.round(0.13 * SCENE_H));
    const cabBaseY = HORIZON_Y - bluffH;
    const cabTopY = cabBaseY - cabH;
    const chimX = cabX + Math.round(cabW * 0.14);
    const chimW = Math.max(2, Math.round(cabW * 0.16));
    const chimTopY = cabTopY - Math.max(5, Math.round(cabH * 0.85));
    const pierX0 = Math.round(0.24 * SCENE_W);
    const pierX1 = Math.round(0.41 * SCENE_W);
    const pierY = HORIZON_Y - 2;
    const lanternX = Math.round(0.395 * SCENE_W);
    const lanternTopY = pierY - Math.max(6, Math.round(SCENE_H * 0.12));

    const rainGate = p.rainAmt > 0.35 ? 0 : clamp(1 - p.rainAmt / 0.35, 0, 1);
    const bodyX = p.bodyX * SCENE_W;
    const bodyY = p.bodyY * SCENE_H;
    const bodyElev = HORIZON_Y - bodyY;
    const elevGate = bodyElev <= 0 ? 0 : clamp(bodyElev / (SCENE_H * 0.08), 0, 1);
    const bodyVis = Math.max(p.sunAmt, p.moonAmt) * elevGate * rainGate;

    // Pass 1: Continuous un-dithered sky, mountains, forest, and cabin.
    for (let y = 0; y < HORIZON_Y; y++) {
      const v = (y / Math.max(1, HORIZON_Y - 1)) * (p.sky.length - 1);
      const idx = Math.min(p.sky.length - 2, Math.floor(v));
      const skyCol = lerpRgb(p.sky[idx], p.sky[idx + 1], v - idx);
      for (let x = 0; x < SCENE_W; x++) setC(x, y, skyCol, false);
    }

    const starVis = p.starAmt * rainGate;
    if (starVis > 0.04) {
      for (let i = 0; i < STARS.length; i++) {
        const s = STARS[i];
        const tw = 0.55 + 0.45 * Math.sin(time * s.speed + s.phase);
        const a = starVis * s.bright * tw;
        if (a > 0.22) {
          blendC(Math.round(s.x * SCENE_W), Math.round(s.y * HORIZON_Y), [242, 240, 224], clamp(a, 0, 0.92), false);
        }
      }
    }

    if (bodyVis > 0.01) {
      const r = Math.max(3, p.bodyR * SCENE_H);
      const haloR = r * 2.4;
      const y0 = Math.max(0, Math.floor(bodyY - haloR));
      const y1 = Math.min(HORIZON_Y - 1, Math.ceil(bodyY + haloR));
      const x0 = Math.max(0, Math.floor(bodyX - haloR));
      const x1 = Math.min(SCENE_W - 1, Math.ceil(bodyX + haloR));
      for (let y = y0; y <= y1; y++) {
        for (let x = x0; x <= x1; x++) {
          const d = Math.hypot(x - bodyX, y - bodyY);
          if (d <= r) blendC(x, y, p.bodyCore, bodyVis, false);
          else if (d <= haloR) {
            const band = 1 - (d - r) / (haloR - r);
            blendC(x, y, p.bodyHalo, band * band * 0.42 * bodyVis, false);
          }
        }
      }
    }

    for (let i = 0; i < CLOUDS.length; i++) {
      const c = CLOUDS[i];
      const cx = (((c.x + time * c.speed) % 1.4) - 0.2) * SCENE_W;
      const cy = c.y * SCENE_H;
      const cw = c.w * SCENE_W * (0.86 + p.cloudCov * 0.26);
      const ch = c.h * SCENE_H * (0.84 + p.cloudCov * 0.22);
      const x0 = Math.max(0, Math.floor(cx - cw * 0.65));
      const x1 = Math.min(SCENE_W - 1, Math.ceil(cx + cw * 0.65));
      const y0 = Math.max(0, Math.floor(cy - ch * 0.75));
      const y1 = Math.min(HORIZON_Y - 1, Math.ceil(cy + ch * 0.65));
      for (let y = y0; y <= y1; y++) {
        for (let x = x0; x <= x1; x++) {
          const nx = (x - cx) / (cw * 0.5);
          const ny = (y - cy) / (ch * 0.5);
          const puff =
            1.02 * Math.exp(-(nx * nx + ny * ny) * 1.45) +
            0.7 * Math.exp(-(Math.pow(nx + 0.46, 2) + Math.pow(ny - 0.16, 2)) * 2.1) +
            0.7 * Math.exp(-(Math.pow(nx - 0.46, 2) + Math.pow(ny - 0.14, 2)) * 2.1);
          if (puff > 0.55) {
            const shadeT = clamp((ny + 0.55) / 1.15, 0, 1);
            blendC(x, y, lerpRgb(p.cloudTop, p.cloudBot, shadeT), clamp((puff - 0.55) * 2.2, 0, 0.92), false);
          }
        }
      }
    }

    for (let x = 0; x < SCENE_W; x++) {
      const ry = farRidgeY(x / SCENE_W);
      for (let y = Math.max(0, ry); y < HORIZON_Y; y++) {
        const fade = clamp((y - ry) / Math.max(6, HORIZON_Y - ry), 0, 1);
        setC(x, y, lerpRgb(p.farMtn, p.mistCol, fade * (0.28 + p.mistAmt * 0.48)), false);
      }
    }
    for (let x = 0; x < SCENE_W; x++) {
      const my = midHillY(x / SCENE_W);
      for (let y = Math.max(0, my); y < HORIZON_Y; y++) {
        const fade = clamp((y - my) / Math.max(5, HORIZON_Y - my), 0, 1);
        setC(x, y, lerpRgb(p.midMtn, p.mistCol, fade * p.mistAmt * 0.34), false);
      }
    }

    const rimRight = p.bodyX > 0.5;
    const rightTrees = [
      { x: 0.77, h: 0.23, w: 0.068 },
      { x: 0.82, h: 0.30, w: 0.088 },
      { x: 0.88, h: 0.24, w: 0.074 },
      { x: 0.93, h: 0.33, w: 0.095 },
      { x: 0.98, h: 0.25, w: 0.080 },
    ];
    for (const tr of rightTrees) {
      drawPineC(Math.round(tr.x * SCENE_W), HORIZON_Y - 1, Math.round(tr.h * SCENE_H), Math.round(tr.w * SCENE_H), p.pine, p.pineRim, p.pier, rimRight);
    }
    fillRectC(SCENE_W * 0.74, HORIZON_Y - 2, Math.max(3, SCENE_H * 0.07), 2, p.rock, false);
    fillRectC(SCENE_W * 0.85, HORIZON_Y - 2, Math.max(3, SCENE_H * 0.08), 2, p.rock, false);

    drawPineC(Math.round(0.03 * SCENE_W), HORIZON_Y - 3, Math.round(0.25 * SCENE_H), Math.round(0.082 * SCENE_H), p.pine, p.pineRim, p.pier, rimRight);
    drawPineC(Math.round(0.08 * SCENE_W), HORIZON_Y - 4, Math.round(0.21 * SCENE_H), Math.round(0.072 * SCENE_H), p.pine, p.pineRim, p.pier, rimRight);
    fillRectC(0, HORIZON_Y - bluffH + 2, bluffW, bluffH - 2, p.rock, false);
    fillRectC(Math.round(0.05 * SCENE_W), HORIZON_Y - bluffH, Math.round(0.20 * SCENE_W), 3, p.pine, false);

    fillRectC(chimX, chimTopY, chimW, Math.round(cabH * 0.9), p.rock, false);
    fillRectC(cabX, cabTopY, cabW, cabH, p.cabinWood, false);
    fillRectC(rimRight ? cabX + cabW - 1 : cabX, cabTopY, 1, cabH, p.cabinHi, false);
    const roofPeakH = Math.max(5, Math.round(cabH * 0.72));
    for (let dy = 0; dy <= roofPeakH; dy++) {
      const ratio = dy / roofPeakH;
      const rx0 = Math.round(cabX - 2 + (cabW * 0.5 + 2) * (1 - ratio));
      const rx1 = Math.round(cabX + cabW + 1 - (cabW * 0.5 + 2) * (1 - ratio));
      for (let x = rx0; x <= rx1; x++) setC(x, cabTopY - roofPeakH + dy, p.roof, false);
    }

    const winBreath = 0.94 + 0.06 * Math.sin(time * ((Math.PI * 2) / 4.8));
    const winCol = p.winGlow > 0.05 ? lerpRgb(p.sky[2], [244, 188, 96], p.winGlow * winBreath) : p.sky[2];
    fillRectC(
      cabX + Math.round(cabW * 0.56),
      cabTopY + Math.round(cabH * 0.28),
      Math.max(2, Math.round(cabW * 0.24)),
      Math.max(2, Math.round(cabH * 0.34)),
      winCol,
      false,
    );
    fillRectC(
      cabX + Math.round(cabW * 0.22),
      cabBaseY - Math.max(3, Math.round(cabH * 0.55)),
      Math.max(2, Math.round(cabW * 0.18)),
      Math.max(3, Math.round(cabH * 0.55)),
      p.roof,
      false,
    );
    setC(cabX + Math.round(cabW * 0.5), cabTopY - Math.round(roofPeakH * 0.4), winCol, false);

    for (let s = 0; s < 5; s++) {
      const age = (time * 0.32 + s * 0.2) % 1;
      const smX = Math.round(chimX + chimW * 0.5 + age * (SCENE_W * 0.075) + Math.sin(time * 0.9 + s) * 0.8);
      const smY = Math.round(chimTopY - 1 - age * (SCENE_H * 0.14));
      blendC(smX, smY, p.mistCol, (1 - age) * 0.48, false);
      if (age > 0.35) blendC(smX + 1, smY, p.mistCol, (1 - age) * 0.28, false);
    }

    // Pass 2: Calm vertical water reflection from un-dithered buffer.
    const waterH = SCENE_H - HORIZON_Y;
    const lanternBreath = 0.94 + 0.06 * Math.sin(time * ((Math.PI * 2) / 4.5));
    for (let y = HORIZON_Y; y < SCENE_H; y++) {
      const wy = y - HORIZON_Y;
      const depth = wy / Math.max(1, waterH - 1);
      const shoreFade = Math.min(1, wy / 7);
      const offsetX = clamp(Math.round(Math.sin(y * 0.58 + time * 0.65) * shoreFade * 0.72), -1, 1);
      const srcY = clamp(HORIZON_Y - wy - 1, 0, HORIZON_Y - 1);
      for (let x = 0; x < SCENE_W; x++) {
        const ref = getC(x + offsetX, srcY);
        const darkened: Rgb = [ref[0] * p.waterLum, ref[1] * p.waterLum, ref[2] * p.waterLum];
        let col = lerpRgb(darkened, p.waterTint, 0.28 + depth * 0.4);
        if (bodyVis > 0.01) {
          const dxBody = Math.abs(x - bodyX);
          if (dxBody <= p.bodyR * SCENE_W * 0.85 && wy >= 1 && wy <= waterH * 0.72) {
            const barHalf = 1 + (wy % 3 === 0 ? 1 : 0);
            if (Math.sin(wy * 0.85) > 0.35 && dxBody <= barHalf + 0.6) {
              col = lerpRgb(col, p.shimmerCol, 0.34 * bodyVis * (1 - wy / (waterH * 0.76)));
            }
          }
        }
        if (p.lanternAmt > 0.05) {
          const dxL = Math.abs(x - lanternX);
          if (dxL <= 4 && wy >= 0 && wy <= 10) {
            const fx = 1 - dxL / 4.5;
            const fy = 1 - wy / 10.5;
            col = lerpRgb(col, [242, 186, 92], fx * fx * fy * 0.42 * p.lanternAmt * lanternBreath);
          }
        }
        setC(x, y, col, false);
      }
    }

    for (let i = 0; i < SURFACE_DASHES.length; i++) {
      const sd = SURFACE_DASHES[i];
      const rx = (sd.x * SCENE_W + time * sd.speed) % SCENE_W;
      const ry = HORIZON_Y + Math.round(sd.yFrac * (waterH - 3));
      const delta = sd.sign > 0 ? 1.07 : 0.93;
      for (let k = 0; k < sd.w; k++) {
        const px = Math.floor(rx + k);
        if (px >= 0 && px < SCENE_W && ry >= HORIZON_Y && ry < SCENE_H) {
          const cur = getC(px, ry);
          setC(px, ry, [cur[0] * delta, cur[1] * delta, cur[2] * delta], false);
        }
      }
    }

    // Solid foreground drawn after water reflection pass.
    const stubShift = clamp(Math.round(Math.sin(time * 0.55) * 0.55), -1, 1);
    for (let px = pierX0 + 2; px < pierX1; px += Math.max(4, Math.round(SCENE_W * 0.036))) {
      fillRectC(px, pierY + 2, 1, 2, p.roof, true);
      for (let sy = 0; sy < 5; sy++) {
        blendC(px + (sy >= 3 ? stubShift : 0), HORIZON_Y + sy, p.pier, 0.55 * (1 - sy / 6), false);
      }
    }
    fillRectC(pierX0, pierY, pierX1 - pierX0, 2, p.pier, true);
    fillRectC(pierX0, pierY, pierX1 - pierX0, 1, lerpRgb(p.pier, p.cabinHi, 0.35), true);

    fillRectC(lanternX - 1, lanternTopY, 1, pierY - lanternTopY, p.roof, true);
    setC(lanternX, lanternTopY, p.roof, true);
    if (p.lanternAmt > 0.05) {
      setC(lanternX, lanternTopY + 1, lerpRgb(p.cabinHi, [255, 214, 118], p.lanternAmt * lanternBreath), true);
      for (let dy = -3; dy <= 3; dy++) {
        for (let dx = -3; dx <= 3; dx++) {
          const d = Math.hypot(dx, dy);
          if (d > 0.5 && d <= 3.2 && lanternTopY + 1 + dy < HORIZON_Y) {
            blendC(
              lanternX + dx,
              lanternTopY + 1 + dy,
              [245, 192, 98],
              (1 - d / 3.4) * 0.34 * p.lanternAmt * lanternBreath,
              false,
            );
          }
        }
      }
    } else {
      setC(lanternX, lanternTopY + 1, p.cabinHi, true);
    }

    const boatBob = Math.round(Math.sin(time * 0.9) * 0.5);
    const boatX = Math.round(0.425 * SCENE_W);
    const boatW = Math.max(7, Math.round(0.145 * SCENE_H));
    const boatY = HORIZON_Y - 1 + boatBob;
    fillRectC(boatX + 1, boatY, boatW - 2, 1, p.pier, true);
    fillRectC(boatX, boatY - 1, boatW, 1, p.cabinWood, true);
    setC(boatX + boatW - 1, boatY - 2, p.cabinHi, true);

    if (p.rainAmt > 0.05) {
      const rainCol: Rgb = [152, 174, 184];
      for (let i = 0; i < RAINDROPS.length; i++) {
        const d = RAINDROPS[i];
        const ry = ((d.y + time * d.speed) % 1) * SCENE_H;
        const rx = ((d.x - (ry / SCENE_H) * 0.14 + 1) % 1) * SCENE_W;
        for (let k = 0; k < d.len; k++) {
          blendC(Math.round(rx - k * 0.35), Math.round(ry + k), rainCol, 0.58 * p.rainAmt, false);
        }
      }
      for (let i = 0; i < RAIN_RIPPLES.length; i++) {
        const rp = RAIN_RIPPLES[i];
        const age = (time * rp.speed + rp.phase) % 1;
        if (age < 0.85) {
          const r = Math.round(1 + age * 3);
          const cx = Math.round(rp.x * SCENE_W);
          const cy = HORIZON_Y + Math.round(rp.yFrac * (waterH - 3));
          blendC(cx - r, cy, rainCol, (1 - age) * 0.45 * p.rainAmt, false);
          blendC(cx + r, cy, rainCol, (1 - age) * 0.45 * p.rainAmt, false);
        }
      }
    }

    if (p.fireflyAmt > 0.08) {
      for (let i = 0; i < FIREFLIES.length; i++) {
        const ff = FIREFLIES[i];
        const fx = Math.round((ff.x + Math.sin(time * ff.speed + ff.phase) * 0.012) * SCENE_W);
        const fy = Math.round((ff.y + Math.cos(time * ff.speed * 0.8 + ff.phase) * 0.014) * SCENE_H);
        const pulse = 0.5 + 0.5 * Math.sin(time * 1.9 + ff.phase);
        if (pulse > 0.42) blendC(fx, fy, [252, 208, 108], pulse * p.fireflyAmt * 0.85, true);
      }
    }

    const swayAmt = p.rainAmt > 0.3 ? 1.1 : 0.65;
    const drawReeds = (startX: number, count: number, dir: number): void => {
      for (let i = 0; i < count; i++) {
        const bx = Math.round(startX + i * dir * Math.max(2, SCENE_W * 0.018));
        const rh = Math.round((0.10 + (i % 3) * 0.042) * SCENE_H);
        const sway = Math.round(Math.sin(time * 0.85 + i * 0.9) * swayAmt);
        drawLineC(bx, SCENE_H - 1, bx + sway, SCENE_H - 1 - rh, p.pine, true);
        if (i % 2 === 1) {
          setC(bx + sway, SCENE_H - 2 - rh, p.cabinWood, true);
          setC(bx + sway, SCENE_H - 3 - rh, p.cabinWood, true);
        }
      }
    };
    drawReeds(Math.round(0.015 * SCENE_W), 6, 1);
    drawReeds(Math.round(0.985 * SCENE_W), 6, -1);

    // Pass 3: Static 4x4 Bayer ordered dithering + 10-color quantization.
    for (let y = 0; y < SCENE_H; y++) {
      const baseSpread = y >= HORIZON_Y ? p.waterSpread : p.skySpread;
      for (let x = 0; x < SCENE_W; x++) {
        const idx = y * SCENE_W + x;
        const o = idx * 3;
        const q = quantizeColor(
          colorBuf[o],
          colorBuf[o + 1],
          colorBuf[o + 2],
          p.palette,
          fgMask[idx] ? 0 : baseSpread,
          x,
          y,
        );
        const po = idx * 4;
        outPx[po] = q[0];
        outPx[po + 1] = q[1];
        outPx[po + 2] = q[2];
        outPx[po + 3] = 255;
      }
    }
    ctx.putImageData(imgData, 0, 0);
  };

  const prefersReduced =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  let disposed = false;
  let visible = true;
  let rafId = 0;
  let fromPhase = 3; // Start warmly on Golden Sunset, then cycle all 6 phases endlessly.
  let targetPhase = 3;
  let transT = 1;
  let holdElapsed = 0;
  let simTime = 0;
  let lastTs = performance.now();
  let lastDrawTs = 0;

  renderScene(blendPhase(PHASES[fromPhase], PHASES[targetPhase], 1), 0);

  const onVisibility = (): void => {
    lastTs = performance.now();
  };
  document.addEventListener("visibilitychange", onVisibility);

  let observer: IntersectionObserver | null = null;
  if (typeof IntersectionObserver === "function") {
    observer = new IntersectionObserver((entries) => {
      visible = entries.some((e) => e.isIntersecting);
      if (visible) lastTs = performance.now();
    });
    observer.observe(wrap);
  }

  const tick = (ts: number): void => {
    if (disposed) return;
    rafId = window.requestAnimationFrame(tick);
    if (!canvas.isConnected || document.hidden || !visible) {
      lastTs = ts;
      return;
    }
    if (ts - lastDrawTs < MIN_FRAME_INTERVAL_MS) return;
    lastDrawTs = ts;

    const dt = Math.min(0.08, Math.max(0, (ts - lastTs) / 1000));
    lastTs = ts;
    simTime += dt;

    if (transT < 1) {
      transT = clamp(transT + (dt * 1000) / MORPH_MS, 0, 1);
    } else {
      holdElapsed += dt * 1000;
      if (holdElapsed >= HOLD_MS) {
        fromPhase = targetPhase;
        targetPhase = (targetPhase + 1) % PHASES.length;
        transT = 0;
        holdElapsed = 0;
      }
    }

    renderScene(blendPhase(PHASES[fromPhase], PHASES[targetPhase], easeInOut(transT)), simTime);
  };

  if (!prefersReduced) {
    rafId = window.requestAnimationFrame(tick);
  }

  return {
    element: wrap,
    dispose() {
      if (disposed) return;
      disposed = true;
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = 0;
      }
      document.removeEventListener("visibilitychange", onVisibility);
      observer?.disconnect();
      observer = null;
    },
  };
}
