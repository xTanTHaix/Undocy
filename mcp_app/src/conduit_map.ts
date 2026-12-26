// =============================================================================
// UNDOCY CONDUIT MAP — Module-Level Vertical Spine Dependency Graph
// Replaces the legacy 2D spaghetti canvas overview with grouped architectural
// modules, glowing multi-layer SVG conduit tubes, patch-panel side ports,
// cycle bypass highlighting, and direct drill-down into Trunk-Bus Circuit.
// Zero external dependencies; zero innerHTML; zero inline style attrs in h/svgEl.
// =============================================================================

export interface ConduitNode {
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
}

export interface ConduitEdge {
  from: string;
  to: string;
  kind: string;
  in_cycle: boolean;
  runtime_verified: boolean;
  layer_violation: boolean;
}

export type ConduitColorway = "aurora" | "ember" | "cobalt" | "orchid";

export interface ConduitMapOptions {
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
  lang: "en" | "th";
  projectRoot: string;
  loadedNodesCount: number;
  totalNodesRaw: number;
  truncated: boolean;
  cycles: string[][];
  initialNodeId?: string;
  initialColorway?: ConduitColorway;
  onColorwayChange?: (next: ConduitColorway) => void;
  hasActiveFilters: boolean;
  onResetFilters: () => void;
  onBackToCircuit: () => void;
  onJumpToNode: (nodeId: string) => void;
  onOpenFile: (projectRoot: string, file: string, line: number) => void;
  onCopy: (text: string, label: string) => void;
}

export interface ConduitMapHandle {
  element: HTMLElement;
  dispose: () => void;
}

interface ModuleGroup {
  key: string;
  label: string;
  nodes: ConduitNode[];
  nodeIds: Set<string>;
  wiredCount: number;
  orphanCount: number;
  deadCount: number;
  testCount: number;
  cycleNodeCount: number;
  internalEdges: number;
  internalCycleEdges: number;
  inWeight: number;
  outWeight: number;
  inMods: number;
  outMods: number;
  status: "cycle" | "orphan" | "wired" | "test" | "dead";
  primaryLang: string;
}

interface ModuleEdge {
  u: number;
  v: number;
  count: number;
  cycleCount: number;
  layerViolations: number;
  route: "trunk" | "left" | "right";
  side: -1 | 0 | 1;
  lane: number;
}

const MAX_SPINE_MODULES = 8;
const CONTAINER_PREFIXES = new Set([
  "crates",
  "packages",
  "apps",
  "services",
  "modules",
  "libs",
  "lib",
  "src",
  "mcp_app",
  "desktop",
  "undocy-review",
]);

const PALETTE_DARK: Record<ConduitColorway, [string, string, string]> = {
  aurora: ["#34d399", "#22d3ee", "#a78bfa"],
  ember: ["#fbbf24", "#fb7185", "#c084fc"],
  cobalt: ["#38bdf8", "#818cf8", "#67e8f9"],
  orchid: ["#f472b6", "#c084fc", "#fda4af"],
};

const PALETTE_LIGHT: Record<ConduitColorway, [string, string, string]> = {
  aurora: ["#059669", "#0284c7", "#7c3aed"],
  ember: ["#b45309", "#be123c", "#7e22ce"],
  cobalt: ["#0369a1", "#4338ca", "#0e7490"],
  orchid: ["#be185d", "#6d28d9", "#c2410c"],
};

const COLORWAY_LABELS: Array<{ id: ConduitColorway; label: string }> = [
  { id: "aurora", label: "Aurora" },
  { id: "ember", label: "Ember" },
  { id: "cobalt", label: "Cobalt" },
  { id: "orchid", label: "Orchid" },
];

const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));

function normPath(raw: string): string {
  return raw.replace(/\\/g, "/").replace(/^\.?\//, "").trim();
}

function moduleKeyForNode(n: ConduitNode): string {
  const path = normPath(n.file || n.id || "");
  if (!path) return "(root)";
  const parts = path.split("/").filter(Boolean);
  if (parts.length <= 1) return "(root)";
  const dirs = parts.slice(0, -1);
  if (dirs.length >= 2 && CONTAINER_PREFIXES.has(dirs[0].toLowerCase())) {
    return `${dirs[0]}/${dirs[1]}`;
  }
  return dirs[0];
}

function peelSharedPrefix(keys: string[]): Map<string, string> {
  const map = new Map<string, string>();
  const nonRoot = keys.filter((k) => k !== "(root)" && k !== "__other__");
  if (nonRoot.length >= 2) {
    const split = nonRoot.map((k) => k.split("/"));
    const first = split[0][0];
    const allHaveSub = split.every((s) => s.length >= 2 && s[0] === first);
    if (allHaveSub) {
      for (const k of keys) {
        if (k === "(root)" || k === "__other__") map.set(k, k);
        else map.set(k, k.slice(first.length + 1));
      }
      return map;
    }
  }
  for (const k of keys) map.set(k, k);
  return map;
}

function buildModuleKeyRefine(nodes: ConduitNode[]): (n: ConduitNode) => string {
  // First pass: check whether >80% of multi-segment paths share one top folder (e.g. `tauhaulity/...`).
  const topCounts = new Map<string, number>();
  let totalWithSub = 0;
  for (const n of nodes) {
    const p = normPath(n.file || n.id || "");
    const parts = p.split("/").filter(Boolean);
    if (parts.length >= 3) {
      totalWithSub += 1;
      topCounts.set(parts[0], (topCounts.get(parts[0]) || 0) + 1);
    }
  }
  let sharedTop = "";
  if (totalWithSub >= 4) {
    for (const [seg, cnt] of topCounts) {
      if (cnt / totalWithSub >= 0.75) {
        sharedTop = seg;
        break;
      }
    }
  }
  return (n: ConduitNode): string => {
    const p = normPath(n.file || n.id || "");
    const parts = p.split("/").filter(Boolean);
    if (parts.length <= 1) return "(root)";
    const dirs = parts.slice(0, -1);
    if (sharedTop && dirs[0] === sharedTop && dirs.length >= 2) {
      return `${dirs[0]}/${dirs[1]}`;
    }
    if (dirs.length >= 2 && CONTAINER_PREFIXES.has(dirs[0].toLowerCase())) {
      return `${dirs[0]}/${dirs[1]}`;
    }
    return dirs[0];
  };
}

function buildModel(
  nodes: ConduitNode[],
  edges: ConduitEdge[],
  cycles: string[][],
  isTh: boolean,
): { modules: ModuleGroup[]; modEdges: ModuleEdge[]; cycleNodeSet: Set<string>; uniqueEdges: number } {
  const cycleNodeSet = new Set<string>();
  for (const ring of cycles || []) {
    if (Array.isArray(ring)) {
      for (const id of ring) cycleNodeSet.add(id);
    }
  }
  for (const e of edges) {
    if (e.in_cycle) {
      cycleNodeSet.add(e.from);
      cycleNodeSet.add(e.to);
    }
  }

  const byId = new Map<string, ConduitNode>();
  for (const n of nodes) byId.set(n.id, n);

  // Deduplicate parallel edges by (from, to) while preserving cycle/layer flags.
  const dedup = new Map<string, ConduitEdge>();
  for (const e of edges) {
    if (!byId.has(e.from) || !byId.has(e.to)) continue;
    const k = `${e.from}\0${e.to}`;
    const prev = dedup.get(k);
    if (!prev) {
      dedup.set(k, { ...e });
    } else {
      prev.in_cycle = prev.in_cycle || e.in_cycle;
      prev.layer_violation = prev.layer_violation || e.layer_violation;
    }
  }
  const cleanEdges = [...dedup.values()];

  const keyOf = buildModuleKeyRefine(nodes);
  const rawBuckets = new Map<string, ConduitNode[]>();
  const nodeModRaw = new Map<string, string>();
  for (const n of nodes) {
    const k = keyOf(n) || moduleKeyForNode(n);
    nodeModRaw.set(n.id, k);
    let arr = rawBuckets.get(k);
    if (!arr) {
      arr = [];
      rawBuckets.set(k, arr);
    }
    arr.push(n);
  }

  // Score buckets by cross-module activity + cycle involvement + node count before capping at 8.
  const bucketActivity = new Map<string, number>();
  for (const e of cleanEdges) {
    const a = nodeModRaw.get(e.from);
    const b = nodeModRaw.get(e.to);
    if (!a || !b || a === b) continue;
    const boost = e.in_cycle ? 2 : 1;
    bucketActivity.set(a, (bucketActivity.get(a) || 0) + boost);
    bucketActivity.set(b, (bucketActivity.get(b) || 0) + boost);
  }

  const rankedKeys = [...rawBuckets.keys()].sort((a, b) => {
    const sa = (bucketActivity.get(a) || 0) * 3 + (rawBuckets.get(a)?.length || 0);
    const sb = (bucketActivity.get(b) || 0) * 3 + (rawBuckets.get(b)?.length || 0);
    return sb - sa || a.localeCompare(b);
  });

  const keepSet = new Set(rankedKeys.length > MAX_SPINE_MODULES ? rankedKeys.slice(0, MAX_SPINE_MODULES - 1) : rankedKeys);
  const finalBuckets = new Map<string, ConduitNode[]>();
  const nodeFinalKey = new Map<string, string>();
  for (const n of nodes) {
    const raw = nodeModRaw.get(n.id) || "(root)";
    const fk = keepSet.has(raw) ? raw : "__other__";
    nodeFinalKey.set(n.id, fk);
    let arr = finalBuckets.get(fk);
    if (!arr) {
      arr = [];
      finalBuckets.set(fk, arr);
    }
    arr.push(n);
  }

  const labelMap = peelSharedPrefix([...finalBuckets.keys()]);

  const makeGroup = (key: string, items: ConduitNode[]): ModuleGroup => {
    const langCounts = new Map<string, number>();
    let wiredCount = 0;
    let orphanCount = 0;
    let deadCount = 0;
    let testCount = 0;
    let cycleCnt = 0;
    const nodeIds = new Set<string>();
    for (const n of items) {
      nodeIds.add(n.id);
      if (n.language) langCounts.set(n.language, (langCounts.get(n.language) || 0) + 1);
      if (cycleNodeSet.has(n.id)) cycleCnt += 1;
      if (n.wiring_status === "wired") wiredCount += 1;
      else if (n.wiring_status === "orphan_file") orphanCount += 1;
      else if (n.wiring_status === "dead_export") deadCount += 1;
      else if (n.wiring_status === "test_only") testCount += 1;
    }
    const primaryLang = [...langCounts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] || "";
    const status: ModuleGroup["status"] =
      cycleCnt > 0
        ? "cycle"
        : orphanCount > 0 && wiredCount === 0
          ? "orphan"
          : testCount === items.length && items.length > 0
            ? "test"
            : deadCount > 0 && wiredCount === 0
              ? "dead"
              : "wired";
    const pretty =
      key === "__other__"
        ? isTh
          ? "โมดูลอื่น ๆ"
          : "other modules"
        : key === "(root)"
          ? isTh
            ? "รูทโปรเจกต์"
            : "(root)"
          : labelMap.get(key) || key;
    return {
      key,
      label: pretty,
      nodes: [...items].sort((a, b) => b.fan_in + b.fan_out - (a.fan_in + a.fan_out) || a.id.localeCompare(b.id)),
      nodeIds,
      wiredCount,
      orphanCount,
      deadCount,
      testCount,
      cycleNodeCount: cycleCnt,
      internalEdges: 0,
      internalCycleEdges: 0,
      inWeight: 0,
      outWeight: 0,
      inMods: 0,
      outMods: 0,
      status,
      primaryLang,
    };
  };

  const modules = [...finalBuckets.entries()].map(([k, items]) => makeGroup(k, items));
  const keyToIdx = new Map<string, number>();
  modules.forEach((m, i) => keyToIdx.set(m.key, i));

  // Aggregate directed module-to-module edges.
  const pairMap = new Map<string, { uKey: string; vKey: string; count: number; cycleCount: number; layerViolations: number }>();
  for (const e of cleanEdges) {
    const ku = nodeFinalKey.get(e.from);
    const kv = nodeFinalKey.get(e.to);
    if (!ku || !kv) continue;
    if (ku === kv) {
      const m = modules[keyToIdx.get(ku)!];
      m.internalEdges += 1;
      if (e.in_cycle) m.internalCycleEdges += 1;
      continue;
    }
    const pk = `${ku}\0${kv}`;
    let entry = pairMap.get(pk);
    if (!entry) {
      entry = { uKey: ku, vKey: kv, count: 0, cycleCount: 0, layerViolations: 0 };
      pairMap.set(pk, entry);
    }
    entry.count += 1;
    if (e.in_cycle) entry.cycleCount += 1;
    if (e.layer_violation) entry.layerViolations += 1;
  }

  // Order modules top-to-bottom along the vertical spine (entry/callers near top, foundations near bottom).
  const outW = new Map<string, number>();
  const inW = new Map<string, number>();
  for (const p of pairMap.values()) {
    outW.set(p.uKey, (outW.get(p.uKey) || 0) + p.count);
    inW.set(p.vKey, (inW.get(p.vKey) || 0) + p.count);
  }
  modules.sort((a, b) => {
    const balA = (inW.get(a.key) || 0) - (outW.get(a.key) || 0);
    const balB = (inW.get(b.key) || 0) - (outW.get(b.key) || 0);
    if (a.key === "__other__" && b.key !== "__other__") return 1;
    if (b.key === "__other__" && a.key !== "__other__") return -1;
    return balA - balB || b.nodes.length - a.nodes.length || a.label.localeCompare(b.label);
  });

  const finalIdx = new Map<string, number>();
  modules.forEach((m, i) => finalIdx.set(m.key, i));

  // Assign trunk vs left/right gutter routes cleanly so bidirectional links never overlap.
  const hasAdjacentDown = new Set<string>();
  const rawModEdges: ModuleEdge[] = [];
  for (const p of pairMap.values()) {
    const u = finalIdx.get(p.uKey);
    const v = finalIdx.get(p.vKey);
    if (u === undefined || v === undefined || u === v) continue;
    modules[u].outWeight += p.count;
    modules[v].inWeight += p.count;
    modules[u].outMods += 1;
    modules[v].inMods += 1;

    let route: ModuleEdge["route"];
    if (v === u + 1 && p.cycleCount === 0) {
      route = "trunk";
      hasAdjacentDown.add(`${u}->${v}`);
    } else if (v < u || p.cycleCount > 0) {
      // Return/cycle bypass conduits flow clearly up the RIGHT gutter in crimson.
      route = "right";
    } else {
      // Forward skip conduits flow cleanly down the LEFT gutter (alternating if crowded).
      route = "left";
    }
    rawModEdges.push({
      u,
      v,
      count: p.count,
      cycleCount: p.cycleCount,
      layerViolations: p.layerViolations,
      route,
      side: route === "left" ? -1 : route === "right" ? 1 : 0,
      lane: 0,
    });
  }

  // Balance crowded left-gutter forward skips across left/right if no cycle conflict exists on that span.
  let leftIdx = 0;
  for (const me of rawModEdges) {
    if (me.route === "left" && me.v !== me.u + 1) {
      if (leftIdx % 3 === 2 && !hasAdjacentDown.has(`${me.u}->${me.v}`)) {
        me.route = "right";
        me.side = 1;
      }
      leftIdx += 1;
    }
  }

  // Interval-pack overlapping gutter lanes on each side so tubes never cross on top of one another.
  for (const side of [-1, 1] as const) {
    const list = rawModEdges
      .filter((e) => e.side === side)
      .sort((a, b) => Math.min(a.u, a.v) - Math.min(b.u, b.v) || Math.abs(b.v - b.u) - Math.abs(a.v - a.u));
    const placed: Array<{ lo: number; hi: number; lane: number }> = [];
    for (const e of list) {
      const lo = Math.min(e.u, e.v);
      const hi = Math.max(e.u, e.v);
      const used = new Set<number>();
      for (const p of placed) {
        if (lo < p.hi && hi > p.lo) used.add(p.lane);
      }
      let lane = 0;
      while (used.has(lane)) lane += 1;
      e.lane = lane;
      placed.push({ lo, hi, lane });
    }
  }

  rawModEdges.sort((a, b) => (a.route === "trunk" ? -1 : 1) - (b.route === "trunk" ? -1 : 1) || a.u - b.u || a.v - b.v);
  return { modules, modEdges: rawModEdges, cycleNodeSet, uniqueEdges: cleanEdges.length };
}

export function buildConduitMap(
  nodes: ConduitNode[],
  edges: ConduitEdge[],
  opts: ConduitMapOptions,
): ConduitMapHandle {
  const { h, svgEl, clear, lang } = opts;
  const isTh = lang === "th";
  const model = buildModel(nodes, edges, opts.cycles, isTh);
  const { modules, modEdges, cycleNodeSet, uniqueEdges } = model;

  let colorway: ConduitColorway = opts.initialColorway ?? "aurora";
  let selectedIdx = -1;
  let hoverIdx = -1;
  let cycleOnlyHighlight = false;
  let paletteOpen = false;
  let disposed = false;
  let rafId = 0;
  let ro: ResizeObserver | null = null;

  // Pre-select the module containing initialNodeId if present.
  if (opts.initialNodeId) {
    const idx = modules.findIndex(
      (m) => m.nodeIds.has(opts.initialNodeId!) || m.nodes.some((n) => n.file === opts.initialNodeId),
    );
    if (idx >= 0) selectedIdx = idx;
  }

  const root = h("section", {
    class: "cm-root",
    "data-cm-colorway": colorway,
    "aria-label": isTh ? "แผนที่โมดูลแบบ Conduit" : "Conduit module dependency map",
  });

  // Top sub-bar (matches Trunk-Bus sub-bar ergonomics).
  const paletteBtn = h("button", {
    type: "button",
    class: "cm-btn",
    "aria-expanded": "false",
    "aria-haspopup": "true",
    text: isTh ? "สีท่อ" : "Palette",
  }) as HTMLButtonElement;

  const palettePop = h("div", { class: "cm-palette-pop", hidden: true, role: "group", "aria-label": isTh ? "ชุดสีท่อ" : "Conduit colorway" });
  const swatchBtns: Array<{ id: ConduitColorway; btn: HTMLButtonElement }> = [];
  for (const sw of COLORWAY_LABELS) {
    const btn = h("button", {
      type: "button",
      class: `cm-swatch is-${sw.id}`,
      "aria-pressed": sw.id === colorway ? "true" : "false",
      onClick: () => {
        colorway = sw.id;
        opts.onColorwayChange?.(colorway);
        root.setAttribute("data-cm-colorway", colorway);
        for (const item of swatchBtns) {
          item.btn.setAttribute("aria-pressed", item.id === colorway ? "true" : "false");
        }
        recolorPipes();
        drawRightPanel();
      },
    }, [h("i", { class: `cm-swatch-dot is-${sw.id}` }), sw.label]) as HTMLButtonElement;
    swatchBtns.push({ id: sw.id, btn });
    palettePop.appendChild(btn);
  }

  paletteBtn.addEventListener("click", (ev) => {
    ev.stopPropagation();
    paletteOpen = !paletteOpen;
    palettePop.hidden = !paletteOpen;
    paletteBtn.setAttribute("aria-expanded", paletteOpen ? "true" : "false");
  });

  const paletteWrap = h("div", { class: "cm-palette-wrap" }, [paletteBtn, palettePop]);

  const cycleToggleBtn = h("button", {
    type: "button",
    class: "cm-btn cm-btn-cyc",
    "aria-pressed": "false",
    onClick: () => {
      cycleOnlyHighlight = !cycleOnlyHighlight;
      cycleToggleBtn.setAttribute("aria-pressed", cycleOnlyHighlight ? "true" : "false");
      syncFocusVisuals();
    },
    text: isTh ? `เน้นวนซ้ำ (${cycleNodeSet.size})` : `Cycles (${cycleNodeSet.size})`,
  }) as HTMLButtonElement;

  const backBtn = h("button", {
    type: "button",
    class: "cm-btn is-primary",
    onClick: () => opts.onBackToCircuit(),
    text: isTh ? "← วงจรท่อบาง (Trunk-Bus)" : "← Trunk-Bus Circuit",
  });

  const topbar = h("div", { class: "cm-topbar" }, [
    h("div", { class: "cm-top-left" }, [
      backBtn,
      h("span", {
        class: "cm-stat-pill mono",
        text: isTh
          ? `${modules.length} โมดูล · ${modEdges.length} ท่อข้ามโมดูล · ${nodes.length} ไฟล์`
          : `${modules.length} modules · ${modEdges.length} conduits · ${nodes.length} files`,
      }),
      opts.truncated
        ? h("span", {
            class: "wc-trunc-pill mono",
            text: isTh ? `จำกัด ${opts.loadedNodesCount}/${opts.totalNodesRaw}` : `CAP ${opts.loadedNodesCount}/${opts.totalNodesRaw}`,
          })
        : null,
    ]),
    h("div", { class: "cm-top-right" }, [
      cycleNodeSet.size > 0 ? cycleToggleBtn : null,
      paletteWrap,
    ]),
  ]);

  root.appendChild(topbar);

  // Empty state guard (e.g., filter yielded 0 nodes).
  if (nodes.length === 0) {
    const emptyBox = h("div", { class: "cm-empty wc-empty" }, [
      h("strong", { text: isTh ? "ไม่พบโหนดที่ตรงตัวกรองนี้" : "No nodes match the active filter" }),
      h("span", { class: "wc-empty-sub", text: isTh ? "ล้างตัวกรองเพื่อกลับไปดูแผนที่โมดูลทั้งหมด" : "Reset filters to view all modules again." }),
      opts.hasActiveFilters
        ? h("button", {
            type: "button",
            class: "wc-ctrl-btn wc-btn-primary",
            onClick: () => opts.onResetFilters(),
            text: isTh ? "ล้างตัวกรอง" : "Reset Filters",
          })
        : null,
    ]);
    root.appendChild(emptyBox);
    const onDocDown = (ev: MouseEvent) => {
      if (paletteOpen && !paletteWrap.contains(ev.target as Node)) {
        paletteOpen = false;
        palettePop.hidden = true;
        paletteBtn.setAttribute("aria-expanded", "false");
      }
    };
    const onEmptyKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && paletteOpen) {
        paletteOpen = false;
        palettePop.hidden = true;
        paletteBtn.setAttribute("aria-expanded", "false");
      }
    };
    document.addEventListener("pointerdown", onDocDown);
    document.addEventListener("keydown", onEmptyKeyDown);
    return {
      element: root,
      dispose: () => {
        disposed = true;
        document.removeEventListener("pointerdown", onDocDown);
        document.removeEventListener("keydown", onEmptyKeyDown);
      },
    };
  }

  // Main atmospheric graph stage.
  const stage = h("div", { class: "cm-stage" });
  stage.append(
    h("div", { class: "cm-bg-layer", "aria-hidden": true }, [
      h("div", { class: "cm-bg-grid" }),
      h("div", { class: "cm-bg-orb is-a" }),
      h("div", { class: "cm-bg-orb is-b" }),
    ]),
  );

  // Left legend panel (compact typographic stats).
  const wiredTotal = nodes.filter((n) => n.wiring_status === "wired").length;
  const orphanTotal = nodes.filter((n) => n.wiring_status === "orphan_file").length;
  const deadTotal = nodes.filter((n) => n.wiring_status === "dead_export").length;
  const testTotal = nodes.filter((n) => n.wiring_status === "test_only").length;

  const leftPanel = h("aside", { class: "cm-side is-left", "aria-label": isTh ? "คำอธิบายสถานะ" : "Graph legend" }, [
    h("div", { class: "cm-sp-eyebrow mono", text: isTh ? "สถานะไฟล์จริง" : "MODULE HEALTH" }),
    h("div", { class: "cm-legend-row" }, [h("span", { class: "cm-leg-k" }, [h("i", { class: "cm-dot is-wired" }), isTh ? "เชื่อมแล้ว" : "Wired"]), h("span", { class: "cm-leg-n mono", text: String(wiredTotal) })]),
    h("div", { class: "cm-legend-row" }, [h("span", { class: "cm-leg-k" }, [h("i", { class: "cm-dot is-cycle" }), isTh ? "วงจรวนซ้ำ" : "Cycle"]), h("span", { class: "cm-leg-n mono", text: String(cycleNodeSet.size) })]),
    h("div", { class: "cm-legend-row" }, [h("span", { class: "cm-leg-k" }, [h("i", { class: "cm-dot is-orphan" }), isTh ? "กำพร้า" : "Orphan"]), h("span", { class: "cm-leg-n mono", text: String(orphanTotal) })]),
    h("div", { class: "cm-legend-row" }, [h("span", { class: "cm-leg-k" }, [h("i", { class: "cm-dot is-dead" }), isTh ? "ไม่ได้ใช้" : "Dead"]), h("span", { class: "cm-leg-n mono", text: String(deadTotal) })]),
    h("div", { class: "cm-legend-row" }, [h("span", { class: "cm-leg-k" }, [h("i", { class: "cm-dot is-test" }), isTh ? "เทสต์" : "Test"]), h("span", { class: "cm-leg-n mono", text: String(testTotal) })]),
    h("div", { class: "cm-sp-divider" }),
    h("div", { class: "cm-sp-note", text: isTh ? "ท่อกลาง = ไหลลงตามลำดับ\nท่อซ้าย = ข้ามชั้น\nท่อขวาแดง = วนซ้ำ (Cycle)" : "Center = step flow\nLeft = skip layer\nRight crimson = cycle" }),
  ]);

  // Center graph shell with vertical spine + SVG conduit tubes + cards.
  const shell = h("div", { class: "cm-shell" });
  const spineAxis = h("div", { class: "cm-spine-axis", "aria-hidden": true });
  const defs = svgEl("defs");
  const tubeLayer = svgEl("g");
  const socketLayer = svgEl("g");
  const svg = svgEl("svg", { class: "cm-svg", "aria-hidden": true }, [defs, tubeLayer, socketLayer]);
  shell.append(spineAxis, svg);

  // Right contextual panel (repo summary OR focused module file drill-down).
  const rightPanel = h("aside", { class: "cm-side is-right", "aria-label": isTh ? "รายละเอียดโมดูล" : "Module inspector" });

  // Bottom inspector bar.
  const inspBadge = h("span", { class: "cm-insp-badge mono" });
  const inspText = h("span", { class: "cm-insp-text" });
  const clearSelBtn = h("button", {
    type: "button",
    class: "cm-btn cm-btn-sm",
    hidden: true,
    onClick: () => selectModule(-1),
    text: isTh ? "แสดงทั้งหมด" : "Show All",
  }) as HTMLButtonElement;
  const footer = h("div", { class: "cm-footer" }, [
    h("div", { class: "cm-insp-bar" }, [inspBadge, inspText]),
    clearSelBtn,
  ]);

  stage.append(leftPanel, shell, rightPanel);
  root.append(stage, footer);

  // Build module cards along vertical spine.
  interface CardRef {
    el: HTMLElement;
    btn: HTMLButtonElement;
    top: number;
    bottom: number;
    left: number;
    right: number;
    cy: number;
  }
  const cardRefs: CardRef[] = [];

  for (let i = 0; i < modules.length; i++) {
    const m = modules[i];
    const wiredPct = m.nodes.length ? Math.round((m.wiredCount / m.nodes.length) * 100) : 0;
    const fill = h("span", { class: "cm-prog-fill" });
    fill.style.width = `${wiredPct}%`;

    const statusText =
      m.status === "cycle"
        ? isTh ? "วนซ้ำ" : "CYCLE"
        : m.status === "orphan"
          ? isTh ? "กำพร้า" : "ORPHAN"
          : m.status === "test"
            ? isTh ? "เทสต์" : "TEST"
            : m.status === "dead"
              ? isTh ? "ไม่ได้ใช้" : "DEAD"
              : isTh ? "เชื่อมแล้ว" : "WIRED";

    const btn = h("button", {
      type: "button",
      class: "cm-card-btn",
      "aria-pressed": selectedIdx === i ? "true" : "false",
      onClick: () => selectModule(i),
    }, [
      h("span", { class: "cm-node-top" }, [
        h("span", { class: "cm-node-idx mono", text: String(i + 1).padStart(2, "0") }),
        h("span", { class: "cm-node-name", title: m.key, text: m.label }),
        h("span", { class: "cm-node-status mono" }, [h("i", { class: "cm-status-dot" }), statusText]),
      ]),
      h("span", { class: "cm-node-bottom" }, [
        h("span", { class: "cm-prog-track" }, [fill]),
        h("span", {
          class: "cm-node-meta mono",
          text: isTh
            ? `${m.nodes.length} ไฟล์ · เข้า ${m.inWeight} / ออก ${m.outWeight}`
            : `${m.nodes.length}f · ${m.inWeight}in / ${m.outWeight}out`,
        }),
      ]),
    ]) as HTMLButtonElement;

    const card = h("section", {
      class: `cm-card is-${m.status}${selectedIdx === i ? " is-selected" : ""}`,
      "data-cm-slot": String(i % 3),
    }, [btn]);

    btn.addEventListener("mouseenter", () => {
      if (selectedIdx === -1) {
        hoverIdx = i;
        syncFocusVisuals();
      }
    });
    btn.addEventListener("mouseleave", () => {
      if (selectedIdx === -1) {
        hoverIdx = -1;
        syncFocusVisuals();
      }
    });

    shell.appendChild(card);
    cardRefs.push({ el: card, btn, top: 0, bottom: 0, left: 0, right: 0, cy: 0 });
  }

  // Build SVG tube elements (one set per module conduit edge).
  interface EdgeRef {
    edge: ModuleEdge;
    group: SVGElement;
    grad: SVGElement;
    halo: SVGElement;
    casing: SVGElement;
    body: SVGElement;
    spec: SVGElement;
    stream: SVGElement;
    labelEl: HTMLElement | null;
    len: number;
    d: string;
  }
  const edgeRefs: EdgeRef[] = [];

  for (let i = 0; i < modEdges.length; i++) {
    const me = modEdges[i];
    const gradId = `cm-pg-${i}-${Math.random().toString(36).slice(2, 7)}`;
    const grad = svgEl("linearGradient", { id: gradId, gradientUnits: "userSpaceOnUse", x1: 0, y1: 0, x2: 0, y2: 1 }, [
      svgEl("stop", { offset: "0%", "stop-color": "#34d399" }),
      svgEl("stop", { offset: "50%", "stop-color": "#22d3ee" }),
      svgEl("stop", { offset: "100%", "stop-color": "#a78bfa" }),
    ]);
    defs.appendChild(grad);

    const strokeW = clamp(3.6 + Math.sqrt(me.count) * 1.1, 4.2, 8.2);
    const halo = svgEl("path", { class: "cm-tube-halo", "stroke-width": strokeW + 10, stroke: `url(#${gradId})` });
    const casing = svgEl("path", { class: "cm-tube-casing", "stroke-width": strokeW + 3.2 });
    const body = svgEl("path", { class: "cm-tube-body", "stroke-width": strokeW, stroke: `url(#${gradId})` });
    const spec = svgEl("path", { class: "cm-tube-spec", "stroke-width": 1.1 });
    const stream = svgEl("path", {
      class: `cm-tube-stream${me.cycleCount > 0 ? " is-cyc" : ""}`,
      "stroke-width": clamp(strokeW * 0.34, 1.5, 2.4),
    });
    const group = svgEl("g", { class: `cm-tube-group${me.cycleCount > 0 ? " is-cyc" : ""}` }, [halo, casing, body, spec, stream]);
    tubeLayer.appendChild(group);

    let labelEl: HTMLElement | null = null;
    if (me.route !== "trunk") {
      labelEl = h("span", {
        class: `cm-edge-label mono${me.cycleCount > 0 ? " is-cyc" : ""}`,
        text: me.cycleCount > 0
          ? `${me.u + 1}→${me.v + 1} · ${me.count} (${isTh ? "วนซ้ำ" : "cyc"})`
          : `${me.u + 1}→${me.v + 1} · ${me.count}`,
      });
      shell.appendChild(labelEl);
    }

    edgeRefs.push({ edge: me, group, grad, halo, casing, body, spec, stream, labelEl, len: 10, d: "" });
  }

  function activePalette(): [string, string, string] {
    const isLight = document.documentElement.dataset.theme === "light";
    return isLight ? PALETTE_LIGHT[colorway] : PALETTE_DARK[colorway];
  }

  function recolorPipes(): void {
    const pal = activePalette();
    const isLight = document.documentElement.dataset.theme === "light";
    const cycA = isLight ? "#be123c" : "#fb7185";
    const cycB = isLight ? "#e11d48" : "#f43f5e";
    for (const er of edgeRefs) {
      const stops = er.grad.querySelectorAll("stop");
      if (stops.length === 3) {
        if (er.edge.cycleCount > 0) {
          stops[0].setAttribute("stop-color", cycA);
          stops[1].setAttribute("stop-color", cycB);
          stops[2].setAttribute("stop-color", cycA);
        } else {
          stops[0].setAttribute("stop-color", pal[er.edge.u % 3]);
          stops[1].setAttribute("stop-color", pal[(er.edge.u + er.edge.v) % 3]);
          stops[2].setAttribute("stop-color", pal[er.edge.v % 3]);
        }
      }
      er.stream.setAttribute("stroke", er.edge.cycleCount > 0 ? cycA : pal[er.edge.v % 3]);
    }
  }

  function computeLayout(): void {
    const W = shell.clientWidth;
    // Measure parent stage height (not shell) so setting shell.minHeight never causes ResizeObserver loops.
    const H = Math.max(0, stage.clientHeight - 24);
    if (W < 40 || H < 40) return;

    const N = modules.length;
    const cardW = clamp(Math.round(W * 0.44), 210, 410);
    const cardH = clamp(Math.round((H - 28) / Math.max(1, N) - 14), 42, 62);
    const minStepY = cardH + 12;
    const fitStepY = N <= 1 ? 0 : Math.min(96, (H - 28 - cardH) / (N - 1));
    const stepY = N <= 1 ? 0 : Math.max(minStepY, fitStepY);
    const usedSpan = N <= 1 ? cardH : stepY * (N - 1) + cardH;
    const neededH = Math.max(H, usedSpan + 28);
    // Grow shell height cleanly on short viewports so cards never clip (stage scrolls vertically).
    shell.style.minHeight = `${neededH}px`;
    const topOrigin = Math.max(14, Math.round((neededH - usedSpan) / 2));
    const cx = W * 0.5;

    for (let i = 0; i < N; i++) {
      const cr = cardRefs[i];
      cr.top = topOrigin + i * stepY;
      cr.bottom = cr.top + cardH;
      cr.cy = cr.top + cardH / 2;
      cr.left = cx - cardW / 2;
      cr.right = cx + cardW / 2;
      cr.el.style.width = `${cardW}px`;
      cr.el.style.height = `${cardH}px`;
      cr.el.style.transform = `translate3d(${cr.left.toFixed(1)}px, ${cr.top.toFixed(1)}px, 0)`;
    }

    // Separate side ports per (module, side) so parallel tubes never stack sockets.
    const uPorts = new Map<string, EdgeRef[]>();
    const vPorts = new Map<string, EdgeRef[]>();
    for (const er of edgeRefs) {
      if (er.edge.side === 0) continue;
      const sc = er.edge.side < 0 ? "l" : "r";
      const ku = `${er.edge.u}:${sc}`;
      const kv = `${er.edge.v}:${sc}`;
      if (!uPorts.has(ku)) uPorts.set(ku, []);
      if (!vPorts.has(kv)) vPorts.set(kv, []);
      uPorts.get(ku)!.push(er);
      vPorts.get(kv)!.push(er);
    }
    const portOffset = (map: Map<string, EdgeRef[]>, key: string, target: EdgeRef): number => {
      const list = map.get(key) || [];
      const idx = list.indexOf(target);
      if (list.length <= 1 || idx < 0) return 0;
      const gap = Math.min(11, Math.max(6, cardH - 20) / (list.length - 1));
      return idx * gap - ((list.length - 1) * gap) / 2;
    };

    const gutterW = Math.max(24, (W - cardW) / 2 - 14);
    const maxBulge = clamp(gutterW * 0.40, 22, 86);
    const laneStep = clamp(gutterW * 0.13, 11, 20);
    const socketMap = new Map<string, { x: number; y: number; isCyc: boolean }>();

    for (const er of edgeRefs) {
      const me = er.edge;
      let sx = cx;
      let sy = cardRefs[me.u].bottom;
      let tx = cx;
      let ty = cardRefs[me.v].top;
      let d = "";

      if (me.route === "trunk") {
        d = `M ${sx.toFixed(1)} ${sy.toFixed(1)} L ${tx.toFixed(1)} ${ty.toFixed(1)}`;
      } else {
        const s = me.side;
        const sc = s < 0 ? "l" : "r";
        const bulge = Math.min(Math.max(18, gutterW - 14), maxBulge + me.lane * laneStep);
        sx = s > 0 ? cardRefs[me.u].right : cardRefs[me.u].left;
        sy = cardRefs[me.u].cy + portOffset(uPorts, `${me.u}:${sc}`, er);
        tx = s > 0 ? cardRefs[me.v].right : cardRefs[me.v].left;
        ty = cardRefs[me.v].cy + portOffset(vPorts, `${me.v}:${sc}`, er);
        const cDist = Math.max(22, bulge * 1.28);
        d = `M ${sx.toFixed(1)} ${sy.toFixed(1)} C ${(sx + s * cDist).toFixed(1)} ${sy.toFixed(1)}, ${(tx + s * cDist).toFixed(1)} ${ty.toFixed(1)}, ${tx.toFixed(1)} ${ty.toFixed(1)}`;
      }

      er.d = d;
      er.halo.setAttribute("d", d);
      er.casing.setAttribute("d", d);
      er.body.setAttribute("d", d);
      er.spec.setAttribute("d", d);
      er.stream.setAttribute("d", d);
      er.grad.setAttribute("x1", sx.toFixed(1));
      er.grad.setAttribute("y1", sy.toFixed(1));
      er.grad.setAttribute("x2", tx.toFixed(1));
      er.grad.setAttribute("y2", ty.toFixed(1));
      try {
        er.len = Math.max(1, (er.body as SVGPathElement).getTotalLength());
      } catch {
        er.len = Math.max(1, Math.hypot(tx - sx, ty - sy));
      }

      const k1 = `${Math.round(sx)}:${Math.round(sy)}`;
      const k2 = `${Math.round(tx)}:${Math.round(ty)}`;
      socketMap.set(k1, { x: sx, y: sy, isCyc: me.cycleCount > 0 || Boolean(socketMap.get(k1)?.isCyc) });
      socketMap.set(k2, { x: tx, y: ty, isCyc: me.cycleCount > 0 || Boolean(socketMap.get(k2)?.isCyc) });
    }

    // Rebuild socket rings cleanly at unique physical coordinates.
    clear(socketLayer);
    for (const sk of socketMap.values()) {
      socketLayer.appendChild(
        svgEl("g", { transform: `translate(${sk.x.toFixed(1)}, ${sk.y.toFixed(1)})` }, [
          svgEl("circle", { r: 5.2, class: `cm-socket-ring${sk.isCyc ? " is-cyc" : ""}` }),
          svgEl("circle", { r: 2.2, class: `cm-socket-core${sk.isCyc ? " is-cyc" : ""}` }),
        ]),
      );
    }

    positionEdgeLabels();
  }

  function positionEdgeLabels(): void {
    const focus = selectedIdx >= 0 ? selectedIdx : hoverIdx;
    const shellW = shell.clientWidth;
    const shellH = Math.max(shell.clientHeight, parseFloat(shell.style.minHeight) || 0);
    const targets: Array<{ er: EdgeRef; x: number; y: number; side: -1 | 1 }> = [];
    for (const er of edgeRefs) {
      if (!er.labelEl) continue;
      const related = focus >= 0 && (er.edge.u === focus || er.edge.v === focus);
      const cycShown = cycleOnlyHighlight && er.edge.cycleCount > 0;
      const show = cycleOnlyHighlight ? cycShown : related;
      if (show) {
        try {
          const mid = (er.body as SVGPathElement).getPointAtLength(er.len * 0.5);
          targets.push({ er, x: mid.x + er.edge.side * 4, y: mid.y, side: er.edge.side < 0 ? -1 : 1 });
        } catch {
          er.labelEl.classList.remove("is-visible");
        }
      } else {
        er.labelEl.classList.remove("is-visible");
      }
    }
    // Relax vertical overlap on each gutter independently.
    for (const s of [-1, 1] as const) {
      const grp = targets.filter((t) => t.side === s).sort((a, b) => a.y - b.y);
      for (let i = 1; i < grp.length; i++) {
        if (grp[i].y - grp[i - 1].y < 22) grp[i].y = grp[i - 1].y + 22;
      }
    }
    for (const t of targets) {
      if (!t.er.labelEl) continue;
      // Reveal before measuring offsetWidth so wide cycle pills stay fully inside cm-shell (never clipped under cm-side).
      t.er.labelEl.classList.add("is-visible");
      const halfW = Math.max(36, Math.ceil(t.er.labelEl.offsetWidth / 2) + 4);
      const clampedX = shellW > halfW * 2 + 8 ? clamp(t.x, halfW + 4, shellW - halfW - 4) : shellW / 2;
      const clampedY = shellH > 32 ? clamp(t.y, 16, shellH - 16) : t.y;
      t.er.labelEl.style.transform = `translate(${clampedX.toFixed(1)}px, ${clampedY.toFixed(1)}px) translate(-50%, -50%)`;
    }
  }

  function drawRightPanel(): void {
    clear(rightPanel);
    if (selectedIdx >= 0 && modules[selectedIdx]) {
      const m = modules[selectedIdx];
      rightPanel.appendChild(h("div", { class: "cm-sp-eyebrow mono", text: isTh ? `ไฟล์ในโมดูล ${String(selectedIdx + 1).padStart(2, "0")}` : `MODULE ${String(selectedIdx + 1).padStart(2, "0")} FILES` }));
      rightPanel.appendChild(h("div", { class: "cm-rp-title", title: m.key, text: m.label }));
      rightPanel.appendChild(
        h("div", { class: "cm-rp-sub mono" }, [
          h("span", {
            text: isTh
              ? `${m.nodes.length} ไฟล์ · เข้า ${m.inWeight} · ออก ${m.outWeight}`
              : `${m.nodes.length} files · in ${m.inWeight} · out ${m.outWeight}`,
          }),
          m.cycleNodeCount
            ? h("span", {
                class: "cm-rp-nowrap",
                text: isTh ? ` · วนซ้ำ ${m.cycleNodeCount}` : ` · ${m.cycleNodeCount} cyc`,
              })
            : null,
        ]),
      );

      const list = h("div", { class: "cm-file-list" });
      for (const n of m.nodes.slice(0, 18)) {
        const isCyc = cycleNodeSet.has(n.id);
        const fname = normPath(n.file || n.id).split("/").pop() || n.label || n.id;
        list.appendChild(
          h("button", {
            type: "button",
            class: `cm-file-btn${isCyc ? " is-cyc" : ""}`,
            title: isTh ? `เปิด ${n.file || n.id} ในวงจรท่อบาง` : `Inspect ${n.file || n.id} in Trunk-Bus Circuit`,
            onClick: () => opts.onJumpToNode(n.id),
          }, [
            h("span", { class: "cm-file-name mono", text: fname }),
            h("span", { class: "cm-file-deg mono", text: isCyc ? "CYC" : `${n.fan_in}/${n.fan_out}` }),
          ]),
        );
      }
      if (m.nodes.length > 18) {
        list.appendChild(
          h("div", {
            class: "cm-sp-more mono",
            text: isTh ? `+ อีก ${m.nodes.length - 18} ไฟล์` : `+ ${m.nodes.length - 18} more`,
          }),
        );
      }
      rightPanel.appendChild(list);

      const topNode = m.nodes[0];
      if (topNode) {
        rightPanel.appendChild(
          h("div", { class: "cm-rp-foot" }, [
            h("button", {
              type: "button",
              class: "cm-btn is-primary cm-btn-block",
              onClick: () => opts.onJumpToNode(topNode.id),
              text: isTh ? "เจาะท่อไฟล์หลัก →" : "Open Hub in Circuit →",
            }),
            h("div", { class: "cm-rp-row" }, [
              h("button", {
                type: "button",
                class: "cm-btn cm-btn-sm",
                onClick: () => opts.onOpenFile(opts.projectRoot, topNode.file, topNode.line),
                text: isTh ? "เปิดไฟล์" : "Open",
              }),
              h("button", {
                type: "button",
                class: "cm-btn cm-btn-sm",
                onClick: () =>
                  opts.onCopy(
                    m.nodes.map((x) => x.file || x.id).join("\n"),
                    isTh ? `คัดลอก ${m.nodes.length} ไฟล์แล้ว` : `Copied ${m.nodes.length} files`,
                  ),
                text: isTh ? "คัดลอก" : "Copy",
              }),
            ]),
          ]),
        );
      }
      return;
    }

    // Default repo telemetry + coupling bars.
    rightPanel.appendChild(h("div", { class: "cm-sp-eyebrow mono", text: isTh ? "ภาพรวมการผูกติด" : "COUPLING OVERVIEW" }));
    rightPanel.appendChild(h("div", { class: "cm-big-num", text: `${modules.length} / ${modEdges.length}` }));
    rightPanel.appendChild(h("div", { class: "cm-big-sub mono", text: isTh ? "โมดูล / ท่อข้ามโมดูล" : "modules / cross-conduits" }));

    const maxTraffic = Math.max(1, ...modules.map((m) => m.inWeight + m.outWeight + m.internalEdges));
    const bars = h("div", { class: "cm-mini-bars" });
    modules.slice(0, 8).forEach((m, i) => {
      const val = m.inWeight + m.outWeight + m.internalEdges;
      const pct = Math.max(8, Math.round((val / maxTraffic) * 100));
      const fill = h("i", { class: `cm-mini-fill${m.cycleNodeCount > 0 ? " is-cyc" : ""}` });
      fill.style.width = `${pct}%`;
      bars.appendChild(
        h("button", {
          type: "button",
          class: "cm-mini-row",
          onClick: () => selectModule(i),
        }, [
          h("span", { class: "cm-mini-lbl mono", text: String(i + 1).padStart(2, "0") }),
          h("span", { class: "cm-mini-track" }, [fill]),
          h("span", { class: "cm-mini-val mono", text: String(val) }),
        ]),
      );
    });
    rightPanel.appendChild(bars);
    rightPanel.appendChild(
      h("div", {
        class: "cm-sp-note",
        text: isTh
          ? `เส้นเชื่อมย่อยรวม ${uniqueEdges} เส้น\nคลิกการ์ดโมดูลเพื่อดูไฟล์และเจาะเข้า Circuit`
          : `${uniqueEdges} unique file edges\nClick any module to drill into Circuit`,
      }),
    );
  }

  function syncFocusVisuals(): void {
    const focus = selectedIdx >= 0 ? selectedIdx : hoverIdx;
    const neighbors = new Set<number>();
    if (focus >= 0) neighbors.add(focus);

    for (const er of edgeRefs) {
      const rel = focus >= 0 && (er.edge.u === focus || er.edge.v === focus);
      const isCyc = er.edge.cycleCount > 0;
      if (rel) {
        neighbors.add(er.edge.u);
        neighbors.add(er.edge.v);
      }
      const dimByFocus = focus >= 0 && !rel;
      const dimByCyc = cycleOnlyHighlight && !isCyc;
      er.group.classList.toggle("is-dim", dimByFocus || dimByCyc);
      er.group.classList.toggle("is-active", rel || (cycleOnlyHighlight && isCyc));
    }

    for (let i = 0; i < modules.length; i++) {
      const cr = cardRefs[i];
      const isSel = selectedIdx === i;
      const dimByFocus = focus >= 0 && !neighbors.has(i);
      const dimByCyc = cycleOnlyHighlight && modules[i].cycleNodeCount === 0;
      cr.el.classList.toggle("is-selected", isSel);
      cr.el.classList.toggle("is-dim", dimByFocus || dimByCyc);
      cr.btn.setAttribute("aria-pressed", isSel ? "true" : "false");
    }

    clearSelBtn.hidden = selectedIdx === -1;

    if (selectedIdx >= 0 && modules[selectedIdx]) {
      const m = modules[selectedIdx];
      const ups = modEdges.filter((e) => e.v === selectedIdx).map((e) => String(e.u + 1).padStart(2, "0"));
      const downs = modEdges.filter((e) => e.u === selectedIdx).map((e) => String(e.v + 1).padStart(2, "0"));
      inspBadge.textContent = isTh ? `โมดูล ${String(selectedIdx + 1).padStart(2, "0")}` : `MODULE ${String(selectedIdx + 1).padStart(2, "0")}`;
      inspText.textContent = isTh
        ? `${m.label} · ${m.nodes.length} ไฟล์ · เข้า: ${ups.length ? ups.join(", ") : "อิสระ"} · ออก: ${downs.length ? downs.join(", ") : "ปลายทาง"}`
        : `${m.label} · ${m.nodes.length} files · in: ${ups.length ? ups.join(", ") : "entry"} · out: ${downs.length ? downs.join(", ") : "sink"}`;
    } else {
      inspBadge.textContent = "CONDUIT";
      inspText.textContent = isTh
        ? `จัดกลุ่ม ${nodes.length} ไฟล์เป็น ${modules.length} โมดูล · คลิกการ์ดเพื่อตามรอยท่อและเจาะลงไฟล์จริง`
        : `Grouped ${nodes.length} files into ${modules.length} modules · click a module to trace conduits & drill into files`;
    }

    positionEdgeLabels();
  }

  function selectModule(idx: number): void {
    selectedIdx = idx >= 0 && selectedIdx === idx ? -1 : idx;
    hoverIdx = -1;
    syncFocusVisuals();
    drawRightPanel();
  }

  const onDocDown = (ev: MouseEvent) => {
    if (paletteOpen && !paletteWrap.contains(ev.target as Node)) {
      paletteOpen = false;
      palettePop.hidden = true;
      paletteBtn.setAttribute("aria-expanded", "false");
    }
  };
  const onKeyDown = (ev: KeyboardEvent) => {
    if (ev.key !== "Escape") return;
    if (paletteOpen) {
      paletteOpen = false;
      palettePop.hidden = true;
      paletteBtn.setAttribute("aria-expanded", "false");
      return;
    }
    if (selectedIdx >= 0) selectModule(-1);
  };
  document.addEventListener("pointerdown", onDocDown);
  document.addEventListener("keydown", onKeyDown);

  const scheduleLayout = () => {
    if (disposed || rafId) return;
    rafId = window.requestAnimationFrame(() => {
      rafId = 0;
      if (!disposed) {
        recolorPipes();
        computeLayout();
        syncFocusVisuals();
      }
    });
  };

  if (typeof ResizeObserver !== "undefined") {
    ro = new ResizeObserver(scheduleLayout);
    ro.observe(stage);
  }
  window.addEventListener("resize", scheduleLayout);

  // Recolor immediately on theme attribute change (Dark <-> Light) without remounting.
  const mo = new MutationObserver(() => {
    if (!disposed) {
      recolorPipes();
      drawRightPanel();
    }
  });
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });

  recolorPipes();
  drawRightPanel();
  syncFocusVisuals();
  scheduleLayout();

  return {
    element: root,
    dispose: () => {
      disposed = true;
      if (rafId) window.cancelAnimationFrame(rafId);
      ro?.disconnect();
      mo.disconnect();
      window.removeEventListener("resize", scheduleLayout);
      document.removeEventListener("pointerdown", onDocDown);
      document.removeEventListener("keydown", onKeyDown);
    },
  };
}
