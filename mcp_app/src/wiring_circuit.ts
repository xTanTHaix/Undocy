// =============================================================================
// UNDOCY — Option C: Trunk-Bus Circuit Cockpit for Wiring Graph
// Pure DOM/SVG orthogonal 90-degree hairline bus routing (1.2-1.5px pipes).
// Zero external dependencies, zero innerHTML, cycle-safe & self-loop-safe.
// =============================================================================

export interface CircuitNode {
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

export interface CircuitEdge {
  from: string;
  to: string;
  kind: string;
  in_cycle: boolean;
  runtime_verified: boolean;
  layer_violation: boolean;
}

export interface WiringCircuitCallbacks {
  h: (
    tag: string,
    attrs?: Record<string, string | number | boolean | ((ev: Event) => void) | undefined>,
    children?: Array<Node | string | null | undefined | false>,
  ) => HTMLElement;
  svgEl: (
    tag: string,
    attrs?: Record<string, string | number | boolean | undefined>,
    children?: Array<SVGElement | Node | string | null | undefined | false>,
  ) => SVGElement;
  clear: (el: Element) => void;
  t: (key: string, vars?: Record<string, string | number>) => string;
  lang: "en" | "th";
  projectRoot: string;
  loadedNodesCount: number;
  totalNodesRaw: number;
  truncated: boolean;
  cycles: string[][];
  onOpenFile: (projectRoot: string, file: string, line: number) => void;
  onCopy: (text: string, label: string) => void;
  onSelectionChange: (nodeId: string) => void;
  onSwitchToFullCanvas: () => void;
  onResetFilters: () => void;
  hasActiveFilters: boolean;
  initialNodeId?: string;
  initialHistory?: string[];
  onHistoryChange?: (history: string[]) => void;
  onBackUnavailable?: (targetId: string) => void;
}

interface AdjacencyIndex {
  byId: Map<string, CircuitNode>;
  outMap: Map<string, Set<string>>;
  inMap: Map<string, Set<string>>;
  cycleEdgeKeys: Set<string>;
  cycleNodes: Set<string>;
  selfLoops: Set<string>;
  edgeCount: number;
}

const DEFAULT_SIDE_CAP = 9;
const EXPANDED_SIDE_CAP = 22;
const BLAST_BFS_CAP = 600;
const HISTORY_CAP = 32;

function edgeKey(from: string, to: string): string {
  return `${from}\0${to}`;
}

function splitNodePath(node: CircuitNode): { base: string; dir: string } {
  const source = node.file || node.label || node.id;
  const norm = source.replace(/\\/g, "/");
  const idx = norm.lastIndexOf("/");
  if (idx === -1) return { base: norm, dir: node.language || node.kind || "" };
  const base = norm.slice(idx + 1) || node.id;
  const dir = norm.slice(0, idx);
  return { base, dir };
}

function truncateMiddle(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  if (maxLen <= 5) return `${text.slice(0, Math.max(1, maxLen - 1))}…`;
  const keep = maxLen - 1;
  const head = Math.ceil(keep * 0.56);
  const tail = keep - head;
  return `${text.slice(0, head)}…${text.slice(text.length - tail)}`;
}

function buildAdjacencyIndex(
  nodes: CircuitNode[],
  edges: CircuitEdge[],
  cycles: string[][],
): AdjacencyIndex {
  const byId = new Map<string, CircuitNode>();
  const outMap = new Map<string, Set<string>>();
  const inMap = new Map<string, Set<string>>();
  const cycleEdgeKeys = new Set<string>();
  const cycleNodes = new Set<string>();
  const selfLoops = new Set<string>();

  for (const n of nodes) {
    byId.set(n.id, n);
    outMap.set(n.id, new Set());
    inMap.set(n.id, new Set());
  }

  for (const ring of cycles) {
    if (!Array.isArray(ring) || ring.length === 0) continue;
    for (let i = 0; i < ring.length; i++) {
      const a = ring[i];
      if (!byId.has(a)) continue;
      cycleNodes.add(a);
      if (ring.length >= 2) {
        const b = ring[(i + 1) % ring.length];
        if (byId.has(b)) {
          cycleEdgeKeys.add(edgeKey(a, b));
          cycleNodes.add(b);
        }
      }
    }
  }

  let validEdges = 0;
  for (const e of edges) {
    if (!byId.has(e.from) || !byId.has(e.to)) continue;
    validEdges += 1;
    if (e.in_cycle) {
      cycleEdgeKeys.add(edgeKey(e.from, e.to));
      cycleNodes.add(e.from);
      cycleNodes.add(e.to);
    }
    if (e.from === e.to) {
      selfLoops.add(e.from);
      cycleNodes.add(e.from);
      continue;
    }
    outMap.get(e.from)!.add(e.to);
    inMap.get(e.to)!.add(e.from);
  }

  return { byId, outMap, inMap, cycleEdgeKeys, cycleNodes, selfLoops, edgeCount: validEdges };
}

function pickDefaultHub(nodes: CircuitNode[], idx: AdjacencyIndex, preferredId?: string): string {
  if (preferredId && idx.byId.has(preferredId)) return preferredId;
  if (nodes.length === 0) return "";
  const scored = [...nodes].sort((a, b) => {
    const aCyc = idx.cycleNodes.has(a.id) ? 1 : 0;
    const bCyc = idx.cycleNodes.has(b.id) ? 1 : 0;
    if (aCyc !== bCyc) return bCyc - aCyc;
    const aDeg = (idx.inMap.get(a.id)?.size ?? 0) + (idx.outMap.get(a.id)?.size ?? 0);
    const bDeg = (idx.inMap.get(b.id)?.size ?? 0) + (idx.outMap.get(b.id)?.size ?? 0);
    if (aDeg !== bDeg) return bDeg - aDeg;
    if (a.complexity !== b.complexity) return b.complexity - a.complexity;
    return a.id.localeCompare(b.id);
  });
  return scored[0].id;
}

function computeBlastRadius(
  hubId: string,
  idx: AdjacencyIndex,
): { direct: number; transitive: number; capped: boolean; pct: number; tier: "low" | "warn" | "high" | "crit" } {
  const direct = idx.inMap.get(hubId)?.size ?? 0;
  const visited = new Set<string>([hubId]);
  const queue: string[] = [hubId];
  let qHead = 0;
  let capped = false;
  while (qHead < queue.length) {
    const cur = queue[qHead++];
    for (const caller of idx.inMap.get(cur) ?? []) {
      if (visited.has(caller)) continue;
      if (visited.size >= BLAST_BFS_CAP) {
        capped = true;
        break;
      }
      visited.add(caller);
      queue.push(caller);
    }
    if (capped) break;
  }
  const transitive = Math.max(0, visited.size - 1);
  const denom = Math.max(1, idx.byId.size - 1);
  const pct = Math.min(100, Math.round((transitive / denom) * 100));
  const tier =
    transitive >= 25 || pct >= 45
      ? "crit"
      : transitive >= 10 || pct >= 20
        ? "high"
        : transitive >= 3
          ? "warn"
          : "low";
  return { direct, transitive, capped, pct, tier };
}

function roundedOrthoPath(points: Array<[number, number]>, r = 6): string {
  if (points.length === 0) return "";
  if (points.length === 1) return `M ${points[0][0].toFixed(1)},${points[0][1].toFixed(1)}`;
  const segs: string[] = [`M ${points[0][0].toFixed(1)},${points[0][1].toFixed(1)}`];
  for (let i = 1; i < points.length - 1; i++) {
    const [px, py] = points[i - 1];
    const [cx, cy] = points[i];
    const [nx, ny] = points[i + 1];
    const d1x = cx - px;
    const d1y = cy - py;
    const d2x = nx - cx;
    const d2y = ny - cy;
    const l1 = Math.hypot(d1x, d1y);
    const l2 = Math.hypot(d2x, d2y);
    const cr = Math.min(r, l1 * 0.45, l2 * 0.45);
    if (cr < 0.8 || (d1x === 0 && d2x === 0) || (d1y === 0 && d2y === 0)) {
      segs.push(`L ${cx.toFixed(1)},${cy.toFixed(1)}`);
      continue;
    }
    const ax = cx - (d1x / l1) * cr;
    const ay = cy - (d1y / l1) * cr;
    const bx = cx + (d2x / l2) * cr;
    const by = cy + (d2y / l2) * cr;
    segs.push(`L ${ax.toFixed(1)},${ay.toFixed(1)} Q ${cx.toFixed(1)},${cy.toFixed(1)} ${bx.toFixed(1)},${by.toFixed(1)}`);
  }
  const last = points[points.length - 1];
  segs.push(`L ${last[0].toFixed(1)},${last[1].toFixed(1)}`);
  return segs.join(" ");
}

function statusBadgeMeta(status: string, isTh: boolean): { label: string; cls: string } {
  switch (status) {
    case "wired":
      return { label: isTh ? "เชื่อมแล้ว" : "WIRED", cls: "is-wired" };
    case "orphan_file":
      return { label: isTh ? "ไฟล์กำพร้า" : "ORPHAN", cls: "is-orphan" };
    case "dead_export":
      return { label: isTh ? "ส่งออกไม่ได้ใช้" : "DEAD", cls: "is-dead" };
    case "test_only":
      return { label: isTh ? "เทสต์เท่านั้น" : "TEST", cls: "is-test" };
    default:
      return { label: (status || "NODE").toUpperCase(), cls: "is-neutral" };
  }
}

export function buildWiringCircuitCockpit(
  nodes: CircuitNode[],
  edges: CircuitEdge[],
  opts: WiringCircuitCallbacks,
): HTMLElement {
  const { h, svgEl, clear, lang } = opts;
  const isTh = lang === "th";
  const wrap = h("div", { class: "wc-root" });

  if (nodes.length === 0) {
    wrap.appendChild(
      h("div", { class: "wc-empty" }, [
        h("strong", {
          text: isTh ? "ไม่พบโหนดตามตัวกรองนี้" : "No nodes match the current filter",
        }),
        h("span", {
          class: "wc-empty-sub",
          text: isTh
            ? "ลองล้างตัวกรองภาษาหรือสถานะเพื่อดูวงจรเชื่อมโยงทั้งหมด"
            : "Clear the language or status filter to inspect the circuit.",
        }),
        opts.hasActiveFilters
          ? h("button", {
              type: "button",
              class: "wc-btn-primary",
              onClick: () => opts.onResetFilters(),
              text: isTh ? "ล้างตัวกรอง" : "Reset Filters",
            })
          : null,
      ]),
    );
    return wrap;
  }

  const idx = buildAdjacencyIndex(nodes, edges, opts.cycles);
  // Count duplicate basenames so cards/jump/peers show a disambiguating parent dir hint.
  const baseCounts = new Map<string, number>();
  for (const n of nodes) {
    const sp = splitNodePath(n);
    baseCounts.set(sp.base, (baseCounts.get(sp.base) ?? 0) + 1);
  }
  const displayNodeName = (node: CircuitNode): string => {
    const sp = splitNodePath(node);
    if ((baseCounts.get(sp.base) ?? 0) > 1 && sp.dir) {
      const normDir = sp.dir.replace(/\\/g, "/");
      const segs = normDir.split("/").filter(Boolean);
      const hint = segs[segs.length - 1] ?? normDir;
      return `${hint}/${sp.base}`;
    }
    return sp.base;
  };
  const preferredNode = opts.initialNodeId
    ? (idx.byId.has(opts.initialNodeId)
        ? opts.initialNodeId
        : nodes.find((n) => n.file === opts.initialNodeId)?.id)
    : undefined;
  let activeId = pickDefaultHub(nodes, idx, preferredNode);
  let history: string[] = Array.isArray(opts.initialHistory) ? [...opts.initialHistory] : [];
  let showAllCallers = false;
  let showAllTargets = false;
  let jumpQuery = "";

  // Layout containers
  const bar = h("div", { class: "wc-subbar" });
  const backBtn = h("button", {
    type: "button",
    class: "wc-ctrl-btn",
    disabled: history.length === 0,
    onClick: () => {
      const prev = history.pop();
      opts.onHistoryChange?.([...history]);
      if (!prev) {
        backBtn.disabled = true;
        return;
      }
      if (idx.byId.has(prev)) {
        activeId = prev;
        showAllCallers = false;
        showAllTargets = false;
        opts.onSelectionChange(activeId);
        renderActive();
      } else if (opts.onBackUnavailable) {
        opts.onBackUnavailable(prev);
      } else {
        backBtn.disabled = history.length === 0;
      }
    },
    text: isTh ? "← ย้อนกลับ" : "← Back",
  }) as HTMLButtonElement;

  const jumpWrap = h("div", { class: "wc-jump-wrap" });
  const jumpInput = h("input", {
    type: "search",
    class: "wc-jump-input",
    placeholder: isTh ? "ค้นหา/กระโดดไปไฟล์ในผัง..." : "Jump to node/file...",
    "aria-label": isTh ? "ค้นหาโหนดในผัง" : "Jump to node",
    autocomplete: "off",
    spellcheck: "false",
  }) as HTMLInputElement;
  const jumpMenu = h("div", { class: "wc-jump-pop", hidden: true });
  jumpWrap.append(jumpInput, jumpMenu);

  const canvasModeBtn = h("button", {
    type: "button",
    class: "wc-ctrl-btn",
    title: isTh
      ? "สลับไปมุมมองแผนที่โมดูลแบบ Conduit (ไม่เป็นเส้นหมี่)"
      : "Switch to Conduit module dependency map",
    onClick: () => opts.onSwitchToFullCanvas(),
    text: isTh ? "แผนที่โมดูล" : "Conduit Map",
  });

  const statsEl = h("span", { class: "wc-stats mono" });
  bar.append(
    h("div", { class: "wc-subbar-left" }, [backBtn, jumpWrap, statsEl]),
    h("div", { class: "wc-subbar-right" }, [
      opts.truncated
        ? h("span", {
            class: "wc-trunc-pill mono",
            title: isTh
              ? `โหลด ${opts.loadedNodesCount} จาก ${opts.totalNodesRaw} โหนด เพื่อกันหน้าจอหน่วง`
              : `Loaded ${opts.loadedNodesCount} of ${opts.totalNodesRaw} nodes for responsiveness`,
            text: isTh ? `จำกัด ${opts.loadedNodesCount}/${opts.totalNodesRaw}` : `CAP ${opts.loadedNodesCount}/${opts.totalNodesRaw}`,
          })
        : null,
      canvasModeBtn,
    ]),
  );

  const stage = h("div", { class: "wc-grid" });
  const blueprintCard = h("div", { class: "wc-blueprint" });
  const svgScroll = h("div", { class: "wc-svg-scroll" });
  const legendBar = h("div", { class: "wc-legend" }, [
    h("span", { class: "wc-leg-item" }, [h("i", { class: "wc-leg-line is-in" }), isTh ? "Caller (เรียกเข้า)" : "Caller (In)"]),
    h("span", { class: "wc-leg-item" }, [h("i", { class: "wc-leg-line is-out" }), isTh ? "Target (เรียกออก)" : "Target (Out)"]),
    h("span", { class: "wc-leg-item" }, [h("i", { class: "wc-leg-line is-cyc" }), isTh ? "Cycle วนซ้ำ" : "Cycle Return"]),
    h("span", { class: "wc-leg-item wc-leg-muted", text: isTh ? "คลิกการ์ดใดก็ได้เพื่อเปลี่ยนศูนย์กลางท่อ" : "Click any node card to recenter" }),
  ]);
  blueprintCard.append(svgScroll, legendBar);

  const inspector = h("aside", { class: "wc-inspector", "aria-label": isTh ? "รายละเอียดโหนด" : "Node details" });
  stage.append(blueprintCard, inspector);
  wrap.append(bar, stage);

  function selectHub(nextId: string): void {
    if (!nextId || !idx.byId.has(nextId) || nextId === activeId) return;
    history.push(activeId);
    if (history.length > HISTORY_CAP) history.shift();
    opts.onHistoryChange?.([...history]);
    activeId = nextId;
    showAllCallers = false;
    showAllTargets = false;
    jumpMenu.hidden = true;
    jumpInput.value = "";
    jumpQuery = "";
    opts.onSelectionChange(activeId);
    renderActive();
  }

  function renderJumpResults(): void {
    clear(jumpMenu);
    const q = jumpQuery.trim().toLowerCase();
    const hits = nodes
      .filter((n) => {
        if (!q) return true;
        return (
          n.id.toLowerCase().includes(q) ||
          n.file.toLowerCase().includes(q) ||
          n.label.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const aCyc = idx.cycleNodes.has(a.id) ? 1 : 0;
        const bCyc = idx.cycleNodes.has(b.id) ? 1 : 0;
        if (aCyc !== bCyc) return bCyc - aCyc;
        const aDeg = (idx.inMap.get(a.id)?.size ?? 0) + (idx.outMap.get(a.id)?.size ?? 0);
        const bDeg = (idx.inMap.get(b.id)?.size ?? 0) + (idx.outMap.get(b.id)?.size ?? 0);
        return bDeg - aDeg;
      })
      .slice(0, 14);

    if (hits.length === 0) {
      jumpMenu.appendChild(
        h("div", { class: "wc-jump-empty", text: isTh ? "ไม่พบไฟล์ที่ตรงกัน" : "No matching nodes" }),
      );
      return;
    }

    for (const n of hits) {
      const sp = splitNodePath(n);
      const isCyc = idx.cycleNodes.has(n.id);
      const inN = idx.inMap.get(n.id)?.size ?? 0;
      const outN = idx.outMap.get(n.id)?.size ?? 0;
      jumpMenu.appendChild(
        h("button", {
          type: "button",
          class: `wc-jump-item${n.id === activeId ? " is-active" : ""}`,
          onMouseDown: (ev: Event) => {
            ev.preventDefault();
            selectHub(n.id);
          },
        }, [
          h("span", { class: `wc-dot${isCyc ? " is-cyc" : n.wiring_status === "orphan_file" ? " is-orphan" : " is-ok"}` }),
          h("span", { class: "wc-jump-name mono", text: displayNodeName(n) }),
          h("span", { class: "wc-jump-meta mono", text: `${inN}/${outN}` }),
        ]),
      );
    }
  }

  jumpInput.addEventListener("focus", () => {
    renderJumpResults();
    jumpMenu.hidden = false;
  });
  jumpInput.addEventListener("input", () => {
    jumpQuery = jumpInput.value;
    renderJumpResults();
    jumpMenu.hidden = false;
  });
  jumpInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      jumpMenu.hidden = true;
      jumpInput.blur();
    } else if (ev.key === "Enter") {
      const first = jumpMenu.querySelector(".wc-jump-item") as HTMLButtonElement | null;
      if (first) {
        ev.preventDefault();
        first.dispatchEvent(new MouseEvent("mousedown", { bubbles: true }));
      }
    }
  });
  jumpInput.addEventListener("blur", () => {
    window.setTimeout(() => {
      jumpMenu.hidden = true;
    }, 120);
  });

  function sortPeers(ids: string[], hubId: string, isOut: boolean): string[] {
    return [...ids].sort((a, b) => {
      const aCycle = isOut
        ? idx.cycleEdgeKeys.has(edgeKey(hubId, a)) || Boolean(idx.inMap.get(hubId)?.has(a))
        : idx.cycleEdgeKeys.has(edgeKey(a, hubId)) || Boolean(idx.outMap.get(hubId)?.has(a));
      const bCycle = isOut
        ? idx.cycleEdgeKeys.has(edgeKey(hubId, b)) || Boolean(idx.inMap.get(hubId)?.has(b))
        : idx.cycleEdgeKeys.has(edgeKey(b, hubId)) || Boolean(idx.outMap.get(hubId)?.has(b));
      if (aCycle !== bCycle) return aCycle ? -1 : 1;
      const na = idx.byId.get(a);
      const nb = idx.byId.get(b);
      const da = (idx.inMap.get(a)?.size ?? 0) + (idx.outMap.get(a)?.size ?? 0);
      const db = (idx.inMap.get(b)?.size ?? 0) + (idx.outMap.get(b)?.size ?? 0);
      if (da !== db) return db - da;
      return (nb?.complexity ?? 0) - (na?.complexity ?? 0) || a.localeCompare(b);
    });
  }

  function renderActive(): void {
    const hub = idx.byId.get(activeId);
    if (!hub) return;

    backBtn.disabled = history.length === 0;
    const allCallers = sortPeers([...(idx.inMap.get(hub.id) ?? [])], hub.id, false);
    const allTargets = sortPeers([...(idx.outMap.get(hub.id) ?? [])], hub.id, true);
    const hasSelf = idx.selfLoops.has(hub.id);
    const hubInCycle = idx.cycleNodes.has(hub.id);
    const blast = computeBlastRadius(hub.id, idx);

    statsEl.textContent = isTh
      ? `${nodes.length} โหนด · ${idx.edgeCount} เส้น · วนซ้ำ ${idx.cycleNodes.size}`
      : `${nodes.length} nodes · ${idx.edgeCount} edges · ${idx.cycleNodes.size} in cycles`;

    const callerCap = showAllCallers ? EXPANDED_SIDE_CAP : DEFAULT_SIDE_CAP;
    const targetCap = showAllTargets ? EXPANDED_SIDE_CAP : DEFAULT_SIDE_CAP;
    const visCallers = allCallers.slice(0, callerCap);
    const visTargets = allTargets.slice(0, targetCap);

    // --- Build Clean Orthogonal 90-deg Trunk-Bus SVG ---
    const vw = 872;
    const nodeW = 214;
    const nodeH = 54;
    const gapY = 16;
    const rowStep = nodeH + gapY;
    const hubW = 212;
    const hubH = 92;
    const leftX = 24;
    const hubX = 324;
    const rightX = 618;
    const leftTrunkX = 274;
    const rightTrunkX = 576;
    const cycleBusY = 58;
    const colTop = 94;

    const rowsMax = Math.max(1, visCallers.length, visTargets.length);
    const gridSpan = rowsMax * rowStep - gapY;
    const gridHeight = Math.max(hubH + 56, gridSpan);
    const gridBottom = colTop + gridHeight;
    const hubY = colTop + (gridHeight - hubH) / 2;
    const hubCy = hubY + hubH / 2;

    const callerStartY = colTop + (gridHeight - (visCallers.length * rowStep - gapY)) / 2;
    const targetStartY = colTop + (gridHeight - (visTargets.length * rowStep - gapY)) / 2;

    const hasMoreRow = allCallers.length > visCallers.length || allTargets.length > visTargets.length;
    const hasNoEdges = visCallers.length === 0 && visTargets.length === 0 && !hasSelf;
    const vh = Math.max(410, gridBottom + (hasMoreRow ? 56 : 36));

    const svg = svgEl("svg", {
      class: "wc-svg",
      viewBox: `0 0 ${vw} ${vh}`,
      role: "img",
      "aria-label": `${hub.id} trunk-bus dependency circuit`,
    });

    const defs = svgEl("defs");
    const glow = svgEl("filter", { id: "wcNodeGlow", x: "-30%", y: "-30%", width: "160%", height: "160%" });
    glow.appendChild(svgEl("feGaussianBlur", { stdDeviation: "2.3", result: "b" }));
    const merge = svgEl("feMerge");
    merge.appendChild(svgEl("feMergeNode", { in: "b" }));
    merge.appendChild(svgEl("feMergeNode", { in: "SourceGraphic" }));
    glow.appendChild(merge);
    defs.appendChild(glow);
    svg.appendChild(defs);

    // Column Header Labels (+2px readable mono)
    svg.appendChild(svgEl("text", { class: "wc-col-tag is-in", x: leftX, y: 32, text: `${isTh ? "เรียกเข้า" : "CALLERS (IN)"} · ${allCallers.length}` }));
    svg.appendChild(svgEl("text", { class: "wc-col-tag is-hub", x: hubX + hubW / 2, y: 32, "text-anchor": "middle", text: isTh ? "ศูนย์กลางที่เลือก" : "ACTIVE HUB" }));
    svg.appendChild(svgEl("text", { class: "wc-col-tag is-out", x: rightX + nodeW, y: 32, "text-anchor": "end", text: `${isTh ? "เรียกออก" : "TARGETS (OUT)"} · ${allTargets.length}` }));

    const pipeGroup = svgEl("g", { class: "wc-pipes" });
    const nodeGroup = svgEl("g", { class: "wc-nodes" });

    // Left Trunk-Bus (CALLERS -> HUB)
    if (visCallers.length > 0) {
      let trunkMinY = hubCy;
      let trunkMaxY = hubCy;
      const ys: number[] = [];
      visCallers.forEach((cid, i) => {
        const cy = callerStartY + i * rowStep + nodeH / 2;
        ys.push(cy);
        if (cy < trunkMinY) trunkMinY = cy;
        if (cy > trunkMaxY) trunkMaxY = cy;
        const isCycPeer =
          idx.cycleEdgeKeys.has(edgeKey(cid, hub.id)) || Boolean(idx.outMap.get(hub.id)?.has(cid));
        pipeGroup.appendChild(
          svgEl("path", {
            class: `wc-pipe ${isCycPeer ? "is-cyc" : "is-in"}`,
            d: roundedOrthoPath([[leftX + nodeW, cy], [leftTrunkX, cy]], 6),
          }),
        );
        pipeGroup.appendChild(
          svgEl("circle", {
            class: `wc-dot-svg ${isCycPeer ? "is-cyc" : "is-in"}`,
            cx: leftTrunkX,
            cy,
            r: 2.6,
          }),
        );
      });
      pipeGroup.appendChild(
        svgEl("path", {
          class: "wc-pipe is-in is-trunk",
          d: `M ${leftTrunkX},${trunkMinY.toFixed(1)} V ${trunkMaxY.toFixed(1)}`,
        }),
      );
      pipeGroup.appendChild(
        svgEl("path", {
          class: "wc-pipe is-in is-trunk wc-pipe-pulse",
          d: `M ${leftTrunkX},${hubCy.toFixed(1)} H ${hubX}`,
        }),
      );
      pipeGroup.appendChild(
        svgEl("circle", {
          class: "wc-dot-svg is-in",
          cx: leftTrunkX,
          cy: hubCy,
          r: 3.4,
          filter: "url(#wcNodeGlow)",
        }),
      );
    }

    // Right Trunk-Bus (HUB -> TARGETS)
    let anyTargetCycle = false;
    if (visTargets.length > 0) {
      let trunkMinY = hubCy;
      let trunkMaxY = hubCy;
      const cycleYs: number[] = [];
      visTargets.forEach((tid, i) => {
        const cy = targetStartY + i * rowStep + nodeH / 2;
        if (cy < trunkMinY) trunkMinY = cy;
        if (cy > trunkMaxY) trunkMaxY = cy;
        const isCycPeer =
          idx.cycleEdgeKeys.has(edgeKey(hub.id, tid)) || Boolean(idx.inMap.get(hub.id)?.has(tid));
        if (isCycPeer) {
          anyTargetCycle = true;
          cycleYs.push(cy);
        }
        pipeGroup.appendChild(
          svgEl("path", {
            class: `wc-pipe ${isCycPeer ? "is-cyc" : "is-out"}`,
            d: roundedOrthoPath([[rightTrunkX, cy], [rightX, cy]], 6),
          }),
        );
        pipeGroup.appendChild(
          svgEl("circle", {
            class: `wc-dot-svg ${isCycPeer ? "is-cyc" : "is-out"}`,
            cx: rightTrunkX,
            cy,
            r: 2.6,
          }),
        );
      });
      pipeGroup.appendChild(
        svgEl("path", {
          class: "wc-pipe is-out is-trunk",
          d: `M ${rightTrunkX},${trunkMinY.toFixed(1)} V ${trunkMaxY.toFixed(1)}`,
        }),
      );
      pipeGroup.appendChild(
        svgEl("path", {
          class: "wc-pipe is-out is-trunk wc-pipe-pulse",
          d: `M ${hubX + hubW},${hubCy.toFixed(1)} H ${rightTrunkX}`,
        }),
      );
      pipeGroup.appendChild(
        svgEl("circle", {
          class: "wc-dot-svg is-out",
          cx: rightTrunkX,
          cy: hubCy,
          r: 3.4,
          filter: "url(#wcNodeGlow)",
        }),
      );

      // Dedicated overhead Cycle Return Loop (routed safely above all node cards).
      if (cycleYs.length > 0) {
        const returnX = rightX + nodeW + 14;
        const topEntryX = hubX + hubW / 2;
        const firstCycY = cycleYs[0];
        const lastCycY = cycleYs[cycleYs.length - 1];
        for (const cy of cycleYs) {
          pipeGroup.appendChild(
            svgEl("path", {
              class: "wc-pipe is-cyc",
              d: roundedOrthoPath([[rightX + nodeW, cy], [returnX, cy]], 4),
            }),
          );
        }
        pipeGroup.appendChild(
          svgEl("path", {
            class: "wc-pipe is-cyc is-return",
            d: roundedOrthoPath(
              [
                [returnX, Math.max(firstCycY, lastCycY)],
                [returnX, cycleBusY],
                [topEntryX, cycleBusY],
                [topEntryX, hubY],
              ],
              8,
            ),
          }),
        );
        pipeGroup.appendChild(
          svgEl("circle", {
            class: "wc-dot-svg is-cyc",
            cx: topEntryX,
            cy: hubY,
            r: 3.2,
            filter: "url(#wcNodeGlow)",
          }),
        );
      }
    }

    // Self-loop indicator overhead when hub calls itself directly.
    if (hasSelf && !anyTargetCycle) {
      const lx1 = hubX + hubW / 2 - 22;
      const lx2 = hubX + hubW / 2 + 22;
      pipeGroup.appendChild(
        svgEl("path", {
          class: "wc-pipe is-cyc is-return",
          d: roundedOrthoPath([[lx1, hubY], [lx1, hubY - 26], [lx2, hubY - 26], [lx2, hubY]], 7),
        }),
      );
      pipeGroup.appendChild(
        svgEl("text", {
          class: "wc-self-lbl",
          x: hubX + hubW / 2,
          y: hubY - 32,
          "text-anchor": "middle",
          text: isTh ? "เรียกตัวเอง (self-loop)" : "self-loop",
        }),
      );
    }

    svg.appendChild(pipeGroup);

    // Helper to build clickable SVG side node cards.
    const addSideCard = (peerId: string, x: number, y: number, side: "in" | "out") => {
      const peer = idx.byId.get(peerId);
      if (!peer) return;
      const sp = splitNodePath(peer);
      const isCyc =
        side === "out"
          ? idx.cycleEdgeKeys.has(edgeKey(hub.id, peer.id)) || Boolean(idx.inMap.get(hub.id)?.has(peer.id))
          : idx.cycleEdgeKeys.has(edgeKey(peer.id, hub.id)) || Boolean(idx.outMap.get(hub.id)?.has(peer.id));
      const inCnt = idx.inMap.get(peer.id)?.size ?? 0;
      const outCnt = idx.outMap.get(peer.id)?.size ?? 0;

      const g = svgEl("g", {
        class: `wc-node-card ${isCyc ? "is-cyc" : side === "in" ? "is-in" : "is-out"}`,
        transform: `translate(${x},${y.toFixed(1)})`,
        role: "button",
        tabindex: "0",
        "aria-label": `${peer.id} (${inCnt} in, ${outCnt} out)`,
      });
      g.appendChild(svgEl("title", { text: `${peer.id}\n${peer.file}:${peer.line}\nin: ${inCnt} · out: ${outCnt} · cx: ${peer.complexity}` }));
      g.appendChild(svgEl("rect", { class: "wc-node-rect", width: nodeW, height: nodeH, rx: 8 }));
      g.appendChild(
        svgEl("circle", {
          class: `wc-dot-svg ${isCyc ? "is-cyc" : side === "in" ? "is-in" : "is-out"}`,
          cx: 15,
          cy: 20,
          r: 3.8,
        }),
      );
      g.appendChild(
        svgEl("text", {
          class: "wc-node-name",
          x: 27,
          y: 24,
          text: truncateMiddle(displayNodeName(peer), 21),
        }),
      );
      const subText = isCyc
        ? isTh ? "วงจรวนซ้ำ ↩" : "cycle return ↩"
        : `${truncateMiddle(sp.dir || peer.language || "mod", 14)} · ${inCnt}/${outCnt}`;
      g.appendChild(
        svgEl("text", {
          class: `wc-node-sub${isCyc ? " is-cyc" : ""}`,
          x: 15,
          y: 42,
          text: subText,
        }),
      );
      g.addEventListener("click", () => selectHub(peer.id));
      g.addEventListener("keydown", (ev) => {
        if ((ev as KeyboardEvent).key === "Enter" || (ev as KeyboardEvent).key === " ") {
          ev.preventDefault();
          selectHub(peer.id);
        }
      });
      nodeGroup.appendChild(g);
    };

    visCallers.forEach((cid, i) => addSideCard(cid, leftX, callerStartY + i * rowStep, "in"));
    visTargets.forEach((tid, i) => addSideCard(tid, rightX, targetStartY + i * rowStep, "out"));

    // Active Center Hub Card
    const hubSp = splitNodePath(hub);
    const hubG = svgEl("g", {
      class: `wc-node-card is-hub${hubInCycle ? " is-hub-cyc" : ""}`,
      transform: `translate(${hubX},${hubY.toFixed(1)})`,
    });
    hubG.appendChild(svgEl("title", { text: `${hub.id}\n${hub.file}:${hub.line}` }));
    hubG.appendChild(svgEl("rect", { class: "wc-node-rect is-hub", width: hubW, height: hubH, rx: 10 }));
    hubG.appendChild(
      svgEl("circle", {
        class: `wc-dot-svg ${hubInCycle ? "is-cyc" : "is-hub"}`,
        cx: 18,
        cy: 26,
        r: 4.5,
        filter: "url(#wcNodeGlow)",
      }),
    );
    hubG.appendChild(
      svgEl("text", {
        class: "wc-node-name is-hub",
        x: 31,
        y: 31,
        text: truncateMiddle(displayNodeName(hub), 18),
      }),
    );
    hubG.appendChild(
      svgEl("text", {
        class: "wc-node-sub is-hub",
        x: 18,
        y: 53,
        text: `${truncateMiddle(hubSp.dir || "root", 18)} · ${hub.language || hub.kind}`,
      }),
    );
    hubG.appendChild(
      svgEl("text", {
        class: `wc-node-sub${hubInCycle ? " is-cyc" : " is-hub-stats"}`,
        x: 18,
        y: 74,
        text: `${allCallers.length} in · ${allTargets.length} out${hubInCycle ? (isTh ? " · วนซ้ำ" : " · cycle") : ""}`,
      }),
    );
    nodeGroup.appendChild(hubG);

    if (hasNoEdges) {
      nodeGroup.appendChild(
        svgEl("text", {
          class: "wc-orphan-note",
          x: hubX + hubW / 2,
          y: hubY + hubH + 34,
          "text-anchor": "middle",
          text: isTh
            ? "โหนดเดี่ยว — ไม่มีการเรียกเข้าหรือเรียกออกในผังที่กรอง"
            : "Isolated node — no incoming or outgoing links in current view",
        }),
      );
    }

    svg.appendChild(nodeGroup);

    // Clear and populate blueprint stage
    clear(svgScroll);
    svgScroll.appendChild(svg);

    if (hasMoreRow) {
      const moreRow = h("div", { class: "wc-more-bar" });
      if (allCallers.length > visCallers.length) {
        moreRow.appendChild(
          h("button", {
            type: "button",
            class: "wc-ctrl-btn",
            onClick: () => {
              showAllCallers = true;
              renderActive();
            },
            text: isTh
              ? `แสดงผู้เรียกเข้าเพิ่ม (${allCallers.length - visCallers.length})`
              : `Show more callers (+${allCallers.length - visCallers.length})`,
          }),
        );
      }
      if (allTargets.length > visTargets.length) {
        moreRow.appendChild(
          h("button", {
            type: "button",
            class: "wc-ctrl-btn",
            onClick: () => {
              showAllTargets = true;
              renderActive();
            },
            text: isTh
              ? `แสดงปลายทางเพิ่ม (${allTargets.length - visTargets.length})`
              : `Show more targets (+${allTargets.length - visTargets.length})`,
          }),
        );
      }
      svgScroll.appendChild(moreRow);
    }

    // --- Right Inspector Panel (+2px typography, Blast Radius, jump links) ---
    clear(inspector);
    const badgeInfo = statusBadgeMeta(hub.wiring_status, isTh);
    inspector.appendChild(
      h("div", { class: "wc-insp-top" }, [
        h("div", { class: "wc-badge-row" }, [
          h("span", { class: "wc-badge is-lang mono", text: (hub.language || hub.kind || "CODE").toUpperCase() }),
          hubInCycle
            ? h("span", { class: "wc-badge is-cyc mono", text: isTh ? "วงจรวน" : "CYCLE" })
            : h("span", { class: `wc-badge ${badgeInfo.cls} mono`, text: badgeInfo.label }),
          hasSelf
            ? h("span", { class: "wc-badge is-cyc mono", text: "SELF-LOOP" })
            : null,
        ]),
        h("span", { class: "wc-sel-tag mono", text: "● SELECTED" }),
      ]),
    );

    inspector.appendChild(
      h("div", { class: "wc-insp-title-block" }, [
        h("div", { class: "wc-insp-title mono", text: displayNodeName(hub), title: hub.id }),
        h("div", {
          class: "wc-insp-path mono",
          text: `${hub.file || hub.id}:${hub.line || 1}`,
          title: hub.file || hub.id,
        }),
      ]),
    );

    inspector.appendChild(
      h("div", { class: "wc-metric-grid" }, [
        h("div", { class: "wc-mbox" }, [
          h("small", { text: "FAN-IN" }),
          h("b", { class: "is-in mono", text: String(allCallers.length) }),
        ]),
        h("div", { class: "wc-mbox" }, [
          h("small", { text: "FAN-OUT" }),
          h("b", { class: "is-out mono", text: String(allTargets.length) }),
        ]),
        h("div", { class: "wc-mbox" }, [
          h("small", { text: "COMPLEX" }),
          h("b", { class: `mono${hub.complexity >= 25 ? " is-cyc" : ""}`, text: String(hub.complexity ?? 0) }),
        ]),
      ]),
    );

    const blastFill = h("div", { class: `wc-blast-fill is-${blast.tier}` });
    blastFill.style.width = `${Math.max(blast.transitive > 0 ? 6 : 0, blast.pct)}%`;
    const blastLabel =
      blast.tier === "crit"
        ? isTh ? "สูงมาก" : "CRITICAL"
        : blast.tier === "high"
          ? isTh ? "สูง" : "HIGH"
          : blast.tier === "warn"
            ? isTh ? "ปานกลาง" : "MEDIUM"
            : isTh ? "ต่ำ" : "LOW";
    inspector.appendChild(
      h("div", { class: "wc-blast-card" }, [
        h("div", { class: "wc-blast-head" }, [
          h("span", { text: isTh ? "รัศมีผลกระทบ (Blast Radius)" : "Blast Radius" }),
          h("span", {
            class: `mono wc-blast-tier is-${blast.tier}`,
            text: `${blastLabel} · ${blast.capped ? `${blast.transitive}+` : blast.transitive} ${isTh ? "โหนด" : "nodes"}`,
          }),
        ]),
        h("div", { class: "wc-blast-track" }, [blastFill]),
        h("span", {
          class: "wc-blast-note mono",
          text: isTh
            ? `กระทบตรง ${blast.direct} · ลุกลามรวม ${blast.capped ? `${blast.transitive}+` : blast.transitive} (${blast.pct}%)`
            : `Direct ${blast.direct} · Transitive ${blast.capped ? `${blast.transitive}+` : blast.transitive} (${blast.pct}%)`,
        }),
      ]),
    );

    const buildPeerList = (title: string, peers: string[], side: "in" | "out", dotCls: string) => {
      const sec = h("div", { class: "wc-peer-sec" }, [
        h("div", { class: "wc-peer-lbl" }, [
          h("i", { class: `wc-dot ${dotCls}` }),
          h("span", { text: `${title} (${peers.length})` }),
        ]),
      ]);
      if (peers.length === 0) {
        sec.appendChild(
          h("div", { class: "wc-peer-empty", text: isTh ? "ไม่มีรายการ" : "None" }),
        );
        return sec;
      }
      const list = h("div", { class: "wc-peer-list" });
      for (const pid of peers.slice(0, 24)) {
        const pn = idx.byId.get(pid);
        const psp = pn ? splitNodePath(pn) : { base: pid, dir: "" };
        const isCyc =
          side === "out"
            ? idx.cycleEdgeKeys.has(edgeKey(hub.id, pid)) || Boolean(idx.inMap.get(hub.id)?.has(pid))
            : idx.cycleEdgeKeys.has(edgeKey(pid, hub.id)) || Boolean(idx.outMap.get(hub.id)?.has(pid));
        list.appendChild(
          h("button", {
            type: "button",
            class: `wc-peer-btn ${isCyc ? "is-cyc" : side === "in" ? "is-in" : "is-out"}`,
            title: pid,
            onClick: () => selectHub(pid),
          }, [
            h("span", { class: "wc-peer-name mono", text: pn ? displayNodeName(pn) : psp.base }),
            h("span", {
              class: "wc-peer-tag mono",
              text: isCyc ? "CYCLE" : "▸",
            }),
          ]),
        );
      }
      if (peers.length > 24) {
        list.appendChild(
          h("div", {
            class: "wc-peer-empty mono",
            text: isTh ? `+ อีก ${peers.length - 24} รายการ` : `+ ${peers.length - 24} more`,
          }),
        );
      }
      sec.appendChild(list);
      return sec;
    };

    const scrollBody = h("div", { class: "wc-insp-body" });
    scrollBody.appendChild(
      buildPeerList(isTh ? "เรียกออก (Calls Out)" : "Calls Out", allTargets, "out", "is-out"),
    );
    scrollBody.appendChild(
      buildPeerList(isTh ? "ถูกเรียกโดย (Called By)" : "Called By", allCallers, "in", "is-in"),
    );
    inspector.appendChild(scrollBody);

    const summaryText = JSON.stringify(
      {
        node: hub.id,
        file: `${hub.file}:${hub.line}`,
        status: hub.wiring_status,
        cycle: hubInCycle,
        blast_transitive: blast.transitive,
        calls_out: allTargets.slice(0, 30),
        called_by: allCallers.slice(0, 30),
      },
      null,
      2,
    );

    inspector.appendChild(
      h("div", { class: "wc-insp-foot" }, [
        h("button", {
          type: "button",
          class: "wc-btn-primary",
          onClick: () => opts.onOpenFile(opts.projectRoot, hub.file, hub.line),
          text: isTh ? "เปิดไฟล์" : "Open File",
        }),
        h("button", {
          type: "button",
          class: "wc-ctrl-btn",
          onClick: () => opts.onCopy(summaryText, hubSp.base),
          text: isTh ? "คัดลอกรายชื่อ" : "Copy Links",
        }),
      ]),
    );
  }

  renderActive();
  return wrap;
}
