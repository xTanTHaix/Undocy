// =============================================================================
// GRAPH — deterministic layered canvas renderer.
// Handles pan/zoom, click-select, shift-click shortest path, and highlighting.
// No external layout library: layer assignment is a bounded BFS over import
// edges so the same IR always produces the same picture.
// =============================================================================

import { dpr, loop, motionAllowed } from "./motion.js";

const NODE_RADIUS = { min: 2.6, max: 11 };
const LABEL_BUDGET = 26;
const MAX_LAYERS = 14;

const STATUS_COLOR = {
  wired: [6, 182, 212],
  orphan_file: [251, 191, 36],
  dead_export: [248, 113, 113],
  test_only: [96, 165, 250],
  possible_dynamic: [190, 138, 255],
};

export class GraphView {
  constructor(canvas, options = {}) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.options = options;
    this.nodes = [];
    this.edges = [];
    this.byId = new Map();
    this.positions = new Map();
    this.view = { x: 0, y: 0, scale: 1 };
    this.selected = null;
    this.highlight = new Set();
    this.pathNodes = new Set();
    this.hovered = null;
    this.pointer = { x: 0, y: 0, down: false, dragged: false, startX: 0, startY: 0, originX: 0, originY: 0 };
    this.stopLoop = null;
    this.stopFlow = null;
    this.flowPhase = 0;
    this.directedPairs = new Set();
    this._bind();
    this._observeResize();
  }

  setData(nodes, edges) {
    this.nodes = nodes || [];
    this.edges = edges || [];
    this.byId = new Map(this.nodes.map((node) => [node.id, node]));
    this.directedPairs = new Set(this.edges.map((edge) => `${edge.from}\0${edge.to}`));
    this._layout();
    this.fit();
    this.draw();
  }

  destroy() {
    this.stopLoop?.();
    this.stopFlow?.();
    this.stopFlow = null;
    this.resizeObserver?.disconnect();
  }

  _syncFlowLoop() {
    const active = Boolean(this.hovered || this.selected);
    if (active && motionAllowed()) {
      if (!this.stopFlow) {
        this.stopFlow = loop(`graph-flow:${this.canvas.id || "canvas"}`, this.canvas, (dt) => {
          if (!this.hovered && !this.selected) {
            this.stopFlow = null;
            return false;
          }
          this.flowPhase = (this.flowPhase + dt * 0.00075) % 1;
          this.draw();
          return true;
        });
      }
      return;
    }
    if (this.stopFlow) {
      this.stopFlow();
      this.stopFlow = null;
    }
  }

  // ---------------------------------------------------------------- layout

  _layout() {
    const forward = new Map();
    const indeg = new Map();
    for (const node of this.nodes) {
      forward.set(node.id, []);
      indeg.set(node.id, 0);
    }
    for (const edge of this.edges) {
      if (!forward.has(edge.from) || !forward.has(edge.to)) continue;
      forward.get(edge.from).push(edge.to);
      indeg.set(edge.to, (indeg.get(edge.to) || 0) + 1);
    }

    // Entrypoints: nothing imports them, but they import something.
    let roots = this.nodes
      .filter((node) => (indeg.get(node.id) || 0) === 0 && (forward.get(node.id) || []).length > 0)
      .map((node) => node.id);
    if (!roots.length) {
      roots = this.nodes
        .slice()
        .sort((a, b) => (b.fan_out || 0) - (a.fan_out || 0))
        .slice(0, 4)
        .map((node) => node.id);
    }

    const depth = new Map();
    const queue = [];
    for (const root of roots) {
      depth.set(root, 0);
      queue.push(root);
    }
    let head = 0;
    while (head < queue.length) {
      const id = queue[head++];
      const d = depth.get(id) || 0;
      if (d >= MAX_LAYERS) continue;
      for (const next of forward.get(id) || []) {
        if (depth.has(next)) continue;
        depth.set(next, d + 1);
        queue.push(next);
      }
    }
    // Unreachable nodes go to the tail layer so they stay visible.
    for (const node of this.nodes) {
      if (!depth.has(node.id)) depth.set(node.id, MAX_LAYERS);
    }

    const layers = new Map();
    for (const node of this.nodes) {
      const d = depth.get(node.id) || 0;
      if (!layers.has(d)) layers.set(d, []);
      layers.get(d).push(node);
    }

    // Large repos collapse into a handful of very tall layers, which reads as a
    // single unreadable column. Wrap each layer into sub-columns instead so the
    // overall shape stays roughly square.
    const layerKeys = [...layers.keys()].sort((a, b) => a - b);
    const total = this.nodes.length;
    const maxPerColumn = Math.max(6, Math.round(Math.sqrt(total) * 0.9));

    const positions = new Map();
    const colGap = 172;
    const rowGap = 30;
    const subColGap = colGap * 0.55;

    let columnCount = 0;
    const columnOffsets = new Map();

    for (const key of layerKeys) {
      const group = layers.get(key);
      group.sort((a, b) => (b.fan_in || 0) - (a.fan_in || 0) || a.id.localeCompare(b.id));
      const subColumns = Math.max(1, Math.ceil(group.length / maxPerColumn));
      const rows = Math.ceil(group.length / subColumns);

      columnOffsets.set(key, columnCount);
      group.forEach((node, index) => {
        const sub = Math.floor(index / rows);
        const row = index % rows;
        positions.set(node.id, {
          x: (columnCount + sub) * subColGap,
          y: row * rowGap,
        });
      });
      columnCount += subColumns;
    }

    // Vertically center each sub-column so the plot has a stable middle axis.
    const tallest = Math.max(
      1,
      ...layerKeys.map((key) => {
        const group = layers.get(key);
        const subColumns = Math.max(1, Math.ceil(group.length / maxPerColumn));
        return Math.ceil(group.length / subColumns);
      })
    );
    for (const key of layerKeys) {
      const group = layers.get(key);
      const subColumns = Math.max(1, Math.ceil(group.length / maxPerColumn));
      const rows = Math.ceil(group.length / subColumns);
      const offset = ((tallest - rows) * rowGap) / 2;
      for (const node of group) {
        const pos = positions.get(node.id);
        if (pos) pos.y += offset;
      }
    }

    // Radius by degree so hubs read instantly.
    for (const node of this.nodes) {
      const degree = (node.fan_in || 0) + (node.fan_out || 0);
      const ratio = Math.min(1, degree / 24);
      node._r = NODE_RADIUS.min + (NODE_RADIUS.max - NODE_RADIUS.min) * ratio;
      node._pos = positions.get(node.id) || { x: 0, y: 0 };
    }
    this.positions = positions;
    this.bounds = this._computeBounds();
  }

  _computeBounds() {
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const node of this.nodes) {
      const { x, y } = node._pos;
      if (x < minX) minX = x;
      if (y < minY) minY = y;
      if (x > maxX) maxX = x;
      if (y > maxY) maxY = y;
    }
    if (!Number.isFinite(minX)) return { minX: 0, minY: 0, maxX: 1, maxY: 1 };
    return { minX, minY, maxX, maxY };
  }

  // ------------------------------------------------------------------ view

  // Leave room for the legend and the hint so nodes never sit underneath them.
  fit() {
    const rect = this.canvas.getBoundingClientRect();
    const width = Math.max(rect.width, 1);
    const height = Math.max(rect.height, 1);
    const padX = 56;
    const padTop = 36;
    const padBottom = 64;
    const spanX = Math.max(this.bounds.maxX - this.bounds.minX, 1);
    const spanY = Math.max(this.bounds.maxY - this.bounds.minY, 1);
    const scale = Math.min((width - padX * 2) / spanX, (height - padTop - padBottom) / spanY, 1.4);
    const clampedScale = Math.max(0.08, Math.min(scale, 2.2));
    this.view.scale = clampedScale;
    this.view.x = (width - spanX * clampedScale) / 2 - this.bounds.minX * clampedScale;
    this.view.y = padTop + (height - padTop - padBottom - spanY * clampedScale) / 2 - this.bounds.minY * clampedScale;
    this.draw();
  }

  zoomAt(factor, clientX, clientY) {
    const rect = this.canvas.getBoundingClientRect();
    const cx = clientX - rect.left;
    const cy = clientY - rect.top;
    const worldX = (cx - this.view.x) / this.view.scale;
    const worldY = (cy - this.view.y) / this.view.scale;
    const next = Math.max(0.05, Math.min(4, this.view.scale * factor));
    this.view.scale = next;
    this.view.x = cx - worldX * next;
    this.view.y = cy - worldY * next;
    this.draw();
  }

  // ---------------------------------------------------------------- events

  _bind() {
    const canvas = this.canvas;

    canvas.addEventListener("wheel", (event) => {
      event.preventDefault();
      const factor = event.deltaY > 0 ? 0.88 : 1.14;
      this.zoomAt(factor, event.clientX, event.clientY);
    }, { passive: false });

    canvas.addEventListener("pointerdown", (event) => {
      if (event.button !== 0) return;
      this.pointer.down = true;
      this.pointer.dragged = false;
      this.pointer.startX = event.clientX;
      this.pointer.startY = event.clientY;
      this.pointer.originX = this.view.x;
      this.pointer.originY = this.view.y;
      canvas.setPointerCapture(event.pointerId);
    });

    canvas.addEventListener("pointermove", (event) => {
      const rect = canvas.getBoundingClientRect();
      this.pointer.x = event.clientX - rect.left;
      this.pointer.y = event.clientY - rect.top;
      if (this.pointer.down) {
        const dx = event.clientX - this.pointer.startX;
        const dy = event.clientY - this.pointer.startY;
        if (Math.abs(dx) + Math.abs(dy) > 3) {
          this.pointer.dragged = true;
          canvas.dataset.dragging = "true";
          this.view.x = this.pointer.originX + dx;
          this.view.y = this.pointer.originY + dy;
          this.draw();
          return;
        }
      }
      const hit = this._hitTest(this.pointer.x, this.pointer.y);
      if (hit !== this.hovered) {
        this.hovered = hit;
        canvas.dataset.hover = hit ? "true" : "false";
        this.options.onHover?.(hit ? this.byId.get(hit) : null);
        this._syncFlowLoop();
        this.draw();
      }
    });

    const end = (event) => {
      if (!this.pointer.down) return;
      this.pointer.down = false;
      canvas.dataset.dragging = "false";
      try {
        canvas.releasePointerCapture(event.pointerId);
      } catch {
        /* pointer already released */
      }
      if (this.pointer.dragged) return;
      const rect = canvas.getBoundingClientRect();
      const x = event.clientX - rect.left;
      const y = event.clientY - rect.top;
      const hit = this._hitTest(x, y);
      if (hit) {
        this.options.onSelect?.(hit, { shift: event.shiftKey, meta: event.metaKey || event.ctrlKey });
      } else {
        this.options.onSelect?.(null, { blank: true });
      }
    };
    canvas.addEventListener("pointerup", end);
    canvas.addEventListener("pointercancel", end);

    canvas.addEventListener("dblclick", () => this.fit());
  }

  _observeResize() {
    if (typeof ResizeObserver === "undefined") return;
    this.resizeObserver = new ResizeObserver(() => {
      this._resizeCanvas();
      this.draw();
    });
    this.resizeObserver.observe(this.canvas);
    this._resizeCanvas();
  }

  _resizeCanvas() {
    const rect = this.canvas.getBoundingClientRect();
    const ratio = dpr();
    this.canvas.width = Math.max(1, Math.floor(rect.width * ratio));
    this.canvas.height = Math.max(1, Math.floor(rect.height * ratio));
    this.ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    this.width = rect.width;
    this.height = rect.height;
  }

  _hitTest(x, y) {
    const worldX = (x - this.view.x) / this.view.scale;
    const worldY = (y - this.view.y) / this.view.scale;
    const tolerance = 9 / this.view.scale;
    let best = null;
    let bestDistance = Infinity;
    for (const node of this.nodes) {
      const dx = node._pos.x - worldX;
      const dy = node._pos.y - worldY;
      const distance = Math.hypot(dx, dy);
      if (distance <= node._r + tolerance && distance < bestDistance) {
        best = node.id;
        bestDistance = distance;
      }
    }
    return best;
  }

  focus(nodeId) {
    const node = this.byId.get(nodeId);
    if (!node) return;
    const rect = this.canvas.getBoundingClientRect();
    this.view.x = rect.width / 2 - node._pos.x * this.view.scale;
    this.view.y = rect.height / 2 - node._pos.y * this.view.scale;
    this.selected = nodeId;
    this.draw();
  }

  setPath(ids) {
    this.pathNodes = new Set(ids || []);
    this.draw();
  }

  setHighlight(ids) {
    this.highlight = new Set(ids || []);
    this.draw();
  }

  setSelected(nodeId) {
    this.selected = nodeId;
    this._syncFlowLoop();
    this.draw();
  }

  // ------------------------------------------------------------------ draw

  draw() {
    if (!this.ctx || !this.width) this._resizeCanvas();
    const ctx = this.ctx;
    const { x, y, scale } = this.view;

    ctx.clearRect(0, 0, this.width, this.height);
    ctx.save();
    ctx.translate(x, y);
    ctx.scale(scale, scale);

    const hasPath = this.pathNodes.size > 1;
    const pathEdges = new Set();
    if (hasPath) {
      const ids = [...this.pathNodes];
      for (let i = 0; i < ids.length - 1; i++) {
        pathEdges.add(`${ids[i]}->${ids[i + 1]}`);
        pathEdges.add(`${ids[i + 1]}->${ids[i]}`);
      }
    }

    // edges first
    const focusId = this.hovered || this.selected;
    const connected = new Set();
    const outPeers = new Set();
    const inPeers = new Set();
    const mutualPeers = new Set();
    const activeEdges = [];
    if (focusId) {
      connected.add(focusId);
    }
    const hasFocus = Boolean(focusId);

    const drawBezier = (from, to, curve) => {
      ctx.beginPath();
      ctx.moveTo(from._pos.x, from._pos.y);
      ctx.bezierCurveTo(
        from._pos.x + curve, from._pos.y,
        to._pos.x - curve, to._pos.y,
        to._pos.x, to._pos.y
      );
    };

    const bezierPoint = (from, to, curve, t) => {
      const u = 1 - t;
      const p0x = from._pos.x, p0y = from._pos.y;
      const p1x = from._pos.x + curve, p1y = from._pos.y;
      const p2x = to._pos.x - curve, p2y = to._pos.y;
      const p3x = to._pos.x, p3y = to._pos.y;
      return {
        x: u * u * u * p0x + 3 * u * u * t * p1x + 3 * u * t * t * p2x + t * t * t * p3x,
        y: u * u * u * p0y + 3 * u * u * t * p1y + 3 * u * t * t * p2y + t * t * t * p3y,
      };
    };

    const drawArrowhead = (from, to, curve, color) => {
      const tip = bezierPoint(from, to, curve, 0.96);
      const prev = bezierPoint(from, to, curve, 0.91);
      const angle = Math.atan2(tip.y - prev.y, tip.x - prev.x);
      const size = Math.max(5.5, 8.5 / scale);
      ctx.save();
      ctx.translate(tip.x, tip.y);
      ctx.rotate(angle);
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.lineTo(-size, -size * 0.55);
      ctx.lineTo(-size, size * 0.55);
      ctx.closePath();
      ctx.fill();
      ctx.restore();
    };

    ctx.lineWidth = Math.max(0.6, 1 / scale);
    for (const edge of this.edges) {
      const from = this.byId.get(edge.from);
      const to = this.byId.get(edge.to);
      if (!from || !to) continue;
      const isPath = pathEdges.has(`${edge.from}->${edge.to}`);
      const dim = hasPath && !isPath;
      const touchesOut = hasFocus && edge.from === focusId;
      const touchesIn = hasFocus && edge.to === focusId;
      const touchesFocus = touchesOut || touchesIn;
      if (touchesFocus) {
        connected.add(edge.from);
        connected.add(edge.to);
        const isMutual =
          edge.in_cycle ||
          (touchesOut && touchesIn) ||
          this.directedPairs.has(`${edge.to}\0${edge.from}`);
        if (isMutual) {
          if (touchesOut) mutualPeers.add(edge.to);
          if (touchesIn) mutualPeers.add(edge.from);
        } else if (touchesOut) {
          outPeers.add(edge.to);
        } else {
          inPeers.add(edge.from);
        }
        activeEdges.push({ edge, from, to, touchesOut, touchesIn, isMutual });
        continue;
      }
      const span = Math.abs(to._pos.x - from._pos.x);
      const curve = Math.min(70, 18 + span * 0.16);
      drawBezier(from, to, curve);
      if (isPath) {
        ctx.strokeStyle = "rgba(165, 243, 252, 0.95)";
        ctx.lineWidth = Math.max(1.6, 2.4 / scale);
      } else if (edge.in_cycle) {
        const alpha = hasFocus ? 0.04 : dim ? 0.12 : 0.55;
        ctx.strokeStyle = `rgba(248,113,113,${alpha})`;
        ctx.lineWidth = Math.max(0.8, 1.2 / scale);
        ctx.setLineDash([4 / scale, 3 / scale]);
      } else if (edge.kind === "pyo3_link" || edge.kind === "http_bridge") {
        const alpha = hasFocus ? 0.04 : dim ? 0.12 : 0.6;
        ctx.strokeStyle = `rgba(190,138,255,${alpha})`;
      } else {
        const alpha = hasFocus ? 0.02 : dim ? 0.05 : 0.17;
        ctx.strokeStyle = `rgba(148,163,184,${alpha})`;
      }
      ctx.stroke();
      ctx.setLineDash([]);
    }

    // Active hovered/selected directional light streams render on top of everything.
    for (const item of activeEdges) {
      const { from, to, touchesOut, isMutual } = item;
      const span = Math.abs(to._pos.x - from._pos.x);
      const curve = Math.min(70, 18 + span * 0.16);
      const color = isMutual ? "#fb7185" : touchesOut ? "#fbbf24" : "#38bdf8";
      const glow = isMutual
        ? "rgba(251, 113, 133, 0.35)"
        : touchesOut
          ? "rgba(251, 191, 36, 0.35)"
          : "rgba(56, 189, 248, 0.35)";

      // Soft outer glow
      drawBezier(from, to, curve);
      ctx.strokeStyle = glow;
      ctx.lineWidth = Math.max(3.5, 6 / scale);
      ctx.setLineDash([]);
      ctx.stroke();

      // Animated dashed core flowing source -> target
      drawBezier(from, to, curve);
      ctx.strokeStyle = color;
      ctx.lineWidth = Math.max(1.5, 2.3 / scale);
      const dashA = 10 / scale;
      const dashB = 7 / scale;
      ctx.setLineDash([dashA, dashB]);
      ctx.lineDashOffset = -this.flowPhase * (dashA + dashB) * 3;
      ctx.stroke();
      ctx.setLineDash([]);

      // Moving luminous pulse bead
      if (motionAllowed()) {
        const pulse = bezierPoint(from, to, curve, this.flowPhase);
        ctx.beginPath();
        ctx.arc(pulse.x, pulse.y, Math.max(2.6, 4.2 / scale), 0, Math.PI * 2);
        ctx.fillStyle = "#fefce8";
        ctx.fill();
      }

      drawArrowhead(from, to, curve, color);
    }

    // nodes
    for (const node of this.nodes) {
      const dim = hasPath && !this.pathNodes.has(node.id);
      const rgb = STATUS_COLOR[node.wiring_status] || [148, 163, 184];
      const isSelected = this.selected === node.id;
      const isHovered = this.hovered === node.id;
      const isPath = this.pathNodes.has(node.id);
      const mutedByFocus = hasFocus && !connected.has(node.id) && !isSelected && !isHovered;

      ctx.beginPath();
      ctx.arc(node._pos.x, node._pos.y, node._r + (isSelected ? 2.5 : 0), 0, Math.PI * 2);
      const alpha = mutedByFocus ? 0.12 : dim ? 0.12 : isPath || isSelected ? 0.95 : 0.72;
      ctx.fillStyle = `rgba(${rgb.join(",")}, ${alpha})`;
      ctx.fill();

      if (node.runtime_verified) {
        ctx.beginPath();
        ctx.arc(node._pos.x, node._pos.y, node._r + 2.6, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(52, 211, 153, ${dim ? 0.1 : 0.7})`;
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      if (isSelected || isHovered) {
        ctx.beginPath();
        ctx.arc(node._pos.x, node._pos.y, node._r + 5, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(254, 240, 138, 0.95)";
        ctx.lineWidth = 1.6 / this.view.scale;
        ctx.stroke();
      } else if (hasFocus && mutualPeers.has(node.id)) {
        ctx.beginPath();
        ctx.arc(node._pos.x, node._pos.y, node._r + 3.2, 0, Math.PI * 2);
        ctx.strokeStyle = "#fb7185";
        ctx.lineWidth = 1.4 / this.view.scale;
        ctx.stroke();
      } else if (hasFocus && outPeers.has(node.id)) {
        ctx.beginPath();
        ctx.arc(node._pos.x, node._pos.y, node._r + 3.2, 0, Math.PI * 2);
        ctx.strokeStyle = "#fbbf24";
        ctx.lineWidth = 1.4 / this.view.scale;
        ctx.stroke();
      } else if (hasFocus && inPeers.has(node.id)) {
        ctx.beginPath();
        ctx.arc(node._pos.x, node._pos.y, node._r + 3.2, 0, Math.PI * 2);
        ctx.strokeStyle = "#38bdf8";
        ctx.lineWidth = 1.4 / this.view.scale;
        ctx.stroke();
      }
    }

    // Labels: only the top-degree nodes, and only when they do not collide.
    // At a zoomed-out fit a 247-node graph has no room for 26 labels, so we
    // measure each candidate and skip any that would overlap an accepted one.
    const ranked = [...this.nodes]
      .sort((a, b) => (b.fan_in || 0) + (b.fan_out || 0) - ((a.fan_in || 0) + (a.fan_out || 0)))
      .slice(0, LABEL_BUDGET);
    const labelSet = new Set(ranked.map((node) => node.id));
    if (this.selected) labelSet.add(this.selected);
    if (this.hovered) labelSet.add(this.hovered);

    const fontPx = Math.max(8, 11 / this.view.scale);
    ctx.font = `${fontPx}px "Cascadia Code", Consolas, ui-monospace, monospace`;
    ctx.textBaseline = "middle";

    const placed = [];
    const overlaps = (box) =>
      placed.some(
        (other) =>
          box.x < other.x + other.w &&
          box.x + box.w > other.x &&
          box.y < other.y + other.h &&
          box.y + box.h > other.y
      );

    for (const node of this.nodes) {
      const pinned = this.selected === node.id || this.hovered === node.id;
      if (!labelSet.has(node.id)) continue;
      const dim = hasPath && !this.pathNodes.has(node.id);
      if (dim) continue;

      const label = node.label.split("/").pop() || node.label;
      const text = label.length > 28 ? `${label.slice(0, 27)}…` : label;
      const width = ctx.measureText(text).width;
      const box = {
        x: node._pos.x + node._r + 5,
        y: node._pos.y - fontPx * 0.6,
        w: width,
        h: fontPx * 1.2,
      };

      // Selected/hovered labels always win; the rest yield to avoid clutter.
      if (!pinned && overlaps(box)) continue;
      if (pinned) {
        for (let i = placed.length - 1; i >= 0; i--) {
          const other = placed[i];
          const clash =
            box.x < other.x + other.w &&
            box.x + box.w > other.x &&
            box.y < other.y + other.h &&
            box.y + box.h > other.y;
          if (clash) placed.splice(i, 1);
        }
      }
      placed.push(box);

      ctx.fillStyle = "rgba(7, 11, 18, 0.78)";
      ctx.fillRect(box.x - 3, box.y - 1, box.w + 6, box.h + 2);
      ctx.fillStyle = this.selected === node.id || this.hovered === node.id
        ? "rgba(246,248,253,1)"
        : "rgba(228,234,248,0.82)";
      ctx.fillText(text, box.x, node._pos.y);
    }

    ctx.restore();
  }

  /** Optional slow shimmer so the graph feels alive without stealing frames. */
  startIdleShimmer() {
    if (this.stopLoop || !motionAllowed()) return;
    this.stopLoop = loop(`graph:${this.canvas.id || "canvas"}`, this.canvas, () => {
      if (this.pointer.down) return;
      this.draw();
      return false; // single pass; the canvas is static otherwise
    });
  }
}
