// =============================================================================
// MERMAID STATE — a tiny, bounded `stateDiagram-v2` to SVG renderer.
// No Mermaid dependency: we only support the subset the analyzer emits
// (states, transitions, [*] start/end) and refuse anything larger than a cap.
// =============================================================================

import { svg, h } from "./dom.js";

const MAX_STATES = 60;

/**
 * Parse `stateDiagram-v2` lines into nodes and edges.
 * Unsupported lines are collected so the UI can show the raw source instead.
 */
export function parseStateDiagram(source) {
  const text = String(source || "");
  const nodes = new Map();
  const edges = [];
  const unsupported = [];

  const addNode = (raw) => {
    const id = raw.trim().replace(/^state\s+/, "").replace(/\s*\{.*$/, "").replace(/["']/g, "");
    if (!id) return null;
    const key = id.replace(/[^\w.*\-:]/g, "_");
    if (!nodes.has(key)) nodes.set(key, { id: key, label: id });
    return key;
  };

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("%%") || line.startsWith("stateDiagram")) continue;
    if (line === "}" || line === "{") continue;
    if (line.startsWith("note ") || line.startsWith("direction ")) {
      unsupported.push(line);
      continue;
    }
    if (line.includes("-->")) {
      const [left, rightRaw] = line.split("-->");
      const right = rightRaw.split(":").slice(-1)[0] || rightRaw;
      const from = addNode(left.trim());
      const to = addNode(right.trim());
      if (from && to) {
        const rest = rightRaw.includes(":") ? rightRaw.split(":").slice(0, -1).join(":") : "";
        edges.push({ from, to, label: rest.trim() });
      }
      continue;
    }
    if (line.startsWith("state ") || /^[A-Za-z_][\w\-]*$/.test(line)) {
      addNode(line);
      continue;
    }
    unsupported.push(line);
  }

  return { nodes: [...nodes.values()], edges, unsupported };
}

/** Render a compact circular layout. Returns a DOM node. */
export function renderStateDiagram(source) {
  const parsed = parseStateDiagram(source);
  if (!parsed.nodes.length) {
    return {
      ok: false,
      reason: "empty",
      element: h("div", { class: "empty" }, [
        h("div", { class: "empty__title", text: "No states parsed" }),
        h("div", { class: "empty__detail", text: "The session produced no stateDiagram-v2 body." }),
      ]),
    };
  }
  if (parsed.nodes.length > MAX_STATES) {
    return {
      ok: false,
      reason: "too_large",
      parsed,
      element: h("div", { class: "empty" }, [
        h("div", { class: "empty__title", text: `${parsed.nodes.length} states — too many to draw` }),
        h("div", { class: "empty__detail", text: `Rendering is capped at ${MAX_STATES}. Use "Copy Mermaid" for the full source.` }),
      ]),
    };
  }

  const width = 620;
  const height = 380;
  const cx = width / 2;
  const cy = height / 2;
  const radius = Math.min(width, height) * 0.34;

  const positions = new Map();
  parsed.nodes.forEach((node, index) => {
    const angle = (Math.PI * 2 * index) / parsed.nodes.length - Math.PI / 2;
    positions.set(node.id, {
      x: cx + Math.cos(angle) * radius,
      y: cy + Math.sin(angle) * radius,
      start: node.id === "__start" || node.label === "[*]" && index === 0,
    });
  });

  const edgeNodes = [];
  const nodeNodes = [];

  for (const edge of parsed.edges) {
    const from = positions.get(edge.from);
    const to = positions.get(edge.to);
    if (!from || !to) continue;
    const mx = (from.x + to.x) / 2;
    const my = (from.y + to.y) / 2 - 26;
    edgeNodes.push(
      svg("path", {
        d: `M ${from.x.toFixed(1)} ${from.y.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${to.x.toFixed(1)} ${to.y.toFixed(1)}`,
        fill: "none",
        stroke: "rgba(6,182,212,0.55)",
        "stroke-width": "1.3",
        "marker-end": "url(#state-arrow)",
      })
    );
    if (edge.label) {
      edgeNodes.push(
        svg("text", {
          x: mx.toFixed(1),
          y: (my + 4).toFixed(1),
          "text-anchor": "middle",
          fill: "rgba(228,234,248,0.55)",
          "font-size": "8.5",
          "font-family": "var(--font-mono)",
          text: edge.label.slice(0, 22),
        })
      );
    }
  }

  for (const node of parsed.nodes) {
    const pos = positions.get(node.id);
    const label = node.label.length > 18 ? `${node.label.slice(0, 17)}…` : node.label;
    nodeNodes.push(
      svg("circle", {
        cx: pos.x.toFixed(1),
        cy: pos.y.toFixed(1),
        r: "7",
        fill: "rgba(6,182,212,0.9)",
      })
    );
    nodeNodes.push(
      svg("text", {
        x: pos.x.toFixed(1),
        y: (pos.y + 20).toFixed(1),
        "text-anchor": "middle",
        fill: "rgba(246,248,253,0.85)",
        "font-size": "9",
        "font-family": "var(--font-mono)",
        text: label,
      })
    );
  }

  const element = h("div", { class: "radar-wrap" }, [
    svg("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": "State machine diagram" }, [
      svg("defs", {}, [
        svg("marker", { id: "state-arrow", markerWidth: "7", markerHeight: "7", refX: "6", refY: "3.5", orient: "auto" }, [
          svg("path", { d: "M0,0 L7,3.5 L0,7 z", fill: "rgba(6,182,212,0.8)" }),
        ]),
      ]),
      ...edgeNodes,
      ...nodeNodes,
    ]),
  ]);

  return { ok: true, parsed, element };
}
