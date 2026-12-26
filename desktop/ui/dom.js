// =============================================================================
// DOM BUILDER — the only way this UI creates nodes.
// `textContent` only. Markup-injection sinks are refused by construction:
// passing an `html`-style attribute throws instead of silently rendering.
// Anything that looks like markup is rendered as literal text on purpose.
// =============================================================================

/**
 * Create an element.
 * @param {string} tag
 * @param {object} [attrs] - `class`, `text`, `html` (rejected), `on*`, dataset, aria-*, plain attrs
 * @param {Array<Node|string|null|undefined>} [children]
 */
export function h(tag, attrs = {}, children = []) {
  const el = document.createElement(tag);

  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;

    if (key === "class" || key === "className") {
      el.className = String(value);
      continue;
    }
    if (key === "text") {
      el.textContent = String(value);
      continue;
    }
    // Styles are banned outright: the shell's CSP forbids inline styles, and
    // this also closes the CSSOM as an injection channel.
    if (key === "style") {
      throw new Error("inline styles are not allowed; use a CSS class");
    }
    if (key === "dataset" && typeof value === "object") {
      for (const [prop, val] of Object.entries(value)) {
        if (val === null || val === undefined) continue;
        el.dataset[prop] = String(val);
      }
      continue;
    }
    if (key.startsWith("on") && typeof value === "function") {
      el.addEventListener(key.slice(2).toLowerCase(), value);
      continue;
    }
    // Explicitly refuse anything that would inject markup.
    if (key === "innerHTML" || key === "outerHTML" || key === "html") {
      throw new Error(`innerHTML-style attribute rejected: ${key}`);
    }

    el.setAttribute(key, value === true ? "" : String(value));
  }

  appendAll(el, children);
  return el;
}

export function appendAll(parent, children) {
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) {
      appendAll(parent, child);
      continue;
    }
    if (child instanceof Node) {
      parent.appendChild(child);
      continue;
    }
    parent.appendChild(document.createTextNode(String(child)));
  }
  return parent;
}

export function frag(children) {
  return appendAll(document.createDocumentFragment(), children);
}

export function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

export function svg(tag, attrs = {}, children = []) {
  // Build with the SVG namespace directly; no string-based markup is involved.
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "text") {
      el.textContent = String(value);
      continue;
    }
    el.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined || child === false) continue;
    if (child instanceof Node) el.appendChild(child);
    else el.appendChild(document.createTextNode(String(child)));
  }
  return el;
}

export function byId(id) {
  return document.getElementById(id);
}

/**
 * Horizontal meter built from SVG primitives.
 * The value travels as an SVG attribute, so no inline style or CSSOM is used.
 * @param {number} value 0..100
 * @param {string} [tone] ok|warn|err|info|accent
 * @param {boolean} [thin]
 */
export function bar(value, tone = "accent", thin = false) {
  const clamped = Math.max(0, Math.min(100, Number(value) || 0));
  const height = thin ? 5 : 6;
  const svgEl = svg("svg", {
    class: `bar${thin ? " bar--thin" : ""}`,
    viewBox: `0 0 100 ${height}`,
    preserveAspectRatio: "none",
    role: "img",
    "aria-label": `${Math.round(clamped)} percent`,
  }, [
    svg("rect", { class: "bar__track", x: "0", y: "0", width: "100", height: String(height), rx: String(height / 2) }),
    clamped > 0
      ? svg("rect", {
          class: `bar__fill bar__fill--${tone}`,
          x: "0",
          y: "0",
          width: String(clamped),
          height: String(height),
          rx: String(height / 2),
        })
      : null,
  ]);
  return svgEl;
}

/** Format helpers shared by views. */
export const fmt = {
  int(value) {
    const n = Number(value);
    return Number.isFinite(n) ? n.toLocaleString("en-US") : "0";
  },
  bytes(value) {
    const n = Number(value);
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  },
  delta(value) {
    if (value === null || value === undefined) return "baseline";
    const n = Number(value);
    if (!Number.isFinite(n) || n === 0) return "0";
    return n > 0 ? `+${n}` : `${n}`;
  },
  stamp(value) {
    if (!value) return "—";
    return String(value).replace("T", " ").replace("Z", " UTC");
  },
  score(value) {
    const n = Number(value);
    return Number.isFinite(n) ? String(n) : "0";
  },
};

/** Derive a coarse quality tier used for tints. */
export function scoreTint(score) {
  const n = Number(score) || 0;
  if (n >= 80) return "ok";
  if (n >= 60) return "accent";
  if (n >= 40) return "warn";
  return "err";
}

export function severityTint(severity) {
  switch (String(severity || "").toLowerCase()) {
    case "high":
    case "critical":
      return "err";
    case "medium":
    case "moderate":
      return "warn";
    case "low":
      return "info";
    default:
      return "accent";
  }
}
