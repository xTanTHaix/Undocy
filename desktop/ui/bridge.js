// =============================================================================
// BRIDGE — one async call surface over two transports.
//   native : pywebview js_api (window.pywebview.api)
//   browser: fetch('/api/<method>?t=<token>')
// The UI never touches the filesystem itself, so the backend keeps every
// security check in one place.
// =============================================================================

const TOKEN_KEY = "t";

export function sessionToken() {
  const params = new URLSearchParams(window.location.search);
  return params.get(TOKEN_KEY) || "";
}

function apiUrl(method, params) {
  const query = new URLSearchParams();
  const token = sessionToken();
  if (token) query.set("t", token);
  for (const [key, value] of Object.entries(params || {})) {
    if (value === null || value === undefined || value === "") continue;
    if (Array.isArray(value)) {
      if (!value.length) continue;
      query.set(key, value.join(","));
      continue;
    }
    query.set(key, String(value));
  }
  const qs = query.toString();
  return `/api/${method}${qs ? `?${qs}` : ""}`;
}

class Bridge {
  constructor() {
    this.mode = "http";
    this.ready = null;
    this._pendingExport = null;
  }

  init(timeoutMs = 1200) {
    if (this.ready) return this.ready;
    this.ready = new Promise((resolve) => {
      let settled = false;
      const finish = (mode) => {
        if (settled) return;
        settled = true;
        this.mode = mode;
        resolve(mode);
      };
      const probe = () => {
        if (window.pywebview?.api && typeof window.pywebview.api.get_hub_status === "function") {
          finish("native");
          return true;
        }
        return false;
      };
      if (probe()) return;

      // pywebview injects its object before the app script runs. If it is not
      // there at all this is a plain browser, so do not burn the timeout.
      if (!("pywebview" in window)) {
        window.setTimeout(() => {
          if (!probe()) finish("http");
        }, 30);
        return;
      }
      window.addEventListener("pywebviewready", () => probe(), { once: false });
      window.setTimeout(() => {
        if (!settled) finish(probe() ? "native" : "http");
      }, timeoutMs);
    });
    return this.ready;
  }

  /** @returns {Promise<any>} */
  async call(method, params = {}) {
    await this.init();
    if (this.mode === "native") {
      const api = window.pywebview?.api;
      if (api && typeof api[method] === "function") {
        try {
          return await api[method](params);
        } catch (error) {
          return { ok: false, error: "bridge_error", detail: String(error) };
        }
      }
    }
    try {
      const response = await fetch(apiUrl(method, params), {
        method: "GET",
        headers: { Accept: "application/json" },
        cache: "no-store",
        credentials: "same-origin",
      });
      if (!response.ok) {
        return { ok: false, error: `http_${response.status}` };
      }
      return await response.json();
    } catch (error) {
      return { ok: false, error: "network_error", detail: String(error) };
    }
  }

  /** URL for an embedded report asset (viewer). */
  viewerUrl(slug, options = {}) {
    const base = `/w/${encodeURIComponent(slug)}/reports/index.html`;
    if (!options.embed) return base;
    const qs = new URLSearchParams({ embed: "1" });
    if (options.theme === "light" || options.theme === "dark") qs.set("theme", options.theme);
    return `${base}?${qs.toString()}`;
  }

  /** App mode is read at boot so views can skip heavy work on narrow panels. */
  shellMode() {
    if (window.pywebview) return "native";
    return "browser";
  }
}

export const bridge = new Bridge();

// ------------------------------------------------------------------ clipboard

export async function copyText(text) {
  if (!text) return false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to the legacy path */
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.className = "sr-copy-buffer";
    area.setAttribute("readonly", "");
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

// --------------------------------------------------------------------- events

const listeners = new Map();

export function on(event, handler) {
  const set = listeners.get(event) || new Set();
  set.add(handler);
  listeners.set(event, set);
  return () => set.delete(handler);
}

export function emit(event, payload) {
  for (const handler of listeners.get(event) || []) {
    try {
      handler(payload);
    } catch (error) {
      console.error(`listener for "${event}" failed`, error);
    }
  }
}
