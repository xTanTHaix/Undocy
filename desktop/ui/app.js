// =============================================================================
// APP — shell controller: routing, theme, search, responsive mode, shortcuts.
// No framework, no build step, no CDN. Everything is a native module.
// =============================================================================

import { h, byId, clear, fmt } from "./dom.js";
import { bridge, copyText, on, emit } from "./bridge.js";
import { attachSpotlight, setPerfMode, stopAll } from "./motion.js";
import { ensureDrawer, closeDrawer, drawerOpen, bindDrawerKeys } from "./drawer.js";
import { initI18n, toggleLang, applyStaticI18n, t } from "./i18n.js";
import { attachDotMatrixThemeToggle } from "./theme_toggle.js";

let themeSwitch = null;

import { renderHome } from "./views/home.js";
import { renderOverview, noProject } from "./views/overview.js";
import { renderWiring } from "./views/wiring.js";
import { renderCallflow } from "./views/callflow.js";
import { renderContracts } from "./views/contracts.js";
import { renderAudit } from "./views/audit.js";
import { renderDiff } from "./views/diff.js";
import { renderStates } from "./views/states.js";
import { renderReports } from "./views/reports.js";

const VIEW_META = {
  home: { eyebrow: "Hub", key: "nav.home_index" },
  overview: { eyebrow: "Active project", key: "nav.overview_c4" },
  wiring: { eyebrow: "Active project", key: "nav.wiring_graph" },
  callflow: { eyebrow: "Active project", key: "nav.callflow" },
  contracts: { eyebrow: "Active project", key: "nav.data_contracts" },
  audit: { eyebrow: "Active project", key: "nav.audit_quality" },
  diff: { eyebrow: "Active project", key: "nav.diff" },
  states: { eyebrow: "Active project", key: "nav.states" },
  reports: { eyebrow: "Active project", key: "nav.raw_reports" },
};

const PROJECT_VIEWS = new Set(Object.keys(VIEW_META).filter((key) => key !== "home"));
const STORAGE_KEY = "undocy.hub.prefs";

const RENDERERS = {
  home: renderHome,
  overview: renderOverview,
  wiring: renderWiring,
  callflow: renderCallflow,
  contracts: renderContracts,
  audit: renderAudit,
  diff: renderDiff,
  states: renderStates,
  reports: renderReports,
};

const ctx = {
  view: "home",
  activeSlug: null,
  projects: [],
  status: {},
  renderToken: 0,
  disposables: [],
  params: {},
};

const prefs = loadPrefs();

// ---------------------------------------------------------------------- boot

async function boot() {
  await initI18n();
  applyStaticI18n();
  ensureDrawer();
  bindDrawerKeys();
  attachSpotlight(document);
  applyPrefs();
  applyResponsiveMode();
  wireChrome();

  const mode = await bridge.init();
  const status = await bridge.call("get_hub_status");
  ctx.status = status.ok ? status : { hub_root: "unknown", hub_fallback: false, app_version: "—" };

  byId("brand-version").textContent = ctx.status.app_version || "—";
  updateHubStatus();

  await loadProjects();
  ctx._freshProjects = true;
  const fromHash = parseHash();
  if (fromHash.slug && ctx.projects.some((project) => project.slug === fromHash.slug)) {
    ctx.activeSlug = fromHash.slug;
  } else if (ctx.projects.length) {
    ctx.activeSlug = null; // Home first: the hub is a lander, not a project app.
  }
  ctx.view = fromHash.view || "home";
  ctx.params = fromHash.params || {};

  syncNavState();
  await render();

  if (mode === "browser") {
    document.documentElement.dataset.transport = "http";
  }

  // Periodic refresh keeps a long-lived window in sync with new analyses.
  window.setInterval(() => {
    if (document.hidden) return;
    if (ctx.view === "home") {
      void loadProjects().then(() => render({ silent: true })).catch((err) => console.warn("auto-refresh failed", err));
    }
  }, 120_000);
}

async function loadProjects() {
  const res = await bridge.call("list_projects");
  ctx.projects = res.ok ? res.projects : [];
  byId("project-count").textContent = fmt.int(ctx.projects.length);
  renderProjectNav();
  renderProjectSelect();
  return ctx.projects;
}

function projectBySlug(slug) {
  return ctx.projects.find((project) => project.slug === slug) || null;
}

// ------------------------------------------------------------------ navigation

function renderProjectNav() {
  const host = byId("project-nav");
  clear(host);

  if (!ctx.projects.length) {
    host.appendChild(
      h("div", { class: "nav-item", "aria-disabled": "true" }, [
        h("span", { class: "nav-item__label text-faint", text: "No projects yet" }),
      ])
    );
    return;
  }

  for (const project of ctx.projects) {
    host.appendChild(
      h("button", {
        type: "button",
        class: "nav-item nav-item--project",
        role: "listitem",
        "data-label": project.slug,
        "aria-current": ctx.activeSlug === project.slug ? "true" : "false",
        title: `${project.slug}\n${project.original_path}`,
        onClick: () => selectProject(project.slug, { view: "overview" }),
      }, [
        h("span", { class: "nav-item__dot", "aria-hidden": "true" }),
        h("span", { class: "nav-item__label", text: project.slug }),
        h("span", { class: "nav-item__meta", text: fmt.score(project.health_score) }),
      ])
    );
  }
}

function renderProjectSelect() {
  const select = byId("project-select");
  clear(select);
  select.appendChild(h("option", { value: "", text: ctx.projects.length ? t("nav.select_project") : t("nav.no_projects") }));
  for (const project of ctx.projects) {
    select.appendChild(
      h("option", {
        value: project.slug,
        selected: ctx.activeSlug === project.slug,
        text: project.slug,
      })
    );
  }
  select.onchange = (event) => {
    const slug = event.target.value;
    if (slug) selectProject(slug, { view: "overview" });
    else {
      ctx.activeSlug = null;
      ctx.view = "home";
      syncNavState();
      void render();
    }
  };
}

function syncNavState() {
  for (const button of document.querySelectorAll("[data-view]")) {
    const view = button.dataset.view;
    const active = view === ctx.view;
    button.setAttribute("aria-current", active ? "true" : "false");
    if (PROJECT_VIEWS.has(view)) {
      button.disabled = !ctx.activeSlug;
    }
  }
  renderMobileNav();

  const meta = VIEW_META[ctx.view] || VIEW_META.home;
  byId("header-eyebrow").textContent = meta.eyebrow;
  byId("header-heading").textContent = t(meta.key);
  const select = byId("project-select");
  if (select) select.value = ctx.activeSlug || "";
  renderProjectNav();
}

function renderMobileNav() {
  const host = byId("mobile-nav");
  clear(host);
  const items = [{ id: "home", label: t("nav.home") }];
  for (const key of PROJECT_VIEWS) items.push({ id: key, label: t(VIEW_META[key].key) });
  for (const item of items) {
    const disabled = item.id !== "home" && !ctx.activeSlug;
    host.appendChild(
      h("button", {
        type: "button",
        class: "mobile-nav__btn",
        "aria-current": ctx.view === item.id ? "true" : "false",
        disabled,
        onClick: () => go(item.id),
        text: item.label,
      })
    );
  }
}

function selectProject(slug, options = {}) {
  ctx.activeSlug = slug;
  ctx.view = options.view || (ctx.view === "home" ? "overview" : ctx.view);
  updateHash();
  syncNavState();
  void render();
}

function go(view, params = {}) {
  if (PROJECT_VIEWS.has(view) && !ctx.activeSlug) {
    toast(t("status.pick_project_first"), { tone: "err" });
    return;
  }
  ctx.view = view;
  ctx.params = params;
  updateHash();
  syncNavState();
  void render();
  byId("content").scrollTop = 0;
}

// ---------------------------------------------------------------------- render

async function render(options = {}) {
  const token = ++ctx.renderToken;
  const host = byId("page");
  releaseDisposables();
  ctx.mountCallbacks = [];

  if (!options.silent) {
    clear(host);
    host.appendChild(skeleton(ctx.view));
  }

  try {
    const renderer = RENDERERS[ctx.view] || renderHome;
    const node = await renderer(ctx);
    if (token !== ctx.renderToken) return; // a newer render won
    clear(host);
    host.appendChild(node);
    // Views register canvas/graph setup here: it must run only after the node
    // is actually attached, otherwise layout measurements read 0x0.
    const pending = ctx.mountCallbacks.splice(0);
    for (const mount of pending) {
      try {
        mount();
      } catch (error) {
        console.error("mount hook failed", error);
      }
    }
    if (ctx.view === "home" || ctx.view === "overview") setPerfMode("rich");
  } catch (error) {
    console.error("render failed", error);
    if (token !== ctx.renderToken) return;
    clear(host);
    host.appendChild(
      h("div", { class: "page" }, [
        h("div", { class: "note note--err" }, [`Render failed: ${String(error?.message || error)}`]),
        h("button", { type: "button", class: "btn", onClick: () => render(), text: "Retry" }),
      ])
    );
  }
}

function skeleton(view) {
  const meta = VIEW_META[view] || VIEW_META.home;
  return h("div", { class: "page" }, [
    h("div", { class: "page__head" }, [
      h("h2", { class: "page__title", text: t(meta.key) }),
      h("span", { class: "page__sub", text: "loading…" }),
    ]),
    h("div", { class: "empty" }, [
      h("div", { class: "empty__title", text: "Reading workspace hub" }),
    ]),
  ]);
}

function releaseDisposables() {
  for (const dispose of ctx.disposables.splice(0)) {
    try {
      dispose();
    } catch (error) {
      console.error("dispose failed", error);
    }
  }
  stopAll();
}

// ---------------------------------------------------------------------- chrome

function wireChrome() {
  for (const button of document.querySelectorAll("[data-view]")) {
    if (button.tagName !== "BUTTON") continue;
    button.addEventListener("click", () => go(button.dataset.view));
  }

  byId("btn-lang")?.addEventListener("click", () => {
    toggleLang();
    applyStaticI18n();
    updateHubStatus();
    syncNavState();
    void render();
  });
  byId("btn-refresh").addEventListener("click", () => refresh({ silent: false }));
  byId("btn-theme").addEventListener("click", toggleTheme);
  byId("btn-settings").addEventListener("click", openSettings);
  byId("btn-open-hub")?.addEventListener("click", () => ctx.openHubFolder());

  const search = byId("search-input");
  search.addEventListener("input", debounce(() => runSearch(search.value), 160));
  search.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      search.value = "";
      hideSearchResults();
      search.blur();
      return;
    }
    if (event.key === "Enter") {
      const first = byId("search-results").querySelector(".search-hit");
      if (first) first.click();
    }
  });

  document.addEventListener("pointerdown", (event) => {
    if (!event.target.closest(".search")) hideSearchResults();
  });

  document.addEventListener("keydown", (event) => {
    const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName);
    if (event.key === "/" && !typing) {
      event.preventDefault();
      byId("search-input").focus();
      return;
    }
    if (event.key === "Escape" && drawerOpen()) {
      closeDrawer();
      return;
    }
    if (drawerOpen()) return;
    if (typing) return;

    if (event.key === "r" || event.key === "R") {
      event.preventDefault();
      void refresh({ silent: false });
      return;
    }
    if (event.key === "d" || event.key === "D") {
      event.preventDefault();
      toggleTheme();
      return;
    }
    if (event.key === "?") {
      event.preventDefault();
      showShortcuts();
    }
  });

  window.addEventListener("resize", debounce(applyResponsiveMode, 120));
  window.addEventListener("hashchange", () => {
    const parsed = parseHash();
    if (parsed.view && parsed.view !== ctx.view) {
      ctx.view = parsed.view;
      syncNavState();
      void render();
    }
  });

  const content = byId("content");
  content.addEventListener("scroll", () => {
    content.dataset.scrolled = content.scrollTop > 8 ? "1" : "0";
  }, { passive: true });

  byId("mobile-nav").addEventListener("click", () => {});
}

function applyResponsiveMode() {
  const width = window.innerWidth;
  const mode = width >= 1024 ? "desktop" : width >= 720 ? "compact" : "panel";
  document.body.classList.remove("mode-desktop", "mode-compact", "mode-panel");
  document.body.classList.add(`mode-${mode}`);
  document.documentElement.dataset.mode = mode;
}

// -------------------------------------------------------------------------- api surface used by views

ctx.toast = toast;
ctx.rerender = () => render();
ctx.refresh = refresh;
ctx.go = go;
ctx.selectProject = selectProject;
ctx.trackDisposable = (dispose) => {
  if (typeof dispose === "function") ctx.disposables.push(dispose);
};
/** Run `fn` once the rendered view is attached to the document. */
ctx.onMount = (fn) => {
  if (typeof fn === "function") (ctx.mountCallbacks ||= []).push(fn);
};
ctx.openHubFolder = () => openFolder(ctx.status.hub_root, "");
ctx.openReportsFolder = async (slug) => {
  await bridge.call("open_folder", { slug, kind: "reports" }).then((reply) => {
    if (!reply?.ok) {
      toast(`Cannot open folder (${reply?.error || "unsupported"})`, { tone: "err" });
    }
  });
};
ctx.openInEditor = async (file, line) => {
  if (!ctx.activeSlug) return;
  const res = await bridge.call("get_file_url", { slug: ctx.activeSlug, rel_path: file, line: line || 0 });
  if (res.ok) {
    window.open(res.url, "_blank", "noopener,noreferrer");
  } else {
    toast("Cannot build file URL", { tone: "err" });
  }
};
ctx.openViewer = (slug) => window.open(bridge.viewerUrl(slug), "_blank", "noopener,noreferrer");
ctx.openNode = (node) => {
  if (!ctx.activeSlug) return;
  // Called from places that only know a file path: resolve via search fallback.
  const target = node?.id || node?.file;
  if (!target) return;
    if (node?.id) {
      void import("./drawer.js")
        .then(({ openNode }) => openNode(ctx.activeSlug, node.id, ctx))
        .catch((err) => console.warn("openNode drawer failed", err));
      return;
    }
    void bridge.call("get_call_impact", { slug: ctx.activeSlug, target, depth: 1 })
      .then((res) => {
        if (res.ok) return import("./drawer.js").then(({ openNode }) => openNode(ctx.activeSlug, res.resolved, ctx));
        toast("Node not found", { tone: "err" });
      })
      .catch((err) => console.warn("get_call_impact failed", err));
};
ctx.copyAiContext = async (slug) => {
  const res = await bridge.call("read_report", { slug, name: "AI_CONTEXT.md" });
  if (!res.ok) {
    toast("AI_CONTEXT.md not exported yet", { tone: "err" });
    return;
  }
  const ok = await copyText(res.text);
  toast(ok ? t("status.copied", { name: "AI_CONTEXT.md" }) : t("status.clipboard_unavailable"), { tone: ok ? "" : "err" });
};
ctx.openReport = (name) => {
  if (!ctx.activeSlug) return;
  ctx.reportState = { selected: name };
  go("reports");
};

// ------------------------------------------------------------------------ search

const runSearch = debounce(async (raw) => {
  const query = String(raw || "").trim();
  if (query.length < 2) {
    hideSearchResults();
    return;
  }
  const res = await bridge.call("search", {
    query,
    slug: ctx.activeSlug || "",
    limit: 30,
  });
  if (!res.ok || !res.results.length) {
    showSearchEmpty(query);
    return;
  }
  const host = byId("search-results");
  clear(host);

  const groups = new Map();
  for (const item of res.results) {
    if (!groups.has(item.kind)) groups.set(item.kind, []);
    groups.get(item.kind).push(item);
  }
  for (const [kind, items] of groups) {
    host.appendChild(h("div", { class: "search-results__group", text: kind }));
    for (const item of items) {
      host.appendChild(
        h("button", {
          type: "button",
          class: "search-hit",
          role: "option",
          onClick: () => handleHit(item),
        }, [
          h("span", { class: "search-hit__title", text: item.title }),
          h("span", { class: "search-hit__detail", text: item.detail || "" }),
        ])
      );
    }
  }
  host.classList.remove("hidden");
}, 180);

function showSearchEmpty(query) {
  const host = byId("search-results");
  clear(host);
  host.appendChild(h("div", { class: "search-results__group", text: `no matches for "${query}"` }));
  host.classList.remove("hidden");
}

function hideSearchResults() {
  byId("search-results").classList.add("hidden");
}

function handleHit(item) {
  hideSearchResults();
  byId("search-input").value = "";
  if (item.kind === "project") {
    selectProject(item.slug, { view: "overview" });
    return;
  }
  if (item.kind === "report") {
    ctx.reportState = { selected: item.title };
    if (item.slug !== ctx.activeSlug) ctx.activeSlug = item.slug;
    go("reports");
    return;
  }
  if (item.kind === "entity") {
    if (item.slug !== ctx.activeSlug) ctx.activeSlug = item.slug;
    ctx.contractState = {
      ...(ctx.contractState || { size: 25 }),
      tab: "entities",
      page: 1,
      query: item.title || "",
    };
    go("contracts");
    return;
  }
  if (item.kind === "node" || item.kind === "secret") {
    if (item.slug !== ctx.activeSlug) ctx.activeSlug = item.slug;
    if (item.node_id) {
      go("wiring");
      void import("./drawer.js")
        .then(({ openNode }) => openNode(ctx.activeSlug, item.node_id, ctx))
        .catch((err) => console.warn("search openNode failed", err));
    } else {
      go("audit");
    }
  }
}

// ------------------------------------------------------------------------ prefs

function loadPrefs() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || "{}") || {};
  } catch {
    return {};
  }
}

function savePrefs() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    /* storage may be unavailable in hardened webviews */
  }
}

function applyPrefs() {
  const scheme = prefs.scheme === "light" ? "light" : "dark";
  const colorway = ["undocy", "spectral", "jade", "amber"].includes(prefs.colorway)
    ? prefs.colorway
    : "undocy";
  document.documentElement.dataset.scheme = scheme;
  document.documentElement.dataset.colorway = colorway;
  const themeBtn = byId("btn-theme");
  const themeCanvas = byId("theme-switch-canvas");
  if (themeBtn && themeCanvas) {
    themeSwitch = attachDotMatrixThemeToggle(themeBtn, themeCanvas, scheme);
  }
}

function toggleTheme() {
  const next = document.documentElement.dataset.scheme === "light" ? "dark" : "light";
  document.documentElement.dataset.scheme = next;
  prefs.scheme = next;
  savePrefs();
  themeSwitch?.sync(next, true);
  emit("theme", next);
}

function openSettings() {
  const dialog = h("dialog", { class: "glass dialog-panel" });
  const current = document.documentElement.dataset.colorway;

  dialog.appendChild(h("h2", { class: "dialog-panel__title", text: t("status.appearance") }));
  const row = h("div", { class: "row row--wrap" });
  for (const colorway of ["undocy", "spectral", "jade", "amber"]) {
    row.appendChild(
      h("button", {
        type: "button",
        class: "chip",
        "aria-pressed": current === colorway ? "true" : "false",
        onClick: (event) => {
          document.documentElement.dataset.colorway = colorway;
          prefs.colorway = colorway;
          savePrefs();
          for (const sibling of row.children) sibling.setAttribute("aria-pressed", "false");
          event.currentTarget.setAttribute("aria-pressed", "true");
        },
        text: colorway,
      })
    );
  }
  dialog.appendChild(row);

  dialog.appendChild(h("hr", { class: "hairline" }));
  dialog.appendChild(
    h("div", { class: "mono text-note dialog-panel__facts" }, [
      `hub: ${ctx.status.hub_root}`,
      h("br"),
      `source: ${ctx.status.hub_source} · fallback: ${String(ctx.status.hub_fallback)}`,
      h("br"),
      `projects: ${ctx.projects.length} · schema: ${ctx.status.schema_version}`,
      h("br"),
      `transport: ${bridge.mode}`,
    ])
  );

  const footer = h("div", { class: "row row--end dialog-panel__footer" }, [
    h("button", { type: "button", class: "btn", onClick: () => dialog.close(), text: t("actions.close") }),
  ]);
  dialog.appendChild(footer);
  dialog.addEventListener("close", () => dialog.remove());
  document.body.appendChild(dialog);
  dialog.showModal();
}

function showShortcuts() {
  const rows = [
    ["/", "focus search"],
    ["Esc", "close drawer / clear search"],
    ["R", "refresh registry"],
    ["D", "toggle dark / light"],
    ["Shift-click node", "shortest path"],
    ["double-click graph", "fit to view"],
    ["?", "this list"],
  ];
  void import("./drawer.js").then(({ openRecord }) => {
    openRecord({
      eyebrow: "keyboard",
      title: "Shortcuts",
      sections: [
        {
          title: "Keys",
          body: h("dl", { class: "kv" }, rows.flatMap(([key, label]) => [
            h("dt", {}, [h("span", { class: "code-inline", text: key })]),
            h("dd", { text: label }),
          ])),
        },
      ],
    });
  }).catch((err) => console.warn("shortcuts drawer failed", err));
}

// ------------------------------------------------------------------------ misc

function updateHubStatus() {
  const status = ctx.status;
  const label = byId("hub-status");
  const ok = !status.hub_fallback;
  const count = status.project_count ?? ctx.projects.length ?? 0;
  label.textContent = t(ok ? "home.hub_ok" : "home.hub_fallback", { n: count });
  const row = label.closest("[data-role='hub-status']");
  if (row) row.title = `${status.hub_root || ""}\nsource: ${status.hub_source || "?"}`;
}

async function refresh(options = {}) {
  await loadProjects();
  updateHubStatus();
  await render();
  if (!options.silent) toast(t("status.refreshed", { n: ctx.projects.length }));
}

function toast(message, options = {}) {
  const stack = byId("toast-stack");
  const node = h("div", { class: `toast${options.tone === "err" ? " toast--err" : ""}`, role: "status", text: message });
  stack.appendChild(node);
  window.setTimeout(() => {
    node.classList.add("toast--leaving");
    window.setTimeout(() => node.remove(), 260);
  }, options.duration ?? 2600);
}
ctx.toast = toast;

function openFolder(path, sub) {
  bridge.call("open_folder", { path, sub }).then((res) => {
    if (!res?.ok) toast(`Cannot open folder (${res?.error || "unsupported"})`, { tone: "err" });
  });
}

function debounce(fn, wait) {
  let timer = 0;
  return (...args) => {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => fn(...args), wait);
  };
}

function parseHash() {
  const raw = window.location.hash.replace(/^#/, "");
  if (!raw) return {};
  const [path, query] = raw.split("?");
  const [slug, view] = path.split("/");
  const params = {};
  if (query) {
    for (const [key, value] of new URLSearchParams(query)) params[key] = value;
  }
  return { slug: slug || "", view: view || "home", params };
}

function updateHash() {
  const parts = [];
  if (ctx.activeSlug) parts.push(ctx.activeSlug, ctx.view);
  else if (ctx.view !== "home") parts.push("", ctx.view);
  const next = parts.length ? `#${parts.join("/")}` : "#";
  if (window.location.hash !== next) {
    history.replaceState(null, "", next === "#" ? window.location.pathname + window.location.search : next);
  }
}

// -------------------------------------------------------------------- go live

boot().catch((error) => {
  console.error("boot failed", error);
  const host = byId("page");
  clear(host);
  host.appendChild(
    h("div", { class: "page" }, [
      h("div", { class: "note note--err" }, [`Undocy Hub failed to start: ${String(error?.message || error)}`]),
    ])
  );
});
