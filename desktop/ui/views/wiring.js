// =============================================================================
// WIRING GRAPH — two surfaces:
//   1. the generated report viewer (embedded, same-origin, redundant tabs hidden)
//   2. our own scope-switchable canvas graph with chips + shift-click path
// =============================================================================

import { h, fmt } from "../dom.js";
import { bridge, on } from "../bridge.js";
import { GraphView } from "../graph.js";
import { openNode, openPath } from "../drawer.js";
import { noProject, errorPage } from "./overview.js";
import { setPerfMode } from "../motion.js";
import { t } from "../i18n.js";

const STATUS_FILTERS = [
  { id: "wired", key: "wiring.wired" },
  { id: "orphan_file", key: "wiring.orphan" },
  { id: "dead_export", key: "wiring.dead" },
  { id: "test_only", key: "wiring.test" },
  { id: "possible_dynamic", label: "possible_dynamic" },
];

const LEGEND = [
  ["#06b6d4", "wired", "wiring.wired"],
  ["#fbbf24", "orphan", "wiring.orphan"],
  ["#f87171", "dead export", "wiring.dead"],
  ["#60a5fa", "test only", "wiring.test"],
  ["#be8aff", "possible dynamic", null],
];

export async function renderWiring(ctx) {
  const slug = ctx.activeSlug;
  if (!slug) return noProject(ctx);
  const state = (ctx.wiringState ||= {
    tab: "viewer",
    scope: "macro",
    languages: new Set(),
    statuses: new Set(),
    runtimeOnly: false,
    limit: 600,
    anchor: null,
  });

  const page = h("div", { class: "page" });
  const tabs = h("div", { class: "tabs", role: "tablist", "aria-label": "Wiring surfaces" }, [
    h("button", {
      type: "button",
      class: "tab",
      role: "tab",
      "aria-selected": state.tab === "viewer" ? "true" : "false",
      onClick: () => {
        state.tab = "viewer";
        ctx.rerender();
      },
      text: "Report viewer",
    }),
    h("button", {
      type: "button",
      class: "tab",
      role: "tab",
      "aria-selected": state.tab === "graph" ? "true" : "false",
      onClick: () => {
        state.tab = "graph";
        ctx.rerender();
      },
      text: "Interactive graph",
    }),
  ]);

  page.appendChild(
    h("div", { class: "page__head" }, [
      h("h2", { class: "page__title", text: t("nav.wiring_graph") }),
      h("span", { class: "page__sub", text: slug }),
      h("span", { class: "spacer" }),
      tabs,
    ])
  );

  if (state.tab === "viewer") {
    page.appendChild(renderViewer(slug, ctx));
    return page;
  }

  const graph = await loadGraph(ctx, state);
  if (!graph.ok) return errorPage(graph);

  const languages = [...new Set(graph.nodes.map((node) => node.language).filter(Boolean))].sort(
    (a, b) => String(a).localeCompare(String(b))
  );
  const counts = {
    total: graph.meta.total_nodes,
    shown: graph.nodes.length,
    edges: graph.edges.length,
  };

  // ---------------------------------------------------------------- toolbar
  const chipRow = h("div", { class: "toolbar", role: "group", "aria-label": "Graph filters" });

  for (const scope of ["macro", "meso", "micro"]) {
    chipRow.appendChild(
      h("button", {
        type: "button",
        class: "chip",
        "aria-pressed": state.scope === scope ? "true" : "false",
        onClick: () => {
          state.scope = scope;
          ctx.rerender();
        },
        text: scope,
      })
    );
  }

  chipRow.appendChild(h("span", { class: "chip-gap", "aria-hidden": "true" }));

  for (const language of languages) {
    chipRow.appendChild(
      h("button", {
        type: "button",
        class: "chip",
        "aria-pressed": state.languages.has(language) ? "true" : "false",
        onClick: () => {
          toggleSet(state.languages, language);
          ctx.rerender();
        },
        text: language,
      })
    );
  }

  chipRow.appendChild(h("span", { class: "chip-gap", "aria-hidden": "true" }));

  for (const status of STATUS_FILTERS) {
    chipRow.appendChild(
      h("button", {
        type: "button",
        class: "chip",
        "aria-pressed": state.statuses.has(status.id) ? "true" : "false",
        onClick: () => {
          toggleSet(state.statuses, status.id);
          ctx.rerender();
        },
        text: status.key ? t(status.key) : status.label,
      })
    );
  }

  chipRow.appendChild(
    h("button", {
      type: "button",
      class: "chip",
      "aria-pressed": state.runtimeOnly ? "true" : "false",
      onClick: () => {
        state.runtimeOnly = !state.runtimeOnly;
        ctx.rerender();
      },
      text: "Runtime verified",
    })
  );

  chipRow.appendChild(h("span", { class: "spacer" }));
  chipRow.appendChild(
    h("span", {
      class: "panel__count mono",
      text: t("wiring.graph_stats", {
        shown: fmt.int(counts.shown),
        total: fmt.int(counts.total),
        edges: fmt.int(counts.edges),
      }),
    })
  );
  chipRow.appendChild(
    h("button", {
      type: "button",
      class: "btn btn--sm",
      onClick: () => {
        state.languages.clear();
        state.statuses.clear();
        state.runtimeOnly = false;
        ctx.rerender();
      },
      text: t("actions.clear"),
    })
  );

  // ---------------------------------------------------------------- canvas
  const canvas = h("canvas", { class: "graph-canvas", id: "wiring-canvas", role: "img", "aria-label": "Dependency graph" });
  const shell = h("div", { class: "graph-shell" }, [
    canvas,
    h("div", { class: "graph-legend" }, LEGEND.map(([_color, dataColor, labelKey]) =>
      h("div", {}, [
        h("span", { class: "legend-dot", "data-color": dataColor }),
        h("span", { text: labelKey ? t(labelKey) : dataColor }),
      ])
    )),
    h("div", { class: "graph-hint", text: t("wiring.hint") }),
  ]);

  if (graph.meta.truncated) {
    page.appendChild(
      h("div", { class: "note" }, [
        `Showing ${fmt.int(graph.meta.displayed_nodes)} of ${fmt.int(graph.meta.total_nodes)} nodes by degree. `,
        h("button", {
          type: "button",
          class: "btn btn--sm",
          onClick: () => {
            state.limit = Math.min(4000, state.limit * 2);
            ctx.rerender();
          },
          text: "Load more",
        }),
      ])
    );
  }

  page.appendChild(chipRow);
  page.appendChild(shell);

  // ---------------------------------------------------------------- mount
  ctx.onMount(() => {
    if (!canvas.isConnected) return;
    const view = new GraphView(canvas, {
      onSelect: async (nodeId, info) => {
        if (info.blank) {
          state.anchor = null;
          view.setSelected(null);
          view.setPath([]);
          return;
        }
        if (info.shift && state.anchor && state.anchor !== nodeId) {
          const res = await bridge.call("get_shortest_path", {
            slug,
            source: state.anchor,
            target: nodeId,
          });
          if (res.ok && res.found) {
            view.setPath(res.path);
            ctx.toast(`Shortest path: ${res.hops} hops`);
          } else {
            view.setPath([]);
            ctx.toast("No connecting path", { tone: "err" });
          }
          openPath(slug, state.anchor, nodeId, ctx);
          return;
        }
        state.anchor = nodeId;
        view.setSelected(nodeId);
        openNode(slug, nodeId, ctx);
      },
      onHover: (node) => {
        canvas.title = node ? `${node.label}\n${node.file}` : "";
      },
    });
    view.setData(graph.nodes, graph.edges);
    ctx.trackDisposable(() => view.destroy());
  });

  return page;
}

function renderViewer(slug, ctx) {
  const wrap = h("div", { class: "page" });
  const scheme = () => (document.documentElement.dataset.scheme === "light" ? "light" : "dark");
  const fullUrl = bridge.viewerUrl(slug);
  const frame = h("iframe", {
    class: "viewer-frame",
    src: bridge.viewerUrl(slug, { embed: true, theme: scheme() }),
    title: `Generated report viewer for ${slug}`,
    loading: "lazy",
    referrerpolicy: "no-referrer",
  });

  // Live-update iframe theme via URL when Hub dark/light toggles.
  ctx.trackDisposable(on("theme", (next) => {
    frame.src = bridge.viewerUrl(slug, { embed: true, theme: next === "light" ? "light" : "dark" });
  }));

  wrap.appendChild(
    h("div", { class: "toolbar" }, [
      h("span", { class: "panel__count", text: "Full generated report · duplicate tabs hidden" }),
      h("span", { class: "spacer" }),
      h("button", {
        type: "button",
        class: "btn btn--sm",
        onClick: () => window.open(fullUrl, "_blank", "noopener,noreferrer"),
        text: "Open full screen",
      }),
      h("button", {
        type: "button",
        class: "btn btn--sm",
        onClick: () => ctx.openReportsFolder(slug),
        text: t("actions.open_folder"),
      }),
    ])
  );
  wrap.appendChild(frame);
  return wrap;
}

async function loadGraph(ctx, state) {
  const res = await bridge.call("get_graph", {
    slug: ctx.activeSlug,
    scope: state.scope,
    languages: [...state.languages],
    statuses: [...state.statuses],
    runtime_only: state.runtimeOnly,
    limit: state.limit,
  });
  if (!res.ok) return res;
  setPerfMode("rich");
  return res;
}

function toggleSet(set, value) {
  if (set.has(value)) set.delete(value);
  else set.add(value);
}
