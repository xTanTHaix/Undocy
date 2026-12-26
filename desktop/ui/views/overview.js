// =============================================================================
// OVERVIEW & C4 — six health dimensions, inventory, external systems, hotspots.
// =============================================================================

import { h, svg, fmt, scoreTint, bar } from "../dom.js";
import { bridge } from "../bridge.js";
import { startAurora } from "../motion.js";
import { t } from "../i18n.js";

const DIMENSIONS = [
  { key: "doc_score", labelKey: "overview.doc" },
  { key: "wiring_score", labelKey: "overview.wiring" },
  { key: "coupling_score", labelKey: "overview.coupling" },
  { key: "quality_score", labelKey: "overview.quality" },
  { key: "safety_score", labelKey: "overview.safety" },
  { key: "test_coverage_score", labelKey: "overview.tests" },
];

const INVENTORY = [
  ["nodes", "Graph nodes"],
  ["edges", "Graph edges"],
  ["entities", "Contract entities"],
  ["routes", "Routes"],
  ["config_keys", "Config keys"],
  ["code_smells", "Code smells"],
  ["secret_findings", "Secret findings"],
  ["state_models", "State models"],
];

export async function renderOverview(ctx) {
  const slug = ctx.activeSlug;
  const page = h("div", { class: "page" });
  if (!slug) return noProject(ctx);

  const res = await bridge.call("get_overview", { slug });
  if (!res.ok) return errorPage(res);

  const { project, health, counts, hotspots, external_systems: external } = res;

  const canvas = h("canvas", { class: "hero__canvas", "aria-hidden": "true" });
  const hero = h("section", { class: "hero rim rim--static" }, [
    canvas,
    h("div", { class: "hero__body" }, [
      h("div", { class: "hero__kicker" }, [
        h("span", { class: "mono", text: project.slug }),
        h("span", { text: "·" }),
        h("span", { text: (project.languages || []).join(", ") || "unknown" }),
        h("span", { text: "·" }),
        h("span", { text: fmt.stamp(project.last_analyzed_at) }),
      ]),
      h("h2", { class: "hero__title" }, [
        `${t("overview.health")} `,
        h("span", {
          class: `tint-${scoreTint(health.overall_score)}`,
          text: `${fmt.score(health.overall_score)}/100`,
        }),
      ]),
      h("div", { class: "hero__meta" }, [
        h("span", { text: t("home.files_scanned", { n: fmt.int(project.files_scanned) }) }),
        h("span", { text: t("overview.nodes_edges", { nodes: fmt.int(counts.nodes || 0), edges: fmt.int(counts.edges || 0) }) }),
        h("span", { text: fmt.delta(project.health_delta) }),
      ]),
      h("div", { class: "hero__actions" }, [
        h("button", { type: "button", class: "btn btn--primary", onClick: () => ctx.go("wiring"), text: t("nav.wiring_graph") }),
        h("button", { type: "button", class: "btn", onClick: () => ctx.go("audit"), text: t("nav.audit") }),
        h("button", { type: "button", class: "btn", onClick: () => ctx.openReportsFolder(slug), text: t("actions.open_reports") }),
      ]),
    ]),
  ]);

  const radarPanel = h("section", { class: "panel rim rim--static" }, [
    h("div", { class: "panel__head" }, [h("h3", { class: "panel__title", text: t("overview.dimensions") })]),
    h("div", { class: "radar-wrap" }, [buildRadar(health)]),
  ]);

  const barsPanel = h("section", { class: "panel" }, [
    h("div", { class: "panel__head" }, [h("h3", { class: "panel__title", text: t("overview.scores") })]),
    h(
      "div",
      { class: "health-grid" },
      DIMENSIONS.map((dimension) => {
        const value = Number(health[dimension.key] ?? 0);
        const tint = scoreTint(value);
        return h("div", { class: "health-row" }, [
          h("div", { class: "health-row__top" }, [
            h("span", { class: "health-row__label", text: t(dimension.labelKey) }),
            h("span", { class: "health-row__value", text: fmt.score(value) }),
          ]),
          bar(value, tint, true),
        ]);
      })
    ),
  ]);

  const inventoryPanel = h("section", { class: "panel" }, [
    h("div", { class: "panel__head" }, [h("h3", { class: "panel__title", text: "Inventory snapshot" })]),
    h(
      "div",
      { class: "table-wrap" },
      [
        h("table", { class: "data" }, [
          h("tbody", {}, INVENTORY.map(([key, label]) =>
            h("tr", {}, [
              h("td", { text: label }),
              h("td", { class: "num", text: fmt.int(counts[key] || 0) }),
            ])
          )),
        ]),
      ]
    ),
  ]);

  const c4Panel = h("section", { class: "panel" }, [
    h("div", { class: "panel__head" }, [
      h("h3", { class: "panel__title", text: "C4 · External systems" }),
      h("span", { class: "panel__count", text: fmt.int(external.length) }),
    ]),
    external.length
      ? h("div", { class: "card-grid" }, external.map((system) =>
          h("div", { class: "glass panel" }, [
            h("div", { class: "panel__head" }, [
              h("span", { class: "badge tint-accent", text: system.category || "system" }),
              h("strong", { text: system.name || system.id }),
            ]),
            h("div", { class: "mono text-note", text: system.id }),
            system.detected_in?.length
              ? h("div", { class: "mono text-micro text-faint", text: system.detected_in.join(" · ") })
              : null,
          ])
        ))
      : h("div", { class: "empty" }, [
          h("div", { class: "empty__title", text: "No external systems detected" }),
          h("div", { class: "empty__detail", text: "The analysis found no databases, caches, queues, or remote APIs." }),
        ]),
  ]);

  const hotspotPanel = h("section", { class: "panel" }, [
    h("div", { class: "panel__head" }, [
      h("h3", { class: "panel__title", text: t("overview.hotspots") }),
      h("span", { class: "panel__count", text: fmt.int(hotspots.length) }),
    ]),
    hotspots.length
      ? h("div", { class: "table-wrap" }, [
          h("table", { class: "data" }, [
            h("thead", {}, [
              h("tr", {}, [
                h("th", { text: "File" }),
                h("th", { class: "num", text: "fan-in" }),
                h("th", { class: "num", text: "fan-out" }),
                h("th", { class: "num", text: "complexity" }),
                h("th", { text: "" }),
              ]),
            ]),
            h("tbody", {}, hotspots.map((spot) =>
              h("tr", {}, [
                h("td", { class: "mono", text: spot.file }),
                h("td", { class: "num", text: fmt.int(spot.fan_in) }),
                h("td", { class: "num", text: fmt.int(spot.fan_out) }),
                h("td", { class: "num", text: fmt.int(spot.complexity) }),
                h("td", {}, [
                  h("button", {
                    type: "button",
                    class: "btn btn--sm",
                    onClick: () => ctx.openNode({ file: spot.file }),
                    text: "Inspect",
                  }),
                ]),
              ])
            )),
          ]),
        ])
      : h("div", { class: "empty" }, [
          h("div", { class: "empty__title", text: t("overview.no_hotspots") }),
        ]),
  ]);

  page.appendChild(hero);
  page.appendChild(h("div", { class: "split" }, [radarPanel, barsPanel]));
  page.appendChild(h("div", { class: "split" }, [inventoryPanel, c4Panel]));
  page.appendChild(hotspotPanel);

  ctx.onMount(() => {
    if (canvas.isConnected) ctx.trackDisposable(startAurora(canvas, { id: "overview-hero", strength: 0.8 }));
  });

  return page;
}

function buildRadar(health) {
  const size = 320;
  const cx = size / 2;
  const cy = size / 2;
  const radius = size * 0.36;
  const count = DIMENSIONS.length;

  const point = (index, ratio) => {
    const angle = (Math.PI * 2 * index) / count - Math.PI / 2;
    return [cx + Math.cos(angle) * radius * ratio, cy + Math.sin(angle) * radius * ratio];
  };

  const rings = [0.25, 0.5, 0.75, 1].map((ratio) =>
    svg("polygon", {
      points: DIMENSIONS.map((_, index) => point(index, ratio).map((n) => n.toFixed(2)).join(",")).join(" "),
      fill: "none",
      stroke: "rgba(255,255,255,0.08)",
      "stroke-width": "1",
    })
  );

  const spokes = DIMENSIONS.map((_, index) => {
    const [x, y] = point(index, 1);
    return svg("line", { x1: cx, y1: cy, x2: x, y2: y, stroke: "rgba(255,255,255,0.07)", "stroke-width": "1" });
  });

  const values = DIMENSIONS.map((dimension) => Math.max(0, Math.min(100, Number(health[dimension.key] ?? 0))) / 100);
  const shapePoints = values.map((value, index) => point(index, Math.max(0.04, value)).map((n) => n.toFixed(2)).join(",")).join(" ");

  const labels = DIMENSIONS.map((dimension, index) => {
    const [x, y] = point(index, 1.17);
    return svg("text", {
      x,
      y,
      "text-anchor": x < cx - 4 ? "end" : x > cx + 4 ? "start" : "middle",
      "dominant-baseline": "middle",
      fill: "rgba(228,234,248,0.6)",
      "font-size": "9.5",
      "font-family": "var(--font-mono)",
      text: `${t(dimension.labelKey)} ${fmt.score(health[dimension.key] ?? 0)}`,
    });
  });

  return svg(
    "svg",
    { viewBox: `0 0 ${size} ${size}`, role: "img", "aria-label": "Health radar chart" },
    [
      ...rings,
      ...spokes,
      svg("polygon", {
        points: shapePoints,
        fill: "rgba(var(--c1-rgb), 0.22)",
        stroke: "rgba(var(--c1-rgb), 0.9)",
        "stroke-width": "1.6",
        "stroke-linejoin": "round",
      }),
      ...values.map((value, index) => {
        const [x, y] = point(index, Math.max(0.04, value));
        return svg("circle", { cx: x, cy: y, r: "2.6", fill: "rgba(var(--c2-rgb), 1)" });
      }),
      ...labels,
    ]
  );
}

export function errorPage(res) {
  return h("div", { class: "page" }, [
    h("div", { class: "empty" }, [
      h("div", { class: "empty__title", text: t("status.unavailable") }),
      h("div", { class: "empty__detail", text: res?.error || "unknown error" }),
    ]),
  ]);
}

export function noProject(ctx) {
  return h("div", { class: "page" }, [
    h("div", { class: "empty" }, [
      h("div", { class: "empty__title", text: t("status.pick_project_first") }),
      h("div", { class: "empty__detail", text: t("nav.select_project") }),
    ]),
  ]);
}
