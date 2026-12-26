// =============================================================================
// AUDIT & QUALITY — ten categories, severity filter, pagination, redacted secrets.
// =============================================================================

import { h, fmt, severityTint } from "../dom.js";
import { bridge } from "../bridge.js";
import { openRecord } from "../drawer.js";
import { noProject, errorPage } from "./overview.js";
import { buildPager } from "../pager.js";
import { setPerfMode } from "../motion.js";
import { t } from "../i18n.js";

const CATEGORIES = [
  { id: "smells", key: "audit.code_smells" },
  { id: "orphans", key: "audit.orphans", source: "graph" },
  { id: "dead_exports", key: "audit.dead_exports", source: "graph" },
  { id: "cycles", key: "audit.cycles", source: "graph" },
  { id: "layer_violations", key: "audit.layer_violations" },
  { id: "god_files", key: "audit.god_files" },
  { id: "untested_hotspots", key: "audit.untested_hotspots" },
  { id: "unused_imports", key: "audit.unused_imports" },
  { id: "duplicate_blocks", key: "audit.duplicate_blocks" },
  { id: "secret_findings", key: "audit.secret_findings" },
];

const SEVERITIES = ["high", "medium", "low"];

export async function renderAudit(ctx) {
  const slug = ctx.activeSlug;
  if (!slug) return noProject(ctx);
  const state = (ctx.auditState ||= { tab: "smells", severity: "", page: 1, size: 25, query: "" });

  setPerfMode("list");

  const page = h("div", { class: "page" });

  page.appendChild(
    h("div", { class: "page__head" }, [
      h("h2", { class: "page__title", text: t("nav.audit_quality") }),
      h("span", { class: "page__sub", text: t("status.redacted_sub") }),
    ])
  );

  let res;
  if (state.tab === "cycles" || state.tab === "orphans" || state.tab === "dead_exports") {
    res = await loadGraphCategory(slug, state);
  } else {
    res = await bridge.call("get_audit", {
      slug,
      category: state.tab,
      severity: state.severity,
      query: state.query,
      page: state.page,
      page_size: state.size,
    });
  }
  if (!res.ok) return errorPage(res);

  const summaryCounts = ctx.projects.find((p) => p.slug === slug)?.counts || {};
  const counts = {
    orphans: summaryCounts.orphans,
    dead_exports: summaryCounts.dead_exports,
    cycles: summaryCounts.cycles,
    ...(res.counts || {}),
  };

  const tabBar = h("div", { class: "tabs tabs--wrap", role: "tablist", "aria-label": "Audit categories" });
  for (const category of CATEGORIES) {
    const count = counts[category.id];
    tabBar.appendChild(
      h("button", {
        type: "button",
        class: "tab",
        role: "tab",
        "aria-selected": state.tab === category.id ? "true" : "false",
        onClick: () => {
          state.tab = category.id;
          state.page = 1;
          ctx.rerender();
        },
        text: t(category.key),
      }, count !== undefined ? [h("span", { class: "tab__count", text: fmt.int(count) })] : [])
    );
  }

  const severityBar = h("div", { class: "toolbar", role: "group", "aria-label": "Severity filter" }, [
    h("button", {
      type: "button",
      class: "chip",
      "aria-pressed": state.severity === "" ? "true" : "false",
      onClick: () => {
        state.severity = "";
        state.page = 1;
        ctx.rerender();
      },
      text: "All severity",
    }),
    ...SEVERITIES.map((severity) =>
      h("button", {
        type: "button",
        class: "chip",
        "aria-pressed": state.severity === severity ? "true" : "false",
        onClick: () => {
          state.severity = state.severity === severity ? "" : severity;
          state.page = 1;
          ctx.rerender();
        },
        text: severity,
      })
    ),
  ]);

  const searchInput = h("input", {
    class: "search__input",
    type: "search",
    placeholder: t("audit.filter_placeholder"),
    value: state.query,
    "aria-label": "Filter audit findings",
    onInput: (event) => {
      state.query = event.target.value;
    },
    onKeydown: (event) => {
      if (event.key === "Enter") {
        state.page = 1;
        ctx.rerender();
      }
    },
  });

  page.appendChild(tabBar);
  page.appendChild(
    h("div", { class: "toolbar toolbar--sticky" }, [
      severityBar,
      h("span", { class: "spacer" }),
      h("div", { class: "search search--inline search--narrow" }, [
        searchInput,
      ]),
    ])
  );

  page.appendChild(renderAuditTable(state, res, slug, ctx));
  if (res.total !== undefined) {
    page.appendChild(buildPager(res, (nextPage) => {
      state.page = nextPage;
      ctx.rerender();
    }));
  }

  return page;
}

async function loadGraphCategory(slug, state) {
  const graph = await bridge.call("get_graph", { slug, limit: 4000 });
  if (!graph.ok) return graph;
  const counts = {
    smells: 0,
    orphans: graph.orphans.length,
    dead_exports: graph.dead_exports.length,
    cycles: graph.cycles.length,
    layer_violations: 0,
    god_files: 0,
    untested_hotspots: 0,
    unused_imports: 0,
    duplicate_blocks: 0,
    secret_findings: 0,
  };
  const audit = await bridge.call("get_audit", { slug, category: "smells", page_size: 1 });
  if (audit.ok) {
    Object.assign(counts, audit.counts);
  }

  let rows = [];
  if (state.tab === "orphans") {
    rows = graph.orphans.map((file) => ({ file }));
  } else if (state.tab === "dead_exports") {
    rows = graph.dead_exports.map((entry) => {
      const [file, symbol] = String(entry).split(":");
      return { file, symbol };
    });
  } else if (state.tab === "cycles") {
    rows = graph.cycles.map((cycle, index) => ({ index, cycle }));
  }

  const needle = (state.query || "").trim().toLowerCase();
  if (needle) {
    rows = rows.filter((row) => JSON.stringify(row).toLowerCase().includes(needle));
  }

  const size = state.size;
  const page = Math.max(1, state.page);
  const total = rows.length;
  const pages = Math.max(1, Math.ceil(total / size));
  const clamped = Math.min(page, pages);
  return {
    ok: true,
    counts,
    items: rows.slice((clamped - 1) * size, clamped * size),
    page: clamped,
    pages,
    page_size: size,
    total,
  };
}

function renderAuditTable(state, res, slug, ctx) {
  if (!res.items.length) {
    return h("div", { class: "empty" }, [
      h("div", { class: "empty__title", text: t("audit.clean_title") }),
      h("div", { class: "empty__detail", text: t("audit.clean_detail") }),
    ]);
  }

  return h("div", { class: "table-wrap" }, [
    h("table", { class: "data" }, [h("thead", {}, [h("tr", {}, headers(state.tab))]), h("tbody", {}, res.items.map((item) => row(state.tab, item, slug, ctx)))]),
  ]);
}

function headers(tab) {
  switch (tab) {
    case "secret_findings":
      return [
        h("th", { text: "rule" }),
        h("th", { text: "file:line" }),
        h("th", { text: "variable" }),
        h("th", { class: "num", text: "len" }),
        h("th", { text: "value" }),
      ];
    case "orphans":
    case "dead_exports":
      return [h("th", { text: "file" }), tab === "dead_exports" ? h("th", { text: "symbol" }) : null];
    case "cycles":
      return [h("th", { class: "num", text: "#" }), h("th", { text: "cycle" })];
    case "duplicate_blocks":
      return [
        h("th", { text: "hash" }),
        h("th", { class: "num", text: "tokens" }),
        h("th", { text: "file" }),
        h("th", { text: "symbol" }),
        h("th", { class: "num", text: "line" }),
      ];
    case "unused_imports":
      return [h("th", { text: "import" }), h("th", { text: "file" }), h("th", { class: "num", text: "line" })];
    case "god_files":
      return [
        h("th", { text: "file" }),
        h("th", { class: "num", text: "loc" }),
        h("th", { class: "num", text: "fan-out" }),
        h("th", { class: "num", text: "complexity" }),
      ];
    case "untested_hotspots":
      return [
        h("th", { text: "file" }),
        h("th", { class: "num", text: "fan-in" }),
        h("th", { class: "num", text: "complexity" }),
        h("th", { class: "num", text: "risk" }),
      ];
    case "layer_violations":
      return [h("th", { text: "from" }), h("th", { text: "to" }), h("th", { text: "rule" })];
    case "hotspots":
      return [h("th", { text: "hotspot" })];
    default:
      return [
        h("th", { text: "severity" }),
        h("th", { text: "rule" }),
        h("th", { text: "file:line" }),
        h("th", { text: "message" }),
      ];
  }
}

function row(tab, item, slug, ctx) {
  if (tab === "secret_findings") {
    // Strictly allowlisted fields. masked_hint is pinned server-side.
    return h("tr", {}, [
      h("td", {}, [h("span", { class: "badge tint-err", text: item.rule_id })]),
      h("td", { class: "mono text-tiny", text: `${item.file}:${item.line}` }),
      h("td", { class: "mono", text: item.variable_name }),
      h("td", { class: "num", text: fmt.int(item.length) }),
      h("td", {}, [h("span", { class: "badge tint-err mono", text: item.masked_hint })]),
    ]);
  }

  if (tab === "orphans") {
    return h("tr", {}, [h("td", { class: "mono", text: item.file })]);
  }

  if (tab === "dead_exports") {
    return h("tr", {}, [
      h("td", { class: "mono", text: item.file }),
      h("td", { class: "mono", text: item.symbol }),
    ]);
  }

  if (tab === "cycles") {
    return h("tr", {}, [
      h("td", { class: "num", text: fmt.int(item.index) }),
      h("td", { class: "mono text-tiny", text: (item.cycle || []).join(" → ") }),
    ]);
  }

  if (tab === "duplicate_blocks") {
    return h("tr", {}, [
      h("td", { class: "mono", text: item.hash }),
      h("td", { class: "num", text: fmt.int(item.token_count) }),
      h("td", { class: "mono", text: item.file }),
      h("td", { class: "mono", text: item.symbol }),
      h("td", { class: "num", text: fmt.int(item.line) }),
    ]);
  }

  if (tab === "unused_imports") {
    return h("tr", {}, [
      h("td", { class: "mono", text: item.name }),
      h("td", { class: "mono", text: item.file }),
      h("td", { class: "num", text: fmt.int(item.line) }),
    ]);
  }

  if (tab === "god_files") {
    return h("tr", {}, [
      h("td", { class: "mono", text: item.file }),
      h("td", { class: "num", text: fmt.int(item.loc) }),
      h("td", { class: "num", text: fmt.int(item.fan_out) }),
      h("td", { class: "num", text: fmt.int(item.max_complexity) }),
    ]);
  }

  if (tab === "untested_hotspots") {
    return h("tr", {}, [
      h("td", { class: "mono", text: item.file }),
      h("td", { class: "num", text: fmt.int(item.fan_in) }),
      h("td", { class: "num", text: fmt.int(item.max_complexity) }),
      h("td", { class: "num", text: fmt.int(item.risk_score) }),
    ]);
  }

  if (tab === "layer_violations") {
    return h("tr", {}, [
      h("td", { class: "mono", text: item.from }),
      h("td", { class: "mono", text: item.to }),
      h("td", { class: "mono", text: item.rule }),
    ]);
  }

  if (tab === "hotspots") {
    return h("tr", {}, [h("td", { class: "mono", text: item.hotspot })]);
  }

  // code smells (default)
  const tint = severityTint(item.severity);
  return h("tr", {}, [
    h("td", {}, [h("span", { class: `badge tint-${tint}`, text: item.severity || "info" })]),
    h("td", { class: "mono", text: item.rule_id }),
    h("td", { class: "mono text-tiny", text: `${item.file}:${item.line}` }),
    h("td", { text: item.message }),
  ]);
}

export { openRecord };
