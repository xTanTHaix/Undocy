// =============================================================================
// DATA CONTRACTS — entities (paginated), routes, config keys, config drift.
// =============================================================================

import { h, fmt } from "../dom.js";
import { bridge } from "../bridge.js";
import { openRecord } from "../drawer.js";
import { noProject, errorPage } from "./overview.js";
import { buildPager } from "../pager.js";
import { t } from "../i18n.js";

const TABS = [
  { id: "entities", key: "contracts.entities" },
  { id: "routes", key: "contracts.routes" },
  { id: "config_keys", key: "contracts.config_keys" },
  { id: "external_systems", key: "contracts.external_systems" },
];

export async function renderContracts(ctx) {
  const slug = ctx.activeSlug;
  if (!slug) return noProject(ctx);
  const state = (ctx.contractState ||= { tab: "entities", page: 1, size: 25, query: "" });

  const page = h("div", { class: "page" });

  page.appendChild(
    h("div", { class: "page__head" }, [
      h("h2", { class: "page__title", text: t("nav.data_contracts") }),
      h("span", { class: "page__sub", text: `${t("contracts.entities")} · ${t("contracts.routes")} · ${t("contracts.config_keys")}` }),
    ])
  );

  const tabBar = h("div", { class: "tabs", role: "tablist", "aria-label": "Contract categories" });
  const res = await bridge.call("get_contracts", {
    slug,
    category: state.tab,
    query: state.query,
    page: state.page,
    page_size: state.size,
  });
  if (!res.ok) return errorPage(res);

  for (const tab of TABS) {
    tabBar.appendChild(
      h("button", {
        type: "button",
        class: "tab",
        role: "tab",
        "aria-selected": state.tab === tab.id ? "true" : "false",
        onClick: () => {
          state.tab = tab.id;
          state.page = 1;
          ctx.rerender();
        },
        text: t(tab.key),
      }, [h("span", { class: "tab__count", text: fmt.int(res.counts[tab.id] ?? 0) })])
    );
  }

  const searchInput = h("input", {
    class: "search__input",
    type: "search",
    placeholder: t("contracts.filter_placeholder"),
    value: state.query,
    "aria-label": "Filter contracts",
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

  page.appendChild(
    h("div", { class: "toolbar" }, [
      tabBar,
      h("div", { class: "spacer" }),
      h("div", { class: "search search--inline" }, [
        searchInput,
      ]),
    ])
  );

  page.appendChild(renderTable(res, state, slug, ctx));
  page.appendChild(buildPager(res, (nextPage) => {
    state.page = nextPage;
    ctx.rerender();
  }));

  if (state.tab === "entities" || state.tab === "config_keys") {
    page.appendChild(renderDrift(res.config_drift));
  }

  return page;
}

function renderTable(res, state, slug, ctx) {
  if (!res.items.length) {
    return h("div", { class: "empty" }, [
      h("div", { class: "empty__title", text: t("contracts.empty_title") }),
      h("div", { class: "empty__detail", text: t("contracts.empty_detail") }),
    ]);
  }

  if (state.tab === "entities") {
    return h("div", { class: "table-wrap" }, [
      h("table", { class: "data" }, [
        h("thead", {}, [
          h("tr", {}, [
            h("th", { text: "Entity" }),
            h("th", { text: "Kind" }),
            h("th", { class: "num", text: "Fields" }),
            h("th", { text: "Location" }),
            h("th", { text: "" }),
          ]),
        ]),
        h("tbody", {}, res.items.map((entity) =>
          h("tr", {}, [
            h("td", { class: "mono", text: entity.name }),
            h("td", {}, [h("span", { class: "badge tint-accent", text: entity.kind })]),
            h("td", { class: "num", text: fmt.int(entity.fields.length) }),
            h("td", { class: "mono text-tiny", text: `${entity.file}:${entity.line}` }),
            h("td", {}, [
              h("button", {
                type: "button",
                class: "btn btn--sm",
                onClick: () => showEntity(entity, ctx, slug),
                text: "Inspect",
              }),
            ]),
          ])
        )),
      ]),
    ]);
  }

  if (state.tab === "routes") {
    return h("div", { class: "table-wrap" }, [
      h("table", { class: "data" }, [
        h("thead", {}, [
          h("tr", {}, [
            h("th", { text: "Method" }),
            h("th", { text: "Path" }),
            h("th", { text: "Handler" }),
            h("th", { text: "Location" }),
          ]),
        ]),
        h("tbody", {}, res.items.map((route) =>
          h("tr", {}, [
            h("td", {}, [h("span", { class: "badge tint-info", text: route.method || "ANY" })]),
            h("td", { class: "mono", text: route.path }),
            h("td", { class: "mono", text: route.handler }),
            h("td", { class: "mono text-tiny", text: `${route.file}:${route.line}` }),
          ])
        )),
      ]),
    ]);
  }

  if (state.tab === "config_keys") {
    return h("div", { class: "table-wrap" }, [
      h("table", { class: "data" }, [
        h("thead", {}, [
          h("tr", {}, [
            h("th", { text: "Key" }),
            h("th", { text: "Read in" }),
            h("th", { text: "env template" }),
            h("th", { text: "docker" }),
          ]),
        ]),
        h("tbody", {}, res.items.map((key) =>
          h("tr", {}, [
            h("td", { class: "mono", text: key.key }),
            h("td", { class: "mono text-tiny", text: key.read_in_files.join(", ") || "—" }),
            h("td", {}, [h("span", { class: `badge tint-${key.in_env_template ? "ok" : "warn"}`, text: key.in_env_template ? "yes" : "missing" })]),
            h("td", {}, [h("span", { class: `badge tint-${key.in_docker ? "ok" : "info"}`, text: key.in_docker ? "yes" : "no" })]),
          ])
        )),
      ]),
    ]);
  }

  return h("div", { class: "table-wrap" }, [
    h("table", { class: "data" }, [
      h("thead", {}, [
        h("tr", {}, [h("th", { text: "System" }), h("th", { text: "Category" }), h("th", { text: "Detected in" })]),
      ]),
      h("tbody", {}, res.items.map((system) =>
        h("tr", {}, [
          h("td", { class: "mono", text: system.name || system.id }),
          h("td", {}, [h("span", { class: "badge tint-accent", text: system.category || "system" })]),
          h("td", { class: "mono text-tiny", text: system.detected_in.join(", ") || "—" }),
        ])
      )),
    ]),
  ]);
}

function showEntity(entity, ctx, slug) {
  const fieldList = entity.fields.length
    ? h("div", { class: "link-list" }, entity.fields.map((field) =>
        h("div", { class: "mono text-tiny" }, [
          `${field.name}: ${field.type_expr}`,
          field.optional ? h("span", { class: "badge tint-warn badge--spaced", text: "optional" }) : null,
        ])
      ))
    : h("div", { class: "mono text-faint", text: "no fields" });

  openRecord({
    eyebrow: `entity · ${entity.kind}`,
    title: entity.name,
    sections: [
      {
        title: "Location",
        body: h("div", { class: "row row--wrap" }, [
          h("span", { class: "mono", text: `${entity.file}:${entity.line}` }),
          h("button", { type: "button", class: "btn btn--sm", onClick: () => ctx.openInEditor(entity.file, entity.line), text: t("actions.open") }),
        ]),
      },
      { title: `Fields (${entity.fields.length})`, body: fieldList },
      entity.related_entities.length
        ? {
            title: "Related entities",
            body: h("div", { class: "row row--wrap" }, entity.related_entities.map((name) =>
              h("span", { class: "badge tint-info", text: name })
            )),
          }
        : null,
    ],
  });
}

function renderDrift(drift) {
  const groups = [
    ["missing_in_env_example", "contracts.missing_env", "warn"],
    ["unused_in_env_example", "contracts.unused_env", "info"],
    ["declared_unused_deps", "contracts.unused_deps", "warn"],
    ["exposed_ports", "contracts.ports", "err"],
  ];

  return h("section", { class: "panel" }, [
    h("div", { class: "panel__head" }, [h("h3", { class: "panel__title", text: t("contracts.drift") })]),
    h("div", { class: "split" }, groups.map(([key, labelKey, tone]) => {
      const items = drift[key] || [];
      return h("div", { class: "panel panel--tight" }, [
        h("div", { class: "panel__head" }, [
          h("span", { class: `badge tint-${tone}`, text: fmt.int(items.length) }),
          h("span", { class: "panel__title", text: t(labelKey, { n: fmt.int(items.length) }) }),
        ]),
        items.length
          ? h("div", { class: "row row--wrap" }, items.slice(0, 40).map((item) =>
              h("span", { class: "badge tint-accent mono", text: item })
            ))
          : h("div", { class: "mono text-note--faint", text: t("audit.clean_title") }),
      ]);
    })),
  ]);
}
