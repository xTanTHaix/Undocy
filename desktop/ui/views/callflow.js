// =============================================================================
// CALL FLOW & IMPACT — pick a file/symbol, see callers, callees, hops, tests.
// =============================================================================

import { h, fmt } from "../dom.js";
import { bridge } from "../bridge.js";
import { openNode, openRecord } from "../drawer.js";
import { noProject, errorPage } from "./overview.js";
import { t } from "../i18n.js";

export async function renderCallflow(ctx) {
  const slug = ctx.activeSlug;
  if (!slug) return noProject(ctx);
  const state = (ctx.callflowState ||= { query: "", target: "", depth: 2 });

  const page = h("div", { class: "page" });

  const input = h("input", {
    class: "search__input",
    type: "search",
    placeholder: "file path or node id (e.g. path/to/module.py)",
    value: state.query,
    "aria-label": "Impact target",
    onInput: (event) => {
      state.query = event.target.value;
    },
    onKeydown: (event) => {
      if (event.key === "Enter") {
        state.target = state.query.trim();
        ctx.rerender();
      }
    },
  });

  page.appendChild(
    h("div", { class: "page__head" }, [
      h("h2", { class: "page__title", text: t("nav.callflow") }),
      h("span", { class: "page__sub", text: "Upstream callers, downstream callees, cross-language hops" }),
    ])
  );

  page.appendChild(
    h("div", { class: "toolbar" }, [
      h("div", { class: "search search--grow" }, [
        input,
      ]),
      h("label", { class: "select" }, [
        h("span", { text: "depth" }),
        h("select", {
          onChange: (event) => {
            state.depth = Number(event.target.value);
            if (state.target) ctx.rerender();
          },
        }, [1, 2, 3, 4].map((n) => h("option", { value: n, selected: state.depth === n, text: String(n) }))),
      ]),
      h("button", {
        type: "button",
        class: "btn btn--primary",
        onClick: () => {
          state.target = state.query.trim();
          ctx.rerender();
        },
        text: "Analyze",
      }),
    ])
  );

  if (!state.target) {
    page.appendChild(
      h("div", { class: "empty" }, [
        h("div", { class: "empty__title", text: "Pick a target to trace" }),
        h("div", { class: "empty__detail", text: "Type a file path or node id above, or click any node in the wiring graph." }),
      ])
    );
    return page;
  }

  const res = await bridge.call("get_call_impact", { slug, target: state.target, depth: state.depth });
  if (!res.ok) return errorPage(res);

  const column = (title, ids, tone) => {
    const list = h("div", { class: "link-list link-list--tall" });
    if (!ids.length) {
      list.appendChild(h("div", { class: "mono text-note--faint", text: "none" }));
    } else {
      for (const id of ids.slice(0, 200)) {
        list.appendChild(
          h("button", { type: "button", title: id, onClick: () => openNode(slug, id, ctx), text: id })
        );
      }
    }
    return h("section", { class: "panel" }, [
      h("div", { class: "panel__head" }, [
        h("h3", { class: "panel__title", text: title }),
        h("span", { class: `badge tint-${tone}`, text: fmt.int(ids.length) }),
      ]),
      list,
    ]);
  };

  page.appendChild(
    h("div", { class: "panel" }, [
      h("div", { class: "panel__head" }, [
        h("span", { class: "badge tint-accent", text: "resolved" }),
        h("span", { class: "mono", text: res.resolved }),
      ]),
      h("div", { class: "row row--wrap" }, [
        h("button", { type: "button", class: "btn btn--sm", onClick: () => openNode(slug, res.resolved, ctx), text: "Inspect node" }),
        res.impacted_tests.length
          ? h("button", {
              type: "button",
              class: "btn btn--sm",
              onClick: () =>
                openRecord({
                  eyebrow: "impacted tests",
                  title: `${res.impacted_tests.length} files`,
                  sections: [
                    {
                      title: "Re-run these",
                      body: h("div", { class: "link-list" }, res.impacted_tests.map((file) =>
                        h("button", { type: "button", text: file, onClick: () => ctx.openInEditor(file, 0) })
                      )),
                    },
                  ],
                }),
              text: `Impacted tests (${res.impacted_tests.length})`,
            })
          : null,
      ]),
    ])
  );

  const grid = h("div", { class: "split" }, [
    column("Upstream callers", res.upstream, "warn"),
    column("Downstream callees", res.downstream, "info"),
  ]);
  page.appendChild(grid);

  const crossPanel = h("section", { class: "panel" }, [
    h("div", { class: "panel__head" }, [
      h("h3", { class: "panel__title", text: "Cross-language hops" }),
      h("span", { class: "panel__count", text: fmt.int(res.cross_language.length) }),
    ]),
  ]);
  if (!res.cross_language.length) {
    crossPanel.appendChild(
      h("div", { class: "empty" }, [
        h("div", { class: "empty__title", text: "No PyO3 or HTTP bridge edges" }),
        h("div", { class: "empty__detail", text: "This target does not cross the language boundary statically." }),
      ])
    );
  } else {
    crossPanel.appendChild(
      h("div", { class: "table-wrap" }, [
        h("table", { class: "data" }, [
          h("thead", {}, [h("tr", {}, [h("th", { text: "kind" }), h("th", { text: "from" }), h("th", { text: "to" })])]),
          h("tbody", {}, res.cross_language.map((hop) =>
            h("tr", {}, [
              h("td", {}, [h("span", { class: "badge tint-accent", text: hop.kind })]),
              h("td", { class: "mono", text: hop.from }),
              h("td", { class: "mono", text: hop.to }),
            ])
          )),
        ]),
      ])
    );
  }
  page.appendChild(crossPanel);

  return page;
}
