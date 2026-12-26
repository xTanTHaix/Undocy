// =============================================================================
// DIFF / HISTORY — delta counters plus archived snapshot timeline.
// =============================================================================

import { h, fmt } from "../dom.js";
import { bridge } from "../bridge.js";
import { openRecord } from "../drawer.js";
import { noProject, errorPage } from "./overview.js";
import { t } from "../i18n.js";

const COUNTERS = [
  ["added_files", "Added files", "ok"],
  ["removed_files", "Removed files", "err"],
  ["new_cycles", "New cycles", "err"],
  ["resolved_cycles", "Resolved cycles", "ok"],
  ["new_orphans", "New orphans", "warn"],
  ["resolved_orphans", "Resolved orphans", "ok"],
  ["new_dead_exports", "New dead exports", "warn"],
  ["added_contracts", "Added contracts", "ok"],
  ["removed_contracts", "Removed contracts", "warn"],
  ["new_env_keys", "New env keys", "info"],
  ["new_secrets", "New secrets (redacted)", "err"],
];

export async function renderDiff(ctx) {
  const slug = ctx.activeSlug;
  if (!slug) return noProject(ctx);

  const res = await bridge.call("get_diff", { slug });
  if (!res.ok) return errorPage(res);

  const delta = res.delta;
  const page = h("div", { class: "page" });

  page.appendChild(
    h("div", { class: "page__head" }, [
      h("h2", { class: "page__title", text: t("nav.diff") }),
      h("span", { class: "page__sub", text: "Compared against the previous snapshot" }),
    ])
  );

  const baseline = delta.baseline_only;
  const hero = h("section", { class: "hero rim rim--static" }, [
    h("div", { class: "hero__body" }, [
      h("div", { class: "hero__kicker" }, [
        h("span", { text: baseline ? "BASELINE" : "DELTA" }),
        h("span", { text: "·" }),
        h("span", { class: "mono", text: `health ${fmt.delta(delta.health_delta)}` }),
      ]),
      h("h2", { class: "hero__title", text: baseline ? "First baseline snapshot" : "Changes since last analysis" }),
      h("div", { class: "hero__meta" }, [
        h("span", { text: `previous ${fmt.stamp(delta.previous_analyzed_at)}` }),
        h("span", { "aria-hidden": "true", text: "\u2192" }),
        h("span", { text: `current ${fmt.stamp(delta.analyzed_at)}` }),
      ]),
      h("div", { class: "hero__actions" }, [
        h("button", {
          type: "button",
          class: "btn btn--primary",
          onClick: () => ctx.openReport("PROJECT_DIFF.md"),
          text: "Open PROJECT_DIFF.md",
        }),
      ]),
    ]),
  ]);
  page.appendChild(hero);

  const counterGrid = h("div", { class: "stat-stack" });
  for (const [key, label, tone] of COUNTERS) {
    const items = delta[key] || [];
    counterGrid.appendChild(
      h("div", { class: "stat" }, [
        h("span", { class: "stat__label", text: label }),
        h("span", {
          class: `stat__value${items.length ? ` tint-${tone}` : ""}`,
          text: fmt.int(items.length),
        }),
        items.length
          ? h("button", {
              type: "button",
              class: "btn btn--sm",
              onClick: () => showList(label, items, ctx),
              text: "view",
            })
          : h("span", { class: "stat__hint", text: "none" }),
      ])
    );
  }

  page.appendChild(
    h("div", { class: "split" }, [
      h("section", { class: "panel" }, [
        h("div", { class: "panel__head" }, [
          h("h3", { class: "panel__title", text: "Counters" }),
          h("span", { class: "panel__count", text: `${COUNTERS.length} categories` }),
        ]),
        counterGrid,
      ]),
      h("section", { class: "panel" }, [
        h("div", { class: "panel__head" }, [
          h("h3", { class: "panel__title", text: "Archived snapshots" }),
          h("span", { class: "panel__count", text: fmt.int(res.history.length) }),
        ]),
        res.history.length
          ? h("div", { class: "timeline" }, res.history.map((entry) =>
              h("div", { class: "timeline__item" }, [
                h("span", { class: "timeline__stamp", text: entry.name }),
                h("span", { class: "mono text-tiny", text: `${fmt.int(entry.files)} files` }),
              ])
            ))
          : h("div", { class: "empty" }, [
              h("div", { class: "empty__title", text: "No archived snapshots yet" }),
              h("div", { class: "empty__detail", text: "history/ fills up after the second analysis run." }),
            ]),
      ]),
    ])
  );

  return page;
}

function showList(label, items, ctx) {
  const list = h("div", { class: "link-list" }, items.map((item) => {
    const text = Array.isArray(item) ? item.join(" → ") : String(item);
    return h("div", { class: "mono text-tiny delta-row", text });
  }));
  openRecord({
    eyebrow: "delta",
    title: `${label} (${items.length})`,
    sections: [{ title: label, body: list }],
  });
}
