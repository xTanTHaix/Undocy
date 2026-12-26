// =============================================================================
// DRAWER — shared node/row inspector. Also the jump-to-code surface.
// =============================================================================

import { h, fmt, clear } from "../dom.js";
import { bridge, copyText } from "../bridge.js";
import { t } from "../i18n.js";

let drawerEl = null;
let bodyEl = null;
let titleEl = null;
let eyebrowEl = null;
let currentKey = null;

export function ensureDrawer(host = document.body) {
  if (drawerEl) return drawerEl;
  drawerEl = h("aside", {
    class: "drawer",
    "data-open": "false",
    "aria-label": "Details",
    role: "complementary",
    tabindex: "-1",
  }, [
    h("div", { class: "drawer__head" }, [
      h("div", { class: "drawer__head-text" }, [
        h("div", { class: "drawer__eyebrow", id: "drawer-eyebrow" }),
        h("div", { class: "drawer__title", id: "drawer-title" }),
      ]),
      h("button", {
        type: "button",
        class: "btn btn--icon",
        "aria-label": t("actions.close"),
        onClick: () => closeDrawer(),
        text: t("actions.close"),
      }),
    ]),
    h("div", { class: "drawer__body", id: "drawer-body" }),
  ]);
  host.appendChild(drawerEl);
  bodyEl = drawerEl.querySelector("#drawer-body");
  titleEl = drawerEl.querySelector("#drawer-title");
  eyebrowEl = drawerEl.querySelector("#drawer-eyebrow");
  return drawerEl;
}

export function closeDrawer() {
  if (!drawerEl) return;
  drawerEl.dataset.open = "false";
  currentKey = null;
}

export function drawerOpen() {
  return drawerEl?.dataset.open === "true";
}

/** Render a generic record into the drawer. */
export function openRecord({ eyebrow, title, sections }) {
  ensureDrawer();
  currentKey = `${eyebrow}:${title}`;
  eyebrowEl.textContent = eyebrow || "";
  titleEl.textContent = title || "";
  clear(bodyEl);
  for (const section of sections) {
    if (!section) continue;
    const wrap = h("div", { class: "drawer__section" }, [
      section.title ? h("h4", { text: section.title }) : null,
      section.body,
    ]);
    bodyEl.appendChild(wrap);
  }
  bodyEl.scrollTop = 0;
  drawerEl.dataset.open = "true";
  drawerEl.focus({ preventScroll: true });
}

/** Node inspector with upstream/downstream navigation. */
export async function openNode(slug, nodeId, ctx) {
  ensureDrawer();
  eyebrowEl.textContent = "node";
  titleEl.textContent = nodeId;
  clear(bodyEl);
  bodyEl.appendChild(h("div", { class: "empty" }, [h("div", { class: "empty__title", text: "Loading…" })]));
  drawerEl.dataset.open = "true";

  const res = await bridge.call("get_node", { slug, node_id: nodeId });
  if (currentTitleMismatch(nodeId)) return;

  clear(bodyEl);
  if (!res.ok) {
    bodyEl.appendChild(h("div", { class: "note note--err", text: res.error || "failed to load node" }));
    return;
  }

  const node = res.node;
  titleEl.textContent = node.id;

  const facts = h("dl", { class: "kv" }, [
    h("dt", { text: "file" }),
    h("dd", { text: `${node.file}:${node.line}` }),
    h("dt", { text: "kind" }),
    h("dd", { text: `${node.kind} · ${node.language}` }),
    h("dt", { text: "wiring" }),
    h("dd", { text: node.wiring_status }),
    h("dt", { text: "fan-in / out" }),
    h("dd", { text: `${fmt.int(node.fan_in)} / ${fmt.int(node.fan_out)}` }),
    h("dt", { text: "complexity" }),
    h("dd", { text: `${fmt.int(node.complexity)} · nesting ${fmt.int(node.max_nesting)}` }),
    h("dt", { text: "loc" }),
    h("dd", { text: fmt.int(node.loc) }),
    h("dt", { text: "docs / tests" }),
    h("dd", { text: `${node.has_docs ? "yes" : "no"} / ${node.has_tests ? "yes" : "no"}` }),
    h("dt", { text: "runtime" }),
    h("dd", { text: node.runtime_verified ? `verified (${node.covered_by_sessions.length} sessions)` : "static only" }),
  ]);

  const actions = h("div", { class: "row row--wrap" }, [
    h("button", {
      type: "button",
      class: "btn btn--sm btn--primary",
      onClick: () => ctx.openInEditor(node.file, node.line),
      text: t("actions.open_file"),
    }),
    h("button", {
      type: "button",
      class: "btn btn--sm",
      onClick: async () => {
        const ok = await copyText(`${node.file}:${node.line}`);
        ctx.toast(ok ? t("status.copied_path") : t("status.clipboard_unavailable"));
      },
      text: t("actions.copy"),
    }),
    h("button", {
      type: "button",
      class: "btn btn--sm",
      onClick: () => ctx.go("callflow", { target: node.file }),
      text: "Impact analysis",
    }),
  ]);

  bodyEl.appendChild(h("div", { class: "drawer__section" }, [facts]));
  bodyEl.appendChild(actions);

  for (const [label, ids] of [["Upstream callers", res.upstream], ["Downstream callees", res.downstream]]) {
    const list = h("div", { class: "link-list" });
    if (!ids.length) {
      list.appendChild(h("div", { class: "mono text-note--faint", text: "none" }));
    } else {
      for (const id of ids.slice(0, 120)) {
        list.appendChild(
          h("button", { type: "button", title: id, onClick: () => openNode(slug, id, ctx), text: id })
        );
      }
    }
    bodyEl.appendChild(h("div", { class: "drawer__section" }, [h("h4", { text: `${label} (${ids.length})` }), list]));
  }

  if (res.cross_language?.length) {
    const list = h("div", { class: "link-list" });
    for (const hop of res.cross_language.slice(0, 60)) {
      const label = `${hop.kind}: ${hop.from} \u2192 ${hop.to}`;
      list.appendChild(
        h("button", {
          type: "button",
          title: label,
          onClick: () => openNode(slug, hop.to, ctx),
          text: label,
        })
      );
    }
    bodyEl.appendChild(h("div", { class: "drawer__section" }, [h("h4", { text: "Cross-language hops" }), list]));
  }

  if (res.impacted_tests?.length) {
    const list = h("div", { class: "link-list" });
    for (const file of res.impacted_tests) {
      list.appendChild(h("button", { type: "button", text: file, onClick: () => ctx.openInEditor(file, 0) }));
    }
    bodyEl.appendChild(h("div", { class: "drawer__section" }, [h("h4", { text: "Impacted tests" }), list]));
  }
}

function currentTitleMismatch(nodeId) {
  return drawerEl?.dataset.open !== "true" || titleEl?.textContent !== nodeId;
}

/** Shortest-path result panel. */
export async function openPath(slug, a, b, ctx) {
  ensureDrawer();
  eyebrowEl.textContent = "shortest path";
  titleEl.textContent = `${a} \u2192 ${b}`;
  clear(bodyEl);
  drawerEl.dataset.open = "true";

  const res = await bridge.call("get_shortest_path", { slug, source: a, target: b });
  clear(bodyEl);
  if (!res.ok) {
    bodyEl.appendChild(h("div", { class: "note note--err", text: res.error || "path failed" }));
    return;
  }
  if (!res.found) {
    bodyEl.appendChild(h("div", { class: "empty" }, [
      h("div", { class: "empty__title", text: "No connecting path" }),
      h("div", { class: "empty__detail", text: "These nodes are not connected by any import or call edge." }),
    ]));
    return;
  }

  bodyEl.appendChild(h("div", { class: "row row--wrap" }, [
    h("span", { class: "badge tint-accent", text: `${res.hops} hops` }),
    h("button", {
      type: "button",
      class: "btn btn--sm",
      onClick: async () => {
        const ok = await copyText(res.path.join("\n"));
        ctx.toast(ok ? "Path copied" : "Clipboard unavailable");
      },
      text: "Copy chain",
    }),
  ]));

  const list = h("div", { class: "link-list" }, res.path.map((id) =>
    h("button", { type: "button", title: id, onClick: () => openNode(slug, id, ctx), text: id })
  ));
  bodyEl.appendChild(h("div", { class: "drawer__section" }, [h("h4", { text: "Chain" }), list]));
}

export function bindDrawerKeys() {
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && drawerOpen()) {
      event.preventDefault();
      closeDrawer();
    }
  });
}

export function currentRecordKey() {
  return currentKey;
}
