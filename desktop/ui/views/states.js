// =============================================================================
// STATE MODELS — runtime TTT sessions. Empty when the project is static-only.
// =============================================================================

import { h, fmt } from "../dom.js";
import { bridge, copyText } from "../bridge.js";
import { renderStateDiagram } from "../mermaid_state.js";
import { noProject, errorPage } from "./overview.js";
import { t } from "../i18n.js";

export async function renderStates(ctx) {
  const slug = ctx.activeSlug;
  if (!slug) return noProject(ctx);

  const res = await bridge.call("get_state_models", { slug });
  if (!res.ok) return errorPage(res);

  const page = h("div", { class: "page" });
  page.appendChild(
    h("div", { class: "page__head" }, [
      h("h2", { class: "page__title", text: t("nav.states") }),
      h("span", { class: "page__sub", text: "Runtime TTT sessions fused into the IR" }),
      h("span", { class: "spacer" }),
      h("span", { class: "panel__count", text: `${fmt.int(res.state_models.length)} sessions` }),
    ])
  );

  if (!res.state_models.length) {
    page.appendChild(
      h("div", { class: "empty" }, [
        h("div", { class: "empty__title", text: "Static-only run" }),
        h("div", { class: "empty__detail", text: "No runtime state machine is linked to this project. Ask the AI to learn one (TTT) and export again." }),
        h("div", { class: "row row--wrap" }, [
          h("button", {
            type: "button",
            class: "btn",
            onClick: () => ctx.openReport("STATE_MODELS.md"),
            text: "Open STATE_MODELS.md",
          }),
        ]),
      ])
    );
    return page;
  }

  for (const model of res.state_models) {
    const rendered = renderStateDiagram(model.mermaid);
    const panel = h("section", { class: "panel" }, [
      h("div", { class: "panel__head" }, [
        h("span", { class: "badge tint-accent", text: "session" }),
        h("span", { class: "mono", text: model.session_id || "unnamed" }),
        h("span", { class: "spacer" }),
        h("button", {
          type: "button",
          class: "btn btn--sm",
          onClick: async () => {
            const ok = await copyText(model.mermaid);
            ctx.toast(ok ? t("status.copied", { name: "Mermaid" }) : t("status.clipboard_unavailable"));
          },
          text: t("actions.copy"),
        }),
      ]),
      h("div", { class: "row row--wrap" }, [
        h("span", { class: "badge tint-info", text: `states ${fmt.int(model.state_count)}` }),
        h("span", { class: "badge tint-info", text: `transitions ${fmt.int(model.transition_count)}` }),
        h("span", {
          class: `badge tint-${model.anomaly_count ? "warn" : "ok"}`,
          text: `anomalies ${fmt.int(model.anomaly_count)}`,
        }),
        h("span", { class: "mono text-note", text: model.target_id || "" }),
      ]),
      rendered.element,
    ]);

    if (!rendered.ok && model.mermaid) {
      panel.appendChild(
        h("details", { class: "panel" }, [
          h("summary", { class: "panel__title panel__summary", text: "Raw mermaid source" }),
          h("pre", { class: "reader__pre", text: model.mermaid }),
        ])
      );
    }

    page.appendChild(panel);
  }

  return page;
}
