// =============================================================================
// RAW REPORTS — reading-room layout: index on the left, document on the right.
// Text only (textContent), always with the AI_CONTEXT byte ceiling visible.
// =============================================================================

import { h, fmt, bar } from "../dom.js";
import { bridge, copyText } from "../bridge.js";
import { noProject } from "./overview.js";
import { t } from "../i18n.js";

export async function renderReports(ctx) {
  const slug = ctx.activeSlug;
  if (!slug) return noProject(ctx);
  const state = (ctx.reportState ||= { selected: null });

  const res = await bridge.call("list_reports", { slug });
  const reports = res.ok ? res.reports : [];

  const page = h("div", { class: "page" });
  page.appendChild(
    h("div", { class: "page__head" }, [
      h("h2", { class: "page__title", text: t("nav.raw_reports") }),
      h("span", { class: "page__sub", text: t("reports.heading", { n: fmt.int(reports.length) }) }),
      h("span", { class: "spacer" }),
      h("button", {
        type: "button",
        class: "btn btn--sm",
        onClick: () => window.open(bridge.viewerUrl(slug), "_blank", "noopener,noreferrer"),
        text: "Open index.html",
      }),
      h("button", {
        type: "button",
        class: "btn btn--sm",
        onClick: () => ctx.openReportsFolder(slug),
        text: t("actions.open_folder"),
      }),
    ])
  );

  if (!reports.length) {
    page.appendChild(
      h("div", { class: "empty" }, [
        h("div", { class: "empty__title", text: t("reports.empty_title") }),
        h("div", { class: "empty__detail", text: t("reports.empty_detail") }),
      ])
    );
    return page;
  }

  if (!state.selected || !reports.some((item) => item.name === state.selected)) {
    const preferred = reports.find((item) => item.is_ai_context) || reports.find((item) => item.kind === "doc") || reports[0];
    state.selected = preferred?.name || null;
  }

  const index = h("nav", { class: "reader__index", "aria-label": "Report files" });
  for (const report of reports) {
    index.appendChild(
      h("button", {
        type: "button",
        class: "reader__entry",
        "aria-current": state.selected === report.name ? "true" : "false",
        onClick: () => {
          state.selected = report.name;
          ctx.rerender();
        },
      }, [
        h("span", { text: report.name }),
        h("span", { text: fmt.bytes(report.size) }),
      ])
    );
  }

  const docPane = h("div", { class: "reader__doc" });
  const selectedMeta = reports.find((item) => item.name === state.selected);

  if (selectedMeta?.kind === "html") {
    docPane.appendChild(
      h("div", { class: "toolbar" }, [
        h("span", { class: "panel__count", text: `${selectedMeta.name} · ${fmt.bytes(selectedMeta.size)}` }),
        h("span", { class: "spacer" }),
        h("button", {
          type: "button",
          class: "btn btn--sm",
          onClick: () => window.open(bridge.viewerUrl(slug), "_blank", "noopener,noreferrer"),
          text: "Open viewer",
        }),
      ])
    );
    docPane.appendChild(
      h("iframe", {
        class: "viewer-frame",
        src: bridge.viewerUrl(slug),
        title: "Generated report viewer",
        loading: "lazy",
      })
    );
  } else if (state.selected) {
    const doc = await bridge.call("read_report", { slug, name: state.selected });
    if (!doc.ok) {
      docPane.appendChild(h("div", { class: "note note--err", text: doc.error || "could not read report" }));
    } else {
      if (doc.is_ai_context && doc.ceiling) {
        const ratio = (doc.size / doc.ceiling) * 100;
        docPane.appendChild(
          h("div", { class: "byte-meter", "data-over": doc.size > doc.ceiling ? "true" : "false" }, [
            h("span", { text: `AI_CONTEXT ${fmt.bytes(doc.size)} / ${fmt.bytes(doc.ceiling)}` }),
            bar(Math.min(100, ratio), ratio > 100 ? "warn" : "accent", true),
            h("span", { text: doc.size > doc.ceiling ? "over ceiling" : "within ceiling" }),
          ])
        );
      } else {
        docPane.appendChild(
          h("div", { class: "byte-meter" }, [
            h("span", { text: `${doc.name} · ${fmt.bytes(doc.size)}` }),
            doc.truncated ? h("span", { class: "badge tint-warn", text: "truncated for display" }) : null,
          ])
        );
      }

      docPane.appendChild(
        h("div", { class: "toolbar" }, [
          h("button", {
            type: "button",
            class: "btn btn--sm btn--primary",
            onClick: async () => {
              const ok = await copyText(doc.text);
              ctx.toast(ok ? t("status.copied", { name: doc.name }) : t("status.clipboard_unavailable"));
            },
            text: t("actions.copy"),
          }),
          h("span", { class: "spacer" }),
          h("span", { class: "panel__count mono", text: `${fmt.int(doc.bytes_read)} B loaded` }),
        ])
      );

      docPane.appendChild(h("pre", { class: "reader__pre", text: doc.text }));
    }
  }

  page.appendChild(h("div", { class: "reader" }, [index, docPane]));
  return page;
}
