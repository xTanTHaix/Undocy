// =============================================================================
// PAGER — shared page control for every paginated table.
// =============================================================================

import { h, fmt } from "../dom.js";
import { t } from "../i18n.js";

export function buildPager(res, onPage) {
  const { page = 1, pages = 1, total = 0, items = [] } = res || {};
  const wrap = h("div", { class: "pager" });

  const start = total === 0 ? 0 : (page - 1) * (res.page_size || items.length) + 1;
  const end = total === 0 ? 0 : start + items.length - 1;

  wrap.appendChild(
    h("span", { class: "pager__info", text: `${fmt.int(start)}–${fmt.int(end)} of ${fmt.int(total)}` })
  );

  wrap.appendChild(
    h("button", {
      type: "button",
      class: "btn btn--sm",
      disabled: page <= 1,
      onClick: () => onPage(1),
      text: "«",
    })
  );
  wrap.appendChild(
    h("button", {
      type: "button",
      class: "btn btn--sm",
      disabled: page <= 1,
      onClick: () => onPage(page - 1),
      text: `‹ ${t("actions.prev")}`,
    })
  );
  wrap.appendChild(
    h("span", { class: "pager__info mono", text: `${fmt.int(page)} / ${fmt.int(pages)}` })
  );
  wrap.appendChild(
    h("button", {
      type: "button",
      class: "btn btn--sm",
      disabled: page >= pages,
      onClick: () => onPage(page + 1),
      text: `${t("actions.next")} ›`,
    })
  );
  wrap.appendChild(
    h("button", {
      type: "button",
      class: "btn btn--sm",
      disabled: page >= pages,
      onClick: () => onPage(pages),
      text: "»",
    })
  );

  return wrap;
}
