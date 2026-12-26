// =============================================================================
// HOME (INDEX) — registry driven only. Nothing here is hardcoded except labels.
// =============================================================================

import { h, fmt, scoreTint } from "../dom.js";
import { bridge } from "../bridge.js";
import { startAurora } from "../motion.js";
import { t } from "../i18n.js";

const SORTS = [
  { id: "last_analyzed", label: "Last Analyzed" },
  { id: "health", label: "Health Score" },
  { id: "name", label: "Name" },
  { id: "files", label: "Files Scanned" },
];

const FILTERS = [
  { id: "all", key: "wiring.all" },
  { id: "python", label: "Python", match: (p) => hasLang(p, "python") },
  { id: "rust", label: "Rust", match: (p) => hasLang(p, "rust") },
  { id: "low", label: "Low Health <60", match: (p) => p.health_score < 60 },
  { id: "secrets", key: "home.secrets", match: (p) => (p.counts?.secret_findings || 0) > 0 },
];

function hasLang(project, lang) {
  return (project.languages || []).some((item) => String(item).toLowerCase() === lang);
}

export async function renderHome(ctx) {
  const page = h("div", { class: "page" });
  const status = ctx.status;
  const state = (ctx.homeState ||= { filter: "all", sort: "last_analyzed" });

  let projects = ctx.projects || [];
  let res = { ok: true, hub_root: status.hub_root, projects };
  if (ctx._freshProjects) {
    ctx._freshProjects = false;
  } else {
    res = await bridge.call("list_projects");
    projects = res.ok ? res.projects : [];
    ctx.projects = projects;
  }

  // ---------------------------------------------------------------- hero
  const heroCanvas = h("canvas", { class: "hero__canvas", "aria-hidden": "true" });
  const hero = h("section", { class: "hero rim rim--static" }, [
    heroCanvas,
    h("div", { class: "hero__body" }, [
      h("div", { class: "hero__kicker" }, [
        h("span", { text: t("home.eyebrow") }),
        h("span", { class: "hero__path", text: status.hub_root }),
        h("span", {
          text: t(projects.length === 1 ? "home.projects_tracked_one" : "home.projects_tracked_many", {
            n: fmt.int(projects.length),
          }),
        }),
        status.hub_fallback
          ? h("span", { class: "badge tint-warn", text: t("home.fallback") })
          : null,
      ]),
      h("h2", { class: "hero__title", text: t(projects.length ? "home.hub_title" : "home.no_projects_title") }),
      h("div", { class: "hero__actions" }, [
        h("button", {
          type: "button",
          class: "btn btn--primary",
          onClick: () => ctx.refresh({ silent: false }),
          text: t("actions.refresh_registry"),
        }),
        h("button", {
          type: "button",
          class: "btn",
          onClick: () => ctx.openHubFolder(),
          text: t("nav.open_workspaces"),
        }),
      ]),
    ]),
  ]);

  // ---------------------------------------------------------------- KPIs
  const avgHealth = projects.length
    ? Math.round(projects.reduce((sum, item) => sum + (item.health_score || 0), 0) / projects.length)
    : 0;
  const totalSecrets = projects.reduce((sum, item) => sum + (item.counts?.secret_findings || 0), 0);
  const totalFiles = projects.reduce((sum, item) => sum + (item.files_scanned || 0), 0);
  const languages = new Set();

  const langCounts = new Map();
  for (const project of projects) {
    for (const lang of project.languages || []) {
      const key = String(lang).toLowerCase();
      langCounts.set(key, (langCounts.get(key) || 0) + 1);
      languages.add(key);
    }
  }

  const kpis = h("div", { class: "home-grid__kpis" }, [
    h("div", { class: "glass kpi" }, [
      h("span", { class: "kpi__label", text: t("nav.projects") }),
      h("span", { class: "kpi__value", text: fmt.int(projects.length) }),
      h("span", {
        class: "kpi__sub",
        text: [...langCounts.entries()].map(([lang, n]) => `${lang} ${n}`).join(" · ") || "—",
      }),
    ]),
    h("div", { class: "glass kpi" }, [
      h("span", { class: "kpi__label", text: t("home.avg_health") }),
      h("span", { class: "kpi__value", text: `${fmt.score(avgHealth)}/100` }),
      h("span", { class: "kpi__sub", text: t("home.files_scanned", { n: fmt.int(totalFiles) }) }),
    ]),
    h("div", { class: "glass kpi" }, [
      h("span", { class: "kpi__label", text: t("home.redacted_risks") }),
      h("span", { class: "kpi__value", text: fmt.int(totalSecrets) }),
      h("span", { class: "kpi__sub", text: t("status.redacted_sub") }),
    ]),
  ]);

  // ---------------------------------------------------------------- filters
  const platforms = new Set(languages);
  const visibleFilters = FILTERS.filter((item) => {
    if (item.id === "python" || item.id === "rust") return platforms.has(item.id);
    return true;
  });

  const filterBar = h("div", { class: "toolbar", role: "group", "aria-label": "Filter projects" });
  for (const item of visibleFilters) {
    filterBar.appendChild(
      h("button", {
        type: "button",
        class: "chip",
        "aria-pressed": state.filter === item.id ? "true" : "false",
        onClick: () => {
          state.filter = item.id;
          ctx.rerender();
        },
        text: item.key ? t(item.key) : item.label,
      })
    );
  }

  const sortSelect = h(
    "label",
    { class: "select" },
    [
      h("span", { text: "Sort:" }),
      h(
        "select",
        {
          onChange: (event) => {
            state.sort = event.target.value;
            ctx.rerender();
          },
        },
        SORTS.map((sort) =>
          h("option", { value: sort.id, selected: state.sort === sort.id, text: sort.label })
        )
      ),
    ]
  );
  filterBar.appendChild(h("span", { class: "spacer" }));
  filterBar.appendChild(sortSelect);

  // ---------------------------------------------------------------- cards
  const filtered = projects.filter((project) => {
    const filter = visibleFilters.find((item) => item.id === state.filter);
    return !filter || !filter.match || filter.match(project);
  });

  const sorted = [...filtered].sort((a, b) => {
    if (state.sort === "health") return (b.health_score || 0) - (a.health_score || 0);
    if (state.sort === "name") return a.slug.localeCompare(b.slug);
    if (state.sort === "files") return (b.files_scanned || 0) - (a.files_scanned || 0);
    return String(b.last_analyzed_at || "").localeCompare(String(a.last_analyzed_at || ""));
  });

  const list = h("div", { class: "card-grid" });
  if (!sorted.length) {
    list.appendChild(emptyState(projects.length === 0 ? ctx : null, ctx, res));
  } else {
    for (const project of sorted) {
      list.appendChild(projectCard(project, ctx));
    }
  }

  // ---------------------------------------------------------------- assemble
  page.appendChild(hero);
  page.appendChild(kpis);
  page.appendChild(
    h("div", { class: "glass glass--spotlight panel panel--toolbar", "data-spotlight": "" }, [
      h("div", { class: "panel__head" }, [
        h("h3", { class: "panel__title", text: t("home.filter_sort") }),
        h("span", { class: "panel__count", text: fmt.int(sorted.length) }),
        h("span", { class: "spacer" }),
        h("button", {
          type: "button",
          class: "btn btn--sm",
          onClick: () => ctx.openHubFolder(),
          text: t("actions.open_hub_folder"),
        }),
      ]),
      filterBar,
    ])
  );
  page.appendChild(
    h("div", { class: "page__head" }, [
      h("h2", { class: "page__title", text: t("home.analyzed_projects") }),
      h("span", { class: "page__sub", text: t("home.from_registry") }),
    ])
  );
  page.appendChild(list);

  // Canvas sizing depends on real layout, so defer to the mount hook.
  ctx.onMount(() => {
    if (!heroCanvas.isConnected) return;
    ctx.trackDisposable(startAurora(heroCanvas, { id: "home-hero", strength: 1 }));
  });

  return page;
}

function emptyState(_unused, ctx, res) {
  const hubRoot = res.ok ? res.hub_root : ctx.status.hub_root;
  return h("div", { class: "empty empty--span" }, [
    h("div", { class: "empty__glyph", "aria-hidden": "true" }),
    h("div", { class: "empty__title" }, [
      `${t("home.empty_title")} `,
      h("span", { class: "empty__path", text: hubRoot }),
    ]),
    h("div", { class: "empty__detail", text: t("home.empty_detail") }),
    res.ok
      ? null
      : h("div", { class: "note note--err", text: `Registry unreadable: ${res.error || "unknown"}` }),
  ]);
}

function projectCard(project, ctx) {
  const tint = scoreTint(project.health_score);
  const counts = project.counts || {};
  const badges = h("div", { class: "project-card__badges" }, [
    counts.cycles ? h("span", { class: "badge tint-err", text: `cycles:${counts.cycles}` }) : null,
    counts.orphans ? h("span", { class: "badge tint-warn", text: `orphans:${counts.orphans}` }) : null,
    counts.god_files ? h("span", { class: "badge tint-warn", text: `god:${counts.god_files}` }) : null,
    counts.secret_findings
      ? h("span", { class: "badge tint-err", text: `${t("home.secrets")}:${counts.secret_findings}` })
      : null,
  ]);

  const duplicate =
    project.duplicate_group
      ? h("span", {
          class: "badge tint-info",
          title: `Slug collision group: ${project.sibling_count} entries share "${project.slug_base}"`,
          text: `dup ×${project.sibling_count}`,
        })
      : null;

  return h("article", { class: "project-card", "data-active": ctx.activeSlug === project.slug ? "true" : "false" }, [
    h("div", { class: "project-card__top" }, [
      h("span", { class: "nav-item__dot", "aria-hidden": "true" }),
      h("span", { class: "project-card__slug", text: project.slug }),
      duplicate,
      h("span", { class: `project-card__score tint-${tint}` }, [
        h("span", { class: "project-card__score-num" }, [
          h("strong", { text: fmt.score(project.health_score) }),
          h("span", { class: "project-card__denom", text: "/100" }),
        ]),
        h("span", {
          class: "badge project-card__delta",
          text: fmt.delta(project.health_delta),
        }),
      ]),
    ]),
    h("div", { class: "project-card__path", title: project.original_path, text: project.original_path || "— path unknown —" }),
    h("div", { class: "project-card__facts" }, [
      h("span", { text: (project.languages || []).join(", ") || "no languages" }),
      h("span", { text: t("home.files_count", { n: fmt.int(project.files_scanned) }) }),
      h("span", { text: fmt.stamp(project.last_analyzed_at) }),
    ]),
    badges,
    project.issues?.length
      ? h(
          "div",
          { class: "issues" },
          project.issues.map((issue) =>
            h("span", { class: "badge tint-warn", title: issue, text: issue.replace(/_/g, " ") })
          )
        )
      : null,
    h("div", { class: "project-card__actions" }, [
      h("button", {
        type: "button",
        class: "btn btn--sm btn--primary",
        onClick: () => ctx.selectProject(project.slug, { view: "overview" }),
        text: t("actions.open"),
      }),
      h("button", {
        type: "button",
        class: "btn btn--sm",
        onClick: () => ctx.openViewer(project.slug),
        text: "HTML",
      }),
      h("button", {
        type: "button",
        class: "btn btn--sm",
        onClick: () => ctx.copyAiContext(project.slug),
        text: "AI_CONTEXT",
      }),
      h("button", {
        type: "button",
        class: "btn btn--sm",
        onClick: () => ctx.openReportsFolder(project.slug),
        text: t("actions.open_folder"),
      }),
    ]),
  ]);
}
