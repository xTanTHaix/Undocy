// =============================================================================
// UNDOCY STUDIO — Local Pull Request Board & undocy-review Gate Integration
// Metallic stamp state transitions, thread resolution, and snapshot diff view.
// =============================================================================

import { renderDiffPayload } from "./diff_viewer";
import { st } from "./i18n";
import { StudioCleanupBag, effectiveMotion, fmtShortTime, studioIcon, triggerSfx } from "./motion";
import type {
  BranchInfo,
  DiffViewMode,
  LocalPr,
  PrComment,
  PrState,
  StudioHostContext,
  StudioMotion,
} from "./types";

const PR_STATES: readonly PrState[] = ["draft", "open", "reviewing", "approved", "merged", "closed"] as const;

const ALLOWED_TRANSITIONS: Record<PrState, readonly PrState[]> = {
  draft: ["open", "closed"],
  open: ["reviewing", "approved", "closed"],
  reviewing: ["approved", "open", "closed"],
  approved: ["merged", "reviewing", "closed"],
  merged: [],
  closed: ["open"],
};

function stateLabel(s: PrState, lang: "en" | "th"): string {
  return st(lang, `studio_pr.state_${s}`);
}

export interface PrBoardOptions {
  slug: string;
  currentBranch: string;
  branches: BranchInfo[];
  motion: StudioMotion;
  onCountChange?: (count: number) => void;
  onAutoReviewChange?: (enabled: boolean) => void;
}

export interface PrBoardController {
  element: HTMLElement;
  refresh(): Promise<void>;
  update(
    patch: Partial<
      Pick<PrBoardOptions, "slug" | "currentBranch" | "branches" | "motion"> & {
        lang: "en" | "th";
      }
    >,
  ): void;
  dispose(): void;
}

export function createPrBoardPane(
  ctx: StudioHostContext,
  initial: PrBoardOptions,
): PrBoardController {
  const bag = new StudioCleanupBag();
  let opts: PrBoardOptions = { ...initial };
  let prs: LocalPr[] = [];
  let filter: PrState | "all" = "all";
  let selectedId: string | null = null;
  let lastStampedId: string | null = null;
  let loading = false;
  let reviewBusyId: string | null = null;
  let errorText: string | null = null;
  let createModalOpen = false;
  let snapViewMode: DiffViewMode = "unified";
  const snapCollapsed = new Set<string>();
  let commentDraft = "";
  let loadSeq = 0;

  // Create PR modal form drafts.
  let formTitle = "";
  let formDesc = "";
  let formAutoReview = ctx.studioAutoReview ?? true;
  let formBase = initial.branches[0]?.name ?? "main";
  let formHead = initial.currentBranch || initial.branches[1]?.name || initial.branches[0]?.name || "main";
  let creating = false;

  const root = ctx.h("div", { class: "st-pr-pane" });
  const toolbar = ctx.h("div", { class: "st-toolbar-row" });
  const layout = ctx.h("div", { class: "st-pr-layout" });
  const listEl = ctx.h("div", { class: "st-pr-list" });
  const detailEl = ctx.h("div", { class: "st-pr-detail" });
  const modalBackdrop = ctx.h("div", { class: "st-modal-backdrop", role: "dialog", "aria-modal": "true" });

  layout.append(listEl, detailEl);
  root.append(toolbar, layout, modalBackdrop);

  function upsertPr(updated: LocalPr): void {
    const idx = prs.findIndex((p) => p.id === updated.id);
    if (idx >= 0) prs[idx] = updated;
    else prs.unshift(updated);
    opts.onCountChange?.(prs.length);
  }

  function renderToolbar(): void {
    ctx.clear(toolbar);
    const chips: Array<{ id: PrState | "all"; label: string }> = [
      { id: "all", label: `${st(ctx.lang, "studio_pr.filter_all")} (${prs.length})` },
      ...PR_STATES.map((s) => ({
        id: s,
        label: `${stateLabel(s, ctx.lang)} (${prs.filter((p) => p.state === s).length})`,
      })),
    ];

    toolbar.append(
      ctx.h(
        "div",
        { class: "st-pr-filters" },
        chips.map((c) =>
          ctx.h(
            "button",
            {
              type: "button",
              class: `st-filter-pill${filter === c.id ? " is-active" : ""}`,
              onClick: () => {
                triggerSfx(ctx, "pick");
                filter = c.id;
                renderToolbar();
                renderList();
              },
            },
            [c.label],
          ),
        ),
      ),
      ctx.h(
        "button",
        {
          type: "button",
          class: "st-btn st-btn--sm st-btn--accent",
          onClick: () => {
            triggerSfx(ctx, "open");
            formBase = opts.branches.find((b) => b.name === "main" || b.name === "master")?.name
              ?? opts.branches[0]?.name
              ?? "main";
            formHead = opts.currentBranch || opts.branches[0]?.name || formBase;
            formTitle = "";
            formDesc = "";
            createModalOpen = true;
            renderModal();
          },
        },
        [studioIcon(ctx, "plus", 13), st(ctx.lang, "studio_pr.new_pr")],
      ),
    );
  }

  function visiblePrs(): LocalPr[] {
    if (filter === "all") return prs;
    return prs.filter((p) => p.state === filter);
  }

  function renderVerdictBadge(pr: LocalPr): HTMLElement | null {
    if (!pr.review_verdict) return null;
    const v = pr.review_verdict.toUpperCase();
    const cls = v.includes("PASS") ? "ok" : v.includes("BLOCK") ? "danger" : "warn";
    return ctx.h("span", {
      class: `st-verdict-pill is-${cls} st-mono`,
      text: pr.review_score != null ? `${v} ${Math.round(pr.review_score)}` : v,
    });
  }

  function renderList(): void {
    ctx.clear(listEl);
    if (loading && prs.length === 0) {
      listEl.append(
        ctx.h("div", { class: "st-state-box" }, [
          ctx.h("span", { class: "st-shimmer-dot" }),
          ctx.h("span", { text: st(ctx.lang, "studio_pr.loading_prs") }),
        ]),
      );
      return;
    }
    if (errorText && prs.length === 0) {
      listEl.append(
        ctx.h("div", { class: "st-state-box is-err" }, [
          studioIcon(ctx, "warning", 15),
          ctx.h("span", { text: errorText }),
        ]),
      );
      return;
    }
    const items = visiblePrs();
    if (items.length === 0) {
      listEl.append(
        ctx.h("div", { class: "st-card st-empty-card" }, [
          studioIcon(ctx, "pr", 22, "st-ico st-accent"),
          ctx.h("strong", { text: st(ctx.lang, "studio_pr.empty_title") }),
          ctx.h("p", {
            class: "st-muted st-xs",
            text: st(ctx.lang, "studio_pr.empty_desc"),
          }),
        ]),
      );
      return;
    }
    for (const pr of items) {
      const unresolved = pr.comments.filter((c) => !c.resolved).length;
      const card = ctx.h(
        "button",
        {
          type: "button",
          class: `st-pr-item${selectedId === pr.id ? " is-active" : ""}`,
          onClick: () => {
            triggerSfx(ctx, "pick");
            selectedId = pr.id;
            renderList();
            renderDetail();
          },
        },
        [
          ctx.h("div", { class: "st-pr-item-top" }, [
            ctx.h("span", { class: "st-mono st-muted st-xs", text: `#${pr.number}` }),
            ctx.h("span", { class: `st-pr-state is-${pr.state} st-mono`, text: stateLabel(pr.state, ctx.lang) }),
            renderVerdictBadge(pr),
          ]),
          ctx.h("div", { class: "st-pr-item-title", text: pr.title }),
          ctx.h("div", { class: "st-pr-item-meta st-mono" }, [
            ctx.h("span", { text: `${pr.head_branch} → ${pr.base_branch}` }),
            ctx.h("span", {
              text: unresolved > 0
                ? `${unresolved} open`
                : `${pr.comments.length} cmt`,
            }),
          ]),
        ],
      );
      listEl.append(card);
    }
  }

  function renderDetail(): void {
    ctx.clear(detailEl);
    const pr = prs.find((p) => p.id === selectedId) ?? visiblePrs()[0] ?? null;
    if (!pr) {
      detailEl.append(
        ctx.h("div", { class: "st-card st-state-box" }, [
          studioIcon(ctx, "pr", 18),
          ctx.h("span", { text: st(ctx.lang, "studio_pr.select_hint") }),
        ]),
      );
      return;
    }
    selectedId = pr.id;
    const eff = effectiveMotion(opts.motion);
    const isStamped = lastStampedId === pr.id && eff !== "off";

    const nextStates = ALLOWED_TRANSITIONS[pr.state] ?? [];
    const gateBusy = reviewBusyId === pr.id;

    const card = ctx.h("div", { class: "st-card st-pr-detail-card" }, [
      ctx.h("div", { class: "st-pr-detail-head" }, [
        ctx.h("div", { class: "st-pr-detail-title-wrap" }, [
          ctx.h("div", { class: "st-inline-group" }, [
            ctx.h("span", { class: "st-mono st-muted", text: `#${pr.number}` }),
            ctx.h("span", {
              class: `st-pr-stamp is-${pr.state}${isStamped ? " is-slam" : ""} st-mono`,
              text: stateLabel(pr.state, ctx.lang),
            }),
            renderVerdictBadge(pr),
          ]),
          ctx.h("h3", { class: "st-pr-detail-title", text: pr.title }),
          ctx.h("div", { class: "st-pr-branch-row st-mono st-xs" }, [
            ctx.h("span", { class: "st-ref-pill is-head", text: pr.head_branch }),
            ctx.h("span", { text: "→" }),
            ctx.h("span", { class: "st-ref-pill", text: pr.base_branch }),
            ctx.h("span", { class: "st-muted", text: fmtShortTime(pr.updated_at, ctx.lang) }),
          ]),
        ]),
      ]),
      pr.description
        ? ctx.h("p", { class: "st-pr-desc", text: pr.description })
        : null,
      ctx.h("div", { class: "st-pr-actions-bar" }, [
        ...nextStates.map((next) =>
          ctx.h(
            "button",
            {
              type: "button",
              class: `st-btn st-btn--sm${next === "merged" || next === "approved" ? " st-btn--ok" : next === "closed" ? " st-btn--danger" : ""}`,
              onClick: () => void transitionPr(pr.id, next),
            },
            [stateLabel(next, ctx.lang)],
          ),
        ),
        ctx.h(
          "button",
          {
            type: "button",
            class: `st-btn st-btn--sm st-btn--accent${gateBusy ? " is-busy" : ""}`,
            disabled: gateBusy,
            onClick: () => void runReviewGate(pr.id),
          },
          [
            studioIcon(ctx, "shield", 13),
            gateBusy
              ? st(ctx.lang, "studio_pr.running_gate")
              : st(ctx.lang, "studio_pr.run_gate"),
          ],
        ),
        ctx.openProjectReview
          ? ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--sm st-btn--ghost",
                onClick: () => ctx.openProjectReview?.(opts.slug),
              },
              [st(ctx.lang, "studio_pr.open_review")],
            )
          : null,
      ]),
    ]);

    // Review comment thread section.
    const threadSec = ctx.h("div", { class: "st-pr-threads" }, [
      ctx.h("div", { class: "st-card-title-row" }, [
        ctx.h("h4", {
          class: "st-section-title",
          text: st(ctx.lang, "studio_pr.threads_title", { count: pr.comments.length }),
        }),
      ]),
    ]);

    if (pr.comments.length === 0) {
      threadSec.append(
        ctx.h("div", { class: "st-muted st-xs", text: st(ctx.lang, "studio_pr.no_comments") }),
      );
    } else {
      pr.comments.forEach((c: PrComment) => {
        threadSec.append(
          ctx.h("div", { class: `st-comment-card${c.resolved ? " is-resolved" : ""}` }, [
            ctx.h("div", { class: "st-comment-head" }, [
              ctx.h("div", { class: "st-inline-group" }, [
                ctx.h("strong", { class: "st-xs", text: c.author || "local" }),
                c.file
                  ? ctx.h("span", {
                      class: "st-badge st-mono",
                      text: `${c.file}${c.line != null ? `:${c.line}` : ""}`,
                    })
                  : null,
                ctx.h("span", { class: "st-muted st-xs st-mono", text: fmtShortTime(c.created_at, ctx.lang) }),
              ]),
              ctx.h(
                "button",
                {
                  type: "button",
                  class: `st-btn st-btn--xs${c.resolved ? " st-btn--ok" : " st-btn--ghost"}`,
                  onClick: () => void toggleCommentResolved(pr.id, c.id, !c.resolved),
                },
                [
                  studioIcon(ctx, "check", 11),
                  c.resolved
                    ? st(ctx.lang, "studio_pr.resolved")
                    : st(ctx.lang, "studio_pr.resolve"),
                ],
              ),
            ]),
            ctx.h("p", { class: "st-comment-body", text: c.body }),
          ]),
        );
      });
    }

    const ta = ctx.h("textarea", {
      class: "st-textarea",
      rows: 2,
      placeholder: st(ctx.lang, "studio_pr.comment_placeholder"),
    }) as HTMLTextAreaElement;
    ta.value = commentDraft;
    ta.addEventListener("input", () => {
      commentDraft = ta.value;
    });

    threadSec.append(
      ctx.h("div", { class: "st-comment-composer" }, [
        ta,
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--sm",
            onClick: () => void addComment(pr.id),
          },
          [studioIcon(ctx, "plus", 12), st(ctx.lang, "studio_pr.add_comment")],
        ),
      ]),
    );
    card.append(threadSec);

    if (pr.diff_snapshot && pr.diff_snapshot.files.length > 0) {
      const snapHead = ctx.h("div", { class: "st-pr-snap-head" }, [
        ctx.h("h4", { class: "st-section-title", text: st(ctx.lang, "studio_pr.saved_snapshot") }),
        ctx.h("div", { class: "st-seg" }, [
          ctx.h(
            "button",
            {
              type: "button",
              class: `st-seg-btn${snapViewMode === "unified" ? " is-active" : ""}`,
              onClick: () => {
                snapViewMode = "unified";
                renderDetail();
              },
            },
            ["Unified"],
          ),
          ctx.h(
            "button",
            {
              type: "button",
              class: `st-seg-btn${snapViewMode === "split" ? " is-active" : ""}`,
              onClick: () => {
                snapViewMode = "split";
                renderDetail();
              },
            },
            ["Split"],
          ),
        ]),
      ]);
      card.append(
        ctx.h("div", { class: "st-pr-snap" }, [
          snapHead,
          renderDiffPayload(ctx, pr.diff_snapshot, {
            viewMode: snapViewMode,
            motion: opts.motion,
            collapsedFiles: snapCollapsed,
            onToggleFile: (key) => {
              if (snapCollapsed.has(key)) snapCollapsed.delete(key);
              else snapCollapsed.add(key);
              renderDetail();
            },
          }),
        ]),
      );
    }

    detailEl.append(card);
    if (lastStampedId === pr.id) {
      bag.timeout(() => {
        if (lastStampedId === pr.id) lastStampedId = null;
      }, 360);
    }
  }

  function renderModal(): void {
    ctx.clear(modalBackdrop);
    modalBackdrop.classList.toggle("is-open", createModalOpen);
    if (!createModalOpen) return;

    const branchList = Array.from(
      new Set([formBase, formHead, ...opts.branches.map((b) => b.name)].filter(Boolean)),
    );

    const makeBranchSel = (val: string, onChange: (next: string) => void) => {
      const sel = ctx.h("select", { class: "st-select st-mono" }) as HTMLSelectElement;
      for (const b of branchList) {
        const opt = ctx.h("option", { value: b, text: b }) as HTMLOptionElement;
        if (b === val) opt.selected = true;
        sel.append(opt);
      }
      sel.addEventListener("change", () => onChange(sel.value));
      return sel;
    };

    const titleIn = ctx.h("input", {
      type: "text",
      class: "st-input",
      value: formTitle,
      placeholder: st(ctx.lang, "studio_pr.title_placeholder"),
    }) as HTMLInputElement;
    titleIn.addEventListener("input", () => {
      formTitle = titleIn.value;
    });

    const descIn = ctx.h("textarea", {
      class: "st-textarea",
      rows: 4,
      placeholder: st(ctx.lang, "studio_pr.desc_placeholder"),
    }) as HTMLTextAreaElement;
    descIn.value = formDesc;
    descIn.addEventListener("input", () => {
      formDesc = descIn.value;
    });

    const card = ctx.h("div", { class: "st-modal-card" }, [
      ctx.h("div", { class: "st-modal-head" }, [
        ctx.h("div", { class: "st-inline-group" }, [
          studioIcon(ctx, "pr", 15, "st-ico st-accent"),
          ctx.h("strong", { text: st(ctx.lang, "studio_pr.modal_title") }),
        ]),
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs st-btn--ghost",
            onClick: () => {
              createModalOpen = false;
              renderModal();
            },
          },
          [studioIcon(ctx, "close", 13)],
        ),
      ]),
      ctx.h("div", { class: "st-modal-body" }, [
        ctx.h("label", { class: "st-field" }, [
          ctx.h("span", { class: "st-field-lbl", text: st(ctx.lang, "studio_pr.title_label") }),
          titleIn,
        ]),
        ctx.h("div", { class: "st-form-grid-2" }, [
          ctx.h("label", { class: "st-field" }, [
            ctx.h("span", { class: "st-field-lbl", text: "Base Branch" }),
            makeBranchSel(formBase, (v) => {
              formBase = v;
            }),
          ]),
          ctx.h("label", { class: "st-field" }, [
            ctx.h("span", { class: "st-field-lbl", text: "Head Branch" }),
            makeBranchSel(formHead, (v) => {
              formHead = v;
            }),
          ]),
        ]),
        ctx.h("label", { class: "st-field" }, [
          ctx.h("span", { class: "st-field-lbl", text: st(ctx.lang, "studio_pr.desc_label") }),
          descIn,
        ]),
        (() => {
          const chk = ctx.h("input", { type: "checkbox" }) as HTMLInputElement;
          chk.checked = formAutoReview;
          chk.addEventListener("change", () => {
            formAutoReview = chk.checked;
            ctx.studioAutoReview = formAutoReview;
            if (opts.onAutoReviewChange) opts.onAutoReviewChange(formAutoReview);
            else ctx.saveStudioPrefs?.({ studio_auto_review: formAutoReview });
          });
          return ctx.h("label", { class: "st-check-row" }, [
            chk,
            studioIcon(ctx, "shield", 13, "st-ico st-ok"),
            ctx.h("span", {
              class: "st-xs",
              text: st(ctx.lang, "studio_pr.auto_review_label"),
            }),
          ]);
        })(),
      ]),
      ctx.h("div", { class: "st-modal-foot" }, [
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--ghost",
            onClick: () => {
              createModalOpen = false;
              renderModal();
            },
          },
          [st(ctx.lang, "studio_pr.cancel")],
        ),
        ctx.h(
          "button",
          {
            type: "button",
            class: `st-btn st-btn--accent${creating ? " is-busy" : ""}`,
            disabled: creating,
            onClick: () => void submitCreatePr(),
          },
          [
            studioIcon(ctx, "plus", 13),
            creating ? st(ctx.lang, "studio_pr.creating") : st(ctx.lang, "studio_pr.create_pr"),
          ],
        ),
      ]),
    ]);

    modalBackdrop.append(card);
    if (!preserveModalFocus) {
      bag.raf(() => titleIn.focus());
    }
  }

  let preserveModalFocus = false;

  modalBackdrop.addEventListener("click", (ev) => {
    if (ev.target === modalBackdrop) {
      createModalOpen = false;
      renderModal();
    }
  });

  async function fetchPrs(): Promise<void> {
    const seq = ++loadSeq;
    loading = true;
    errorText = null;
    renderList();
    try {
      const res = await ctx.callTool<{ prs?: LocalPr[] }>("undocy_app_studio_pr_list", { slug: opts.slug });
      if (bag.isDisposed || seq !== loadSeq) return;
      if (!res.ok) {
        errorText = res.error || st(ctx.lang, "studio_pr.load_failed");
      } else {
        prs = res.prs ?? [];
        opts.onCountChange?.(prs.length);
        if (!selectedId || !prs.some((p) => p.id === selectedId)) {
          selectedId = prs[0]?.id ?? null;
        }
      }
    } catch (err) {
      if (bag.isDisposed || seq !== loadSeq) return;
      errorText = String(err);
    } finally {
      if (!bag.isDisposed && seq === loadSeq) {
        loading = false;
        renderToolbar();
        renderList();
        renderDetail();
      }
    }
  }

  async function submitCreatePr(): Promise<void> {
    if (!formTitle.trim() || creating) {
      ctx.toast(st(ctx.lang, "studio_pr.title_required"), "warn");
      return;
    }
    creating = true;
    renderModal();
    try {
      const res = await ctx.callTool<{ pr?: LocalPr }>("undocy_app_studio_pr_create", {
        slug: opts.slug,
        title: formTitle.trim(),
        description: formDesc.trim(),
        base_branch: formBase,
        head_branch: formHead,
      });
      if (bag.isDisposed) return;
      if (!res.ok || !res.pr) {
        ctx.toast(res.error || st(ctx.lang, "studio_pr.create_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        upsertPr(res.pr);
        selectedId = res.pr.id;
        lastStampedId = res.pr.id;
        const createdPrId = res.pr.id;
        createModalOpen = false;
        triggerSfx(ctx, "snap");
        ctx.toast(st(ctx.lang, "studio_pr.created_toast", { number: res.pr.number }), "ok");
        if (formAutoReview) {
          void runReviewGate(createdPrId);
        }
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        creating = false;
        renderModal();
        renderToolbar();
        renderList();
        renderDetail();
      }
    }
  }

  async function transitionPr(prId: string, nextState: PrState): Promise<void> {
    try {
      const res = await ctx.callTool<{ pr?: LocalPr }>("undocy_app_studio_pr_transition", {
        slug: opts.slug,
        pr_id: prId,
        next_state: nextState,
      });
      if (bag.isDisposed) return;
      if (!res.ok || !res.pr) {
        ctx.toast(res.error || st(ctx.lang, "studio_pr.transition_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        upsertPr(res.pr);
        lastStampedId = res.pr.id;
        triggerSfx(ctx, "snap");
        renderToolbar();
        renderList();
        renderDetail();
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    }
  }

  async function addComment(prId: string): Promise<void> {
    if (!commentDraft.trim()) return;
    try {
      const res = await ctx.callTool<{ pr?: LocalPr }>("undocy_app_studio_pr_comment", {
        slug: opts.slug,
        pr_id: prId,
        body: commentDraft.trim(),
      });
      if (bag.isDisposed) return;
      if (!res.ok || !res.pr) {
        ctx.toast(res.error || "Comment failed", "err");
      } else {
        commentDraft = "";
        upsertPr(res.pr);
        triggerSfx(ctx, "snap");
        renderList();
        renderDetail();
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    }
  }

  async function toggleCommentResolved(prId: string, commentId: string, resolved: boolean): Promise<void> {
    try {
      const res = await ctx.callTool<{ pr?: LocalPr }>("undocy_app_studio_pr_resolve_comment", {
        slug: opts.slug,
        pr_id: prId,
        comment_id: commentId,
        resolved,
      });
      if (bag.isDisposed) return;
      if (!res.ok || !res.pr) {
        ctx.toast(res.error || "Failed to update comment", "err");
      } else {
        upsertPr(res.pr);
        triggerSfx(ctx, "tick");
        renderList();
        renderDetail();
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    }
  }

  async function runReviewGate(prId: string): Promise<void> {
    if (reviewBusyId) return;
    reviewBusyId = prId;
    triggerSfx(ctx, "open");
    renderDetail();
    try {
      const res = await ctx.callTool<{ pr?: LocalPr }>("undocy_app_studio_pr_attach_review", {
        slug: opts.slug,
        pr_id: prId,
      });
      if (bag.isDisposed) return;
      if (!res.ok || !res.pr) {
        ctx.toast(res.error || st(ctx.lang, "studio_pr.gate_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        upsertPr(res.pr);
        lastStampedId = res.pr.id;
        triggerSfx(ctx, "snap");
        ctx.toast(
          st(ctx.lang, "studio_pr.gate_toast", { verdict: res.pr.review_verdict ?? "DONE" }),
          "ok",
        );
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        reviewBusyId = null;
        renderList();
        renderDetail();
      }
    }
  }

  renderToolbar();
  renderList();
  renderDetail();
  void fetchPrs();

  return {
    element: root,
    refresh: () => fetchPrs(),
    update(patch) {
      const slugChanged = patch.slug !== undefined && patch.slug !== opts.slug;
      const langChanged = patch.lang !== undefined && patch.lang !== ctx.lang;
      if (patch.lang !== undefined) {
        ctx = { ...ctx, lang: patch.lang };
      }
      opts = { ...opts, ...patch };
      if (slugChanged) {
        selectedId = null;
        createModalOpen = false;
        renderModal();
        void fetchPrs();
      } else {
        const activeEl = document.activeElement;
        const hadDetailTaFocus = activeEl instanceof HTMLTextAreaElement && detailEl.contains(activeEl);
        const dtStart = hadDetailTaFocus ? activeEl.selectionStart : null;
        const dtEnd = hadDetailTaFocus ? activeEl.selectionEnd : null;
        const modalFocusTag =
          activeEl instanceof HTMLInputElement && modalBackdrop.contains(activeEl)
            ? "input"
            : activeEl instanceof HTMLTextAreaElement && modalBackdrop.contains(activeEl)
              ? "textarea"
              : null;
        const mStart = modalFocusTag && activeEl ? (activeEl as HTMLInputElement | HTMLTextAreaElement).selectionStart : null;
        const mEnd = modalFocusTag && activeEl ? (activeEl as HTMLInputElement | HTMLTextAreaElement).selectionEnd : null;

        renderToolbar();
        renderList();
        renderDetail();
        if (hadDetailTaFocus) {
          const ta = detailEl.querySelector<HTMLTextAreaElement>("textarea");
          if (ta) {
            ta.focus();
            if (dtStart !== null && dtEnd !== null) ta.setSelectionRange(dtStart, dtEnd);
          }
        }
        if (langChanged && createModalOpen) {
          preserveModalFocus = true;
          renderModal();
          preserveModalFocus = false;
          if (modalFocusTag) {
            const el = modalBackdrop.querySelector<HTMLInputElement | HTMLTextAreaElement>(modalFocusTag);
            if (el) {
              el.focus();
              if (mStart !== null && mEnd !== null) el.setSelectionRange(mStart, mEnd);
            }
          }
        }
      }
    },
    dispose() {
      bag.dispose();
    },
  };
}
