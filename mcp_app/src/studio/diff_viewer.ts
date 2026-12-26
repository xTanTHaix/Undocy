// =============================================================================
// UNDOCY STUDIO — Unified & Side-by-Side Diff Viewer + Kraft Comment Drawer
// Smooth clip-path hunk collapse, secret-redacted shimmer pill, inline comments.
// =============================================================================

import { st } from "./i18n";
import { StudioCleanupBag, effectiveMotion, studioIcon, triggerSfx } from "./motion";
import type {
  DiffHunk,
  DiffLine,
  DiffNavigationRequest,
  DiffPayload,
  DiffSourceMode,
  DiffViewMode,
  FileDiff,
  LocalPr,
  StudioHostContext,
  StudioMotion,
} from "./types";

export interface DiffRenderOptions {
  viewMode: DiffViewMode;
  motion: StudioMotion;
  collapsedFiles?: Set<string>;
  collapsedHunks?: Set<string>;
  onToggleFile?: (key: string) => void;
  onToggleHunk?: (key: string) => void;
  onCommentLine?: (file: string, lineNum: number | null, snippet: string) => void;
}

interface SidePair {
  left: DiffLine | null;
  right: DiffLine | null;
}

function pairHunkLines(lines: DiffLine[]): SidePair[] {
  const out: SidePair[] = [];
  let i = 0;
  while (i < lines.length) {
    const cur = lines[i];
    if (cur.kind === "del") {
      const dels: DiffLine[] = [];
      const adds: DiffLine[] = [];
      while (i < lines.length && lines[i].kind === "del") dels.push(lines[i++]);
      while (i < lines.length && lines[i].kind === "add") adds.push(lines[i++]);
      const n = Math.max(dels.length, adds.length);
      for (let k = 0; k < n; k++) {
        out.push({ left: dels[k] ?? null, right: adds[k] ?? null });
      }
      continue;
    }
    if (cur.kind === "add") {
      out.push({ left: null, right: cur });
    } else {
      out.push({ left: cur, right: cur });
    }
    i++;
  }
  return out;
}

function linePrefix(kind: DiffLine["kind"]): string {
  if (kind === "add") return "+";
  if (kind === "del") return "-";
  if (kind === "meta") return " ";
  return " ";
}

function buildUnifiedHunk(
  ctx: StudioHostContext,
  fileKey: string,
  hunk: DiffHunk,
  opts: DiffRenderOptions,
): HTMLElement {
  const rows = ctx.h("div", { class: "st-diff-lines" });
  for (const ln of hunk.lines) {
    const lineNum = ln.new_line ?? ln.old_line ?? null;
    const addBtn = opts.onCommentLine && ln.kind !== "meta"
      ? ctx.h(
          "button",
          {
            type: "button",
            class: "st-diff-add-cmt",
            title: st(ctx.lang, "studio_diff.comment_line_title"),
            "aria-label": st(ctx.lang, "studio_diff.add_comment_aria"),
            onClick: () => {
              triggerSfx(ctx, "open");
              opts.onCommentLine?.(fileKey, lineNum, ln.text.slice(0, 120));
            },
          },
          [studioIcon(ctx, "plus", 10)],
        )
      : null;

    const codeCell = ctx.h("div", { class: "st-diff-code st-mono" }, [
      ctx.h("span", { class: "st-diff-sig", text: linePrefix(ln.kind) }),
      ctx.h("span", { class: "st-diff-txt", text: ln.text }),
      ln.redacted
        ? ctx.h("span", {
            class: "st-redacted-pill st-mono",
            text: st(ctx.lang, "studio_diff.redacted_pill"),
          })
        : null,
    ]);

    rows.append(
      ctx.h("div", { class: `st-diff-line is-${ln.kind}` }, [
        ctx.h("span", { class: "st-diff-gutter st-mono", text: ln.old_line != null ? String(ln.old_line) : "" }),
        ctx.h("span", { class: "st-diff-gutter st-mono", text: ln.new_line != null ? String(ln.new_line) : "" }),
        ctx.h("span", { class: "st-diff-cmt-slot" }, [addBtn]),
        codeCell,
      ]),
    );
  }
  return rows;
}

function buildSplitHunk(
  ctx: StudioHostContext,
  fileKey: string,
  hunk: DiffHunk,
  opts: DiffRenderOptions,
): HTMLElement {
  const rows = ctx.h("div", { class: "st-diff-lines is-split" });
  const pairs = pairHunkLines(hunk.lines);

  const renderSide = (ln: DiffLine | null, side: "l" | "r"): HTMLElement => {
    if (!ln) {
      return ctx.h("div", { class: `st-diff-half is-empty is-${side}` });
    }
    const lineNum = side === "r" ? (ln.new_line ?? ln.old_line ?? null) : (ln.old_line ?? ln.new_line ?? null);
    const addBtn = opts.onCommentLine && ln.kind !== "meta" && side === "r"
      ? ctx.h(
          "button",
          {
            type: "button",
            class: "st-diff-add-cmt",
            title: st(ctx.lang, "studio_diff.comment_line_title"),
            onClick: () => {
              triggerSfx(ctx, "open");
              opts.onCommentLine?.(fileKey, lineNum, ln.text.slice(0, 120));
            },
          },
          [studioIcon(ctx, "plus", 10)],
        )
      : null;

    return ctx.h("div", { class: `st-diff-half is-${ln.kind} is-${side}` }, [
      ctx.h("span", {
        class: "st-diff-gutter st-mono",
        text: side === "l"
          ? ln.old_line != null ? String(ln.old_line) : ""
          : ln.new_line != null ? String(ln.new_line) : "",
      }),
      side === "r" ? ctx.h("span", { class: "st-diff-cmt-slot" }, [addBtn]) : null,
      ctx.h("div", { class: "st-diff-code st-mono" }, [
        ctx.h("span", { class: "st-diff-txt", text: ln.text }),
        ln.redacted
          ? ctx.h("span", {
              class: "st-redacted-pill st-mono",
              text: st(ctx.lang, "studio_diff.redacted_pill"),
            })
          : null,
      ]),
    ]);
  };

  for (const pair of pairs) {
    rows.append(
      ctx.h("div", { class: "st-diff-split-row" }, [
        renderSide(pair.left, "l"),
        renderSide(pair.right, "r"),
      ]),
    );
  }
  return rows;
}

/**
 * Reusable pure DOM renderer for `DiffPayload` (used by both Diff tab and PR Snapshot drawer).
 */
export function renderDiffPayload(
  ctx: StudioHostContext,
  payload: DiffPayload,
  opts: DiffRenderOptions,
): HTMLElement {
  const eff = effectiveMotion(opts.motion);
  const root = ctx.h("div", { class: "st-diff-list" });

  if (payload.secret_hits > 0 || payload.truncated) {
    root.append(
      ctx.h("div", { class: "st-diff-banners" }, [
        payload.secret_hits > 0
          ? ctx.h("div", { class: "st-banner is-warn" }, [
              studioIcon(ctx, "lock", 14),
              ctx.h("span", {
                text: st(ctx.lang, "studio_diff.banner_redacted", { count: payload.secret_hits }),
              }),
            ])
          : null,
        payload.truncated
          ? ctx.h("div", { class: "st-banner is-info" }, [
              studioIcon(ctx, "warning", 14),
              ctx.h("span", {
                text: st(ctx.lang, "studio_diff.banner_truncated"),
              }),
            ])
          : null,
      ]),
    );
  }

  if (payload.files.length === 0) {
    root.append(
      ctx.h("div", { class: "st-state-box" }, [
        studioIcon(ctx, "diff", 18),
        ctx.h("span", {
          text: st(ctx.lang, "studio_diff.empty_diff"),
        }),
      ]),
    );
    return root;
  }

  for (const file of payload.files) {
    const fileKey = file.new_path || file.old_path || "(unknown)";
    const isFileCollapsed = Boolean(opts.collapsedFiles?.has(fileKey));
    const displayPath =
      file.old_path && file.new_path && file.old_path !== file.new_path
        ? `${file.old_path} → ${file.new_path}`
        : fileKey;

    const headBtn = ctx.h(
      "button",
      {
        type: "button",
        class: "st-diff-file-head",
        "aria-expanded": String(!isFileCollapsed),
        onClick: () => {
          triggerSfx(ctx, "open");
          opts.onToggleFile?.(fileKey);
        },
      },
      [
        studioIcon(ctx, isFileCollapsed ? "chev-right" : "chev-down", 13),
        ctx.h("span", { class: `st-badge st-mono st-status-${file.status.toLowerCase()}`, text: file.status }),
        ctx.h("span", { class: "st-diff-file-path st-mono", text: displayPath }),
        ctx.h("span", { class: "st-diff-stats st-mono" }, [
          ctx.h("span", { class: "st-ok", text: `+${file.additions}` }),
          ctx.h("span", { class: "st-danger", text: `-${file.deletions}` }),
        ]),
      ],
    );

    const fileCard = ctx.h("article", { class: `st-card st-diff-file${isFileCollapsed ? " is-collapsed" : ""}` }, [
      headBtn,
    ]);

    if (!isFileCollapsed) {
      if (file.is_binary) {
        fileCard.append(
          ctx.h("div", {
            class: "st-diff-binary st-muted st-xs st-mono",
            text: st(ctx.lang, "studio_diff.binary_file"),
          }),
        );
      } else {
        file.hunks.forEach((hunk, hIdx) => {
          const hunkKey = `${fileKey}::${hIdx}`;
          const isHunkCollapsed = Boolean(opts.collapsedHunks?.has(hunkKey));
          const hunkWrap = ctx.h("div", {
            class: `st-diff-hunk${isHunkCollapsed ? " is-collapsed" : ""}${eff !== "off" ? " is-anim" : ""}`,
          });
          hunkWrap.append(
            ctx.h(
              "button",
              {
                type: "button",
                class: "st-diff-hunk-head st-mono",
                "aria-expanded": String(!isHunkCollapsed),
                onClick: () => {
                  triggerSfx(ctx, "open");
                  opts.onToggleHunk?.(hunkKey);
                },
              },
              [
                studioIcon(ctx, isHunkCollapsed ? "chev-right" : "chev-down", 12),
                ctx.h("span", { text: hunk.header || `@@ -${hunk.old_start} +${hunk.new_start} @@` }),
              ],
            ),
          );
          const body = ctx.h("div", { class: "st-diff-hunk-body" });
          if (!isHunkCollapsed) {
            body.append(
              opts.viewMode === "split"
                ? buildSplitHunk(ctx, fileKey, hunk, opts)
                : buildUnifiedHunk(ctx, fileKey, hunk, opts),
            );
          }
          hunkWrap.append(body);
          fileCard.append(hunkWrap);
        });
      }
    }

    root.append(fileCard);
  }

  return root;
}

export interface DiffViewerOptions {
  slug: string;
  motion: StudioMotion;
  initialRequest?: DiffNavigationRequest | null;
  onJumpPrs?: () => void;
}

export interface DiffViewerController {
  element: HTMLElement;
  load(req: DiffNavigationRequest): Promise<void>;
  refresh(): Promise<void>;
  update(
    patch: Partial<
      Pick<DiffViewerOptions, "slug" | "motion"> & {
        lang: "en" | "th";
      }
    >,
  ): void;
  dispose(): void;
}

export function createDiffViewerPane(
  ctx: StudioHostContext,
  initial: DiffViewerOptions,
): DiffViewerController {
  const bag = new StudioCleanupBag();
  let opts: DiffViewerOptions = { ...initial };
  let mode: DiffSourceMode = initial.initialRequest?.mode ?? "unstaged";
  let shaA = initial.initialRequest?.sha_a ?? "";
  let shaB = initial.initialRequest?.sha_b ?? "";
  let fileFilter = initial.initialRequest?.file ?? "";
  let viewMode: DiffViewMode = "unified";
  let payload: DiffPayload | null = null;
  let loading = false;
  let errorText: string | null = null;
  let loadSeq = 0;

  const collapsedFiles = new Set<string>();
  const collapsedHunks = new Set<string>();

  // Inline comment slide-out drawer state.
  let drawerTarget: { file: string; line: number | null; snippet: string } | null = null;
  let prChoices: LocalPr[] = [];
  let selectedPrId = "";
  let commentDraft = "";
  let postingComment = false;

  const root = ctx.h("div", { class: "st-diff-pane" });
  const toolbar = ctx.h("div", { class: "st-toolbar-row" });
  const summaryBar = ctx.h("div", { class: "st-diff-summary" });
  const content = ctx.h("div", { class: "st-diff-content" });
  const drawer = ctx.h("aside", { class: "st-comment-drawer", "aria-label": "Inline review comment" });

  root.append(toolbar, summaryBar, content, drawer);

  function renderToolbar(): void {
    ctx.clear(toolbar);
    const sources: Array<{ id: DiffSourceMode; key: string }> = [
      { id: "unstaged", key: "studio_diff.src_unstaged" },
      { id: "staged", key: "studio_diff.src_staged" },
      { id: "commit", key: "studio_diff.src_commit" },
    ];

    const sourceSeg = ctx.h(
      "div",
      { class: "st-seg" },
      sources.map((s) =>
        ctx.h(
          "button",
          {
            type: "button",
            class: `st-seg-btn${mode === s.id ? " is-active" : ""}`,
            onClick: () => {
              if (mode === s.id && s.id !== "commit") return;
              triggerSfx(ctx, "tab");
              mode = s.id;
              if (mode !== "commit") {
                shaA = "";
                shaB = "";
              }
              void fetchDiff();
            },
          },
          [st(ctx.lang, s.key)],
        ),
      ),
    );

    const viewSeg = ctx.h("div", { class: "st-seg" }, [
      ctx.h(
        "button",
        {
          type: "button",
          class: `st-seg-btn${viewMode === "unified" ? " is-active" : ""}`,
          onClick: () => {
            triggerSfx(ctx, "pick");
            viewMode = "unified";
            renderToolbar();
            renderContent();
          },
        },
        [studioIcon(ctx, "rows", 12), st(ctx.lang, "studio_diff.view_unified")],
      ),
      ctx.h(
        "button",
        {
          type: "button",
          class: `st-seg-btn${viewMode === "split" ? " is-active" : ""}`,
          onClick: () => {
            triggerSfx(ctx, "pick");
            viewMode = "split";
            renderToolbar();
            renderContent();
          },
        },
        [studioIcon(ctx, "columns", 12), st(ctx.lang, "studio_diff.view_split")],
      ),
    ]);

    const shaInput =
      mode === "commit"
        ? (ctx.h("input", {
            type: "text",
            class: "st-input st-mono st-sha-input",
            value: shaA,
            placeholder: st(ctx.lang, "studio_diff.sha_placeholder"),
            "aria-label": st(ctx.lang, "studio_diff.sha_aria"),
          }) as HTMLInputElement)
        : null;
    if (shaInput) {
      shaInput.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          shaA = shaInput.value.trim();
          void fetchDiff();
        }
      });
    }

    const fileInput = ctx.h("input", {
      type: "search",
      class: "st-input st-mono st-file-filter",
      value: fileFilter,
      placeholder: st(ctx.lang, "studio_diff.file_filter_placeholder"),
      "aria-label": st(ctx.lang, "studio_diff.file_filter_aria"),
    }) as HTMLInputElement;
    fileInput.addEventListener("input", () => {
      fileFilter = fileInput.value;
      renderContent();
    });

    toolbar.append(
      ctx.h("div", { class: "st-inline-group" }, [
        sourceSeg,
        shaInput,
        shaInput
          ? ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--sm",
                onClick: () => {
                  shaA = shaInput.value.trim();
                  void fetchDiff();
                },
              },
              [st(ctx.lang, "studio_diff.load_btn")],
            )
          : null,
      ]),
      ctx.h("div", { class: "st-inline-group st-grow-mobile" }, [fileInput, viewSeg]),
    );
  }

  function renderSummary(): void {
    ctx.clear(summaryBar);
    if (!payload) return;
    summaryBar.append(
      ctx.h("span", {
        class: "st-badge st-mono",
        text: st(
          ctx.lang,
          payload.files.length === 1 ? "studio_diff.files_count_one" : "studio_diff.files_count_many",
          { count: payload.files.length },
        ),
      }),
      ctx.h("span", { class: "st-badge st-badge--ok st-mono", text: `+${payload.total_additions}` }),
      ctx.h("span", { class: "st-badge st-badge--danger st-mono", text: `-${payload.total_deletions}` }),
    );
    if (mode === "commit" && shaA) {
      summaryBar.append(ctx.h("span", { class: "st-badge st-mono st-accent", text: shaA.slice(0, 10) }));
    }
    summaryBar.append(
      ctx.h(
        "button",
        {
          type: "button",
          class: "st-btn st-btn--xs st-btn--ghost",
          onClick: () => {
            if (collapsedFiles.size > 0) collapsedFiles.clear();
            else payload?.files.forEach((f: FileDiff) => collapsedFiles.add(f.new_path || f.old_path));
            renderSummary();
            renderContent();
          },
        },
        [collapsedFiles.size > 0 ? st(ctx.lang, "studio_diff.expand_all") : st(ctx.lang, "studio_diff.collapse_all")],
      ),
    );
  }

  function renderContent(): void {
    ctx.clear(content);
    if (loading) {
      content.append(
        ctx.h("div", { class: "st-state-box" }, [
          ctx.h("span", { class: "st-shimmer-dot" }),
          ctx.h("span", { text: st(ctx.lang, "studio_diff.loading_diff") }),
        ]),
      );
      return;
    }
    if (errorText) {
      content.append(
        ctx.h("div", { class: "st-state-box is-err" }, [
          studioIcon(ctx, "warning", 16),
          ctx.h("span", { text: errorText }),
        ]),
      );
      return;
    }
    if (!payload) {
      content.append(
        ctx.h("div", { class: "st-state-box" }, [
          studioIcon(ctx, "diff", 18),
          ctx.h("span", {
            text: mode === "commit" && !shaA
              ? st(ctx.lang, "studio_diff.empty_commit_hint")
              : st(ctx.lang, "studio_diff.empty_none"),
          }),
        ]),
      );
      return;
    }

    const q = fileFilter.trim().toLowerCase();
    const filtered: DiffPayload = q
      ? {
          ...payload,
          files: payload.files.filter(
            (f) => f.new_path.toLowerCase().includes(q) || f.old_path.toLowerCase().includes(q),
          ),
        }
      : payload;

    content.append(
      renderDiffPayload(ctx, filtered, {
        viewMode,
        motion: opts.motion,
        collapsedFiles,
        collapsedHunks,
        onToggleFile: (key) => {
          if (collapsedFiles.has(key)) collapsedFiles.delete(key);
          else collapsedFiles.add(key);
          renderContent();
        },
        onToggleHunk: (key) => {
          if (collapsedHunks.has(key)) collapsedHunks.delete(key);
          else collapsedHunks.add(key);
          renderContent();
        },
        onCommentLine: (file, lineNum, snippet) => {
          void openCommentDrawer(file, lineNum, snippet);
        },
      }),
    );
  }

  function renderDrawer(): void {
    ctx.clear(drawer);
    drawer.classList.toggle("is-open", Boolean(drawerTarget));
    if (!drawerTarget) return;

    const closeBtn = ctx.h(
      "button",
      {
        type: "button",
        class: "st-btn st-btn--xs st-btn--ghost",
        "aria-label": st(ctx.lang, "studio_diff.close_aria"),
        onClick: () => {
          triggerSfx(ctx, "close");
          drawerTarget = null;
          renderDrawer();
        },
      },
      [studioIcon(ctx, "close", 13)],
    );

    const head = ctx.h("div", { class: "st-drawer-head" }, [
      ctx.h("div", { class: "st-inline-group" }, [
        studioIcon(ctx, "pr", 14, "st-ico st-accent"),
        ctx.h("strong", { text: st(ctx.lang, "studio_diff.drawer_title") }),
      ]),
      closeBtn,
    ]);

    const loc = ctx.h("div", { class: "st-drawer-loc st-mono" }, [
      ctx.h("span", { text: `${drawerTarget.file}${drawerTarget.line != null ? `:${drawerTarget.line}` : ""}` }),
      ctx.h("code", { class: "st-drawer-snippet", text: drawerTarget.snippet }),
    ]);

    const bodyArea = ctx.h("div", { class: "st-drawer-body" }, [loc]);

    if (prChoices.length === 0) {
      bodyArea.append(
        ctx.h("div", { class: "st-banner is-info" }, [
          ctx.h("span", {
            text: st(ctx.lang, "studio_diff.no_prs_notice"),
          }),
        ]),
      );
      if (opts.onJumpPrs) {
        bodyArea.append(
          ctx.h(
            "button",
            {
              type: "button",
              class: "st-btn st-btn--accent",
              onClick: () => {
                drawerTarget = null;
                renderDrawer();
                opts.onJumpPrs?.();
              },
            },
            [studioIcon(ctx, "pr", 13), st(ctx.lang, "studio_diff.open_pr_board")],
          ),
        );
      }
    } else {
      const prSel = ctx.h("select", {
        class: "st-select",
        "aria-label": st(ctx.lang, "studio_diff.target_pr_aria"),
      }) as HTMLSelectElement;
      for (const pr of prChoices) {
        const opt = ctx.h("option", { value: pr.id, text: `#${pr.number} ${pr.title}` }) as HTMLOptionElement;
        if (pr.id === selectedPrId) opt.selected = true;
        prSel.append(opt);
      }
      prSel.addEventListener("change", () => {
        selectedPrId = prSel.value;
      });

      const ta = ctx.h("textarea", {
        class: "st-textarea",
        rows: 4,
        placeholder: st(ctx.lang, "studio_diff.comment_placeholder"),
      }) as HTMLTextAreaElement;
      ta.value = commentDraft;
      ta.addEventListener("input", () => {
        commentDraft = ta.value;
      });

      const submitBtn = ctx.h(
        "button",
        {
          type: "button",
          class: `st-btn st-btn--accent${postingComment ? " is-busy" : ""}`,
          disabled: postingComment,
          onClick: () => void submitInlineComment(),
        },
        [
          studioIcon(ctx, "check", 13),
          postingComment
            ? st(ctx.lang, "studio_diff.posting")
            : st(ctx.lang, "studio_diff.post_comment"),
        ],
      );

      bodyArea.append(
        ctx.h("label", { class: "st-field" }, [
          ctx.h("span", { class: "st-field-lbl", text: st(ctx.lang, "studio_diff.attach_pr_label") }),
          prSel,
        ]),
        ctx.h("label", { class: "st-field" }, [
          ctx.h("span", { class: "st-field-lbl", text: st(ctx.lang, "studio_diff.comment_label") }),
          ta,
        ]),
        submitBtn,
      );
    }

    drawer.append(head, bodyArea);
  }

  async function openCommentDrawer(file: string, line: number | null, snippet: string): Promise<void> {
    drawerTarget = { file, line, snippet };
    commentDraft = "";
    renderDrawer();
    try {
      const res = await ctx.callTool<{ prs?: LocalPr[] }>("undocy_app_studio_pr_list", { slug: opts.slug });
      if (bag.isDisposed) return;
      prChoices = res.ok ? res.prs ?? [] : [];
      if (!selectedPrId || !prChoices.some((p) => p.id === selectedPrId)) {
        selectedPrId = prChoices[0]?.id ?? "";
      }
      renderDrawer();
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    }
  }

  async function submitInlineComment(): Promise<void> {
    if (!drawerTarget || !selectedPrId || !commentDraft.trim() || postingComment) return;
    postingComment = true;
    renderDrawer();
    try {
      const res = await ctx.callTool<{ pr?: LocalPr }>("undocy_app_studio_pr_comment", {
        slug: opts.slug,
        pr_id: selectedPrId,
        file: drawerTarget.file,
        line: drawerTarget.line ?? undefined,
        body: commentDraft.trim(),
      });
      if (bag.isDisposed) return;
      if (!res.ok) {
        ctx.toast(res.error || st(ctx.lang, "studio_diff.comment_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        ctx.toast(st(ctx.lang, "studio_diff.comment_ok"), "ok");
        triggerSfx(ctx, "snap");
        drawerTarget = null;
        commentDraft = "";
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        postingComment = false;
        renderDrawer();
      }
    }
  }

  async function fetchDiff(): Promise<void> {
    if (mode === "commit" && !shaA) {
      payload = null;
      errorText = null;
      loading = false;
      renderToolbar();
      renderSummary();
      renderContent();
      return;
    }
    const seq = ++loadSeq;
    loading = true;
    errorText = null;
    renderToolbar();
    renderContent();

    const args: Record<string, unknown> = { slug: opts.slug, mode };
    if (mode === "commit" && shaA) args.sha_a = shaA;
    if (mode === "commit" && shaB) args.sha_b = shaB;

    try {
      const res = await ctx.callTool<{ diff?: DiffPayload }>("undocy_app_studio_diff", args);
      if (bag.isDisposed || seq !== loadSeq) return;
      if (!res.ok) {
        errorText = res.error || st(ctx.lang, "studio_diff.read_failed");
        payload = null;
      } else {
        payload = res.diff ?? { files: [], total_additions: 0, total_deletions: 0, truncated: false, secret_hits: 0 };
      }
    } catch (err) {
      if (bag.isDisposed || seq !== loadSeq) return;
      errorText = String(err);
      payload = null;
    } finally {
      if (!bag.isDisposed && seq === loadSeq) {
        loading = false;
        renderSummary();
        renderContent();
      }
    }
  }

  renderToolbar();
  renderDrawer();
  void fetchDiff();

  return {
    element: root,
    async load(req: DiffNavigationRequest) {
      mode = req.mode;
      shaA = req.sha_a ?? "";
      shaB = req.sha_b ?? "";
      if (req.file !== undefined) fileFilter = req.file;
      await fetchDiff();
    },
    refresh: () => fetchDiff(),
    update(patch) {
      const slugChanged = patch.slug !== undefined && patch.slug !== opts.slug;
      const langChanged = patch.lang !== undefined && patch.lang !== ctx.lang;
      if (patch.lang !== undefined) {
        ctx = { ...ctx, lang: patch.lang };
      }
      opts = { ...opts, ...patch };
      if (slugChanged) {
        drawerTarget = null;
        collapsedFiles.clear();
        collapsedHunks.clear();
        renderDrawer();
        void fetchDiff();
      } else {
        const activeEl = document.activeElement;
        const hadFilterFocus =
          activeEl instanceof HTMLInputElement && toolbar.contains(activeEl) && activeEl.type === "search";
        const fStart = hadFilterFocus ? activeEl.selectionStart : null;
        const fEnd = hadFilterFocus ? activeEl.selectionEnd : null;
        const hadDrawerFocus = activeEl instanceof HTMLTextAreaElement && drawer.contains(activeEl);
        const dStart = hadDrawerFocus ? activeEl.selectionStart : null;
        const dEnd = hadDrawerFocus ? activeEl.selectionEnd : null;
        renderToolbar();
        if (hadFilterFocus) {
          const inp = toolbar.querySelector<HTMLInputElement>("input[type='search']");
          if (inp) {
            inp.focus();
            if (fStart !== null && fEnd !== null) inp.setSelectionRange(fStart, fEnd);
          }
        }
        renderSummary();
        renderContent();
        if (langChanged && drawerTarget) {
          renderDrawer();
          if (hadDrawerFocus) {
            const ta = drawer.querySelector<HTMLTextAreaElement>("textarea");
            if (ta) {
              ta.focus();
              if (dStart !== null && dEnd !== null) ta.setSelectionRange(dStart, dEnd);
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
