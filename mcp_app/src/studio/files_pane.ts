// =============================================================================
// UNDOCY STUDIO — Native Repo File Explorer & 3-Mode Viewer (Plain/Edit/Preview)
// Zero external dependencies (no pywebview/htmx). Symlink-safe & confirm-gated.
// =============================================================================

import { st } from "./i18n";
import { StudioCleanupBag, fmtCompactBytes, studioIcon, triggerSfx } from "./motion";
import { renderSafeMarkdown } from "./standup_pane";
import type {
  RepoFileContent,
  RepoFsEntry,
  RepoFsListing,
  StudioHostContext,
} from "./types";

type FileViewMode = "plain" | "edit" | "preview";

interface EditSnapshot {
  id: string;
  saved_at_ms: number;
  size_bytes: number;
  line_count: number;
  content: string;
}

export interface FilesPaneOptions {
  slug: string;
  initialPath?: string;
  initialMode?: FileViewMode;
  onStateChange?: (relPath: string, mode: FileViewMode) => void;
  onJumpDiff?: (relPath: string) => void;
}

export interface FilesPaneController {
  element: HTMLElement;
  refresh(): Promise<void>;
  updateSlug(slug: string): void;
  updateLang(lang: "en" | "th"): void;
  hasUnsavedChanges(): boolean;
  confirmDiscard(): boolean;
  dispose(): void;
}

export function createFilesPane(
  hostCtx: StudioHostContext,
  initial: FilesPaneOptions,
): FilesPaneController {
  let ctx: StudioHostContext = hostCtx;
  const bag = new StudioCleanupBag();
  let slug = initial.slug;
  let currentDir = "";
  let showIgnored = false;
  let filterText = "";
  let listing: RepoFsListing | null = null;
  let dirLoading = false;
  let dirError: string | null = null;
  let dirSeq = 0;

  let activeFile: RepoFileContent | null = null;
  let originalEol: "\r\n" | "\n" = "\n";
  let baseNormalized = "";
  let contentHash = "";
  let fileLoading = false;
  let fileError: string | null = null;
  let fileSeq = 0;
  let viewMode: FileViewMode = "plain";
  let imageFitMode = true;
  let draftContent = "";
  let savedLineMarks = new Set<number>();
  let saveFlashActive = false;
  let saving = false;

  let historyModalOpen = false;
  let historyLoading = false;
  let historyItems: EditSnapshot[] = [];
  let historySeq = 0;

  let saveBtnRef: HTMLButtonElement | null = null;
  let saveStatusRef: HTMLElement | null = null;
  let sizeBadgeRef: HTMLElement | null = null;
  let gutterElRef: HTMLElement | null = null;

  const root = ctx.h("div", { class: "st-fs-pane" });
  const toolbar = ctx.h("div", { class: "st-toolbar-row" });
  const split = ctx.h("div", { class: "st-fs-split" });
  const treePanel = ctx.h("div", { class: "st-card st-fs-tree" });
  const viewerPanel = ctx.h("div", { class: "st-card st-fs-viewer" });
  const historyModalBackdrop = ctx.h("div", {
    class: "st-modal-backdrop",
    role: "dialog",
    "aria-modal": "true",
    "aria-label": "File edit history",
  });

  split.append(treePanel, viewerPanel);
  root.append(toolbar, split, historyModalBackdrop);

  function computeDirtyLines(): Set<number> {
    const dirtySet = new Set<number>();
    if (!activeFile) return dirtySet;
    const baseLines = baseNormalized.split("\n");
    const curLines = draftContent.replace(/\r\n/g, "\n").split("\n");
    for (let i = 0; i < curLines.length; i++) {
      if (i >= baseLines.length || curLines[i] !== baseLines[i]) {
        dirtySet.add(i);
      }
    }
    if (curLines.length < baseLines.length) {
      dirtySet.add(Math.max(0, curLines.length - 1));
    }
    return dirtySet;
  }

  function confirmDiscard(): boolean {
    if (!isDirty()) return true;
    const msg = activeFile?.name
      ? st(ctx.lang, "studio_files.confirm_discard", { name: activeFile.name })
      : st(ctx.lang, "studio_files.confirm_discard_generic");
    return window.confirm(msg);
  }

  function syncEditorChrome(): void {
    const dirty = isDirty();
    const dirtyLines = computeDirtyLines();
    if (sizeBadgeRef && activeFile) {
      sizeBadgeRef.textContent = fmtCompactBytes(activeFile.size_bytes);
    }
    if (saveBtnRef) {
      saveBtnRef.disabled = saving || !dirty || Boolean(activeFile?.truncated);
      saveBtnRef.classList.toggle("st-btn--accent", dirty && !saving);
      saveBtnRef.classList.toggle("is-saved-flash", !dirty && saveFlashActive);
      const lbl = saveBtnRef.querySelector(".st-fs-save-lbl");
      if (lbl) {
        lbl.textContent = saving
          ? st(ctx.lang, "studio_files.saving")
          : !dirty && saveFlashActive
            ? st(ctx.lang, "studio_files.saved")
            : st(ctx.lang, "studio_files.save");
      }
    }
    if (saveStatusRef) {
      if (dirty) {
        saveStatusRef.className = "st-badge st-mono st-fs-state-pill is-dirty";
        saveStatusRef.textContent = st(ctx.lang, "studio_files.modified_lines", { count: dirtyLines.size });
        saveStatusRef.hidden = false;
      } else if (saveFlashActive || savedLineMarks.size > 0) {
        saveStatusRef.className = "st-badge st-mono st-fs-state-pill is-saved";
        saveStatusRef.textContent = st(ctx.lang, "studio_files.saved_check");
        saveStatusRef.hidden = false;
      } else {
        saveStatusRef.hidden = true;
      }
    }
    if (gutterElRef && activeFile) {
      const lines = draftContent.replace(/\r\n/g, "\n").split("\n");
      const frag = document.createDocumentFragment();
      for (let i = 0; i < lines.length; i++) {
        const cls = dirtyLines.has(i)
          ? "st-fs-gline is-dirty"
          : savedLineMarks.has(i)
            ? "st-fs-gline is-saved"
            : "st-fs-gline";
        frag.append(ctx.h("div", { class: cls, text: String(i + 1) }));
      }
      ctx.clear(gutterElRef);
      gutterElRef.append(frag);
    }
  }

  historyModalBackdrop.addEventListener("click", (ev) => {
    if (ev.target === historyModalBackdrop && historyModalOpen) {
      historySeq += 1;
      historyLoading = false;
      historyModalOpen = false;
      renderHistoryModal();
    }
  });

  function isDirty(): boolean {
    return Boolean(
      activeFile &&
        !activeFile.is_binary &&
        draftContent.replace(/\r\n/g, "\n") !== baseNormalized,
    );
  }

  function renderToolbar(): void {
    ctx.clear(toolbar);
    const crumbs = ctx.h("div", { class: "st-fs-crumbs st-mono" });
    crumbs.append(
      ctx.h(
        "button",
        {
          type: "button",
          class: `st-fs-crumb${currentDir === "" ? " is-active" : ""}`,
          onClick: () => void loadDir(""),
        },
        [slug],
      ),
    );
    if (currentDir) {
      const parts = currentDir.split("/").filter(Boolean);
      let acc = "";
      parts.forEach((part, idx) => {
        acc = acc ? `${acc}/${part}` : part;
        const target = acc;
        crumbs.append(ctx.h("span", { class: "st-muted", text: "/" }));
        crumbs.append(
          ctx.h(
            "button",
            {
              type: "button",
              class: `st-fs-crumb${idx === parts.length - 1 ? " is-active" : ""}`,
              onClick: () => void loadDir(target),
            },
            [part],
          ),
        );
      });
    }

    const searchIn = ctx.h("input", {
      type: "search",
      class: "st-input st-fs-search",
      value: filterText,
      placeholder: st(ctx.lang, "studio_files.filter_placeholder"),
      "aria-label": st(ctx.lang, "studio_files.filter_aria"),
    }) as HTMLInputElement;
    searchIn.addEventListener("input", () => {
      filterText = searchIn.value;
      renderTree();
    });

    const ignChk = ctx.h("input", { type: "checkbox" }) as HTMLInputElement;
    ignChk.checked = showIgnored;
    ignChk.addEventListener("change", () => {
      showIgnored = ignChk.checked;
      void loadDir(currentDir);
    });

    toolbar.append(
      ctx.h("div", { class: "st-inline-group" }, [
        studioIcon(ctx, "folder", 19, "st-ico st-accent"),
        crumbs,
      ]),
      ctx.h("div", { class: "st-inline-group st-grow-mobile" }, [
        searchIn,
        ctx.h("label", { class: "st-fs-ign-toggle st-xs st-muted" }, [
          ignChk,
          ctx.h("span", { text: st(ctx.lang, "studio_files.ignored_dirs") }),
        ]),
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs st-btn--icon",
            title: st(ctx.lang, "studio_files.refresh_title"),
            onClick: () => void loadDir(currentDir),
          },
          [studioIcon(ctx, "refresh", 12)],
        ),
      ]),
    );
  }

  function renderTree(): void {
    ctx.clear(treePanel);

    if (currentDir) {
      const parts = currentDir.split("/").filter(Boolean);
      parts.pop();
      const parentDir = parts.join("/");
      treePanel.append(
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-fs-row is-parent st-mono",
            onClick: () => void loadDir(parentDir),
          },
          [
            studioIcon(ctx, "chev-right", 12, "st-ico st-muted"),
            ctx.h("span", { text: ".." }),
            ctx.h("span", { class: "st-muted st-xs", text: st(ctx.lang, "studio_files.up_label") }),
          ],
        ),
      );
    }

    if (dirLoading && !listing) {
      treePanel.append(
        ctx.h("div", { class: "st-state-box" }, [
          ctx.h("span", { class: "st-shimmer-dot" }),
          ctx.h("span", { text: st(ctx.lang, "studio_files.loading_dir") }),
        ]),
      );
      return;
    }

    if (dirError) {
      treePanel.append(
        ctx.h("div", { class: "st-state-box is-err" }, [
          studioIcon(ctx, "warning", 15),
          ctx.h("span", { text: dirError }),
        ]),
      );
      return;
    }

    const q = filterText.trim().toLowerCase();
    const entries: RepoFsEntry[] = (listing?.entries ?? []).filter(
      (e) => !q || e.name.toLowerCase().includes(q),
    );

    if (entries.length === 0) {
      treePanel.append(
        ctx.h("div", {
          class: "st-muted st-xs st-fs-empty",
          text: st(ctx.lang, "studio_files.empty_dir"),
        }),
      );
      return;
    }

    const listEl = ctx.h("div", { class: "st-fs-list" });
    for (const entry of entries) {
      const isSelected = !entry.is_dir && activeFile?.rel_path === entry.rel_path;
      const badgeText = entry.is_dir
        ? entry.ignored
          ? "SYS"
          : "DIR"
        : entry.ext
          ? entry.ext.toUpperCase().slice(0, 4)
          : "FILE";
      listEl.append(
        ctx.h(
          "button",
          {
            type: "button",
            class: `st-fs-row${entry.is_dir ? " is-dir" : ""}${isSelected ? " is-active" : ""}`,
            title: entry.rel_path,
            onClick: () => {
              triggerSfx(ctx, "pick");
              if (entry.is_dir) void loadDir(entry.rel_path);
              else void loadFile(entry.rel_path);
            },
          },
          [
            studioIcon(ctx, entry.is_dir ? "folder" : "journal", 13, `st-ico ${entry.is_dir ? "st-accent" : "st-muted"}`),
            ctx.h("span", { class: "st-fs-name st-mono", text: entry.name }),
            ctx.h("span", {
              class: "st-fs-size st-mono st-muted",
              text: entry.is_dir ? badgeText : fmtCompactBytes(entry.size_bytes),
            }),
          ],
        ),
      );
    }
    treePanel.append(listEl);

    if (listing?.truncated) {
      treePanel.append(
        ctx.h("div", {
          class: "st-badge st-badge--warn st-mono st-fs-trunc",
          text: st(ctx.lang, "studio_files.truncated_listing"),
        }),
      );
    }
  }

  function renderViewer(): void {
    ctx.clear(viewerPanel);

    if (fileLoading) {
      viewerPanel.append(
        ctx.h("div", { class: "st-state-box" }, [
          ctx.h("span", { class: "st-shimmer-dot" }),
          ctx.h("span", { text: st(ctx.lang, "studio_files.opening_file") }),
        ]),
      );
      return;
    }

    if (fileError) {
      viewerPanel.append(
        ctx.h("div", { class: "st-state-box is-err" }, [
          studioIcon(ctx, "warning", 16),
          ctx.h("span", { text: fileError }),
        ]),
      );
      return;
    }

    if (!activeFile) {
      viewerPanel.append(
        ctx.h("div", { class: "st-state-box st-fs-placeholder" }, [
          studioIcon(ctx, "journal", 24, "st-ico st-accent"),
          ctx.h("strong", {
            text: st(ctx.lang, "studio_files.placeholder_title"),
          }),
          ctx.h("span", {
            class: "st-muted st-xs",
            text: st(ctx.lang, "studio_files.placeholder_desc"),
          }),
        ]),
      );
      return;
    }

    const dirty = isDirty();
    const modes: Array<{ id: FileViewMode; key: string; icon: "rows" | "edit" | "eye" }> =
      activeFile.is_markdown
        ? [
            { id: "plain", key: "studio_files.mode_plain", icon: "rows" },
            { id: "edit", key: "studio_files.mode_edit", icon: "edit" },
            { id: "preview", key: "studio_files.mode_preview", icon: "eye" },
          ]
        : [
            { id: "plain", key: "studio_files.mode_plain", icon: "rows" },
            { id: "edit", key: "studio_files.mode_edit", icon: "edit" },
          ];

    saveStatusRef = ctx.h("span", { class: "st-badge st-mono st-fs-state-pill" });
    sizeBadgeRef = ctx.h("span", { class: "st-badge st-mono", text: fmtCompactBytes(activeFile.size_bytes) });
    saveBtnRef = ctx.h(
      "button",
      {
        type: "button",
        class: `st-btn st-btn--xs st-fs-save-btn${dirty ? " st-btn--accent" : ""}${!dirty && saveFlashActive ? " is-saved-flash" : ""}`,
        disabled: saving || !dirty || Boolean(activeFile.truncated),
        title: st(ctx.lang, "studio_files.save_title"),
        onClick: () => void executeSave(),
      },
      [
        studioIcon(ctx, "save", 12),
        ctx.h("span", {
          class: "st-fs-save-lbl",
          text: saving
            ? st(ctx.lang, "studio_files.saving")
            : !dirty && saveFlashActive
              ? st(ctx.lang, "studio_files.saved")
              : st(ctx.lang, "studio_files.save"),
        }),
      ],
    ) as HTMLButtonElement;

    const head = ctx.h("div", { class: "st-fs-viewer-head" }, [
      ctx.h("div", { class: "st-inline-group st-fs-file-meta" }, [
        ctx.h("strong", { class: "st-mono st-xs st-fs-file-path", text: activeFile.rel_path }),
        sizeBadgeRef,
        activeFile.truncated
          ? ctx.h("span", {
              class: "st-badge st-badge--warn st-mono",
              text: activeFile.is_image ? "2 MiB CAP" : "256 KiB CAP",
            })
          : null,
        saveStatusRef,
      ]),
      ctx.h("div", { class: "st-inline-group" }, [
        !activeFile.is_binary
          ? ctx.h(
              "div",
              { class: "st-seg" },
              modes.map((m) =>
                ctx.h(
                  "button",
                  {
                    type: "button",
                    class: `st-seg-btn${viewMode === m.id ? " is-active" : ""}`,
                    "data-fs-mode": m.id,
                    onClick: () => {
                      triggerSfx(ctx, "tab");
                      viewMode = m.id;
                      if (activeFile) initial.onStateChange?.(activeFile.rel_path, viewMode);
                      renderViewer();
                    },
                  },
                  [studioIcon(ctx, m.icon, 11), ctx.h("span", { class: "st-fs-mode-lbl", text: st(ctx.lang, m.key) })],
                ),
              ),
            )
          : null,
        !activeFile.is_binary
          ? ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--xs st-btn--ghost",
                "data-fs-i18n": "copy",
                title: st(ctx.lang, "studio_files.copy_title"),
                onClick: () => void ctx.copyToClipboard(draftContent, activeFile?.name ?? "file"),
              },
              [studioIcon(ctx, "copy", 12)],
            )
          : null,
        initial.onJumpDiff
          ? ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--xs st-btn--ghost",
                onClick: () => initial.onJumpDiff?.(activeFile?.rel_path ?? ""),
              },
              [studioIcon(ctx, "diff", 11), "Diff"],
            )
          : null,
        !activeFile.is_binary && !activeFile.truncated
          ? ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--xs st-btn--ghost",
                "data-fs-i18n": "history",
                title: st(ctx.lang, "studio_files.history_title"),
                onClick: () => void openHistoryModal(),
              },
              [studioIcon(ctx, "replay", 11), ctx.h("span", { class: "st-fs-hist-lbl", text: st(ctx.lang, "studio_files.history_label") })],
            )
          : null,
        !activeFile.is_binary && !activeFile.truncated && (viewMode === "edit" || dirty)
          ? saveBtnRef
          : null,
      ]),
    ]);

    viewerPanel.append(head);
    gutterElRef = null;
    syncEditorChrome();

    if (activeFile.is_image && activeFile.image_data_url) {
      const dimBadge = ctx.h("span", { class: "st-badge st-mono", text: activeFile.image_mime || activeFile.ext.toUpperCase() });
      const imgEl = ctx.h("img", {
        class: `st-fs-img${imageFitMode ? "" : " is-actual"}`,
        src: activeFile.image_data_url,
        alt: activeFile.name,
        draggable: "false",
      }) as HTMLImageElement;
      const stage = ctx.h("div", { class: "st-fs-img-stage" }, [imgEl]);
      const zoomBtn = ctx.h(
        "button",
        {
          type: "button",
          class: `st-btn st-btn--xs${imageFitMode ? "" : " st-btn--accent"}`,
          "data-fs-zoom": "true",
          onClick: () => {
            imageFitMode = !imageFitMode;
            imgEl.classList.toggle("is-actual", !imageFitMode);
            zoomBtn.classList.toggle("st-btn--accent", !imageFitMode);
            zoomBtn.textContent = imageFitMode
              ? st(ctx.lang, "studio_files.zoom_100")
              : st(ctx.lang, "studio_files.fit_view");
          },
        },
        [imageFitMode ? st(ctx.lang, "studio_files.zoom_100") : st(ctx.lang, "studio_files.fit_view")],
      ) as HTMLButtonElement;
      imgEl.addEventListener("load", () => {
        if (imgEl.naturalWidth > 0 && imgEl.naturalHeight > 0) {
          dimBadge.textContent = `${imgEl.naturalWidth} × ${imgEl.naturalHeight} px · ${activeFile?.ext.toUpperCase() || "IMG"}`;
        }
      });
      imgEl.addEventListener("error", () => {
        ctx.clear(stage);
        stage.append(
          ctx.h("div", { class: "st-state-box is-err" }, [
            studioIcon(ctx, "warning", 16),
            ctx.h("span", {
              text: st(ctx.lang, "studio_files.img_decode_err"),
            }),
          ]),
        );
      });
      viewerPanel.append(
        ctx.h("div", { class: "st-fs-img-wrap" }, [
          ctx.h("div", { class: "st-fs-img-bar" }, [
            dimBadge,
            zoomBtn,
          ]),
          stage,
        ]),
      );
      return;
    }

    if (activeFile.is_image && activeFile.truncated) {
      viewerPanel.append(
        ctx.h("div", { class: "st-state-box" }, [
          studioIcon(ctx, "warning", 18, "st-ico st-warn"),
          ctx.h("span", {
            text: st(ctx.lang, "studio_files.img_too_large", { size: fmtCompactBytes(activeFile.size_bytes) }),
          }),
        ]),
      );
      return;
    }

    if (activeFile.is_binary) {
      viewerPanel.append(
        ctx.h("div", { class: "st-state-box" }, [
          studioIcon(ctx, "lock", 18, "st-ico st-muted"),
          ctx.h("span", {
            text: st(ctx.lang, "studio_files.binary_file", { size: fmtCompactBytes(activeFile.size_bytes) }),
          }),
        ]),
      );
      return;
    }

    if (viewMode === "preview" && activeFile.is_markdown) {
      const box = ctx.h("div", { class: "st-fs-preview" });
      box.append(renderSafeMarkdown(ctx, draftContent));
      viewerPanel.append(box);
      return;
    }

    if (viewMode === "edit") {
      const gutter = ctx.h("div", { class: "st-fs-gutter st-mono", "aria-hidden": "true" });
      gutterElRef = gutter;
      const ta = ctx.h("textarea", {
        class: "st-fs-editor st-mono",
        spellcheck: "false",
        wrap: "off",
        "aria-label": activeFile.rel_path,
      }) as HTMLTextAreaElement;
      ta.value = draftContent;
      ta.readOnly = Boolean(activeFile.truncated);
      ta.addEventListener("input", () => {
        draftContent = ta.value;
        saveFlashActive = false;
        syncEditorChrome();
      });
      ta.addEventListener("scroll", () => {
        gutter.scrollTop = ta.scrollTop;
      });
      ta.addEventListener("keydown", (ev) => {
        if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "s") {
          ev.preventDefault();
          if (isDirty() && !activeFile?.truncated) {
            void executeSave();
          }
        }
      });
      const editorWrap = ctx.h("div", { class: "st-fs-editor-wrap" }, [gutter, ta]);
      viewerPanel.append(editorWrap);
      syncEditorChrome();
      if (activeFile.truncated) {
        viewerPanel.append(
          ctx.h("div", {
            class: "st-badge st-badge--warn st-mono st-fs-trunc",
            text: st(ctx.lang, "studio_files.readonly_truncated"),
          }),
        );
      }
      return;
    }

    // Plain read-only view with numbered lines.
    const lines = draftContent.replace(/\r\n/g, "\n").split("\n");
    const cappedLines = lines.slice(0, 2000);
    const codeBox = ctx.h("div", { class: "st-fs-plain st-mono" });
    const frag = document.createDocumentFragment();
    cappedLines.forEach((ln, idx) => {
      frag.append(
        ctx.h("div", { class: "st-fs-code-row" }, [
          ctx.h("span", { class: "st-fs-ln", text: String(idx + 1) }),
          ctx.h("span", { class: "st-fs-txt", text: ln || " " }),
        ]),
      );
    });
    codeBox.append(frag);
    viewerPanel.append(codeBox);
    if (lines.length > cappedLines.length) {
      viewerPanel.append(
        ctx.h("div", {
          class: "st-badge st-badge--warn st-mono st-fs-trunc",
          text: st(ctx.lang, "studio_files.showing_first_lines", {
            shown: cappedLines.length,
            total: lines.length,
          }),
        }),
      );
    }
  }

  function renderHistoryModal(): void {
    ctx.clear(historyModalBackdrop);
    historyModalBackdrop.classList.toggle("is-open", historyModalOpen);
    if (!historyModalOpen || !activeFile) return;

    const close = () => {
      historySeq += 1;
      historyLoading = false;
      historyModalOpen = false;
      renderHistoryModal();
    };

    const bodyChildren: HTMLElement[] = [
      ctx.h("p", {
        class: "st-muted st-xs",
        text: st(ctx.lang, "studio_files.hist_desc"),
      }),
      ctx.h("code", { class: "st-venv-path st-mono", text: activeFile.rel_path }),
    ];

    if (historyLoading) {
      bodyChildren.push(
        ctx.h("div", { class: "st-state-box" }, [
          ctx.h("span", { class: "st-shimmer-dot" }),
          ctx.h("span", { text: st(ctx.lang, "studio_files.hist_loading") }),
        ]),
      );
    } else if (historyItems.length === 0) {
      bodyChildren.push(
        ctx.h("div", { class: "st-muted st-xs st-fs-empty" }, [
          st(ctx.lang, "studio_files.hist_empty"),
        ]),
      );
    } else {
      bodyChildren.push(
        ctx.h(
          "div",
          { class: "st-fs-hist-list" },
          historyItems.map((snap, idx) => {
            const dt = new Date(snap.saved_at_ms);
            const stamp = Number.isFinite(dt.getTime())
              ? dt.toLocaleString(ctx.lang === "th" ? "th-TH" : "en-US")
              : snap.id;
            return ctx.h("div", { class: "st-fs-hist-row" }, [
              ctx.h("div", { class: "st-fs-hist-meta" }, [
                ctx.h("strong", {
                  class: "st-mono st-xs",
                  text: `${idx === 0 ? st(ctx.lang, "studio_files.hist_latest") : ""}${stamp}`,
                }),
                ctx.h("span", {
                  class: "st-muted st-xs st-mono",
                  text: `${fmtCompactBytes(snap.size_bytes)} · ${st(ctx.lang, "studio_files.hist_lines", { count: snap.line_count })}`,
                }),
              ]),
              ctx.h(
                "button",
                {
                  type: "button",
                  class: "st-btn st-btn--xs st-btn--accent",
                  onClick: () => {
                    draftContent = snap.content.replace(/\r\n/g, "\n");
                    if (activeFile) {
                      activeFile = { ...activeFile, size_bytes: snap.size_bytes };
                    }
                    viewMode = "edit";
                    saveFlashActive = false;
                    close();
                    renderViewer();
                    ctx.toast(st(ctx.lang, "studio_files.hist_restored_toast"), "info");
                  },
                },
                [studioIcon(ctx, "replay", 11), st(ctx.lang, "studio_files.hist_restore")],
              ),
            ]);
          }),
        ),
      );
    }

    historyModalBackdrop.append(
      ctx.h("div", { class: "st-modal-card st-card" }, [
        ctx.h("div", { class: "st-modal-head" }, [
          ctx.h("div", { class: "st-inline-group" }, [
            studioIcon(ctx, "replay", 15, "st-ico st-accent"),
            ctx.h("strong", { text: st(ctx.lang, "studio_files.hist_modal_title") }),
          ]),
          ctx.h(
            "button",
            { type: "button", class: "st-btn st-btn--xs st-btn--ghost", onClick: close },
            [studioIcon(ctx, "close", 13)],
          ),
        ]),
        ctx.h("div", { class: "st-modal-body" }, bodyChildren),
        ctx.h("div", { class: "st-modal-foot" }, [
          ctx.h(
            "button",
            { type: "button", class: "st-btn st-btn--sm st-btn--ghost", onClick: close },
            [st(ctx.lang, "studio_files.close")],
          ),
        ]),
      ]),
    );
  }

  async function openHistoryModal(): Promise<void> {
    if (!activeFile) return;
    const mySeq = ++historySeq;
    const relPath = activeFile.rel_path;
    historyModalOpen = true;
    historyLoading = true;
    historyItems = [];
    renderHistoryModal();
    try {
      const res = await ctx.callTool<{ snapshots?: EditSnapshot[] }>("undocy_app_studio_fs_history", {
        slug,
        rel_path: relPath,
      });
      if (bag.isDisposed || mySeq !== historySeq || !historyModalOpen) return;
      if (!res.ok) {
        ctx.toast(res.error || st(ctx.lang, "studio_files.hist_load_failed"), "err");
      } else {
        historyItems = res.snapshots ?? [];
      }
    } catch (err) {
      if (!bag.isDisposed && mySeq === historySeq && historyModalOpen) {
        ctx.toast(String(err), "err");
      }
    } finally {
      if (!bag.isDisposed && mySeq === historySeq && historyModalOpen) {
        historyLoading = false;
        renderHistoryModal();
      }
    }
  }

  async function loadDir(relDir: string): Promise<void> {
    if (relDir !== currentDir && !confirmDiscard()) return;
    const seq = ++dirSeq;
    currentDir = relDir;
    dirLoading = true;
    dirError = null;
    renderToolbar();
    renderTree();
    try {
      const res = await ctx.callTool<{ listing?: RepoFsListing }>("undocy_app_studio_fs_tree", {
        slug,
        rel_dir: relDir,
        show_ignored: showIgnored,
        max_entries: 400,
      });
      if (bag.isDisposed || seq !== dirSeq) return;
      if (!res.ok || !res.listing) {
        dirError = res.error || st(ctx.lang, "studio_files.dir_load_failed");
      } else {
        listing = res.listing;
      }
    } catch (err) {
      if (bag.isDisposed || seq !== dirSeq) return;
      dirError = String(err);
    } finally {
      if (!bag.isDisposed && seq === dirSeq) {
        dirLoading = false;
        renderTree();
      }
    }
  }

  async function loadFile(
    relPath: string,
    overrideMode?: FileViewMode,
    silentOnMissing = false,
  ): Promise<void> {
    if (activeFile && activeFile.rel_path !== relPath && !confirmDiscard()) return;
    const seq = ++fileSeq;
    fileLoading = true;
    fileError = null;
    renderViewer();
    try {
      const res = await ctx.callTool<{ file?: RepoFileContent }>("undocy_app_studio_fs_read", {
        slug,
        rel_path: relPath,
      });
      if (bag.isDisposed || seq !== fileSeq) return;
      if (!res.ok || !res.file) {
        if (!silentOnMissing) {
          fileError = res.error || st(ctx.lang, "studio_files.file_load_failed");
        }
        activeFile = null;
        if (silentOnMissing) initial.onStateChange?.("", "plain");
      } else {
        activeFile = res.file;
        originalEol = res.file.content.includes("\r\n") ? "\r\n" : "\n";
        baseNormalized = res.file.content.replace(/\r\n/g, "\n");
        contentHash = typeof res.file.content_hash === "string" ? res.file.content_hash : "";
        draftContent = baseNormalized;
        savedLineMarks = new Set<number>();
        saveFlashActive = false;
        imageFitMode = true;
        if (overrideMode && (overrideMode !== "preview" || res.file.is_markdown)) {
          viewMode = overrideMode;
        } else {
          viewMode = res.file.is_markdown ? "preview" : "plain";
        }
        initial.onStateChange?.(res.file.rel_path, viewMode);
      }
    } catch (err) {
      if (bag.isDisposed || seq !== fileSeq) return;
      fileError = String(err);
      activeFile = null;
    } finally {
      if (!bag.isDisposed && seq === fileSeq) {
        fileLoading = false;
        renderTree();
        renderViewer();
      }
    }
  }

  async function executeSave(): Promise<void> {
    if (!activeFile || saving || !isDirty() || activeFile.truncated) return;
    const changedBeforeSave = computeDirtyLines();
    const normToSave = draftContent.replace(/\r\n/g, "\n");
    const wireContent = originalEol === "\r\n" ? normToSave.replace(/\n/g, "\r\n") : normToSave;
    const writeArgs: Record<string, unknown> = {
      slug,
      rel_path: activeFile.rel_path,
      content: wireContent,
      confirm: true,
    };
    if (contentHash) writeArgs.expected_hash = contentHash;
    saving = true;
    syncEditorChrome();
    try {
      const res = await ctx.callTool<{ bytes_written?: number; history_count?: number; content_hash?: string; conflict?: boolean }>(
        "undocy_app_studio_fs_write",
        writeArgs,
      );
      if (bag.isDisposed) return;
      if (!res.ok) {
        const errRaw = String(res.error || "");
        const isConflict = res.conflict === true || /conflict|expected_hash|stale|hash mismatch|modified externally/i.test(errRaw);
        const msg = isConflict
          ? st(ctx.lang, "studio_files.conflict_err")
          : (errRaw || st(ctx.lang, "studio_files.save_failed"));
        ctx.toast(msg, "err");
        triggerSfx(ctx, "error");
      } else {
        const nextBytes =
          typeof res.bytes_written === "number"
            ? res.bytes_written
            : new TextEncoder().encode(wireContent).byteLength;
        baseNormalized = normToSave;
        draftContent = normToSave;
        if (typeof res.content_hash === "string") {
          contentHash = res.content_hash;
        }
        activeFile = {
          ...activeFile,
          content: wireContent,
          size_bytes: nextBytes,
        };
        if (listing?.entries) {
          const entry = listing.entries.find((e) => !e.is_dir && e.rel_path === activeFile?.rel_path);
          if (entry) entry.size_bytes = nextBytes;
        }
        for (const ln of changedBeforeSave) savedLineMarks.add(ln);
        saveFlashActive = true;
        renderTree();
        triggerSfx(ctx, "snap");
        const historyCount = res.history_count ?? 1;
        ctx.toast(
          st(
            ctx.lang,
            historyCount === 1 ? "studio_files.saved_ok_one" : "studio_files.saved_ok_many",
            { name: activeFile.name, count: historyCount },
          ),
          "ok",
        );
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        saving = false;
        syncEditorChrome();
      }
    }
  }

  renderToolbar();
  renderViewer();
  const restorePath = (initial.initialPath || "").trim();
  if (restorePath) {
    const slash = restorePath.lastIndexOf("/");
    const parentDir = slash >= 0 ? restorePath.slice(0, slash) : "";
    void loadDir(parentDir).then(() => {
      if (!bag.isDisposed && !activeFile) {
        void loadFile(restorePath, initial.initialMode, true);
      }
    });
  } else {
    void loadDir("");
  }

  return {
    element: root,
    refresh: () => loadDir(currentDir),
    updateSlug(nextSlug: string) {
      if (nextSlug === slug) return;
      slug = nextSlug;
      activeFile = null;
      originalEol = "\n";
      baseNormalized = "";
      contentHash = "";
      draftContent = "";
      listing = null;
      filterText = "";
      savedLineMarks = new Set<number>();
      saveFlashActive = false;
      historyModalOpen = false;
      renderHistoryModal();
      renderViewer();
      void loadDir("");
    },
    updateLang(nextLang: "en" | "th") {
      if (nextLang === ctx.lang) return;
      ctx = { ...ctx, lang: nextLang };
      // Preserve live editor textarea, scroll, unsaved draft, and saved green marks.
      renderToolbar();
      renderTree();
      if (historyModalOpen) renderHistoryModal();
      const modeLabels: Record<string, string> = {
        plain: st(ctx.lang, "studio_files.mode_plain"),
        edit: st(ctx.lang, "studio_files.mode_edit"),
        preview: st(ctx.lang, "studio_files.mode_preview"),
      };
      for (const btn of Array.from(viewerPanel.querySelectorAll<HTMLButtonElement>("[data-fs-mode]"))) {
        const key = btn.getAttribute("data-fs-mode") || "";
        const lbl = btn.querySelector(".st-fs-mode-lbl");
        if (lbl && modeLabels[key]) lbl.textContent = modeLabels[key];
      }
      const copyBtn = viewerPanel.querySelector<HTMLButtonElement>("[data-fs-i18n='copy']");
      if (copyBtn) copyBtn.title = st(ctx.lang, "studio_files.copy_title");
      const histBtn = viewerPanel.querySelector<HTMLButtonElement>("[data-fs-i18n='history']");
      if (histBtn) {
        histBtn.title = st(ctx.lang, "studio_files.history_title");
        const lbl = histBtn.querySelector(".st-fs-hist-lbl");
        if (lbl) lbl.textContent = st(ctx.lang, "studio_files.history_label");
      }
      const zoomBtn = viewerPanel.querySelector<HTMLButtonElement>("[data-fs-zoom]");
      if (zoomBtn) {
        zoomBtn.textContent = imageFitMode
          ? st(ctx.lang, "studio_files.zoom_100")
          : st(ctx.lang, "studio_files.fit_view");
      }
      if (saveBtnRef) {
        saveBtnRef.title = st(ctx.lang, "studio_files.save_title");
      }
      const saveLbl = saveBtnRef?.querySelector(".st-fs-save-lbl");
      if (saveLbl && !saving) {
        saveLbl.textContent = !isDirty() && saveFlashActive
          ? st(ctx.lang, "studio_files.saved")
          : st(ctx.lang, "studio_files.save");
      }
      syncEditorChrome();
    },
    hasUnsavedChanges: () => isDirty(),
    confirmDiscard,
    dispose() {
      bag.dispose();
    },
  };
}
