// =============================================================================
// UNDOCY STUDIO — 4-Mode Daily Standup & Markdown Journal
// Modes: Read / Edit / Preview / Split with 100% DOM-only Markdown parser
// (zero raw HTML injection). Regenerate NEVER overwrites the user's manual note.
// =============================================================================

import { st } from "./i18n";
import {
  StudioCleanupBag,
  createSlidingPill,
  fmtShortTime,
  studioIcon,
  triggerSfx,
} from "./motion";
import type { JournalMode, StandupEntry, StudioHostContext, StudioMotion } from "./types";

const JOURNAL_MODES: ReadonlyArray<{ id: JournalMode; icon: "eye" | "edit" | "spark" | "columns"; key: string }> = [
  { id: "read", icon: "eye", key: "studio_journal.mode_read" },
  { id: "edit", icon: "edit", key: "studio_journal.mode_edit" },
  { id: "preview", icon: "spark", key: "studio_journal.mode_preview" },
  { id: "split", icon: "columns", key: "studio_journal.mode_split" },
];

function todayLocalIso(): string {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function isSafeMdHref(raw: string): boolean {
  const url = raw.trim();
  return (
    url.startsWith("https://") ||
    url.startsWith("http://") ||
    url.startsWith("mailto:") ||
    url.startsWith("#")
  );
}

/**
 * Scan a Markdown link/image destination starting immediately after `(` in strict O(n) time.
 */
function readParenUrl(text: string, openAfterIdx: number): { url: string; endIdx: number } | null {
  let depth = 1;
  for (let i = openAfterIdx; i < text.length; i++) {
    const ch = text[i];
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      return null;
    }
    if (ch === "(") {
      depth += 1;
    } else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        const url = text.slice(openAfterIdx, i);
        return url ? { url, endIdx: i + 1 } : null;
      }
    }
  }
  return null;
}

/**
 * Parse inline GFM tokens (code, links, images, bold, italic, strike, `<br>`) safely into DOM nodes.
 */
function appendInlineMarkdown(ctx: StudioHostContext, parent: HTMLElement, text: string): void {
  const re =
    /(`[^`]+`|!\[([^\]]*)\]\(|\[([^\]]+)\]\(|<br\s*\/?>|~~[^~]+~~|\*\*[^*]+\*\*|(?<!\w)__(?=\S)[^\n]*?\S__(?!\w)|\*[^*\n]+\*|(?<!\w)_(?=\S)[^\n]*?\S_(?!\w))/gi;
  let last = 0;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    if (match.index > last) {
      parent.append(document.createTextNode(text.slice(last, match.index)));
    }
    const tok = match[0];
    if (tok.startsWith("`") && tok.endsWith("`")) {
      parent.append(ctx.h("code", { class: "st-md-code st-mono", text: tok.slice(1, -1) }));
    } else if (/^<br\s*\/?>$/i.test(tok)) {
      parent.append(document.createElement("br"));
    } else if (tok.startsWith("![")) {
      const parsed = readParenUrl(text, re.lastIndex);
      if (parsed) {
        const alt = (match[2] || "image").trim();
        parent.append(ctx.h("span", { class: "st-badge st-mono st-md-img-alt", text: `[IMG: ${alt}]` }));
        re.lastIndex = parsed.endIdx;
      } else {
        parent.append(document.createTextNode(tok));
      }
    } else if (tok.startsWith("[")) {
      const parsed = readParenUrl(text, re.lastIndex);
      if (parsed) {
        const label = match[3] ?? "";
        const href = parsed.url.trim();
        if (isSafeMdHref(href)) {
          const a = ctx.h("a", {
            class: "st-md-link",
            href,
            target: href.startsWith("#") ? "_self" : "_blank",
            rel: "noopener noreferrer",
          });
          appendInlineMarkdown(ctx, a, label);
          parent.append(a);
        } else {
          parent.append(document.createTextNode(text.slice(match.index, parsed.endIdx)));
        }
        re.lastIndex = parsed.endIdx;
      } else {
        parent.append(document.createTextNode(tok));
      }
    } else if (tok.startsWith("~~") && tok.endsWith("~~")) {
      const del = ctx.h("del", { class: "st-md-del" });
      appendInlineMarkdown(ctx, del, tok.slice(2, -2));
      parent.append(del);
    } else if ((tok.startsWith("**") && tok.endsWith("**")) || (tok.startsWith("__") && tok.endsWith("__"))) {
      const strong = ctx.h("strong");
      appendInlineMarkdown(ctx, strong, tok.slice(2, -2));
      parent.append(strong);
    } else if ((tok.startsWith("*") && tok.endsWith("*")) || (tok.startsWith("_") && tok.endsWith("_"))) {
      const em = ctx.h("em");
      appendInlineMarkdown(ctx, em, tok.slice(1, -1));
      parent.append(em);
    } else {
      parent.append(document.createTextNode(tok));
    }
    last = re.lastIndex;
  }
  if (last < text.length) {
    parent.append(document.createTextNode(text.slice(last)));
  }
}

function splitTableRow(line: string): string[] {
  const inner = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  const cells: string[] = [];
  let cur = "";
  let escaped = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (escaped) {
      cur += ch;
      escaped = false;
    } else if (ch === "\\") {
      escaped = true;
    } else if (ch === "|") {
      cells.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  cells.push(cur.trim());
  return cells;
}

function parseTableAlignRow(line: string): Array<"left" | "center" | "right"> | null {
  if (!line.includes("|") || !line.includes("-")) return null;
  const cols = splitTableRow(line);
  if (cols.length === 0) return null;
  const aligns: Array<"left" | "center" | "right"> = [];
  for (const col of cols) {
    if (!/^:?-{1,}:?$/.test(col)) return null;
    if (col.startsWith(":") && col.endsWith(":")) aligns.push("center");
    else if (col.endsWith(":")) aligns.push("right");
    else aligns.push("left");
  }
  return aligns;
}

/**
 * Safe, DOM-only GFM Markdown renderer for Studio Journal & Files Web Preview.
 */
export function renderSafeMarkdown(ctx: StudioHostContext, source: string): HTMLElement {
  const wrap = ctx.h("div", { class: "st-md" });
  const normalized = (source || "").replace(/\r\n/g, "\n");
  if (!normalized.trim()) {
    wrap.append(
      ctx.h("div", {
        class: "st-muted st-xs",
        text: st(ctx.lang, "studio_journal.empty_note"),
      }),
    );
    return wrap;
  }

  const lines = normalized.split("\n");
  let i = 0;
  while (i < lines.length) {
    const raw = lines[i];
    const trimmed = raw.trim();

    if (!trimmed) {
      i++;
      continue;
    }

    // Fenced code block (``` or ~~~).
    if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
      const fence = trimmed.slice(0, 3);
      const langTag = trimmed.slice(3).trim();
      const buf: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(fence)) {
        buf.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      wrap.append(
        ctx.h("pre", { class: "st-md-pre st-mono" }, [
          langTag ? ctx.h("span", { class: "st-md-lang st-mono", text: langTag }) : null,
          ctx.h("code", { text: buf.join("\n") }),
        ]),
      );
      continue;
    }

    // Horizontal rule.
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      wrap.append(ctx.h("hr", { class: "st-md-hr" }));
      i++;
      continue;
    }

    // Headings h1..h6.
    const hm = /^(#{1,6})\s+(.+)$/.exec(trimmed);
    if (hm) {
      const lvl = hm[1].length;
      const tag = lvl === 1 ? "h2" : lvl === 2 ? "h3" : lvl === 3 ? "h4" : lvl === 4 ? "h5" : "h6";
      const isCommitsToday = /^(Commits Today|คอมมิตวันนี้)(?:\s|\(|$)/i.test(hm[2].trim());
      const el = ctx.h(tag, {
        class: `st-md-h st-md-h${lvl}${isCommitsToday ? " is-commits-today" : ""}`,
      });
      appendInlineMarkdown(ctx, el, hm[2].replace(/\s+#+\s*$/, ""));
      wrap.append(el);
      i++;
      continue;
    }

    // GFM Table (header row + |---|---| separator row + 0+ body rows).
    if (trimmed.includes("|") && i + 1 < lines.length) {
      const aligns = parseTableAlignRow(lines[i + 1].trim());
      if (aligns && aligns.length > 0) {
        const headers = splitTableRow(trimmed);
        const colCount = Math.max(headers.length, aligns.length);
        const theadRow = ctx.h("tr");
        for (let c = 0; c < colCount; c++) {
          const th = ctx.h("th", { class: `st-md-th is-${aligns[c] ?? "left"}` });
          appendInlineMarkdown(ctx, th, headers[c] ?? "");
          theadRow.append(th);
        }
        const tbody = ctx.h("tbody");
        i += 2;
        while (i < lines.length) {
          const rowTrim = lines[i].trim();
          if (!rowTrim || !rowTrim.includes("|")) break;
          const cells = splitTableRow(rowTrim);
          const tr = ctx.h("tr");
          for (let c = 0; c < colCount; c++) {
            const td = ctx.h("td", { class: `st-md-td is-${aligns[c] ?? "left"}` });
            appendInlineMarkdown(ctx, td, cells[c] ?? "");
            tr.append(td);
          }
          tbody.append(tr);
          i++;
        }
        wrap.append(
          ctx.h("div", { class: "st-md-table-wrap" }, [
            ctx.h("table", { class: "st-md-table" }, [ctx.h("thead", {}, [theadRow]), tbody]),
          ]),
        );
        continue;
      }
    }

    // Blockquote (`>` with optional space).
    if (/^>\s?/.test(trimmed)) {
      const bq = ctx.h("blockquote", { class: "st-md-quote" });
      while (i < lines.length && /^>\s?/.test(lines[i].trim())) {
        const lineP = ctx.h("div");
        appendInlineMarkdown(ctx, lineP, lines[i].trim().replace(/^>\s?/, ""));
        bq.append(lineP);
        i++;
      }
      wrap.append(bq);
      continue;
    }

    // Ordered, unordered, and task checkbox lists with true nested <ol>/<ul> sublists.
    if (/^\s*(?:[-*+]|\d+\.)\s+/.test(raw)) {
      type ListFrame = { kind: "ul" | "ol"; el: HTMLElement; indent: number; lastLi: HTMLElement | null };
      const stack: ListFrame[] = [];
      const makeList = (kind: "ul" | "ol"): HTMLElement =>
        ctx.h(kind, { class: kind === "ol" ? "st-md-ol" : "st-md-list" });
      while (i < lines.length) {
        const lm = /^(\s*)([-*+]|\d+\.)\s+(.*)$/.exec(lines[i]);
        if (!lm) break;
        const indent = lm[1].replace(/\t/g, "  ").length;
        const kind: "ul" | "ol" = lm[2].endsWith(".") ? "ol" : "ul";
        const itemText = lm[3];

        while (stack.length > 1 && indent < stack[stack.length - 1].indent) {
          stack.pop();
        }
        let top = stack[stack.length - 1];
        if (!top) {
          const el = makeList(kind);
          wrap.append(el);
          top = { kind, el, indent, lastLi: null };
          stack.push(top);
        } else if (indent > top.indent) {
          const el = makeList(kind);
          (top.lastLi ?? top.el).append(el);
          top = { kind, el, indent, lastLi: null };
          stack.push(top);
        } else if (kind !== top.kind) {
          const parentContainer = stack.length > 1
            ? (stack[stack.length - 2].lastLi ?? stack[stack.length - 2].el)
            : wrap;
          const el = makeList(kind);
          parentContainer.append(el);
          top = { kind, el, indent, lastLi: null };
          stack[stack.length - 1] = top;
        }

        const cbMatch = kind === "ul" ? /^\[([ xX])\]\s*(.*)$/.exec(itemText) : null;
        if (cbMatch) {
          const checked = cbMatch[1].toLowerCase() === "x";
          const li = ctx.h("li", { class: `st-md-task${checked ? " is-done" : ""}` }, [
            ctx.h("span", { class: `st-md-chk${checked ? " is-checked" : ""}`, text: checked ? "✓" : "" }),
          ]);
          const span = ctx.h("span", { class: "st-md-task-text" });
          appendInlineMarkdown(ctx, span, cbMatch[2]);
          li.append(span);
          top.el.append(li);
          top.lastLi = li;
        } else {
          const li = ctx.h("li");
          appendInlineMarkdown(ctx, li, itemText);
          top.el.append(li);
          top.lastLi = li;
        }
        i++;
      }
      continue;
    }

    // Paragraph (stop before block starts including tables).
    const paraLines: string[] = [];
    while (i < lines.length) {
      const curTrim = lines[i].trim();
      if (
        curTrim === "" ||
        /^#{1,6}\s+/.test(curTrim) ||
        curTrim.startsWith("```") ||
        curTrim.startsWith("~~~") ||
        /^>\s?/.test(curTrim) ||
        /^(-{3,}|\*{3,}|_{3,})$/.test(curTrim) ||
        /^\s*[-*+]\s+/.test(lines[i]) ||
        /^\s*\d+\.\s+/.test(lines[i]) ||
        (curTrim.includes("|") && i + 1 < lines.length && parseTableAlignRow(lines[i + 1].trim()) !== null)
      ) {
        break;
      }
      paraLines.push(curTrim);
      i++;
    }
    if (paraLines.length === 0) {
      paraLines.push(trimmed);
      i++;
    }
    const p = ctx.h("p", { class: "st-md-p" });
    appendInlineMarkdown(ctx, p, paraLines.join(" "));
    wrap.append(p);
  }

  return wrap;
}

export interface StandupPaneOptions {
  slug: string;
  initialDate?: string;
  motion: StudioMotion;
  lang?: "en" | "th";
}

export interface StandupPaneController {
  element: HTMLElement;
  openDate(dateIso: string): Promise<void>;
  refresh(): Promise<void>;
  update(patch: Partial<Pick<StandupPaneOptions, "slug" | "motion" | "lang">>): void;
  hasUnsavedChanges(): boolean;
  confirmDiscard(): boolean;
  dispose(): void;
}

export function createStandupPane(
  hostCtx: StudioHostContext,
  initial: StandupPaneOptions,
): StandupPaneController {
  let ctx: StudioHostContext = initial.lang ? { ...hostCtx, lang: initial.lang } : hostCtx;
  const bag = new StudioCleanupBag();
  let opts: StandupPaneOptions = { ...initial };
  let date = initial.initialDate || todayLocalIso();
  let mode: JournalMode = "split";
  let entry: StandupEntry | null = null;
  let manualDraft = "";
  let dirty = false;
  let loading = false;
  let saving = false;
  let errorText: string | null = null;
  let loadSeq = 0;

  const root = ctx.h("div", { class: "st-journal-pane" });
  const toolbar = ctx.h("div", { class: "st-toolbar-row" });
  const autoCard = ctx.h("section", { class: "st-card st-auto-standup" });
  const workspace = ctx.h("div", { class: "st-journal-workspace" });
  const modePill = createSlidingPill(ctx, bag, "st-pill-bar st-mode-bar", "st-mode-thumb", () => opts.motion);
  const modeButtons = new Map<JournalMode, HTMLButtonElement>();
  let saveBtnRef: HTMLButtonElement | null = null;
  let saveTextRef: HTMLElement | null = null;
  const dateIn = ctx.h("input", {
    type: "date",
    class: "st-input st-mono st-date-input",
    value: date,
  }) as HTMLInputElement;
  dateIn.addEventListener("change", () => {
    if (!dateIn.value) return;
    date = dateIn.value;
    void fetchEntry(false);
  });

  // Build persistent mode buttons once so ResizeObserver is never duplicated.
  for (const m of JOURNAL_MODES) {
    const btn = ctx.h(
      "button",
      {
        type: "button",
        role: "tab",
        class: `st-pill-btn${mode === m.id ? " is-active" : ""}`,
        onClick: () => {
          if (mode === m.id) return;
          triggerSfx(ctx, "tab");
          mode = m.id;
          syncModeButtons();
          renderWorkspace();
        },
      },
      [studioIcon(ctx, m.icon, 12), ctx.h("span", { text: st(ctx.lang, m.key) })],
    ) as HTMLButtonElement;
    modeButtons.set(m.id, btn);
    modePill.container.append(btn);
  }

  root.append(toolbar, autoCard, workspace);

  function syncModeButtons(): void {
    modeButtons.forEach((btn, id) => {
      const active = id === mode;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", String(active));
      const spec = JOURNAL_MODES.find((m) => m.id === id);
      const lbl = btn.querySelector("span");
      if (lbl && spec) lbl.textContent = st(ctx.lang, spec.key);
    });
    modePill.sync(modeButtons.get(mode) ?? null);
  }

  function renderToolbar(): void {
    ctx.clear(toolbar);
    dateIn.value = date;
    dateIn.setAttribute("aria-label", st(ctx.lang, "studio_journal.date_aria"));
    syncModeButtons();

    saveTextRef = ctx.h("span", {
      text: saving
        ? st(ctx.lang, "studio_journal.saving")
        : dirty
          ? st(ctx.lang, "studio_journal.save_dirty")
          : st(ctx.lang, "studio_journal.saved"),
    });
    saveBtnRef = ctx.h(
      "button",
      {
        type: "button",
        class: `st-btn st-btn--sm${dirty ? " st-btn--accent" : ""}${saving ? " is-busy" : ""}`,
        disabled: saving,
        onClick: () => void saveManualNote(),
      },
      [studioIcon(ctx, "save", 13), saveTextRef],
    ) as HTMLButtonElement;

    toolbar.append(
      ctx.h("div", { class: "st-inline-group" }, [
        studioIcon(ctx, "journal", 14, "st-ico st-accent"),
        dateIn,
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs st-btn--ghost",
            onClick: () => {
              date = todayLocalIso();
              void fetchEntry(false);
            },
          },
          [st(ctx.lang, "studio_journal.today")],
        ),
      ]),
      ctx.h("div", { class: "st-inline-group" }, [modePill.container, saveBtnRef]),
    );
    bag.raf(() => modePill.sync(modeButtons.get(mode) ?? null, true));
  }

  function renderAutoCard(): void {
    ctx.clear(autoCard);
    autoCard.append(
      ctx.h("div", { class: "st-card-title-row st-spread" }, [
        ctx.h("div", { class: "st-inline-group" }, [
          ctx.h("h3", { class: "st-card-title", text: st(ctx.lang, "studio_journal.auto_title") }),
          ctx.h("span", { class: "st-badge st-badge--accent st-mono", text: "AUTO" }),
          entry?.updated_at
            ? ctx.h("span", { class: "st-muted st-xs st-mono", text: fmtShortTime(entry.updated_at, ctx.lang) })
            : null,
        ]),
        ctx.h(
          "button",
          {
            type: "button",
            class: `st-btn st-btn--xs${loading ? " is-busy" : ""}`,
            disabled: loading,
            onClick: () => {
              triggerSfx(ctx, "tick");
              void fetchEntry(true);
            },
          },
          [studioIcon(ctx, "refresh", 12), st(ctx.lang, "studio_journal.regenerate_safe")],
        ),
      ]),
      loading && !entry
        ? ctx.h("div", { class: "st-muted st-xs", text: st(ctx.lang, "studio_journal.synthesizing") })
        : errorText && !entry
          ? ctx.h("div", { class: "st-danger st-xs", text: errorText })
          : renderSafeMarkdown(ctx, entry?.auto_markdown ?? ""),
    );
  }

  function renderWorkspace(): void {
    ctx.clear(workspace);
    workspace.dataset.mode = mode;

    const previewBox = ctx.h("div", { class: "st-card st-journal-preview" }, [
      ctx.h("div", { class: "st-card-title-row st-spread" }, [
        ctx.h("span", { class: "st-section-title", text: st(ctx.lang, "studio_journal.manual_title") }),
        ctx.h("span", { class: "st-badge st-mono", text: mode.toUpperCase() }),
      ]),
      renderSafeMarkdown(ctx, mode === "read" ? (manualDraft || entry?.auto_markdown || "") : manualDraft),
    ]);

    if (mode === "read" || mode === "preview") {
      workspace.append(previewBox);
      return;
    }

    const charCountEl = ctx.h("span", { class: "st-muted st-xs st-mono", text: `${manualDraft.length} chars` });
    const ta = ctx.h("textarea", {
      class: "st-journal-editor st-mono",
      placeholder: st(ctx.lang, "studio_journal.editor_placeholder"),
      "aria-label": st(ctx.lang, "studio_journal.editor_aria"),
    }) as HTMLTextAreaElement;
    ta.value = manualDraft;
    ta.addEventListener("input", () => {
      manualDraft = ta.value;
      dirty = true;
      charCountEl.textContent = `${manualDraft.length} chars`;
      if (mode === "split") {
        const prev = workspace.querySelector(".st-journal-preview .st-md");
        if (prev) prev.replaceWith(renderSafeMarkdown(ctx, manualDraft));
      }
      if (saveBtnRef && !saving) {
        saveBtnRef.classList.add("st-btn--accent");
      }
      if (saveTextRef && !saving) {
        saveTextRef.textContent = st(ctx.lang, "studio_journal.save_dirty");
      }
    });
    ta.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "s") {
        ev.preventDefault();
        void saveManualNote();
      }
    });

    const editCard = ctx.h("div", { class: "st-card st-journal-edit" }, [
      ctx.h("div", { class: "st-card-title-row st-spread" }, [
        ctx.h("span", { class: "st-section-title", text: st(ctx.lang, "studio_journal.editor_title") }),
        charCountEl,
      ]),
      ta,
    ]);

    if (mode === "edit") {
      workspace.append(editCard);
    } else {
      workspace.append(editCard, previewBox);
    }
  }

  async function fetchEntry(preserveDraft: boolean): Promise<void> {
    const seq = ++loadSeq;
    loading = true;
    errorText = null;
    renderAutoCard();
    try {
      const res = await ctx.callTool<{ entry?: StandupEntry }>("undocy_app_studio_standup", {
        slug: opts.slug,
        date,
        lang: ctx.lang,
      });
      if (bag.isDisposed || seq !== loadSeq) return;
      if (!res.ok || !res.entry) {
        errorText = res.error || st(ctx.lang, "studio_journal.load_failed");
      } else {
        entry = res.entry;
        if (!preserveDraft || !dirty) {
          manualDraft = res.entry.manual_note ?? "";
          dirty = false;
        }
        if (preserveDraft) {
          ctx.toast(st(ctx.lang, "studio_journal.regenerated_toast"), "ok");
        }
      }
    } catch (err) {
      if (bag.isDisposed || seq !== loadSeq) return;
      errorText = String(err);
    } finally {
      if (!bag.isDisposed && seq === loadSeq) {
        loading = false;
        renderToolbar();
        renderAutoCard();
        renderWorkspace();
      }
    }
  }

  async function saveManualNote(): Promise<void> {
    if (saving) return;
    saving = true;
    renderToolbar();
    try {
      const res = await ctx.callTool<{ entry?: StandupEntry }>("undocy_app_studio_standup", {
        slug: opts.slug,
        date,
        lang: ctx.lang,
        manual_note: manualDraft,
      });
      if (bag.isDisposed) return;
      if (!res.ok || !res.entry) {
        ctx.toast(res.error || st(ctx.lang, "studio_journal.save_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        entry = res.entry;
        dirty = false;
        triggerSfx(ctx, "snap");
        ctx.toast(st(ctx.lang, "studio_journal.saved_toast"), "ok");
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        saving = false;
        renderToolbar();
        renderAutoCard();
        renderWorkspace();
      }
    }
  }

  renderToolbar();
  renderAutoCard();
  renderWorkspace();
  syncModeButtons();
  void fetchEntry(false);

  return {
    element: root,
    async openDate(dateIso: string) {
      date = dateIso.slice(0, 10);
      await fetchEntry(false);
    },
    refresh: () => fetchEntry(true),
    update(patch) {
      const slugChanged = patch.slug !== undefined && patch.slug !== opts.slug;
      const langChanged = patch.lang !== undefined && patch.lang !== ctx.lang;
      opts = { ...opts, ...patch };
      if (patch.lang) {
        ctx = { ...ctx, lang: patch.lang };
      }
      if (slugChanged) {
        dirty = false;
        void fetchEntry(false);
      } else if (langChanged) {
        // Update chrome labels in place without resetting textarea focus/selection or unsaved draft.
        renderToolbar();
        renderAutoCard();
        const prevTitle = workspace.querySelector(".st-journal-preview .st-section-title");
        if (prevTitle) prevTitle.textContent = st(ctx.lang, "studio_journal.manual_title");
        const editTitle = workspace.querySelector(".st-journal-edit .st-section-title");
        if (editTitle) editTitle.textContent = st(ctx.lang, "studio_journal.editor_title");
        const ta = workspace.querySelector<HTMLTextAreaElement>(".st-journal-editor");
        if (ta) {
          ta.placeholder = st(ctx.lang, "studio_journal.editor_placeholder");
          ta.setAttribute("aria-label", st(ctx.lang, "studio_journal.editor_aria"));
        }
      } else {
        syncModeButtons();
      }
    },
    hasUnsavedChanges: () => dirty,
    confirmDiscard: () => {
      if (!dirty) return true;
      return window.confirm(st(ctx.lang, "studio_journal.confirm_discard"));
    },
    dispose() {
      bag.dispose();
    },
  };
}
