// =============================================================================
// UNDOCY STUDIO — Slide-Up Safe Command Runner Drawer + Isolated Python .venv
// Strictly allowlisted argv presets (zero shell eval). Ring-buffered history.
// Manages opt-in <hub>/<slug>/studio/venv/ strictly for pytest (confirm gated).
// =============================================================================

import { st } from "./i18n";
import { StudioCleanupBag, fmtShortTime, studioIcon, triggerSfx } from "./motion";
import type {
  CommandPresetId,
  CommandRunRecord,
  StudioHostContext,
  VenvSetupResult,
  VenvStatus,
} from "./types";

const PRESETS: ReadonlyArray<{
  id: CommandPresetId;
  label: string;
  category: "git" | "rust" | "py";
  systemOnly?: boolean;
}> = [
  { id: "git_status", label: "git status", category: "git" },
  { id: "git_diff_stat", label: "git diff --stat", category: "git" },
  { id: "git_log_oneline", label: "git log --oneline", category: "git" },
  { id: "cargo_check", label: "cargo check", category: "rust" },
  { id: "cargo_test", label: "cargo test", category: "rust" },
  { id: "cargo_clippy", label: "cargo clippy", category: "rust" },
  { id: "pytest", label: "pytest", category: "py" },
  { id: "ruff_check", label: "ruff check", category: "py", systemOnly: true },
];

export interface RunnerDrawerOptions {
  slug: string | null;
  initialOpen?: boolean;
  onOpenChange?: (open: boolean) => void;
  onVenvChanged?: (slug: string, source: string, ready: boolean) => void;
}

export interface RunnerDrawerController {
  element: HTMLElement;
  modalElement: HTMLElement;
  isOpen(): boolean;
  open(): void;
  close(): void;
  toggle(): void;
  runPreset(preset: CommandPresetId): Promise<void>;
  refreshVenv(): Promise<void>;
  updateSlug(slug: string | null): void;
  updateLang(lang: "en" | "th"): void;
  dispose(): void;
}

export function createRunnerDrawer(
  ctx: StudioHostContext,
  initial: RunnerDrawerOptions,
): RunnerDrawerController {
  const bag = new StudioCleanupBag();
  let slug: string | null = initial.slug;
  let open = false;
  let runningPreset: CommandPresetId | null = null;
  let outputTab: "stdout" | "stderr" = "stdout";
  let history: CommandRunRecord[] = [];
  let selectedRun: CommandRunRecord | null = null;
  let historyLoadedFor: string | null = null;

  // Python `.venv` state (isolated strictly under <hub>/<slug>/studio/venv/).
  let venvStatus: VenvStatus | null = null;
  let venvLoading = false;
  let venvBusy = false;
  let venvLoadedFor: string | null = null;
  let confirmMode: "setup" | "delete" | null = null;

  const root = ctx.h("section", {
    class: "st-runner-drawer",
    "aria-label": "Safe Command Runner",
    "aria-hidden": "true",
  });
  const header = ctx.h("div", { class: "st-runner-head" });
  const venvBar = ctx.h("div", { class: "st-venv-bar" });
  const presetsBar = ctx.h("div", { class: "st-runner-presets" });
  const progressBar = ctx.h("div", { class: "st-runner-progress", "aria-hidden": "true" });
  const body = ctx.h("div", { class: "st-runner-body" });
  const modalBackdrop = ctx.h("div", {
    class: "st-modal-backdrop",
    role: "dialog",
    "aria-modal": "true",
    "aria-label": "Python virtual environment confirmation",
  });

  root.append(header, venvBar, presetsBar, progressBar, body);

  modalBackdrop.addEventListener("click", (ev) => {
    if (ev.target === modalBackdrop && !venvBusy) {
      confirmMode = null;
      renderConfirmModal();
    }
  });

  function renderHeader(): void {
    ctx.clear(header);
    header.append(
      ctx.h("div", { class: "st-inline-group" }, [
        studioIcon(ctx, "terminal", 14, "st-ico st-accent"),
        ctx.h("strong", {
          class: "st-xs",
          text: st(ctx.lang, "studio_runner.header_title"),
        }),
        ctx.h("span", { class: "st-badge st-mono", text: slug || "—" }),
        runningPreset
          ? ctx.h("span", { class: "st-badge st-badge--accent st-mono", text: `RUNNING ${runningPreset}` })
          : null,
        venvBusy
          ? ctx.h("span", {
              class: "st-badge st-badge--ok st-mono",
              text: st(ctx.lang, "studio_runner.updating_venv"),
            })
          : null,
      ]),
      ctx.h("div", { class: "st-inline-group" }, [
        selectedRun
          ? ctx.h(
              "button",
              {
                type: "button",
                class: "st-btn st-btn--xs st-btn--ghost",
                onClick: () => {
                  const text =
                    outputTab === "stderr" ? selectedRun?.stderr ?? "" : selectedRun?.stdout ?? "";
                  void ctx.copyToClipboard(text, `${selectedRun?.preset} ${outputTab}`);
                },
              },
              [studioIcon(ctx, "copy", 12), st(ctx.lang, "studio_runner.copy_output")],
            )
          : null,
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs st-btn--ghost",
            "aria-label": st(ctx.lang, "studio_runner.close_aria"),
            onClick: () => setOpen(false),
          },
          [studioIcon(ctx, "close", 13)],
        ),
      ]),
    );
  }

  function renderVenvBar(): void {
    ctx.clear(venvBar);
    if (!slug) {
      venvBar.append(
        ctx.h("span", {
          class: "st-muted st-xs",
          text: st(ctx.lang, "studio_runner.select_repo_venv"),
        }),
      );
      return;
    }
    if (venvLoading && !venvStatus) {
      venvBar.append(
        ctx.h("div", { class: "st-inline-group" }, [
          ctx.h("span", { class: "st-shimmer-dot" }),
          ctx.h("span", {
            class: "st-muted st-xs",
            text: st(ctx.lang, "studio_runner.checking_venv"),
          }),
        ]),
      );
      return;
    }
    if (!venvStatus) {
      venvBar.append(
        ctx.h("span", {
          class: "st-muted st-xs",
          text: st(ctx.lang, "studio_runner.venv_not_checked"),
        }),
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs",
            onClick: () => void fetchVenvStatus(),
          },
          [studioIcon(ctx, "refresh", 11), st(ctx.lang, "studio_runner.check_btn")],
        ),
      );
      return;
    }

    const left = ctx.h("div", { class: "st-inline-group st-venv-info" });
    const right = ctx.h("div", { class: "st-inline-group" });

    if (venvStatus.state === "python_missing") {
      left.append(
        ctx.h("span", { class: "st-badge st-badge--warn st-mono", text: "NO PYTHON" }),
        ctx.h("span", {
          class: "st-xs",
          text: st(ctx.lang, "studio_runner.no_python_desc"),
        }),
      );
      right.append(
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs",
            disabled: venvLoading || venvBusy,
            onClick: () => void fetchVenvStatus(),
          },
          [studioIcon(ctx, "refresh", 11), st(ctx.lang, "studio_runner.recheck_btn")],
        ),
      );
    } else if (venvStatus.state === "ready_studio_venv") {
      left.append(
        ctx.h("span", { class: "st-venv-pill is-ready st-mono", text: "venv" }),
        ctx.h("span", {
          class: "st-xs",
          text: st(ctx.lang, "studio_runner.ready_studio_desc"),
        }),
        venvStatus.python_version
          ? ctx.h("span", { class: "st-badge st-mono", text: venvStatus.python_version })
          : null,
      );
      right.append(
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs st-btn--danger",
            disabled: venvBusy || Boolean(runningPreset),
            onClick: () => {
              triggerSfx(ctx, "open");
              confirmMode = "delete";
              renderConfirmModal();
            },
          },
          [studioIcon(ctx, "close", 11), st(ctx.lang, "studio_runner.delete_venv_btn")],
        ),
      );
    } else if (venvStatus.state === "ready_repo_venv") {
      left.append(
        ctx.h("span", { class: "st-venv-pill is-ready st-mono", text: "venv" }),
        ctx.h("span", {
          class: "st-xs",
          text: st(ctx.lang, "studio_runner.ready_repo_desc"),
        }),
      );
      right.append(
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs st-btn--ghost",
            disabled: venvLoading || venvBusy,
            onClick: () => void fetchVenvStatus(),
          },
          [studioIcon(ctx, "refresh", 11)],
        ),
      );
    } else {
      left.append(
        ctx.h("span", { class: "st-badge st-mono", text: ".venv" }),
        ctx.h("span", {
          class: "st-xs st-muted",
          text: st(ctx.lang, "studio_runner.found_no_venv", {
            python: venvStatus.python_version || venvStatus.python_cmd || "Python",
          }),
        }),
      );
      right.append(
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs st-btn--accent",
            disabled: venvBusy || Boolean(runningPreset),
            onClick: () => {
              triggerSfx(ctx, "open");
              confirmMode = "setup";
              renderConfirmModal();
            },
          },
          [studioIcon(ctx, "plus", 11), st(ctx.lang, "studio_runner.create_venv_btn")],
        ),
      );
    }

    venvBar.append(left, right);
  }

  function renderConfirmModal(): void {
    ctx.clear(modalBackdrop);
    modalBackdrop.classList.toggle("is-open", Boolean(confirmMode));
    if (!confirmMode || !slug || !venvStatus) return;

    const isSetup = confirmMode === "setup";

    const cmdsBox = isSetup
      ? ctx.h(
          "div",
          { class: "st-venv-cmd-box st-mono" },
          venvStatus.suggested_commands.map((c) => ctx.h("code", { class: "st-venv-cmd-line", text: c })),
        )
      : ctx.h("div", { class: "st-venv-cmd-box st-mono" }, [
          ctx.h("code", { class: "st-venv-cmd-line", text: `rm -rf "${venvStatus.venv_path}"` }),
        ]);

    const card = ctx.h("div", { class: "st-modal-card st-card" }, [
      ctx.h("div", { class: "st-modal-head" }, [
        ctx.h("div", { class: "st-inline-group" }, [
          studioIcon(ctx, isSetup ? "terminal" : "warning", 16, `st-ico ${isSetup ? "st-ok" : "st-danger"}`),
          ctx.h("strong", {
            text: isSetup
              ? st(ctx.lang, "studio_runner.modal_setup_title")
              : st(ctx.lang, "studio_runner.modal_delete_title"),
          }),
        ]),
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--xs st-btn--ghost",
            disabled: venvBusy,
            onClick: () => {
              confirmMode = null;
              renderConfirmModal();
            },
          },
          [studioIcon(ctx, "close", 13)],
        ),
      ]),
      ctx.h("div", { class: "st-modal-body" }, [
        ctx.h("p", {
          class: "st-xs",
          text: isSetup
            ? st(ctx.lang, "studio_runner.modal_setup_desc")
            : st(ctx.lang, "studio_runner.modal_delete_desc"),
        }),
        ctx.h("div", { class: "st-field" }, [
          ctx.h("span", {
            class: "st-field-lbl",
            text: st(ctx.lang, "studio_runner.target_path"),
          }),
          ctx.h("code", { class: "st-venv-path st-mono", text: venvStatus.venv_path }),
        ]),
        ctx.h("div", { class: "st-field" }, [
          ctx.h("span", {
            class: "st-field-lbl",
            text: isSetup
              ? st(ctx.lang, "studio_runner.commands_will_run")
              : st(ctx.lang, "studio_runner.dir_to_remove"),
          }),
          cmdsBox,
        ]),
      ]),
      ctx.h("div", { class: "st-modal-foot" }, [
        ctx.h(
          "button",
          {
            type: "button",
            class: "st-btn st-btn--sm st-btn--ghost",
            disabled: venvBusy,
            onClick: () => {
              triggerSfx(ctx, "close");
              confirmMode = null;
              renderConfirmModal();
            },
          },
          [st(ctx.lang, "studio_runner.cancel")],
        ),
        ctx.h(
          "button",
          {
            type: "button",
            class: `st-btn st-btn--sm ${isSetup ? "st-btn--accent" : "st-btn--danger"}${venvBusy ? " is-busy" : ""}`,
            disabled: venvBusy,
            onClick: () => void (isSetup ? executeSetupVenv() : executeDeleteVenv()),
          },
          [
            studioIcon(ctx, isSetup ? "check" : "close", 12),
            venvBusy
              ? st(ctx.lang, "studio_runner.working")
              : isSetup
                ? st(ctx.lang, "studio_runner.confirm_setup")
                : st(ctx.lang, "studio_runner.confirm_delete"),
          ],
        ),
      ]),
    ]);

    modalBackdrop.append(card);
  }

  function renderPresets(): void {
    ctx.clear(presetsBar);
    presetsBar.append(
      ...PRESETS.map((p) => {
        const isBusy = runningPreset === p.id;
        const isPytestReady = p.id === "pytest" && Boolean(venvStatus?.pytest_ready);
        const label = p.systemOnly
          ? `${p.label} (sys)`
          : isPytestReady
            ? `${p.label} (venv)`
            : p.label;
        return ctx.h(
          "button",
          {
            type: "button",
            class: `st-preset-chip st-cat-${p.category} st-mono${isBusy ? " is-running" : ""}${isPytestReady ? " is-venv-ok" : ""}`,
            disabled: Boolean(runningPreset) || venvBusy || !slug,
            title: p.systemOnly
              ? st(ctx.lang, "studio_runner.ruff_sys_title")
              : isPytestReady
                ? st(ctx.lang, "studio_runner.pytest_venv_title", { source: venvStatus?.source ?? "" })
                : p.label,
            onClick: () => void runPreset(p.id),
          },
          [studioIcon(ctx, "play", 10), label],
        );
      }),
    );
  }

  function renderExitStamp(run: CommandRunRecord): HTMLElement {
    if (run.timed_out) {
      return ctx.h("span", { class: "st-exit-stamp is-warn st-mono", text: "TIMEOUT" });
    }
    const code = run.exit_code;
    const ok = code === 0;
    return ctx.h("span", {
      class: `st-exit-stamp ${ok ? "is-ok" : "is-err"} st-mono`,
      text: code != null ? `EXIT ${code}` : "NO CODE",
    });
  }

  function renderBody(): void {
    ctx.clear(body);
    progressBar.classList.toggle("is-active", Boolean(runningPreset) || venvBusy);

    const outCol = ctx.h("div", { class: "st-runner-out-col" });
    if (!selectedRun) {
      outCol.append(
        ctx.h("div", { class: "st-state-box" }, [
          studioIcon(ctx, "terminal", 16),
          ctx.h("span", {
            text: st(ctx.lang, "studio_runner.empty_hint"),
          }),
        ]),
      );
    } else {
      const outHead = ctx.h("div", { class: "st-runner-out-head" }, [
        ctx.h("div", { class: "st-inline-group" }, [
          renderExitStamp(selectedRun),
          ctx.h("span", { class: "st-mono st-xs", text: selectedRun.label || selectedRun.preset }),
          ctx.h("span", { class: "st-muted st-mono st-xs", text: `${selectedRun.duration_ms} ms` }),
          selectedRun.truncated
            ? ctx.h("span", { class: "st-badge st-badge--warn st-mono", text: "TRUNCATED" })
            : null,
        ]),
        ctx.h("div", { class: "st-seg" }, [
          ctx.h(
            "button",
            {
              type: "button",
              class: `st-seg-btn${outputTab === "stdout" ? " is-active" : ""}`,
              onClick: () => {
                outputTab = "stdout";
                renderBody();
              },
            },
            [`stdout (${selectedRun.stdout.length})`],
          ),
          ctx.h(
            "button",
            {
              type: "button",
              class: `st-seg-btn${outputTab === "stderr" ? " is-active" : ""}`,
              onClick: () => {
                outputTab = "stderr";
                renderBody();
              },
            },
            [`stderr (${selectedRun.stderr.length})`],
          ),
        ]),
      ]);
      const rawText = outputTab === "stderr" ? selectedRun.stderr : selectedRun.stdout;
      const pre = ctx.h("pre", {
        class: `st-runner-pre st-mono${outputTab === "stderr" && rawText ? " is-stderr" : ""}`,
        text: rawText || st(ctx.lang, "studio_runner.no_output"),
      });
      outCol.append(outHead, pre);
    }

    const histCol = ctx.h("div", { class: "st-runner-hist" }, [
      ctx.h("div", {
        class: "st-runner-hist-title st-mono",
        text: st(ctx.lang, "studio_runner.history_title", { count: history.length }),
      }),
      history.length === 0
        ? ctx.h("div", { class: "st-muted st-xs", text: st(ctx.lang, "studio_runner.no_runs") })
        : ctx.h(
            "div",
            { class: "st-runner-hist-list" },
            history.map((r) =>
              ctx.h(
                "button",
                {
                  type: "button",
                  class: `st-runner-hist-item${selectedRun?.id === r.id ? " is-active" : ""}`,
                  onClick: () => {
                    triggerSfx(ctx, "pick");
                    selectedRun = r;
                    renderHeader();
                    renderBody();
                  },
                },
                [
                  ctx.h("span", {
                    class: `st-hist-dot ${r.timed_out ? "is-warn" : r.exit_code === 0 ? "is-ok" : "is-err"}`,
                  }),
                  ctx.h("span", { class: "st-mono st-hist-lbl", text: r.preset }),
                  ctx.h("span", { class: "st-muted st-mono st-xs", text: fmtShortTime(r.ran_at, ctx.lang) }),
                ],
              ),
            ),
          ),
    ]);

    body.append(outCol, histCol);
  }

  function setOpen(next: boolean, notify = true): void {
    open = next;
    root.classList.toggle("is-open", open);
    root.setAttribute("aria-hidden", String(!open));
    if (notify) {
      triggerSfx(ctx, open ? "open" : "close");
      initial.onOpenChange?.(open);
    }
    if (open && slug) {
      if (historyLoadedFor !== slug) void loadHistory();
      if (venvLoadedFor !== slug) void fetchVenvStatus();
    }
  }

  async function fetchVenvStatus(): Promise<void> {
    if (!slug) return;
    const targetSlug = slug;
    venvLoading = true;
    renderVenvBar();
    try {
      const res = await ctx.callTool<{ status?: VenvStatus }>("undocy_app_studio_venv_status", {
        slug: targetSlug,
      });
      if (bag.isDisposed || slug !== targetSlug) return;
      if (res.ok && res.status) {
        venvStatus = res.status;
        venvLoadedFor = targetSlug;
        initial.onVenvChanged?.(targetSlug, res.status.source, res.status.pytest_ready);
      } else {
        ctx.toast(res.error || st(ctx.lang, "studio_runner.venv_inspect_failed"), "err");
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed && slug === targetSlug) {
        venvLoading = false;
        renderVenvBar();
        renderPresets();
      }
    }
  }

  async function executeSetupVenv(): Promise<void> {
    if (!slug || venvBusy) return;
    const targetSlug = slug;
    venvBusy = true;
    renderHeader();
    renderVenvBar();
    renderPresets();
    renderConfirmModal();
    renderBody();
    try {
      const res = await ctx.callTool<{ result?: VenvSetupResult }>("undocy_app_studio_venv_setup", {
        slug: targetSlug,
        confirm: true,
      });
      if (bag.isDisposed || slug !== targetSlug) return;
      if (!res.ok || !res.result) {
        ctx.toast(res.error || st(ctx.lang, "studio_runner.venv_setup_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        venvStatus = res.result.status;
        venvLoadedFor = targetSlug;
        confirmMode = null;
        initial.onVenvChanged?.(targetSlug, res.result.status.source, res.result.status.pytest_ready);
        selectedRun = {
          id: `venv-setup-${Date.now()}`,
          preset: "pytest",
          label: "Setup .venv + pytest",
          exit_code: 0,
          timed_out: false,
          truncated: false,
          duration_ms: res.result.duration_ms,
          stdout: [res.result.venv_output, res.result.pip_output].filter(Boolean).join("\n\n") || "pytest installed inside isolated Studio .venv",
          stderr: "",
          ran_at: new Date().toISOString(),
        };
        outputTab = "stdout";
        ctx.toast(st(ctx.lang, "studio_runner.venv_setup_ok"), "ok");
        triggerSfx(ctx, "snap");
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        venvBusy = false;
        renderHeader();
        renderVenvBar();
        renderPresets();
        renderConfirmModal();
        renderBody();
      }
    }
  }

  async function executeDeleteVenv(): Promise<void> {
    if (!slug || venvBusy) return;
    const targetSlug = slug;
    venvBusy = true;
    renderHeader();
    renderVenvBar();
    renderConfirmModal();
    try {
      const res = await ctx.callTool<{ status?: VenvStatus }>("undocy_app_studio_venv_delete", {
        slug: targetSlug,
        confirm: true,
      });
      if (bag.isDisposed || slug !== targetSlug) return;
      if (!res.ok || !res.status) {
        ctx.toast(res.error || st(ctx.lang, "studio_runner.venv_delete_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        venvStatus = res.status;
        venvLoadedFor = targetSlug;
        confirmMode = null;
        initial.onVenvChanged?.(targetSlug, res.status.source, res.status.pytest_ready);
        ctx.toast(st(ctx.lang, "studio_runner.venv_delete_ok"), "ok");
        triggerSfx(ctx, "snap");
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        venvBusy = false;
        renderHeader();
        renderVenvBar();
        renderPresets();
        renderConfirmModal();
        renderBody();
      }
    }
  }

  async function loadHistory(): Promise<void> {
    if (!slug) return;
    const targetSlug = slug;
    try {
      const res = await ctx.callTool<{ runs?: CommandRunRecord[] }>("undocy_app_studio_run_history", {
        slug: targetSlug,
        limit: 25,
      });
      if (bag.isDisposed || slug !== targetSlug) return;
      if (res.ok) {
        history = res.runs ?? [];
        historyLoadedFor = targetSlug;
        if (!selectedRun && history.length > 0) {
          selectedRun = history[0];
        }
        renderHeader();
        renderBody();
      }
    } catch {
      // Ignore silent history fetch failure.
    }
  }

  async function runPreset(preset: CommandPresetId): Promise<void> {
    if (!slug || runningPreset || venvBusy) return;
    if (!open) setOpen(true);
    runningPreset = preset;
    triggerSfx(ctx, "open");
    renderHeader();
    renderPresets();
    renderBody();
    const targetSlug = slug;
    try {
      const res = await ctx.callTool<{ record?: CommandRunRecord }>("undocy_app_studio_run_cmd", {
        slug: targetSlug,
        preset,
      });
      if (bag.isDisposed || slug !== targetSlug) return;
      if (!res.ok || !res.record) {
        ctx.toast(res.error || st(ctx.lang, "studio_runner.cmd_failed"), "err");
        triggerSfx(ctx, "error");
      } else {
        selectedRun = res.record;
        history = [res.record, ...history.filter((h) => h.id !== res.record?.id)].slice(0, 25);
        outputTab = res.record.stdout ? "stdout" : res.record.stderr ? "stderr" : "stdout";
        triggerSfx(ctx, res.record.exit_code === 0 ? "snap" : "error");
      }
    } catch (err) {
      if (!bag.isDisposed) ctx.toast(String(err), "err");
    } finally {
      if (!bag.isDisposed) {
        runningPreset = null;
        renderHeader();
        renderPresets();
        renderBody();
      }
    }
  }

  renderHeader();
  renderVenvBar();
  renderPresets();
  renderBody();
  if (initial.initialOpen) {
    setOpen(true, false);
  }

  return {
    element: root,
    modalElement: modalBackdrop,
    isOpen: () => open,
    open: () => setOpen(true),
    close: () => setOpen(false),
    toggle: () => setOpen(!open),
    runPreset,
    refreshVenv: () => fetchVenvStatus(),
    updateSlug(nextSlug: string | null) {
      if (nextSlug === slug) return;
      slug = nextSlug;
      history = [];
      selectedRun = null;
      historyLoadedFor = null;
      venvStatus = null;
      venvLoadedFor = null;
      confirmMode = null;
      renderHeader();
      renderVenvBar();
      renderPresets();
      renderConfirmModal();
      renderBody();
      if (open && slug) {
        void loadHistory();
        void fetchVenvStatus();
      }
    },
    updateLang(nextLang: "en" | "th") {
      if (nextLang === ctx.lang) return;
      ctx = { ...ctx, lang: nextLang };
      renderHeader();
      renderVenvBar();
      renderPresets();
      renderConfirmModal();
      renderBody();
    },
    dispose() {
      bag.dispose();
    },
  };
}
