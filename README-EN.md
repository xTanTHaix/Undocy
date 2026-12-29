<div align="center">

<img src="assets/readme/hero-dog-courier.png" alt="Undocy Flying Hero Mascot" width="300" />

# Undocy

**[🇹🇭 ภาษาไทย](README.md)** &nbsp;|&nbsp; **[🇬🇧 English](README-EN.md)**

**All-in-one codebase architecture analyzer, zero-dependency deep code reviewer, and offline Local Git Studio for AI Agents & developers**

### For Python • Rust • PyO3 Projects

*Pure MCP-Only • 23 Model-Visible / 62 Total Tools • Embedded Offline Hub UI • Zero Target-Repo Pollution*

*Windows 11 x64 & Linux x86_64 • JS/TS/TSX: Static AST Best-Effort*

![Version](https://img.shields.io/badge/version-0.1.1-f59e0b?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-22c55e?style=flat-square)
![Rust](https://img.shields.io/badge/Rust-1.88%2B%20(Edition%202024)-ea580c?style=flat-square)
![Zero-Dep Review](https://img.shields.io/badge/undocy--review-23%20crates%20%7C%200%20external%20deps-0ea5e9?style=flat-square)
![MCP Tools](https://img.shields.io/badge/MCP%20Tools-23%20model%20%2F%2062%20total-8b5cf6?style=flat-square)
![i18n](https://img.shields.io/badge/i18n-TH%20%7C%20EN%20(580%2F580)-14b8a6?style=flat-square)
![Platform](https://img.shields.io/badge/platform-Windows%2011%20x64%20%7C%20Linux%20x86__64-0284c7?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.12%2B%20(Core%3A%200%20pip%20deps)-3776ab?style=flat-square)

[![Rust CI](https://github.com/xTanTHaix/Undocy/actions/workflows/rust.yml/badge.svg)](https://github.com/xTanTHaix/Undocy/actions/workflows/rust.yml)
[![Clippy](https://github.com/xTanTHaix/Undocy/actions/workflows/rust-clippy.yml/badge.svg)](https://github.com/xTanTHaix/Undocy/actions/workflows/rust-clippy.yml)
[![CodeQL](https://github.com/xTanTHaix/Undocy/actions/workflows/codeql.yml/badge.svg)](https://github.com/xTanTHaix/Undocy/actions/workflows/codeql.yml)
[![OSV-Scanner](https://github.com/xTanTHaix/Undocy/actions/workflows/osv-scanner.yml/badge.svg)](https://github.com/xTanTHaix/Undocy/actions/workflows/osv-scanner.yml)

<br />

**[🤖 Install with AI Agent (Copy & Paste)](#install-with-ai-agent-one-shot-prompt)** &nbsp;•&nbsp;
**[🛠️ Manual Install & Build](#-manual-installation-companion-skill--building-from-source)** &nbsp;•&nbsp;
**[📦 62 MCP Tools](#-mcp-tools--resources)** &nbsp;•&nbsp;
**[INSTALL-ANTIGRAVITY.md](INSTALL-ANTIGRAVITY.md)** &nbsp;•&nbsp;
**[INSTALL-MCP.md](INSTALL-MCP.md)**

<br />

<img src="assets/readme/home-dark.png" alt="Undocy Hub Home (Dark)" width="49%" />
<img src="assets/readme/home-light.png" alt="Undocy Hub Home (Light)" width="49%" />

</div>

---

> **Note:** This is the main English guide for **Undocy `0.1.1`** (schema `0.1.0b`). For step-by-step installation instructions, see [`INSTALL-ANTIGRAVITY.md`](INSTALL-ANTIGRAVITY.md) and [`INSTALL-MCP.md`](INSTALL-MCP.md).

## <img src="assets/readme/toc-dog-magnifier-shield.png" alt="" width="56" align="absmiddle" /> Table of Contents

- [Why Undocy?](#why-undocy)
- [Highlights All in One App](#-highlights-all-in-one-app)
- [Real Screenshots Tour (Dark / Light & Animated GIFs)](#real-screenshots-tour-dark--light--animated-gifs)
  - [1. Home Hub & Static Save](#1-home-hub--static-save)
  - [2. Navigation Bar, Dot-Matrix Theme, Music Deck & DOCy Code Radar](#2-navigation-bar-dot-matrix-theme-music-deck--docy-code-radar)
  - [3. Code Health Overview (Option A3 & Polar Rose)](#-3-code-health-overview-option-a3--polar-rose)
  - [4. Wiring Graph (Trunk-Bus Circuit & Conduit Module Map)](#4-wiring-graph-trunk-bus-circuit--conduit-module-map)
  - [5. Quality Audit (10 Categories) & Contracts](#-5-quality-audit-10-categories--contracts)
  - [6. Reports, Analysis Logs & Deep Code Review](#6-reports-analysis-logs--deep-code-review)
  - [7. Local Git Studio (Activity, Commits, Diff, Local PRs & Runner)](#-7-local-git-studio-activity-commits-diff-local-prs--runner)
  - [8. Journal (GFM) & File Explorer (Edit / Gutter / Undo / Image Preview)](#8-journal-gfm--file-explorer-edit--gutter--undo--image-preview)
- [System Architecture & Zero-Dependency Engine](#-system-architecture--zero-dependency-engine)
- [MCP Tools & Resources](#-mcp-tools--resources)
- [Install with AI Agent (One-Shot Prompt)](#install-with-ai-agent-one-shot-prompt)
- [Manual Installation, Companion Skill & Building from Source](#-manual-installation-companion-skill--building-from-source)
- [Suggested Prompts](#suggested-prompts)
- [Verified Test Results (v0.1.1)](#-verified-test-results-v011)
- [Codebase Breakdown (v0.1.1)](#codebase-breakdown-v011)
- [Known Limitations](#-known-limitations)
- [Changelog](#changelog)
- [Contributing, Support & License](#-contributing-support--license)

---

<div align="left">
  <img src="assets/logo-256.png" alt="Undocy Dog Opening Book" width="128" />
</div>

## Why Undocy?

When diving into a large or unfamiliar repository, developers and AI Agents keep running into the same bottlenecks:
- **Unreadable dependency spaghetti:** Which files call which, where are circular dependencies (`cycles`) hiding, and how wide is the blast radius of a single edit?
- **Noisy code reviewers:** False positives inside test suites, missed real vulnerabilities like dynamic SQL f-strings, or raw secrets accidentally leaked into exported reports.
- **Zero desire for tool clutter inside target repos:** Undocy isolates caches, reports, edit undo snapshots (`edit_history`), work journals, Local PRs, and `.venv` environments inside a centralized **Workspace Hub** — **your target repository stays 100% clean**.
- **Wanting a fast, polished offline UI:** The entire Hub (`hub.html`, bundled Mitr font, all icons, and DOCy Code Radar) is embedded directly inside the Rust `undocy-mcp` binary — instant startup with zero `pip install` needed.

---

## <img src="assets/icons/dog-running-stopwatch.png" alt="" width="40" align="absmiddle" /> Highlights All in One App

| Capability | What Actually Ships |
| :--- | :--- |
| **Pure MCP-Only (Unified Server)** | Unifies `undocy` + `undocy-review` under a single MCP server — **`23` model-visible tools** + **`39` app-only UI tools** = **`62` total** |
| **Zero-Dep Code Review Engine** | `undocy-review/` spans **`23` Rust crates** with **`0` external crates** (`0` `source =` entries in `Cargo.lock`), enforcing `unsafe_code = "forbid"` and `clippy::unwrap_used = "deny"` |
| **Default Dark + Static Save** | Boots in dark mode (`dark` / `onyx`) by default without host override and persists exact `last_state` atomically to `<hub>/ui_prefs.json` — reopen right where you left off |
| **Secret Redaction First** | Masks secrets as `[REDACTED]` with unified path/filename scrubbing across `review_manifest.json` and `review_threads.jsonl` |
| **Cross-Language Wiring & Automata** | Analyzes Python, Rust, and PyO3 bridges (JS/TS/TSX static AST best-effort), detects Tarjan SCC cycles including `EdgeKind::Call`, and learns runtime behavior via Active Automaton Learning |
| **Built-In Local Git Studio** | 5 themes, 4 heatmaps, Commit Graph SVG, Split/Unified Diff + Merge Commit & 3-dot PR Diff, Local PR Gate backed by real `undocy-review` verdicts, Safe Command Runner, and Hub-isolated `.venv` |
| **Offline-First Bilingual UI (TH / EN)** | `i18n/en.json ↔ th.json` parity across **`580/580` keys** (including 9 Studio sections / `396` keys), bundled **Mitr** font, and synced TH/EN `DOCy Code Radar` |

---

## Real Screenshots Tour (Dark / Light & Animated GIFs)

### 1. Home Hub & Static Save

The Home view shows only real registered Hub projects (mock previews removed in production builds), framed by an auto-playing **Lakeside Cove** pixel-art hero behind the sleeping dog mascot, a pinned top bar, an independently scrollable card grid (`home-cards-scroll`), and stacked language dossiers that fan out on hover.

<p align="center">
  <img src="assets/readme/home-lakeside-hero.gif" alt="Lakeside Cove Pixel-Art Hero" width="76%" />
</p>

---

<br />

<details>
<summary><strong>More: Stacked Language Dossiers & Delete Confirm Modal (2 images)</strong></summary>

| Stacked Language Dossiers & Card Actions | Delete Confirm Modal (3:2 Frame) |
| :---: | :---: |
| <img src="assets/readme/home-dossier-stack.gif" alt="Stacked Language Dossier Cards" width="420" /> | <img src="assets/readme/home-delete-modal-dark.png" alt="Delete Confirm Modal" width="420" /> |

</details>

<br />

- **Flicker-free search:** Filter by `name / language / path` in place without resetting KPIs or restarting the Lakeside animation, and toggle themes while keeping your scroll position.
- **Full card organization:** Pin up to 5 repos (always anchored first), switch counter styles (`calendar` / `wheel` / `odometer`), group by custom icon, reorder groups, and customize per-repo banners/icons (live DOM modal ref survives theme switches).
- **Per-card shortcuts:** Book icon opens **Studio**, quick buttons open **Overview / Wiring / Audit**, wrench icon opens **Deep Review**, and **Delete** confirms before removing only the Hub folder (never touching source files).

---

### 2. Navigation Bar, Dot-Matrix Theme, Music Deck & DOCy Code Radar

The top dock hosts all 7 core tabs (`Home`, `Studio`, `Overview`, `Wiring`, `Audit`, `Contracts`, `Reports`) with collapsible dock sizing tuned for `1280px` and `1024px`, `TH / EN` toggle, SFX toggle, **Dot-Matrix Morph** theme switch (Moon ↔ Sun), **Donate (Ko-fi)**, **Report Issue (GitHub Issues)**, **Tools Drawer**, and a lazy-loaded **Music Deck** (SoundCloud loads only when opened, with dark frame styling and `Retry`).

| Dot-Matrix Theme Toggle (Dark ↔ Light) | Spinning Gear Tools Drawer |
| :---: | :---: |
| <img src="assets/readme/theme-toggle.gif" alt="Dot-Matrix Theme Toggle Morph" width="420" /> | <img src="assets/readme/tools-drawer.gif" alt="Spinning Gear Tools Drawer" width="420" /> |

---

<br />

<details>
<summary><strong>More: Music Deck & Ko-fi Donate Modal (2 images)</strong></summary>

| Music Deck (Dark Mode, Lazy-Load) | Ko-fi Donate Modal |
| :---: | :---: |
| <img src="assets/readme/music-deck-dark.png" alt="Music Deck Popover" width="420" /> | <img src="assets/readme/donate-modal-light.png" alt="Donate Modal Light" width="420" /> |

</details>

<br />

#### DOCy Code Radar v0.1.0 (Built-In Utility in Tools Drawer)

Offline SLOC analyzer and code-only shield — automatically synced to the Hub's active language (`TH / EN`) and theme (`Dark / Light`) with crisp numeric resets.

---

<br />

<details>
<summary><strong>More: DOCy Code Radar (Dark TH / Light EN — 2 images)</strong></summary>

| DOCy Code Radar (Dark / TH) | DOCy Code Radar (Light / EN) |
| :---: | :---: |
| <img src="assets/readme/code-radar-dark-th.png" alt="DOCy Code Radar Dark TH" width="420" /> | <img src="assets/readme/code-radar-light-en.png" alt="DOCy Code Radar Light EN" width="420" /> |

</details>

---

### <img src="assets/icons/brass-gauges-panel.png" alt="" width="34" align="absmiddle" /> 3. Code Health Overview (Option A3 & Polar Rose)

Aggregates **6 health dimensions (100% total weight)**: **Wiring 25%** · **Quality 20%** · **Safety 20%** · **Coupling 15%** · **Tests 10%** · **Docs 10%**, rendered via a smooth **340×340 Polar Rose** bloom, total file & `SLOC` chips (`files_scanned` · `total_loc`), unified WCAG AA thresholds (`50 / 75` across Dark & Light), and **weighted drag** ranking `(100 - score) × weight%` to spotlight what hurts the score most.

<p align="center">
  <img src="assets/readme/overview-polar-rose-bloom.gif" alt="Overview Polar Rose Bloom Animation" width="420" />
</p>

---

<br />

<details>
<summary><strong>More: Overview (Dark / Light — 2 images)</strong></summary>

| Overview (Dark Mode) | Overview (Light Mode) |
| :---: | :---: |
| <img src="assets/readme/overview-dark.png" alt="Overview Dark Mode" width="420" /> | <img src="assets/readme/overview-light.png" alt="Overview Light Mode" width="420" /> |

</details>

<br />

- **Direct jump links:** Click any Polar Rose petal, dimension row, or Hotspot shortcut to jump straight into the matching Audit category, Wiring node, or Studio view.
- **Automatic IR fallback:** Reads whichever graph IR artifact is newer between `reports/project_graph_ir.json` and `cache/last_ir.json`.

---

### 4. Wiring Graph (Trunk-Bus Circuit & Conduit Module Map)

Turns spaghetti call graphs into **2 linked architectural views**: the default **90° Trunk-Bus Circuit** (blue **`CALLERS (IN)`** bus left, amber **`TARGETS (OUT)`** bus right, red top **`Cycle Return`** arc, reverse-BFS **Blast Radius**), plus the **Conduit Module Map** grouping the entire repo into vertical module conduits with one-click drill-down to individual files.

<p align="center">
  <img src="assets/readme/wiring-node-switch.gif" alt="Wiring Circuit Node Switching Animation" width="82%" />
</p>

---

<br />

<details>
<summary><strong>More: Trunk-Bus Circuit (Dark / Light — 2 images)</strong></summary>

| Trunk-Bus Circuit (Dark) | Trunk-Bus Circuit (Light) |
| :---: | :---: |
| <img src="assets/readme/wiring-circuit-dark.png" alt="Wiring Circuit Dark" width="420" /> | <img src="assets/readme/wiring-circuit-light.png" alt="Wiring Circuit Light" width="420" /> |

</details>

<br />

---

<br />

<p align="center">
  <img src="assets/readme/wiring-conduit-map.gif" alt="Conduit Module Dependency Map Interaction" width="82%" />
</p>

---

<br />

<details>
<summary><strong>More: Conduit Module Map & Selected Module (Dark — 2 images)</strong></summary>

| Conduit Module Map (Dark) | Conduit Module Map — Selected Module (Dark) |
| :---: | :---: |
| <img src="assets/readme/wiring-conduit-dark.png" alt="Conduit Module Map Dark" width="420" /> | <img src="assets/readme/wiring-conduit-selected-dark.png" alt="Conduit Module Map Selected Module Dark" width="420" /> |

</details>

---

<details>
<summary><strong>More: Conduit Module Map (Light) & Quick-Jump Search (2 images)</strong></summary>

| Conduit Module Map (Light) | Quick-Jump Search & Parent Disambiguation |
| :---: | :---: |
| <img src="assets/readme/wiring-conduit-light.png" alt="Conduit Module Map Light" width="420" /> | <img src="assets/readme/wiring-quickjump-dark.png" alt="Wiring Quick-Jump Dropdown" width="420" /> |

</details>

<br />

> *The legacy 2D WebGPU/Canvas spaghetti map was replaced by the **Conduit Module Map** (zero-dependency multi-layer SVG) showing up to **8 core modules**, **4 pipe colorways (`Aurora` / `Ember` / `Cobalt` / `Orchid`)**, a **`Cycles Only`** highlight mode with edge-count badges, live Dark/Light switching without losing selected modules/colorways, and automatic vertical scrolling on narrow screens.*

- **Server-side filtering before the 400-node cap:** Language and status filters (`wired`, `cycle`, `orphan_file`, `dead_export`, `test_only`) execute in Rust before ranking/capping so orphans are never dropped, while the `All` chip shows the true repo node count.
- **Pinned Inspector & History:** Sticky header/footer (`Open file` / `Copy list` with clipboard fallback), click any file in the Conduit right panel to jump into the Trunk-Bus Circuit, parent-folder disambiguation for duplicate filenames (e.g., `lib.rs`), **`← Back`** history preserved across filters, and Tarjan SCC cycles covering `EdgeKind::Call`.

---

### <img src="assets/icons/dog-bug-detective.png" alt="" width="36" align="absmiddle" /> 5. Quality Audit (10 Categories) & Contracts

**Audit** covers 10 signal categories (`Code Smells`, `Orphans`, `Dead Exports`, `Cycles`, `Layer Violations`, `God Files`, `Untested Hotspots`, `Unused Imports`, `Duplicate Blocks`, `Secret Findings`) inside an independently scrollable table that keeps filter chips, search, and pagination (`Prev` / `Next`) pinned at all times.

<p align="center">
  <img src="assets/readme/audit-scroll-pager.gif" alt="Audit Inner Scroll with Pinned Pager" width="80%" />
</p>

---

<br />

<details>
<summary><strong>More: Code Smells, [REDACTED] Secrets & Contracts Explorer (3 images)</strong></summary>

| Code Smells (Dark) | Secret Findings with `variable_name` & `[REDACTED]` (Light) |
| :---: | :---: |
| <img src="assets/readme/audit-smells-dark.png" alt="Audit Code Smells Dark" width="420" /> | <img src="assets/readme/audit-secrets-light.png" alt="Audit Secret Findings Light" width="420" /> |

| Contracts Explorer (Inline Search + Inner Scroll + `detected_in`) |
| :---: |
| <img src="assets/readme/contracts-entities-dark.png" alt="Contracts Entities Dark" width="76%" /> |

</details>

<br />

- **Precision search:** Matches **string values only** (never JSON keys or punctuation), clearly distinguishing "clean repo" from "no search matches".
- **4 Contract categories:** `Entities`, `Routes`, `Config Keys`, and `External Systems` (with `detected_in` locations and inline search), resetting search state automatically when switching repos so results never bleed across projects.

---

### 6. Reports, Analysis Logs & Deep Code Review

The **Reports** tab separates **Report Files** (`docs`), **Analysis Logs** (`logs` — WCAG AA `ok` / `info` / `warn` / `error` badges in both Dark & Light), and **Deep Code Review** (`review` — Option C Hybrid Spectral Bento), complete with the verifiable **Generate Badge** bundle export (`badge.svg` with paw icon + `REPORT.md` + SHA-256 `manifest.json`).

<p align="center">
  <img src="assets/readme/review-grouped-flat.gif" alt="Deep Review Grouped and Flat Toggle" width="82%" />
</p>

---

<br />

<details>
<summary><strong>More: Deep Review — Grouped Mode (Dark / Light — 2 images)</strong></summary>

| Deep Review — Grouped Mode (Dark) | Deep Review — Grouped Mode (Light) |
| :---: | :---: |
| <img src="assets/readme/review-grouped-dark.png" alt="Deep Review Grouped Dark" width="420" /> | <img src="assets/readme/review-grouped-light.png" alt="Deep Review Grouped Light" width="420" /> |

</details>

---

<details>
<summary><strong>More: Deep Review — Flat Mode & Reports Viewer (2 images)</strong></summary>

| Deep Review — Flat Mode (Raw List) | Report Files (Reports Viewer) |
| :---: | :---: |
| <img src="assets/readme/review-flat-dark.png" alt="Deep Review Flat Dark" width="420" /> | <img src="assets/readme/reports-docs-dark.png" alt="Reports Viewer Dark" width="420" /> |

</details>

---

<details>
<summary><strong>More: Analysis Logs (Dark / Light — 2 images)</strong></summary>

| Analysis Logs (Dark) | Analysis Logs (Light) |
| :---: | :---: |
| <img src="assets/readme/reports-logs-dark.png" alt="Analysis Logs Dark" width="420" /> | <img src="assets/readme/reports-logs-light.png" alt="Analysis Logs Light" width="420" /> |

</details>

<br />

- **Token-saving Agent handoff:** **Grouped** mode clusters findings by `rule_id`, pins critical secret issues, computes `% dedup savings`, and offers **Copy Compact Agent JSON** (zero raw secrets).
- **Major v0.1.0 precision upgrades:**
  - Supports **self-scans** allowing `--out` inside excluded/output folders (e.g., `workspaces/`) while returning sanitized `stderr` tails to the UI.
  - **`--max-critical` and `--min-score`** are enforced accurately by CI gates.
  - **Test files / `#[cfg(test)]`** carry `0.25x` non-blocking weight (reported completely without tripping fake critical caps).
  - **`CONC-001`** scopes locks by file/module/type (eliminating false positives in `golden_tn.rs`).
  - **`PAT-PY-SHELL-TRUE`** requires an actual `shell=True`, and **`SEC-SQLI-001`** catches dynamic Python SQL (`f-string`/`.format()`/`%`/`+`) directly.
  - **`SEC-TIMING-001`** dropped **`94 → 8`** (`-91.5%`) in self-scan, **`critical_count`** dropped **`43 → 0`** (non-test `SEC-SECRET-001 = 0`, non-test `INV-IDX-001 = 0`, **`77/100 APPROVE_WITH_NOTES`**), **PEM redactor** caps spans at `47 B` (down from `8,208 B`), **`CLONE-001`** enforces a `32`-token minimum, and **`redact_path`** applies uniformly across every artifact.

---

### <img src="assets/icons/brass-pocket-watch.png" alt="" width="34" align="absmiddle" /> 7. Local Git Studio (Activity, Commits, Diff, Local PRs & Runner)

Full offline Git workflow with zero Studio clutter inside your target repository — switch themes or languages live **without remounting or losing unsaved drafts!**

| 4 Heatmap Styles & Timeframes (`Today`/`7d`/`30d`/`All`) | Tab Transitions & Sliding Pill Thumb |
| :---: | :---: |
| <img src="assets/readme/studio-heatmap-styles.gif" alt="Studio 4 Heatmap Styles" width="420" /> | <img src="assets/readme/studio-tab-transitions.gif" alt="Studio Tab Transitions" width="420" /> |

---

<br />

<details>
<summary><strong>More: Core Themes Onyx (Dark) & Alabaster (Light) (2 images)</strong></summary>

| Onyx (Dark) | Alabaster (Light) |
| :---: | :---: |
| <img src="assets/readme/studio-onyx-dark.png" alt="Studio Onyx Theme" width="420" /> | <img src="assets/readme/studio-alabaster-light.png" alt="Studio Alabaster Theme" width="420" /> |

</details>

---

<details>
<summary><strong>More: Alternate Themes Brass / Steel / Ember (3 images)</strong></summary>

| Brass Theme | Steel Theme | Ember Theme |
| :---: | :---: | :---: |
| <img src="assets/readme/studio-theme-brass.png" alt="Studio Brass Theme" width="280" /> | <img src="assets/readme/studio-theme-steel.png" alt="Studio Steel Theme" width="280" /> | <img src="assets/readme/studio-theme-ember.png" alt="Studio Ember Theme" width="280" /> |

</details>

---

<details>
<summary><strong>More: Heatmap Radial, Forge Ember & Commit Graph SVG (3 images)</strong></summary>

| Heatmap Radial Radar | Heatmap Forge Ember | Commit Graph SVG |
| :---: | :---: | :---: |
| <img src="assets/readme/studio-hm-radial-dark.png" alt="Heatmap Radial" width="280" /> | <img src="assets/readme/studio-hm-ember-dark.png" alt="Heatmap Ember" width="280" /> | <img src="assets/readme/studio-commits-dark.png" alt="Commit Graph SVG" width="280" /> |

</details>

---

<details>
<summary><strong>More: Diff Viewer Split (Dark / Light) & Local PR Board (3 images)</strong></summary>

| Diff Viewer Split (Dark) | Diff Viewer Split (Light) | Local PR Board & Auto-Review |
| :---: | :---: | :---: |
| <img src="assets/readme/studio-diff-split-dark.png" alt="Diff Split Dark" width="280" /> | <img src="assets/readme/studio-diff-split-light.png" alt="Diff Split Light" width="280" /> | <img src="assets/readme/studio-prs-dark.png" alt="Local PR Board Dark" width="280" /> |

</details>

---

<details>
<summary><strong>More: Safe Command Runner & .venv Setup Modal (2 images)</strong></summary>

| Safe Command Runner (8 Real Allowlist Presets) | `.venv` Setup Confirm Modal (Hub-Isolated) |
| :---: | :---: |
| <img src="assets/readme/studio-runner-dark.png" alt="Safe Command Runner Dark" width="420" /> | <img src="assets/readme/studio-venv-modal-light.png" alt="Venv Setup Modal Light" width="420" /> |

</details>

---

<details>
<summary><strong>More: Command Palette (Ctrl+K) & Clear Cache Confirm Modal (2 images)</strong></summary>

| Command Palette (`Ctrl+K`) | Clear Cache Confirm Modal (Cancel-Safe) |
| :---: | :---: |
| <img src="assets/readme/studio-palette-dark.png" alt="Command Palette Dark" width="420" /> | <img src="assets/readme/studio-cache-modal-dark.png" alt="Clear Cache Modal Dark" width="420" /> |

</details>

<br />

- **Real Local PR Gate:** `studio_auto_review` and the PR Gate button read real `verdict` and `final_score` values from `undocy-review`, paired with **three-dot `base...head`** PR diffs and **merge commit** diffs (`-m --first-parent`).
- **Safe Allowlist Runner:** All 8 presets (`git_status`, `git_diff_stat`, `git_log_oneline`, `cargo_check`, `cargo_test`, `cargo_clippy`, `pytest`, `ruff_check`) are strict allowlisted commands; `cargo_*` presets verify `Cargo.toml` exists in the repo before executing.

---

### 8. Journal (GFM) & File Explorer (Edit / Gutter / Undo / Image Preview)

Edit source files, preview GFM Markdown/tables, and inspect transparent raster images directly inside the Hub with production-grade safety guards:

<p align="center">
  <img src="assets/readme/files-edit-gutter-save.gif" alt="Notepad++ Style Yellow Dirty and Green Saved Gutter" width="82%" />
</p>

---

<br />

<details>
<summary><strong>More: Journal Split Mode (Dark / Light — 2 images)</strong></summary>

| Journal Split Mode (Dark) | Journal Split Mode (Light) |
| :---: | :---: |
| <img src="assets/readme/journal-split-dark.png" alt="Journal Split Dark" width="420" /> | <img src="assets/readme/journal-split-light.png" alt="Journal Split Light" width="420" /> |

</details>

---

<details>
<summary><strong>More: GFM Markdown Preview (Dark / Light — 2 images)</strong></summary>

| GFM Markdown Preview (Dark) | GFM Markdown Preview (Light) |
| :---: | :---: |
| <img src="assets/readme/files-preview-dark.png" alt="GFM Preview Dark" width="420" /> | <img src="assets/readme/files-preview-light.png" alt="GFM Preview Light" width="420" /> |

</details>

---

<details>
<summary><strong>More: Undo History Modal & 2 MiB Image Preview (3 images)</strong></summary>

| Undo History Modal (Up to 10 Hub-Isolated Snapshots) | Image Preview 2 MiB (Dark Checkerboard) | Image Preview 2 MiB (Light Checkerboard) |
| :---: | :---: | :---: |
| <img src="assets/readme/files-history-modal-dark.png" alt="Undo History Modal" width="280" /> | <img src="assets/readme/files-image-dark.png" alt="Image Preview Dark" width="280" /> | <img src="assets/readme/files-image-light.png" alt="Image Preview Light" width="280" /> |

</details>

<br />

- **Notepad++-Style Gutter + Optimistic Concurrency (`BLAKE3`):** Edited lines turn yellow and flip to green on save (`Save` / `Ctrl+S`), preserve original line endings (**CRLF / LF**), warn before switching off dirty buffers, and validate **`expected_hash`** before writing so external editor changes are never silently clobbered.
- **Hardened File Safety:** Checks symlink/NTFS junction ancestors before `create_dir_all`, atomic backup-and-rollback on Windows, stores up to 10 undo snapshots per file under `<hub>/<slug>/studio/edit_history/` (never polluting target repos), renders GFM without `innerHTML` (`javascript:`/`data:` links render as plain text), and supports magic-byte-sniffed image previews up to `2 MiB` (`Fit` / `100%`).

---

## <img src="assets/icons/wooden-barrel-stack.png" alt="" width="40" align="absmiddle" /> System Architecture & Zero-Dependency Engine

```mermaid
graph LR
  Client["AI Host / Antigravity / MCP Client"] <-->|"stdio JSON-RPC"| MCP["undocy-mcp (62 tools)"]
  MCP --> HubUI["Embedded Hub UI (hub.html · 2.76 MiB)"]
  MCP --> Discover["undocy-discover"]
  MCP --> Automata["undocy-automata"]
  MCP --> Harness["undocy-harness"]
  MCP --> Studio["undocy-studio"]
  MCP <-->|"Bounded Proxy + Timeout + Drop"| ReviewMCP["undocy-review-mcp (9 ur_* tools)"]
  MCP --> ReviewCLI["undocy-review CLI (23 crates · 0 external deps)"]
  Discover --> HubDir["Workspace Hub (isolated from target repo)"]
  Studio --> HubDir
  ReviewCLI --> HubDir
```

- **Main Workspace (`5` Rust Crates — 70 files / 52,270 LOC):**
  - `undocy-automata` — Active Automaton Learning, conformance checking, differential verification
  - `undocy-discover` — tree-sitter AST discovery (Python, Rust, PyO3 + JS/TS/TSX best-effort), Tarjan SCC, contracts, health scoring, atomic `ui_prefs.json` + `last_state` Static Save
  - `undocy-harness` — Isolated trace probing, quarantine audit, secret guard
  - `undocy-studio` — Local Git engine, 3-dot PR diff, merge commit diff, commit heatmap, safe allowlist runner, `.venv` isolation, atomic repo file editor & BLAKE3 hash guard
  - `undocy-mcp` — Unified MCP stdio gateway (`62` tools, embedded `hub.html`, bounded `review_proxy`, verifiable badge bundle exporter)
- **Zero-Dependency Code Review Engine (`undocy-review/` — `23` Rust Crates):**
  - `Cargo.lock` contains **`0` `source =` external crates**, enforcing `unsafe_code = "forbid"` and `clippy::unwrap_used = "deny"`
  - Clean layered crates from `ur-lexer`, `ur-parser-py`, `ur-parser-rs`, `ur-ir`, `ur-graph`, `ur-taint`, `ur-ownership`, `ur-invariant`, `ur-clones`, `ur-effects`, `ur-rules`, `ur-redact`, `ur-verdict`, `ur-poc`, `ur-dossier`, `ur-diff`, `ur-export`, `ur-pool`, `ur-sha256`, `ur-fs`, `ur-core`, `ur-cli`, through `ur-mcp`
- **Core Production Safety:** Static audit across the 5 main crates confirms **`0` `.unwrap()`**, **`0` `.expect()`**, **`0` `panic!`**, **`0` `TODO`/`FIXME`**, and `4/5` crates enforcing `#![forbid(unsafe_code)]`.

---

## <img src="assets/icons/dog-glasses-typewriter.png" alt="" width="42" align="absmiddle" /> MCP Tools & Resources

One single MCP server (`undocy`) serves everything — **register just `"undocy"`** (no separate `undocy-review` entry required):

- **`23` Model-Visible Tools:** `14` core `undocy_*` + `9` proxied `ur_*`
- **`39` App-Only Tools (`undocy_app_*`):** Backend powers the Embedded Hub UI (including the dashed `+` card `undocy_app_add_project` / `undocy_app_pick_folder`), Deep Review (including `undocy_app_generate_badge` for SVG Badge + `REPORT.md` + SHA-256 `manifest.json`), File Explorer (including `undocy_app_studio_fs_history`), and Local Git Studio (`_meta.ui.visibility: ["app"]`)
- **`62` total `tools/list` entries**, **`5` static resources** (`4` `undocy://workspace/*` + `ui://undocy/hub.html`), **`3` session templates**, and **`4` prompts**

<details>
<summary><strong>View All Model-Visible Tools (23 Tools)</strong></summary>

| Tool | Track | Purpose |
| :--- | :---: | :--- |
| `undocy_workspace_manifest` | Static | Turn-0 manifest, health, hotspots, PyO3 links, and Hub paths (`focus`, `force_rescan`) |
| `undocy_analyze_wiring` | Static | Import/call graph, Tarjan SCC cycles, orphans, dead exports, `possible_dynamic`, layer violations, smells, duplicates, config drift, `[REDACTED]` secrets |
| `undocy_impact_analysis` | Static | Blast radius analysis before editing (`upstream` / `downstream` / `both`, `max_depth: 1..=10`) |
| `undocy_export_report` | Static | Generates 9 Markdown/TXT docs + `AI_CONTEXT.md` (≤ 10 KiB) + offline `index.html` + `project_graph_ir.json` into the Hub |
| `undocy_open_hub` | UI Hub | Opens **Undocy Hub** MCP App UI (`slug?`, `view?`) with graphs, Deep Review, and Local Git Studio |
| `undocy_propose_alphabet` | Behavioral | Proposes action alphabet (`Σ`), AST literals, and reset/quarantine policy |
| `undocy_learn_automaton` | Behavioral | Learns Mealy state machines via TTT (`coverage_wp` / `wp` / `random`) under quarantine |
| `undocy_query_model` | Behavioral | Queries `shortest_path` / `simulate` / `reachable_from` / `state_info` without re-running the target |
| `undocy_hunt_anomalies` | Behavioral | Detects 5 anomaly classes with live replay confirmation (`verify_live`) |
| `undocy_diff_behavior` | Behavioral | Compares two learned sessions (e.g., Python vs Rust rewrite) with minimal witnesses |
| `undocy_probe_trace` | Behavioral | Runs targeted traces with flakiness checking (`repeat_flakiness_check: 1..=10`) |
| `undocy_refine_abstraction` | Behavioral | Splits parameter equivalence classes (CEGAR) and continues learning |
| `undocy_synthesize_artifacts` | Behavioral | Synthesizes `mermaid`, `markdown_spec`, `pytest`, `rust_test`, and `openapi_draft` |
| `undocy_quarantine_audit` | Behavioral | Audits quarantined side effects (fs writes, egress, subprocess, env reads) |
| `ur_health_summary` | Review | Summarizes 5-pillar verdict, raw/final scores, critical cap, and top 10 hotspots |
| `ur_query_findings` | Review | Searches `[REDACTED]` findings filtered by `pillar`, `severity`, `file_glob`, `limit` |
| `ur_trace_taint` | Review | Traces taint propagation for a `fingerprint` from `review_threads.jsonl` |
| `ur_explain_cycle` | Review | Explains an SCC cycle (`scc_id`) with suggested `cut edge` and layer violations |
| `ur_what_if_fix` | Review | Simulates score and verdict deltas before applying edits |
| `ur_prove_fix` | Review | Proves fixes between `before_dir` and `after_dir` snapshots with anti-cheat checks |
| `ur_clone_clusters` | Review | Groups similar/duplicate code using Jaccard similarity (`min_similarity`, `limit`) |
| `ur_get_dossier` | Review | Retrieves root-cause, impact, and remediation guidance for a `rule_id` |
| `ur_synthesize_poc` | Review | Synthesizes a read-only, redacted PoC witness template (never executes code) |

</details>

---

<details>
<summary><strong>View All Resource URIs (5 Static + 3 Template)</strong></summary>

| Resource URI | Type | Description |
| :--- | :---: | :--- |
| `undocy://workspace/manifest` | Static | Turn-0 manifest, targets, health summary, hotspots |
| `undocy://workspace/wiring` | Static | Nodes/edges graph, SCC cycles, orphans, dead exports, layer violations |
| `undocy://workspace/contracts` | Static | Entities, routes, config keys, `config_drift`, `external_systems` |
| `undocy://workspace/health` | Static | Health score `0..=100`, `delta`, `hub_dir`, finding counts |
| `ui://undocy/hub.html` | Static | Embedded MCP App Hub UI bundle |
| `undocy://session/{id}/automaton` | Template | Learned Mealy machine model and metrics |
| `undocy://session/{id}/anomalies` | Template | Detected anomalies with `minimal_repro_sequence` |
| `undocy://session/{id}/witnesses` | Template | Differential witnesses from `undocy_diff_behavior` |

</details>

---

## Install with AI Agent (One-Shot Prompt)

Copy and paste either prompt into your AI Agent for automated installation (supports **Windows 11 x64** and **Linux x86_64** — sets up the MCP server and copies the **`skills/undocy-archaeologist/`** companion skill in one shot):

### Option 0 — Windows x64 Installer (`.exe` · Recommended for Quick Desktop Setup)

Download **`Undocy-Setup-0.1.1-x64.exe`** from [GitHub Releases (`v0.1.1`)](https://github.com/xTanTHaix/Undocy/releases/tag/v0.1.1) and run the installer (**no admin rights required**; verify integrity against `SHA256SUMS.txt`):

- **Per-user & isolated:** Installs to `%LOCALAPPDATA%\Programs\Undocy` with `UndocyHub.exe`, `bin\{undocy-mcp.exe, undocy-review.exe, undocy-review-mcp.exe}`, `mcp_app/dist/hub.html`, `i18n/`, `skills/undocy-archaeologist/`, and `README`/`INSTALL-*.md`.
- **Optional tasks (unchecked by default):** Create a **Desktop** shortcut and add `{app}\bin` to your **User `PATH`** for convenient MCP/CLI access *(automatically removed on uninstall)*.
- **Clean uninstaller:** Ships Start Menu shortcuts and **`unins000.exe`** without touching any analyzed repository.
- **Linux x86_64 / Portable archives:** Download `undocy-v0.1.1-linux-x64.tar.gz` or `undocy-v0.1.1-windows-x64.zip` from the same release page.

### Option 1 — Install as a Google Antigravity Plugin

> Full guide: [`INSTALL-ANTIGRAVITY.md`](INSTALL-ANTIGRAVITY.md)

<p align="center">
  <img src="assets/readme/antigravity-sidepane-radar.png" alt="Undocy Hub running inside Google Antigravity side pane" width="840" />
  <br />
  <sub><em>Live view: <strong>Undocy Hub (DOCy Code Radar)</strong> running natively inside the Google Antigravity side pane</em></sub>
</p>

```text
Please install Undocy 0.1.1 (schema 0.1.0b, Pure MCP-Only, 23 model-visible / 62 total tools, Embedded Hub + Local Git Studio) as a Google Antigravity plugin following INSTALL-ANTIGRAVITY.md from https://github.com/xTanTHaix/Undocy
1. Check OS (Windows 11 x64 or Linux x86_64), Python 3.12+, and the undocy-mcp binary (build from source with Rust >= 1.88 if missing).
2. Create the `undocy` plugin directory with plugin.json, mcp_config.json (register ONLY the single "undocy" server — ur_* tools are already proxied inside it), and copy the entire skills/undocy-archaeologist/ folder (including references/).
3. Verify the Zero-CLI contract (undocy-mcp scan -> exit 2, 0 stdout bytes) and MCP handshake (62 tools / 5 static + 3 template resources / 4 prompts).
4. Tell me to restart or press Ctrl+R to activate the undocy plugin (pywebview>=5.0 in requirements-plugin.txt is optional only for launching standalone desktop/hub_app.py).
```

### Option 2 — Install in Other AI Agent Harnesses (Claude Code, Cursor, Windsurf, OpenCode, etc.)

> Full guide: [`INSTALL-MCP.md`](INSTALL-MCP.md)

```text
Please install Undocy 0.1.1 (schema 0.1.0b, Pure MCP-Only, 23 model-visible / 62 total tools, Embedded Hub + Local Git Studio) together with its companion skill into the agent harness you are currently running in, following INSTALL-MCP.md from https://github.com/xTanTHaix/Undocy
1. Check OS, Python 3.12+, and prepare the undocy-mcp binary (Windows/Linux).
2. Show the target MCP config path and JSON merge snippet (register ONLY "undocy" and always pass "args": [] when invoking the binary directly) and ask my permission before editing.
3. Copy the entire skills/undocy-archaeologist/ folder (including SKILL.md and references/) into this harness's skills directory.
4. Verify the Zero-CLI contract (exit 2, 0 stdout bytes) and MCP handshake (62 tools, 5 static + 3 template resources, 4 prompts), then report when done.
```

---

## <img src="assets/icons/dog-toolbox-scarf.png" alt="" width="42" align="absmiddle" /> Manual Installation, Companion Skill & Building from Source

### System Requirements
- **Officially supported OS:** **Windows 11 x64** and **Linux x86_64** *(macOS not yet tested/certified)*
- **Target languages:** **Python 3.12+** (for PEP 669 `sys.monitoring` live probing), **Rust**, and **PyO3** bridges *(JS/TS/TSX is static AST best-effort with no live probe driver)*
- **Building from source:** **Rust `>= 1.88`** (Edition 2024) + C compiler (`mingw-w64` `gcc` / MSVC Build Tools on Windows, or `gcc`/`clang` on Linux) for `tree-sitter`, plus **Node.js** only when rebuilding the UI (`scripts/build_ui.ps1`)

<details>
<summary><strong>1. Build Binaries from Source (Windows PowerShell / Linux)</strong></summary>

```powershell
# 1. (If UI changed) Bundle hub.html with zero external runtime deps
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build_ui.ps1

# 2. Build main MCP server (embeds hub.html)
cargo build --release -p undocy-mcp

# 3. Build Zero-Dependency Code Review Engine (CLI + MCP proxy)
Push-Location .\undocy-review
cargo build --release -p ur-cli -p ur-mcp
Pop-Location
```

*(On Linux, run `CARGO_TARGET_DIR=target-linux cargo build --release -p undocy-mcp`)*

</details>

---

<details>
<summary><strong>2. Configure <code>mcp_config.json</code> (Option A / Option B)</strong></summary>

**Option A — Recommended (`mcp_bridge.py`, Python 3.12+):** Auto-locates the binary

```json
{
  "mcpServers": {
    "undocy": {
      "command": "python",
      "args": ["<INSTALL_DIR>/mcp_bridge.py"],
      "env": {
        "UNDOCY_WORKSPACE_HOME": "<HUB_DIR>"
      }
    }
  }
}
```

**Option B — Direct Binary Invocation (no Python needed for transport):** *Always pass `"args": []` (Zero-CLI contract)*

```json
{
  "mcpServers": {
    "undocy": {
      "command": "<PATH_TO_UNDOCY_MCP_BINARY>",
      "args": [],
      "env": {
        "UNDOCY_WORKSPACE_HOME": "<HUB_DIR>"
      }
    }
  }
}
```

</details>

---

<details>
<summary><strong>3. Install Companion Skill (<code>skills/undocy-archaeologist/</code>)</strong></summary>

Copy the entire `skills/undocy-archaeologist/` folder (including `SKILL.md` and `references/`) into your harness's skills directory so your AI Agent knows all 3 tracks (Static Wiring, Behavioral Automaton Learning, and Deep Code Review `ur_*` + Hub UI):

- **Google Antigravity:** `%USERPROFILE%\.gemini\config\plugins\undocy\skills\undocy-archaeologist\` (Windows) or `~/.gemini/config/plugins/undocy/skills/undocy-archaeologist/` (Linux)
- **Claude Code:** `~/.claude/skills/undocy-archaeologist/`
- **Other harnesses:** Your harness's skills folder (e.g., `.agent/skills/undocy-archaeologist/`)

</details>

### 4. Post-Install Read-Only Smoke Check

- **Zero-CLI Contract:** Running `<PATH_TO_UNDOCY_MCP_BINARY> scan` must exit with code `2` and emit `0` bytes to `stdout`.
- **MCP Handshake:** `initialize` → `tools/list` / `resources/list` / `prompts/list` must report `serverInfo.name = "undocy"`, `62` tools (`23` model-visible + `39` app-only), `5` static + `3` template resources, and `4` prompts.
- **Zero Target-Repo Pollution:** Scanning any repo must never create a `.undocy/` directory inside the target repo.

### Key Environment Variables

| Variable | Purpose |
| :--- | :--- |
| `UNDOCY_WORKSPACE_HOME` | Sets the central Workspace Hub path (defaults to `<install_root>/workspaces`, falling back to `~/Undocy-Workspaces` or temp dir) |
| `UNDOCY_APP_HTML` | Overrides embedded HTML with `mcp_app/dist/hub.html` (≤ 10 MiB) for instant UI iteration without rebuilding Rust |
| `UNDOCY_MCP_BIN` | Explicit path override for the `undocy-mcp` binary (used by `mcp_bridge.py` and `desktop/`) |
| `UNDOCY_REVIEW_BIN` | Explicit path override for the `undocy-review` CLI binary |

### Optional Standalone Desktop Shell (`desktop/`)

For users who prefer a standalone window outside an MCP host — **`pywebview>=5.0`** in [`requirements-plugin.txt`](requirements-plugin.txt) and [`desktop/requirements.txt`](desktop/requirements.txt) is **optional** (not required for MCP / Embedded Hub) and used only by `desktop/hub_app.py`:

```powershell
python -m venv desktop\.venv
.\desktop\.venv\Scripts\python.exe -m pip install -r desktop\requirements.txt
.\desktop\run.ps1
```

---

## Suggested Prompts

Try these right after installation:

- *"Open Undocy Hub"* → calls `undocy_open_hub` to browse projects, wiring graphs, Deep Review, and Local Git Studio.
- *"Analyze this repo for cycles, orphans, dead exports, and config drift, then export reports + offline `index.html` into Undocy Hub."*
- *"Check the blast radius before editing `crates/undocy-mcp/src/mcp_app.rs`."*
- *"Summarize Deep Code Review (`ur_health_summary`), list `high`/`critical` findings, and simulate score deltas with `ur_what_if_fix`."*
- *"Learn the behavioral state machine of this module, hunt anomalies, and synthesize `pytest` regression tests."*

---

## <img src="assets/icons/dog-trophy-paw.png" alt="" width="40" align="absmiddle" /> Verified Test Results (v0.1.1)

<details>
<summary><strong>View Verified Test Results (v0.1.1 Test Matrix)</strong></summary>

| Suite | Verified Output (Windows 11 x64 / Linux x86_64) |
| :--- | :--- |
| **Main Rust Lib + Bin (5 crates)** | `cargo fmt --check` exit `0` · `clippy -D warnings` exit `0` · **`205 passed; 0 failed`** (`177` unit + `28` integration) |
| **Integration Suites** | `suite_mcp_protocol_e2e` **`6/6`** (schema fuzz across **62 tools** + `add_project` + `last_state` + `rescan_slug` + `target/` guard) · `suite_discover_rust_py` **`3/3`** · `suite_analyzer_workspace` **`6/6`** |
| **`undocy-review` (23 crates, 0 external deps)** | `fmt` `0` · `clippy -D warnings` `0` · **`320 passed; 0 failed`** · self-scan: **`APPROVE_WITH_NOTES · 77/100 · critical=0`**, non-test `INV-IDX-001 = 0`, non-test `SEC-SECRET-001 = 0` (`golden_tp.rs:47` still caught) |
| **Desktop Wrapper (`desktop/tests/`)** | Unified Embedded Hub mode (`--legacy-ui` fallback) · `python -m pytest` **`187 passed`** · `ruff check mcp_bridge.py desktop` **100% clean** · `--selftest` read-only exit `0` |
| **i18n (`en.json ↔ th.json`)** | **`580/580` keys** (`22` sections, incl. `396` Studio keys, `0` missing, `0` `{placeholder}` mismatch) · `DOCy Code Radar` embedded `I18N`: **`70/70`** |
| **Embedded Hub Bundle (`hub.html`)** | **`2,897,685` bytes (`2.76 MiB`)** · embedded inside both Windows & Linux `undocy-mcp` release builds |
| **Linux x86_64 Release (`rust:bookworm` / `rustc 1.100.1`)** | `target-linux/release/undocy-mcp` (`18.84 MB`) · `ur-cli` (`3.63 MB`) · `ur-mcp` (`1.03 MB`) · Zero-CLI exit `2` (`0` B stdout) · Handshake `0.02s`: **`62` tools (`23` model-visible / `39` app-only)** |

</details>

---

## Codebase Breakdown (v0.1.1)

<details>
<summary><strong>View Language & Pure SLOC Stats (v0.1.0 baseline — 286 files / 163,230 SLOC)</strong></summary>

| Language | Files | Pure SLOC | Share |
| :--- | ---: | ---: | ---: |
| Rust | 193 | 116,158 | 71.2% |
| TypeScript | 21 | 20,792 | 12.7% |
| CSS / SCSS | 7 | 11,735 | 7.2% |
| Python | 38 | 6,857 | 4.2% |
| JavaScript | 21 | 4,558 | 2.8% |
| HTML | 3 | 2,986 | 1.8% |
| Shell | 2 | 136 | 0.1% |
| React TSX | 1 | 8 | 0.0% |
| **Total (v0.1.0)** | **286** | **163,230** | **100.0%** |

</details>

---

## <img src="assets/icons/warning-bell-triangle.png" alt="" width="38" align="absmiddle" /> Known Limitations

- **Music Deck (Optional Online Feature):** The SoundCloud music embed and Ko-fi / GitHub Issues links load lazily only when explicitly opened by the user (core code analysis, Hub, Review, and Studio operate 100% offline).
- *(v0.1.0 polish note: All 4 previously listed limitations — self-scan `INV-IDX-001` / `SEC-SECRET-001` precision, Standalone Desktop parity via Unified Embedded Hub, Studio & Legacy Views `i18n/*.json` consolidation, and fresh Linux x86_64 release builds — have been resolved and verified.)*

---

<a id="changelog"></a>
## 📜 Changelog

<table width="100%">
<tr>
<td colspan="2" valign="top">
<details>
<summary><strong>0.1.1 (v0.1.1)</strong></summary>

**Bug-Fix Patch: Live rescan on Refresh (`BUG-001`), consistent Add/Re-add/Delete sync (`BUG-002`), Turn-0 non-project root guard & ancestor normalization (`BUG-003`), and Windows `.exe` installer docs**

- **Real Rescan on Refresh (`BUG-001`):** Extended `undocy_app_hub_status` with optional `rescan_slug` (preserving `23` model-visible / `39` app-only / `62` total tools), wired both `#btn-refresh` and `#btn-overview-refresh` to force a fresh full scan, cleared `graphLangsCache` / `graphCycleCountCache`, and updated `read_project_ir()` to prefer `cache/last_ir.json` on equal mtimes (`ct >= rt`).
- **Add / Re-add / Delete Live Sync (`BUG-002`):** Unified scanning under `rescan_project_workspace()`, stripped Windows `\\?\` verbatim prefixes prior to scanning, preserved delta on rescans, cleared stale `cache/last_ir.json` and reset metadata to `0` when no source files remain, and synced `EngineContext` + re-armed `WorkspaceWatcher` after add/re-add/refresh.
- **Turn-0 Root Guard & Ancestor Normalization (`BUG-003`):** Added `classify_auto_root()` in `roots.rs` to block auto-scanning/registering non-project paths (`filesystem_root`, `user_home_directory`, `hub_dir`, `system_dir`, `app_config_dir`, Electron `app_install_dir`, `app_version_dir`, and `ignored_build_dir` such as `target/`), normalized subdirectories up to their registered ancestor or `.git` root, and separated `turn0_auto_scan` from `undocy_workspace_manifest` in `analysis.jsonl`.
- **Windows x64 Installer Documentation:** Documented **`Undocy-Setup-0.1.1-x64.exe`** (per-user, no admin required, clean `unins000.exe`) with release downloads and `SHA256SUMS.txt`.

</details>
</td>
</tr>
<tr>
<td colspan="2" valign="top">
<details>
<summary><strong>0.1.0 (v0.1.0)</strong></summary>

**Initial Release: Pure MCP-Only Codebase Archaeology & Review (`23` model-visible / `39` app-only / `62` total tools), Embedded SEP-1865 Hub UI, Zero-Dep `undocy-review` (23 crates), Local Git Studio, Verifiable SVG Badge, Unified Standalone Desktop & Linux/Windows Releases**

- **Unified Pure-MCP Server (`undocy-mcp` + `undocy-review` proxy):** `14` core `undocy_*` + `9` proxied `ur_*` + `39` app-only `undocy_app_*`, `5` static + `3` template resources, `4` prompts, Zero-CLI contract (exit `2`, `0 B` stdout).
- **Embedded Hub & Local Git Studio (`hub.html`):** Home (33-field Static Save), Overview A3 + Polar Rose, Wiring Circuit & Conduit Module Map, 10-category Audit, Contracts, Deep Review + SHA-256 Badge Export, Journal, File Explorer (10-snapshot Undo + image preview), and bilingual `DOCy Code Radar`.
- **Cross-Platform & CI:** Windows 11 x64 (`Undocy-Setup-0.1.0-x64.exe`, `.zip`) and Linux x86_64 (`.tar.gz`), `7/7` green GitHub Actions workflows (SonarCloud `BUG: 0`), `pytest 187 passed`, `undocy-review 320 passed`, uniform MIT license across all 28 Rust crates.

</details>
</td>
</tr>
</table>

---

## <img src="assets/icons/dog-star.png" alt="" width="38" align="absmiddle" /> Contributing, Support & License

- Report bugs or suggest features at [GitHub Issues](https://github.com/xTanTHaix/Undocy/issues)
- Contribution guidelines: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- Support development on [Ko-fi — xTanTHaix](https://ko-fi.com/xtanthaix)
- **License:** Distributed under the **[MIT](LICENSE)** license (uniform across all 5 main workspace crates and all 23 `undocy-review` crates).
