---
name: undocy-archaeologist
description: Analyze, map, audit, deeply review, and document any Python or Rust codebase (old or new, including PyO3 bridges; JS/TS/TSX static AST parsing is best-effort/unguaranteed) using the unified Undocy 0.1.1 Pure-MCP server (23 model-visible tools, including proxied ur_* deep-review tools and the interactive Undocy Hub UI). Trigger whenever the user asks to open Undocy Hub or Local Git Studio, analyze project structure, map wiring and dependencies, find orphaned files, dead exports, or circular imports, run blast-radius / impact analysis before editing, detect config drift, duplicate logic, code clones, code smells, or untested hotspots, query deep-review verdicts, findings, taint traces, cycle cut edges, rule dossiers, redacted PoC witnesses, or what-if/prove-fix simulations, export Mermaid Markdown reports, AI_CONTEXT.md, or an offline HTML architecture viewer, learn behavioral state machines, hunt state-confusion/auth-bypass anomalies, inspect quarantined side effects, or perform Python-vs-Rust differential verification. Do NOT trigger for pure prose edits, trivial typo fixes, or unrelated repositories with no code analysis, review, or verification need.
---

# Undocy `0.1.1` Pure-MCP Playbook

You have access to the **Undocy `0.1.1` Pure-MCP Server** (crate version `0.1.1`, schema `0.1.0b`, **Windows 11 x64** and **Linux x86_64** only) bound directly to the active workspace. Stop guessing architecture, dependencies, or runtime state transitions by grepping dozens of files when Undocy can map static wiring and empirically learn exact state machines over MCP.

**Official language support:**
- **Python and Rust** (plus **PyO3** bridges): officially supported and guaranteed for both static AST/graph analysis and quarantined live behavioral probing.
- **JS / TS / TSX**: static AST parsing is **best-effort and unguaranteed** (no live behavioral probe driver is provided for JS/TS/TSX targets).

## Centralized Workspace Hub & Security Invariants

- **Zero target-repo clutter:** Undocy writes **zero files inside analyzed repositories**. All caches, reports, snapshots, and metadata live strictly inside one `workspaces/` container folder (resolved in order):
  1. `UNDOCY_WORKSPACE_HOME` (if set & non-empty)
  2. `<undocy_install_root>/workspaces/` (default — co-located inside the Undocy folder!)
  3. `%USERPROFILE%\Undocy-Workspaces` (Windows) / `$HOME/Undocy-Workspaces` (Linux) when the install dir is read-only
  4. OS temp directory (`Undocy-Workspaces`) with `hub_fallback: true`
- **Hub layout & collision safety:**
  - `registry.json` — maps `BLAKE3(canonical_path)` to project entries (same canonical path reuses its slug; distinct paths sharing a folder name receive `-2`, `-3`, ... suffixes; Windows reserved names and long slugs are sanitized safely).
  - `ui_prefs.json` — static single-profile preferences (`theme` defaults to `"dark"` / `"onyx"`, never overridden by host light theme) plus `last_state` Static Save snapshot (last view/slug/subtab/filters/Studio tab/file/mode/heatmap range/music volume; excludes destructive modals, unsaved drafts, secrets, and active playback).
  - `INDEX.md` — browsable cross-project index with health scores, deltas, languages, and timestamps.
  - `<slug>/meta.json`, `<slug>/cache/` (`last_ir.json`), `<slug>/reports/`, `<slug>/logs/analysis.jsonl`, `<slug>/review/` (`review_verdict.json`, `review_threads.jsonl`, `review_manifest.json`, `review_run_meta.json`), `<slug>/studio/` (`edit_history/`, `prs.json`, `standup_notes.json`, `heatmap_cache.json`, optional isolated `venv/`), and `<slug>/history/` (timestamped archives when `archive_history: true`).
- **Zero-CLI & single-server invariant:** Never pass CLI subcommands or flags to `undocy-mcp` (it rejects them with exit code `2` and `0` bytes on `stdout`). Register only one `"undocy"` MCP server entry — all 9 `ur_*` tools are proxied inside `undocy-mcp` with bounded stderr capture, read timeouts, and `Drop` cleanup.
- **Live incremental `WorkspaceWatcher`:** Watches relevant source and manifest files (`.py`, `.rs`, `Cargo.toml`, `pyproject.toml`, `package.json`, `tsconfig.json`, `requirements*.txt`, `.env.example`/`.sample`/`.template`, Dockerfiles/compose files, and best-effort JS/TS extensions), ignores build/cache trees (`.git`, `target`, `target-linux`, `.venv`, `venv`, `node_modules`, `__pycache__`, `.undocy`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `dist`, `build`, `.next`, `out`, `coverage`, `.turbo`, `.nuxt`), incrementally updates `last_ir.json` and `INDEX.md`, invalidates stale runtime sessions when a target's BLAKE3 digest changes, and pushes `notifications/resources/updated` to subscribed `undocy://workspace/*` URIs.
- **Strict `.env*` exclusion & masked-only secrets:** Real `.env`, `.env.*`, `.pem`, and `.key` files are strictly excluded (normalizing slashes, stripping NTFS `:stream` suffixes, and trimming whitespace/trailing dots). Only `.env.example`, `.env.sample`, and `.env.template` are parsed for config-drift checks, and even those templates are skipped by hardcoded-secret scanning. `secret_findings` never stores, logs, or returns raw credential values — every finding carries `masked_hint: "[REDACTED]"` only.

---

## Operating Protocol (Three Complementary Tracks)

### Track A — Static Structure, Wiring, Impact & Report Export (Any Project, Old or New)

#### 1. Inspect the Turn-0 Workspace Manifest
- Read `undocy://workspace/manifest` or call `undocy_workspace_manifest(focus="all", force_rescan=false)` FIRST before running broad file searches.
- Narrow with `focus`: `"all" | "python" | "rust" | "pyo3"`.
- Check `project_slug`, `hub_dir`, `index_md_path`, `health_score`, `undocumented_score`, `cycle_count`, `orphan_count`, `config_drift_count`, `secret_finding_count`, `targets`, `hotspots`, and `pyo3_links`.

#### 2. Audit Wiring, Coupling, Drift, Smells & Health
- Call `undocy_analyze_wiring(focus="all", scope="macro", include_tests=true, fuse_runtime_sessions=true)`:
  - `focus`: `"all" | "python" | "rust" | "js_ts" | "pyo3"` (`js_ts` is best-effort/unguaranteed static AST only).
  - `scope`: `"macro" | "meso" | "micro"` (pass safe workspace-relative `focus_path` for `meso`/`micro` slices).
- Review `cycles` (Tarjan SCC), `orphans` (distinguishing `possible_dynamic`!), `dead_exports`, `test_only`, `layer_violations`, `untested_hotspots`, `god_files`, `code_smell_count`, `unused_import_count`, `duplicate_blocks`, `config_drift`, `secret_findings` (`"[REDACTED]"` only), `external_systems`, and `health` (6 deterministic `0..=100` dimensions weighted: wiring 25%, quality 20%, safety 20%, coupling 15%, test coverage 10%, docs 10%).
- Read full payloads anytime from `undocy://workspace/wiring`, `undocy://workspace/contracts`, and `undocy://workspace/health`.

#### 3. Run Blast-Radius / Impact Analysis Before Editing
- Call `undocy_impact_analysis(target="<path_or_node_or_symbol>", direction="both", max_depth=5)`:
  - `direction`: `"upstream" | "downstream" | "both"`
  - `max_depth`: `1..=10` (default `5`)
- Report upstream callers that could break, downstream dependencies, cross-language PyO3/HTTP hops, and impacted test files to re-run.

#### 4. Export Centralized Offline Reports & AI Context
- Call `undocy_export_report(formats=["markdown", "txt", "html", "json_ir"], scope="macro", archive_history=false, fuse_runtime_sessions=true)` (optional `focus_path`):
  - Writes strictly into `<hub_dir>/reports/` (and `<hub_dir>/history/<stamp>/` when `archive_history: true`):
    - **Markdown (`markdown`):** `PROJECT_OVERVIEW.md`, `WIRING_GRAPH.md`, `CALL_FLOW.md`, `DATA_CONTRACTS.md`, `STATE_MODELS.md`, `AUDIT_REPORT.md`, `PROJECT_DIFF.md`, and token-budgeted `AI_CONTEXT.md` (max 10 KiB).
    - **Plain text (`txt`):** `PROJECT_SUMMARY.txt`.
    - **Offline viewer (`html`):** standalone inline-SVG `index.html`.
    - **Machine IR (`json_ir`):** plugin-ready `project_graph_ir.json`.
  - Surface `hub_dir`, `index_md_path`, and `file:///` links returned in `files`.

### Track B — Behavioral State-Machine Learning & Verification (Python & Rust Targets)

1. **Select target:** From `undocy://workspace/manifest` or `undocy_analyze_wiring`, pick a high-risk Python or Rust `target_id`.
2. **Propose & prune alphabet (`Σ`):** Call `undocy_propose_alphabet(target_id=..., max_actions=16, abstraction="standard")`. Prune noise/monotonic counters to keep `|Σ| <= 16` on pass 1 and confirm `quarantine_mode="strict"` unless loopback IPC/HTTP requires `"allow_loopback"`. See [alphabet-design-guide.md](references/alphabet-design-guide.md).
3. **Learn minimal Mealy machine:** Call `undocy_learn_automaton(target_id=..., oracle="coverage_wp", query_budget=5000, timeout_ms=15000, quarantine_mode="strict", alphabet_override=[...])` (omitting `alphabet_override` falls back to `coarse` capped at 16 actions). Inspect `converged`, `branch_coverage_pct`, `nondeterministic_edges`, and `undocy://session/{id}/automaton`. Split parameter-dependent guards with `undocy_refine_abstraction`; check true flakiness with `undocy_probe_trace(..., repeat_flakiness_check=5)`; query learned transitions at zero live cost with `undocy_query_model(mode="shortest_path" | "simulate" | "reachable_from" | "state_info")`.
4. **Hunt anomalies, audit quarantine & diff rewrites:** Always run `undocy_hunt_anomalies(session_id=..., verify_live=true)` (optional custom `invariants`) and `undocy_quarantine_audit(session_id=...)`. For Python-vs-Rust rewrite or refactor verification, learn both targets and run `undocy_diff_behavior(session_a=..., session_b=..., max_witnesses=5)` (witnesses persist at `undocy://session/{id}/witnesses`). See [anomaly-patterns.md](references/anomaly-patterns.md).
5. **Synthesize artifacts & fuse back into reports:** Call `undocy_synthesize_artifacts(session_id=..., formats=["mermaid", "markdown_spec", "pytest"], include_anomaly_tests=true)` (supported: `"mermaid"`, `"markdown_spec"`, `"pytest"`, `"rust_test"`, `"openapi_draft"`). Re-run `undocy_export_report(fuse_runtime_sessions=true)` to fuse learned state models and live coverage into `STATE_MODELS.md`, `WIRING_GRAPH.md`, and `index.html`. Ground every claim in observed traces, witnesses, health scores, and coverage numbers — never claim untested branches are safe.

### Track C — Unified Deep Code Review (`ur_*`) & Interactive Hub UI

All 9 `undocy-review` tools are proxied directly through the single `undocy` MCP server (`undocy-mcp.exe` — no separate `undocy-review` server entry required):

1. **Verdict & findings (`undocy-review`, 23 zero-dep crates):** Start with `ur_health_summary(workspace?)` for the 5-pillar verdict, critical-cap metadata, and churn-complexity hotspots; drill down with `ur_query_findings(workspace?, pillar?, severity?, file_glob?, limit?)` (all returned snippets and paths are redacted consistently across `review_manifest.json` and `review_threads.jsonl` via `redact_path`).
   - Current v0.1.1 precision guarantees: `--out` self-scans are permitted inside excluded/output directories (e.g., `workspaces/`), `--max-critical`/`--min-score` thresholds are honored by CI gates, test-file/`#[cfg(test)]` findings carry reduced `0.25x` non-blocking weight, `CONC-001` scopes locks by file/module/type, `PAT-PY-SHELL-TRUE` requires `shell=True`, `SEC-SQLI-001` detects direct Python dynamic SQL (`f-string`/`.format()`/`%`/`+`), PEM redaction is bounded, `CLONE-001` requires `>= 32` tokens (vs `>= 24` in `undocy-discover` `duplicate_blocks`), and `ur-mcp` rejects explicit `"id": null`.
2. **Deep root-cause inspection:** Use `ur_trace_taint(fingerprint, workspace?)` for taint propagation paths, `ur_explain_cycle(scc_id, workspace?)` for cycle cut edges and layer violations, `ur_clone_clusters(workspace?, min_similarity?, limit?)` for Jaccard code-clone clusters, and `ur_get_dossier(rule_id)` for pedagogical remediation guidance.
3. **Simulation, proof & redacted witnesses:** Run `ur_what_if_fix(fingerprints, workspace?)` to project score/verdict deltas before editing, `ur_prove_fix(before_dir, after_dir, fingerprints)` to verify fixes across snapshots with anti-cheat checks, and `ur_synthesize_poc(file_path, rule_id, line)` for a deterministic, read-only, non-executing witness template.
4. **Interactive Hub UI (`ui://undocy/hub.html`) & Local Git Studio:** Call `undocy_open_hub(slug?, view?)` (`{}` works; valid `view` values: `"home" | "studio" | "overview" | "wiring" | "audit" | "contracts" | "reports"`; explicit args override saved `last_state`).
   - Embedded offline Hub surfaces: **Home** (real repos only in production, Lakeside Cove hero, pinned cards, `undocy` repo protected with `nav-security` padlock icon, dashed `+` Add Local Repo card, Static Save with 33 `last_state` fields), **Overview** (Option A3, 6-dimension Polar Rose with weighted drag), **Wiring** (Trunk-Bus orthogonal circuit, server-side filters before top-400 cap, Tarjan SCC incl. `EdgeKind::Call`, **Conduit Module Map** zero-dep multi-layer SVG with 4 colorways), **Audit** (10 categories, value-only search) & **Contracts** (`all` + 4 categories, `detected_in`, inline search), **Reports** (`docs`, filtered & colored `logs`, Option C **Deep Review** with Grouped/Flat toggle, Compact Agent JSON & verifiable **Generate Badge** bundle export `undocy_app_generate_badge` with paw SVG + `REPORT.md` + SHA-256 `manifest.json`), **Tools Drawer** (`DOCy Code Radar` TH/EN synced), and **Local Git Studio** (5 themes, 4 heatmaps, merge & 3-dot `base...head` PR diff, real `verdict`/`final_score` PR Gate & `auto_review`, 8 allowlist runner presets with `Cargo.toml` guard, isolated `.venv`, GFM journal, Notepad++-style gutter editor with BLAKE3 `expected_hash` conflict guard, CRLF/LF preservation, 10-snapshot Undo History in `<hub>/<slug>/studio/edit_history/`, NTFS junction/symlink escape guard, and 2 MiB raster image preview).
   - **Non-MCP-Apps host fallback:** If the host cannot render `ui://undocy/hub.html`, do not claim the UI opened; deliver equivalent analysis via `undocy_workspace_manifest`, `undocy_analyze_wiring`, `ur_health_summary`, or export offline `index.html` via `undocy_export_report`.

---

## Verification & Safety Checklist (Before Concluding)

- Verify every claim cites observed MCP output, exact counts, or `file:///` paths (never declare untested branches safe when `converged: false` or coverage is incomplete).
- Confirm `native_extension_warnings` from `undocy_quarantine_audit` is surfaced whenever non-empty.
- Never print raw secret values or bypass `[REDACTED]` masks when summarizing findings, logs, or Studio `edit_history/`.
- Surface `hub_dir`, `index_md_path`, and `hub_fallback: true` whenever the default workspace hub fell back to temp storage.

---

## MCP Tool Reference (23 Model-Visible Tools)

> Note: `undocy-mcp.exe` also registers 39 app-only UI tools (`undocy_app_*` with `_meta.ui.visibility: ["app"]`, including `undocy_app_generate_badge`) used exclusively by the embedded Hub webview, bringing total `tools/list` entries to 62.

| Tool | Track | Key Parameters / Purpose |
| :--- | :--- | :--- |
| `undocy_workspace_manifest` | Static | `force_rescan`, `focus` (`"all" \| "python" \| "rust" \| "pyo3"`). Turn-0 manifest, health, hotspot & hub pointers. |
| `undocy_analyze_wiring` | Static | `focus` (`"all" \| "python" \| "rust" \| "js_ts" \| "pyo3"`), `scope` (`"macro" \| "meso" \| "micro"`), `focus_path`, `include_tests`, `fuse_runtime_sessions`. Wiring, SCC cycles, orphans, dead exports, `possible_dynamic`, layer violations, smells, duplicates, config drift, redacted secrets, health, and Mermaid summary. |
| `undocy_impact_analysis` | Static | `target`, `direction` (`"upstream" \| "downstream" \| "both"`), `max_depth` (`1..=10`). Blast-radius callers, callees, cross-language hops, and impacted tests. |
| `undocy_export_report` | Static | `formats` (`"markdown" \| "txt" \| "html" \| "json_ir"`), `scope`, `focus_path`, `archive_history`, `fuse_runtime_sessions`. Export 9 Markdown/TXT docs + `index.html` + `project_graph_ir.json` into the hub. |
| `undocy_open_hub` | UI Hub | `slug?`, `view?` (`"home" \| "studio" \| "overview" \| "wiring" \| "audit" \| "contracts" \| "reports"`; `{}` works). Open the embedded Undocy Hub MCP App UI (Default Dark + `last_state` Static Save; explicit args override saved state). |
| `undocy_propose_alphabet` | Behavioral | `target_id`, `max_actions` (`1..=64`), `abstraction` (`"coarse" \| "standard" \| "fine"`). Candidate `Σ`, AST literals, reset strategy, quarantine policy. |
| `undocy_learn_automaton` | Behavioral | `target_id`, `alphabet_override`, `query_budget` (`100..=100000`), `oracle` (`"wp" \| "coverage_wp" \| "random"`), `timeout_ms` (`500..=120000`), `quarantine_mode` (`"strict" \| "allow_loopback"`). TTT active automata learning. |
| `undocy_query_model` | Behavioral | `session_id`, `mode` (`"shortest_path" \| "simulate" \| "reachable_from" \| "state_info"`), `from_state`, `to_output`, `inputs`. Zero-cost model queries. |
| `undocy_hunt_anomalies` | Behavioral | `session_id`, `invariants`, `verify_live`. Detects 5 anomaly kinds with optional live replay verification. |
| `undocy_diff_behavior` | Behavioral | `session_a`, `session_b`, `max_witnesses` (`1..=20`). Synchronous product BFS equivalence diff and minimal witnesses. |
| `undocy_probe_trace` | Behavioral | `target_id`, `sequence`, `capture_coverage`, `repeat_flakiness_check` (`1..=10`), `quarantine_mode`. Targeted quarantined trace and flakiness verdict. |
| `undocy_refine_abstraction` | Behavioral | `session_id`, `action`, `split_predicates`, `resume_budget` (`100..=100000`). CEGAR parameter class splitting and TTT resume. |
| `undocy_synthesize_artifacts` | Behavioral | `session_id`, `formats` (`"mermaid" \| "markdown_spec" \| "pytest" \| "rust_test" \| "openapi_draft"`), `include_anomaly_tests`. Emit specs, diagrams, and regression suites. |
| `undocy_quarantine_audit` | Behavioral | `session_id`. Inspect intercepted fs writes, blocked egress/subprocesses, env reads, native-extension warnings, and OS isolation layers. |
| `ur_health_summary` | Review | `workspace?`. Review verdict summary, 5 pillar scores, raw/final scores, critical-cap metadata, degraded notes, and top 10 churn-complexity hotspots. |
| `ur_query_findings` | Review | `workspace?`, `pillar?` (`security \| correctness \| architecture \| complexity \| hygiene`), `severity?` (`critical \| high \| medium \| low \| info`), `file_glob?`, `limit?` (`1..=200`, default `20`). Redacted findings sorted by severity descending. |
| `ur_trace_taint` | Review | `fingerprint` (req), `workspace?`. Full taint propagation trace from `review_threads.jsonl`. |
| `ur_explain_cycle` | Review | `scc_id` (req, e.g. `C1`), `workspace?`. Cycle nodes, edges, recommended cut edge, and related layer violations from `review_graph.json`. |
| `ur_what_if_fix` | Review | `fingerprints` (req array), `workspace?`. Projected score, delta points, verdict change, and critical-cap unlock simulation. |
| `ur_prove_fix` | Review | `before_dir` (req), `after_dir` (req), `fingerprints` (req array). Snapshot fix verification with anti-cheat checks. |
| `ur_clone_clusters` | Review | `workspace?`, `min_similarity?` (`0.0..=1.0`, default `0.85`), `limit?` (`1..=200`, default `15`). Structural Jaccard clone clusters from `review_graph.json`. |
| `ur_get_dossier` | Review | `rule_id` (req, e.g. `SEC-SQLI-001`). Pedagogical dossier entry: root cause, blast radius, real-world casualties, safe fix pattern, references. |
| `ur_synthesize_poc` | Review | `file_path` (req), `rule_id` (req), `line` (req, 1-indexed; `0` allowed for synthetic anchors). Read-only redacted PoC witness template (never executes code). |

## MCP Resource Reference (8 Resources: 5 Static + 3 Session Templates)

| Resource URI | Type | Purpose |
| :--- | :--- | :--- |
| `undocy://workspace/manifest` | Static | Turn-0 full-project manifest, targets, `undocumented_score`, health summary, hotspots, PyO3 links |
| `undocy://workspace/wiring` | Static | Dependency/call graph nodes & edges, SCC cycles, orphans, dead exports, `test_only`, `possible_dynamic`, layer violations, untested hotspots |
| `undocy://workspace/contracts` | Static | Extracted data contract entities, routes, config keys, `config_drift`, and C4 `external_systems` |
| `undocy://workspace/health` | Static | Deterministic `health` breakdown (`0..=100`), `delta`, `hub_dir`, `hub_fallback`, `project_slug`, and finding counts |
| `ui://undocy/hub.html` | Static | Embedded offline MCP App Hub UI bundle (overridable via `UNDOCY_APP_HTML`, max 10 MiB) |
| `undocy://session/{id}/automaton` | Template | Learned minimal Mealy automaton, `converged`, and session `metrics` |
| `undocy://session/{id}/anomalies` | Template | Detected behavioral anomalies and `minimal_repro_sequence` witnesses |
| `undocy://session/{id}/witnesses` | Template | Shortest differential witnesses saved by `undocy_diff_behavior` |

## MCP Prompt Reference (4 Prompts)

| Prompt Name | Arguments | Workflow Launched |
| :--- | :--- | :--- |
| `analyze_project` | `focus` (optional: `all`, `python`, `rust`, `js_ts`, `pyo3`) | Full overview via `undocy_workspace_manifest`, `undocy_analyze_wiring`, `contracts`/`health` resources, and `undocy_export_report`. |
| `audit_wiring` | `focus` (optional), `scope` (optional: `macro`, `meso`, `micro`) | Hunt cycles, orphans vs `possible_dynamic`, dead exports, untested hotspots, config drift, God files, smells, duplicates, and redacted secrets. |
| `impact_check` | `target` (required), `direction` (optional: `upstream`, `downstream`, `both`) | Run `undocy_impact_analysis(max_depth=5)` to map callers, callees, cross-language hops, and impacted tests. |
| `export_docs` | `scope` (optional), `focus_path` (optional) | Export full Markdown (`AI_CONTEXT.md`, `PROJECT_DIFF.md`, etc.), `PROJECT_SUMMARY.txt`, offline `index.html`, and `project_graph_ir.json` to the hub. |
