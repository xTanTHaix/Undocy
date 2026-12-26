# Undocy Hub — desktop shell

An offline `pywebview` window over the Undocy workspace hub. It reads only what
the analyzer already wrote; it never rescans a project and never writes into
`workspaces/`.

## What it shows

| Menu | Source |
| :--- | :--- |
| Home (INDEX) | `workspaces/registry.json` + `<slug>/meta.json` |
| Overview & C4 | `project_graph_ir.json` (`health`, `hotspots`, `external_systems`) |
| Wiring Graph | generated `reports/index.html` + the IR graph |
| Call Flow & Impact | IR `edges` / `routes` |
| Data Contracts | IR `entities`, `routes`, `config_keys`, `config_drift` |
| Audit & Quality | IR audit arrays (secrets always `[REDACTED]`) |
| Diff / History | IR `delta` + `<slug>/history/` |
| State Models | IR `state_models` |
| Raw Reports | `<slug>/reports/*.md`, `*.txt`, `index.html` |

Nothing is hardcoded: the project list, slugs, paths, scores and counters all
come from the hub. Two projects whose folder names collide appear exactly as the
backend named them (`app`, `app-2`, `app-3`) with their real `original_path`.

## Install

```powershell
cd L:\Tool\Undocy\desktop
.\run.ps1
```

`pywebview>=5.0` is strictly required for Undocy Hub display (there is no browser fallback).
The root optional dependency file is `..\requirements-plugin.txt`.

## Run

```powershell
# native pywebview window (required display mode)
python hub_app.py

# verify data + redaction, then exit
python hub_app.py --selftest

# point at a different hub
python hub_app.py --hub "D:\Somewhere\Undocy-Workspaces"
```

`run.ps1` wraps venv creation, `pywebview` install, and launch. It fails fast if `pywebview` cannot be installed.

## Hub resolution

Same precedence as the Rust backend (`workspace_hub.rs`):

1. `--hub` / `UNDOCY_WORKSPACE_HOME`
2. `<install_root>/workspaces` — for this checkout that is `L:\Tool\Undocy\workspaces`
3. `%USERPROFILE%\Undocy-Workspaces`
4. `%TEMP%\Undocy-Workspaces` — flagged as `hub_fallback`

The footer shows which one won (`Hub ok` vs `Hub fallback`).

## Security posture

* **Read-only.** No endpoint writes into the hub or the analyzed repository.
* **Secret hygiene.** `secret_findings` are projected onto an allowlist
  (`rule_id`, `file`, `line`, `variable_name`, `length`); `masked_hint` is
  forced to `[REDACTED]` in Python, so the browser never receives a value even
  if the IR regresses. `delta.new_secrets` only survives when it matches
  `path:line`.
* **No markup injection.** Every node is built with `createElement` +
  `textContent`. `dom.js` throws if a caller passes `innerHTML`-style attributes,
  and `tests/test_offline_hygiene.py` greps the shipped assets for the whole
  family of injection sinks.
* **Offline.** No CDN, no external font, no remote script. CSP is
  `default-src 'none'; script-src 'self'; ...` on the shell and a still-offline
  variant for the generated report viewer.
* **Loopback only.** The HTTP surface binds `127.0.0.1` on a random port and
  requires a per-session token on every `/api/*` call. GET/HEAD only.
* **Containment.** Slugs are validated against the backend's rule (lowercase
  ASCII, no separators), and every path is resolved then checked with
  `is_relative_to` before a byte is read.

## Tests

```powershell
python -m pytest tests -q
```

Covers hub resolution, collision slugs, corrupt/missing artifacts, redaction,
graph queries, report containment, HTTP security headers/token/traversal, and an
offline-hygiene scan of every shipped asset.

## Layout

```
desktop/
├── hub_app.py           launcher (--serve / --selftest / --hub / --debug)
├── run.ps1              venv + install + launch
├── undocy_hub/
│   ├── hub_paths.py     hub root resolution
│   ├── registry.py      tolerant registry/meta/IR readers
│   ├── redact.py        the single secret gate
│   ├── graph_api.py     slicing, filters, BFS, impact
│   ├── reports.py       contained report readers
│   ├── api.py           HubApi — one method per UI need
│   ├── server.py        loopback HTTP + CSP
│   └── version.py       version from Cargo.toml
├── ui/                  index.html, tokens.css, primitives.css, shell.css,
│                        views.css, app.js, dom.js, bridge.js, motion.js,
│                        graph.js, drawer.js, pager.js, mermaid_state.js,
│                        views/*.js
└── tests/               pytest suite
```

## Design language

Visual craft follows the `itan-make-ui` conventions (colorway triads,
`@property` rim angles, spring `linear()` easing, fluid geometry), reimplemented
here for a dense data shell. Four colorways ship: `undocy`, `spectral`, `jade`,
`amber`, plus dark/light. Animation is capped at two concurrent rAF loops and
stops entirely on data-heavy views and under `prefers-reduced-motion`.
