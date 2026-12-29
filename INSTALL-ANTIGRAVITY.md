---
name: install-undocy-antigravity
description: One-shot installation prompt to package and install Undocy 0.1.1 (Pure MCP-Only full-project analyzer for Python and Rust, plus PyO3 bridges, unified undocy-review proxy, embedded MCP App Hub with Local Git Studio) as a Google Antigravity plugin (`plugin.json`, `mcp_config.json`, `skills/undocy-archaeologist/`). Trigger when the user pastes this prompt into Google Antigravity. Requires restarting Google Antigravity or reloading with `Ctrl+R` after installation. Do NOT claim macOS support or unbuilt native side-pane plugin APIs.
---

# Install Undocy `0.1.1` as a Google Antigravity Plugin

Package and install **Undocy `0.1.1`** (crate version `0.1.1`, schema `0.1.0b`, **Pure MCP-Only**, **Zero CLI**) as a **Google Antigravity plugin** so its MCP server and companion skill turn on/off together as one unit.

- **Official Repository:** `https://github.com/xTanTHaix/Undocy` *(If this remote URL is not yet reachable or the user provided a local path/fork URL, use the user's local checkout or ask them for the repository URL before cloning.)*
- **Officially Supported OSes:** **Windows 11 x64** and **Linux x86_64** only. If running on another OS, warn the user clearly and stop.
- **Officially Supported Target Languages:** **Python** (3.12+ required for PEP 669 live probing) and **Rust** (plus **PyO3** bridges). JS/TS/TSX static AST parsing is best-effort/unguaranteed with no live probe driver.
- **Unified Tool Surface (single `undocy` server — no separate `undocy-review` entry needed):**
  - **`23` model-visible tools:** `14` core `undocy_*` tools (including `undocy_open_hub`) + `9` proxied `ur_*` deep-review tools from `undocy-review`.
  - **`39` app-only UI tools:** `undocy_app_*` (`_meta.ui.visibility: ["app"]`) backing the embedded Hub (including `undocy_app_add_project` and `undocy_app_pick_folder`), Deep Review, and Local Git Studio views.
  - **`62` grand total `tools/list` entries**, **`5` static resources** (`4` `undocy://workspace/*` + `ui://undocy/hub.html`) plus **`3` session resource templates**, and **`4` prompts**.
- **Two UI Surfaces & Dependency Contract (`requirements-plugin.txt` / `desktop/requirements.txt`):**
  - **Embedded MCP App Hub (`ui://undocy/hub.html`, opened via `undocy_open_hub`):** bundled directly inside `undocy-mcp` (includes workspaces, wiring graphs, reports, deep review, and **Local Git Studio**). Set optional **`UNDOCY_APP_HTML`** to a local built HTML file (max 10 MiB, e.g. `mcp_app/dist/hub.html`) to iterate on the UI without rebuilding Rust. Requires **ZERO external pip packages**.
  - **Optional Standalone Desktop Shell (`desktop/hub_app.py` / `desktop/run.ps1`):** `requirements-plugin.txt` marks **`pywebview>=5.0`** as an **optional** dependency for Undocy/MCP overall — it is **not** needed for `undocy-mcp`, `mcp_bridge.py`, or the embedded MCP App Hub. It is **required only if you choose to run the standalone `desktop/hub_app.py` window**, which renders strictly via `pywebview` (no browser fallback, no `--serve`, exits with code `1` if `pywebview` is absent; verified with **`pywebview 6.2.1`** on Windows 11 x64 + WebView2).
- **Scope Note:** `0.1.1` ships the **Pure MCP-Only backend (`23` model-visible / `62` total tools, `5` static + `3` template resources, `4` prompts) + companion skill + embedded MCP App Hub with Local Git Studio (`ui://undocy/hub.html`) + optional standalone `pywebview>=5.0` desktop shell (`desktop/`) + Windows x64 installer (`Undocy-Setup-0.1.1-x64.exe`)**. Antigravity `plugin.json` registers the MCP server and companion skill; do not claim an unbuilt native Antigravity side-pane host API inside `plugin.json`.

## Step 1 — Check Prerequisites, Preflight Plugin Inventory & Obtain Undocy

Before installing, verify all prerequisites for the user's target stack:
- **`undocy-mcp` + `undocy-review` binaries:** prebuilt `undocy-mcp-windows-x86_64.exe` (Windows) or `undocy-mcp-linux-x86_64` (Linux), OR built from source **along with `undocy-review` (`ur-cli` + `ur-mcp`)** so all `9` proxied `ur_*` deep-review tools and `Run Deep Review` work out of the box.
- **License:** MIT (all 28 Rust crates aligned: 5 main + 23 `undocy-review`).
- **Python 3.12+:** required for PEP 669 `sys.monitoring` live probing, for running `mcp_bridge.py` in Option A, and for creating the isolated venv if you install the optional standalone `desktop/hub_app.py` shell. (The behavioral probe worker itself is embedded inside `undocy-mcp` with zero `pip install` needed.)
- **Optional standalone desktop UI dependency (`pywebview>=5.0`):** skip this if you only use the embedded MCP App Hub (`undocy_open_hub`). If the user wants the standalone `desktop/hub_app.py` window, install strictly from **`requirements-plugin.txt`** (repo root) or **`desktop/requirements.txt`** into **`<INSTALL_DIR>/desktop/.venv`**, with no browser fallback.
  - On **Windows 11 x64**, Microsoft Edge WebView2 Runtime is used by `pywebview` (verified with `pywebview 6.2.1`).
  - On **Linux x86_64**, `pywebview` requires a system WebView backend (such as GTK/WebKit2GTK or Qt); warn the user if system GUI packages are absent because only Windows WebView2 was verified locally.
- **Rust projects:** Static scanning works immediately **without** building the target Rust project; live behavioral probing (`undocy_learn_automaton` / `undocy_probe_trace`) requires the target Rust project to be built first with `cargo build`.
- **If building `undocy-mcp` from source:** **Rust `>= 1.88`** (Edition 2024) and a **C compiler** (`mingw-w64` `gcc` on Windows GNU, MSVC Build Tools on Windows MSVC, or `gcc`/`clang` on Linux) for `tree-sitter`.

1. Detect the OS (`Windows` or `Linux`) and locate the Antigravity plugins directory:
   - **Windows:** `%USERPROFILE%\.gemini\config\plugins\undocy\`
   - **Linux:** `~/.gemini/config/plugins/undocy/`
2. Check whether a plugin named `undocy` is already installed to avoid collisions.
3. Locate the user's local Undocy checkout (if present) or ask to confirm cloning `https://github.com/xTanTHaix/Undocy` into a persistent tools directory (e.g. `~/Tools/Undocy` or `%USERPROFILE%\Tools\Undocy`).
4. Ensure the `undocy-mcp` **and `undocy-review` (`ur-cli`, `ur-mcp`)** binaries exist (or verify SHA-256 checksums if fetched from Releases):
   - **Windows build fallback:**
     - `cargo build --release -p undocy-mcp` → `<INSTALL_DIR>/target/release/undocy-mcp.exe`
     - `Push-Location undocy-review; cargo build --release -p ur-cli -p ur-mcp; Pop-Location` → `<INSTALL_DIR>/undocy-review/target/release/undocy-review.exe` & `undocy-review-mcp.exe`
   - **Linux build fallback:**
     - `CARGO_TARGET_DIR=target-linux cargo build --release -p undocy-mcp` → `<INSTALL_DIR>/target-linux/release/undocy-mcp`
     - `(cd undocy-review && CARGO_TARGET_DIR=target-linux cargo build --release -p ur-cli -p ur-mcp)`
   - Requires `rustc >= 1.88` and a C compiler for `tree-sitter` when building from source. *(If you edit `mcp_app/`, rebuild the bundle first with `scripts/build_ui.ps1` using Node.js. Embedded Hub opens in Default Dark with `last_state` Static Save in `<hub>/ui_prefs.json`.)*
5. **Optional — install `pywebview>=5.0` into `desktop/.venv` ONLY if using the standalone desktop shell:**
   - **Windows (PowerShell):**
     ```powershell
     python -m venv "<INSTALL_DIR>\desktop\.venv"
     & "<INSTALL_DIR>\desktop\.venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r "<INSTALL_DIR>\requirements-plugin.txt"
     ```
     *(Equivalently, `<INSTALL_DIR>\desktop\run.ps1` creates `.venv`, installs `pywebview>=5.0` from `desktop\requirements.txt`, fails fast if install fails, and launches the native `pywebview` window.)*
   - **Linux (bash):**
     ```bash
     python3 -m venv "<INSTALL_DIR>/desktop/.venv"
     "<INSTALL_DIR>/desktop/.venv/bin/python" -m pip install --disable-pip-version-check -r "<INSTALL_DIR>/requirements-plugin.txt"
     ```
   - **Version guard:** Confirm `requirements-plugin.txt` specifies `pywebview>=5.0` and do **not** downgrade below `5.0`. Never install `pywebview` globally if a venv can be created.

## Step 2 — Create the Plugin Bundle (`undocy`)

Ask for confirmation before overwriting an existing `undocy` plugin directory, then create:

```text
<PLUGINS_DIR>/undocy/
├── plugin.json
├── mcp_config.json
├── assets/
│   └── logo.png                  # Copied from <INSTALL_DIR>/assets/logo-256.png
└── skills/
    └── undocy-archaeologist/
        ├── SKILL.md
        └── references/
            ├── alphabet-design-guide.md
            └── anomaly-patterns.md
```

1. **`plugin.json`** (also copy `<INSTALL_DIR>/assets/logo-256.png` to `<PLUGINS_DIR>/undocy/assets/logo.png`):
   ```json
   {
     "name": "undocy",
     "displayName": "Undocy",
     "logo": "assets/logo.png",
     "version": "0.1.1",
     "author": "xTanTHaix",
     "homepage": "https://github.com/xTanTHaix/Undocy",
     "repository": {
       "type": "git",
       "url": "https://github.com/xTanTHaix/Undocy"
     },
     "description": "Pure MCP-Only full-project analyzer, wiring mapper, quality/drift/secret auditor, unified undocy-review proxy, Local Git Studio, and behavioral verifier for Python and Rust (plus PyO3 bridges).",
     "suggestedPrompts": [
       "Analyze this project, map wiring/cycles/orphans/config drift, and export reports + offline index.html",
       "Open Undocy Hub to inspect wiring graphs, deep review findings, and Local Git Studio",
       "Run impact analysis before modifying a core module or function",
       "Learn a behavioral state machine for this target, hunt anomalies, and synthesize regression tests"
     ]
   }
   ```
   *(If your Antigravity version uses additional schema fields or validates optional icons/assets, adjust minimally to match its installed plugin format.)*

2. **`mcp_config.json`** — Choose the easiest transport (confirm exact absolute path with forward slashes on Windows; register **only one** `"undocy"` entry because `ur_*` deep-review tools are proxied inside it):
   - **Option A — Recommended (`mcp_bridge.py`, Python 3.12+):**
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
     *(On Linux use `"python3"` if `python` is absent. Omit `"env"` to use `<INSTALL_DIR>/workspaces/` inside the Undocy folder, falling back to `~/Undocy-Workspaces` only if read-only. Optionally add `"UNDOCY_APP_HTML": "<INSTALL_DIR>/mcp_app/dist/hub.html"` to override the embedded MCP App HTML bundle without rebuilding Rust, or `"UNDOCY_MCP_BIN"` to pin an explicit binary path.)*
   - **Option B — Direct Binary (no Python transport needed):**
     ```json
     {
       "mcpServers": {
         "undocy": {
           "command": "<PATH_TO_UNDOCY_MCP_BINARY>",
           "args": []
         }
       }
     }
     ```
     *(Optionally include `"env": { "UNDOCY_WORKSPACE_HOME": "<HUB_DIR>", "UNDOCY_APP_HTML": "<INSTALL_DIR>/mcp_app/dist/hub.html", "UNDOCY_REVIEW_BIN": "<PATH_TO_UNDOCY_REVIEW_BINARY>" }`.)*
   **Critical:** Always keep `"args": []` when calling `undocy-mcp` directly (Zero-CLI contract).

3. **Copy Companion Skill:** Copy `<INSTALL_DIR>/skills/undocy-archaeologist/` completely (including `references/`) into `<PLUGINS_DIR>/undocy/skills/undocy-archaeologist/`.

## Step 3 — Verify Binary, MCP Handshake & Optional Standalone UI

Run read-only checks before finishing:
1. Confirm `<PATH_TO_UNDOCY_MCP_BINARY> scan` exits with code `2` and emits `0` bytes on `stdout`.
2. Confirm MCP stdio handshake returns `serverInfo.name == "undocy"`, `version == "0.1.1"`, **`23` model-visible tools** (`14` `undocy_*` + `9` `ur_*`), **`39` app-only `undocy_app_*` tools** (**`62` total** in `tools/list`), **`4` prompts**, and **`5` static resources** (`4` `undocy://workspace/*` + `ui://undocy/hub.html`) plus **`3` session templates**, with pure JSON-RPC on `stdout`.
3. Confirm `<HUB_DIR>` (or default `<INSTALL_DIR>/workspaces/`) is writable so scanned repositories remain 100% free of `.undocy/` clutter.
4. **Optional (only if you installed `desktop/.venv`):** Confirm `pywebview>=5.0` is installed and `--selftest` passes read-only:
   ```powershell
   # Windows
   & "<INSTALL_DIR>\desktop\.venv\Scripts\python.exe" -c "import importlib.metadata as m, webview; print('pywebview', m.version('pywebview'))"
   & "<INSTALL_DIR>\desktop\.venv\Scripts\python.exe" "<INSTALL_DIR>\desktop\hub_app.py" --selftest
   ```
   ```bash
   # Linux
   "<INSTALL_DIR>/desktop/.venv/bin/python" -c "import importlib.metadata as m, webview; print('pywebview', m.version('pywebview'))"
   "<INSTALL_DIR>/desktop/.venv/bin/python" "<INSTALL_DIR>/desktop/hub_app.py" --selftest
   ```
   Expect installed `pywebview` version `>= 5.0` and `--selftest` exit code `0` with `redaction : OK`.
5. **Optional — launch standalone `desktop/hub_app.py` (`pywebview` window only):**
   - Windows: `<INSTALL_DIR>\desktop\run.ps1 -SkipInstall` (or `& "<INSTALL_DIR>\desktop\.venv\Scripts\python.exe" "<INSTALL_DIR>\desktop\hub_app.py"`)
   - Linux: `"<INSTALL_DIR>/desktop/.venv/bin/python" "<INSTALL_DIR>/desktop/hub_app.py"`

## Step 4 — Restart / Reload Google Antigravity (Required)

Clearly instruct the user to:
1. **Restart Google Antigravity** **OR press `Ctrl+R`** to reload the desktop window so it discovers the newly created `undocy` plugin directory.
2. Open the plugin page (`[undocy](customization://undocy)`) in **Customizations / Plugins** and toggle **Undocy** **ON** if it starts disabled.
3. Verify the `undocy` MCP server shows connected with **`23` model-visible tools (`62` total including `39` app-only UI tools)**, then test with: *"Open Undocy Hub"* (calls `undocy_open_hub`) or *"Analyze this project, map wiring/cycles/orphans/config drift, and export reports + offline `index.html` to my Undocy workspace hub."*
4. *(Optional)* Launch the standalone **`pywebview>=5.0`** desktop shell anytime via `<INSTALL_DIR>/desktop/run.ps1` (Windows) or `<INSTALL_DIR>/desktop/.venv/bin/python <INSTALL_DIR>/desktop/hub_app.py` (Linux).
