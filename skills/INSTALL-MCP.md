---
name: install-undocy-mcp
description: One-shot installation prompt to set up Undocy 0.1.1 (Pure MCP-Only full-project analyzer for Python and Rust, plus PyO3 bridges, unified undocy-review proxy, and MCP App Hub with Local Git Studio) and its companion skill (`skills/undocy-archaeologist/`) in any MCP-capable AI agent harness (Claude Code, Cursor, Windsurf, OpenCode, DeepSeek harness, etc.). Trigger when the user pastes this prompt or asks you to install Undocy MCP into your current harness. Do NOT claim macOS support or add CLI subcommands.
---

# Install Undocy `0.1.1` MCP Server + Companion Skill (Any Agent Harness)

Install **Undocy `0.1.1`** (crate version `0.1.1`, schema `0.1.0b`, **Pure MCP-Only**, **Zero CLI**) into the AI agent harness you are currently running inside.

- **Official Repository:** `https://github.com/xTanTHaix/Undocy` *(If this remote URL is not yet reachable or the user provided a local path/fork URL, use the user's local checkout or ask them for the repository URL before cloning.)*
- **Officially Supported OSes:** **Windows 11 x64** and **Linux x86_64** only. If running on another OS, warn the user clearly and stop before modifying config files.
- **Officially Supported Target Languages:** **Python** (3.12+ required for PEP 669 live probing) and **Rust** (plus **PyO3** bridges). JS/TS/TSX static AST parsing is best-effort/unguaranteed with no live probe driver.
- **Unified Tool Surface (single `undocy` server — no separate `undocy-review` entry needed):**
  - **`23` model-visible tools:** `14` core `undocy_*` tools (including `undocy_open_hub`) + `9` proxied `ur_*` deep-review tools from `undocy-review`.
  - **`39` app-only UI tools:** `undocy_app_*` (`_meta.ui.visibility: ["app"]`) backing the embedded MCP App Hub (`ui://undocy/hub.html`), Deep Review, and **Local Git Studio**.
  - **`62` grand total `tools/list` entries**, **`5` static resources** (`4` `undocy://workspace/*` + `ui://undocy/hub.html`) plus **`3` session resource templates**, and **`4` prompts**.
- **Zero-Dependency Core MCP:** `undocy-mcp`, `mcp_bridge.py`, and the embedded MCP App Hub require **ZERO external pip packages**. `pywebview>=5.0` (in `requirements-plugin.txt` / `desktop/requirements.txt`) is **optional** and needed only if you separately launch the standalone `desktop/hub_app.py` shell.

## Step 1 — Check Prerequisites, Inspect Environment & Obtain Source/Binary

Before installing, verify all prerequisites for the user's target stack:
- **`undocy-mcp` + `undocy-review` binaries:** prebuilt `undocy-mcp-windows-x86_64.exe` (Windows) or `undocy-mcp-linux-x86_64` (Linux), OR built from source **along with `undocy-review` (`ur-cli` + `ur-mcp`)** so all `9` proxied `ur_*` deep-review tools and `Run Deep Review` work out of the box.
- **License:** MIT (all 28 Rust crates aligned: 5 main + 23 `undocy-review`).
- **Python projects:** Python **3.12+** installed (required for PEP 669 `sys.monitoring` live probing and for running `mcp_bridge.py` in Option A; the probe worker is embedded inside `undocy-mcp` with zero `pip install` needed).
- **Rust projects:** Static scanning works immediately **without** building the target Rust project; live behavioral probing (`undocy_learn_automaton` / `undocy_probe_trace`) requires the target Rust project to be built first with `cargo build`.
- **If building `undocy-mcp` from source:** **Rust `>= 1.88`** (Edition 2024) and a **C compiler** (`mingw-w64` `gcc` on Windows GNU, MSVC Build Tools on Windows MSVC, or `gcc`/`clang` on Linux) for `tree-sitter`.

1. Detect the current OS, architecture, shell, and whether the user already has a local Undocy folder on disk.
2. Choose an install directory (for example `~/Tools/Undocy` on Linux or `%USERPROFILE%\Tools\Undocy` on Windows, or keep the user's existing checkout path).
3. If no local checkout exists, ask the user to confirm cloning `https://github.com/xTanTHaix/Undocy` into the install directory (or download the matching release binary `undocy-mcp-windows-x86_64.exe` / `undocy-mcp-linux-x86_64` from Releases if published — verify its SHA-256 checksum if a checksum file is provided).
4. Ensure you have a usable binary:
   - **Prebuilt binary path:** place `undocy-mcp-windows-x86_64.exe` (Windows) or `undocy-mcp-linux-x86_64` (Linux, `chmod +x`) next to `mcp_bridge.py` (or inside `bin/`).
   - **Build from source fallback** (requires `rustc >= 1.88` and a C compiler for `tree-sitter`):
     - Windows:
       - `cargo build --release -p undocy-mcp` → `<install_dir>/target/release/undocy-mcp.exe`
       - `Push-Location undocy-review; cargo build --release -p ur-cli -p ur-mcp; Pop-Location` → `<install_dir>/undocy-review/target/release/undocy-review.exe` & `undocy-review-mcp.exe`
     - Linux:
       - `CARGO_TARGET_DIR=target-linux cargo build --release -p undocy-mcp` → `<install_dir>/target-linux/release/undocy-mcp`
       - `(cd undocy-review && CARGO_TARGET_DIR=target-linux cargo build --release -p ur-cli -p ur-mcp)`
     - *(If you edit `mcp_app/`, run `scripts/build_ui.ps1` with Node.js first. Embedded Hub uses Default Dark + `last_state` Static Save in `<hub>/ui_prefs.json`.)*

## Step 2 — Detect Current Harness Paths & Confirm Before Editing

1. Identify the exact **MCP configuration file** and **skills directory** used by your current agent harness (e.g. Claude Code, Cursor, Windsurf, OpenCode, DeepSeek harness, or project-local `.mcp.json`).
2. Show the user the exact config file path, JSON entry you plan to merge (never overwrite unrelated MCP servers, and register **only one** `"undocy"` entry because `ur_*` deep-review tools are proxied inside it!), and skill destination folder. **Ask for confirmation before modifying existing configuration files.**
3. Choose the simplest launcher mode:
   - **Option A — Recommended (`mcp_bridge.py`, Python 3.12+):** automatically locates `undocy-mcp` across `UNDOCY_MCP_BIN`, sidecar release binaries, `bin/`, `target/release/`, `target-linux/release/`, debug builds, and `PATH`.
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
     *(Use `"python3"` on Linux if `python` is absent. Omit `"env"` to use the default `<INSTALL_DIR>/workspaces/` hub inside the Undocy folder, falling back to `~/Undocy-Workspaces` only if read-only — keeping zero `.undocy/` clutter inside scanned repos. Optional env vars: `"UNDOCY_APP_HTML": "<INSTALL_DIR>/mcp_app/dist/hub.html"` to load a locally built MCP App HTML file without rebuilding Rust (max 10 MiB), and `"UNDOCY_MCP_BIN"` to pin an explicit binary path.)*
   - **Option B — Direct Binary (no Python needed for transport):**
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
     *(Adapt the outer key format if your harness uses a non-`mcpServers` schema such as OpenCode `mcp`. Optionally add `"env": { "UNDOCY_WORKSPACE_HOME": "<HUB_DIR>", "UNDOCY_APP_HTML": "<INSTALL_DIR>/mcp_app/dist/hub.html", "UNDOCY_REVIEW_BIN": "<PATH_TO_UNDOCY_REVIEW_BINARY>" }`.)*

   **Critical:** Always pass `"args": []` when launching `undocy-mcp` directly. It is Pure MCP-Only and rejects any CLI flag or subcommand.

## Step 3 — Install Companion Skill (Required)

Copy the entire `<INSTALL_DIR>/skills/undocy-archaeologist/` directory (including `SKILL.md` and `references/`) into your harness's skills directory (for example `~/.claude/skills/undocy-archaeologist/` or `.agent/skills/undocy-archaeologist/`). Do **not** skip this step — the skill provides the lazy-loaded triggers and workflow instructions for all `23` model-visible MCP tools (`14` `undocy_*` + `9` `ur_*`, plus `39` app-only `undocy_app_*` tools = `62` total), `5` static + `3` template resources, `4` prompts, and the embedded Hub with Local Git Studio (`undocy_open_hub`).

## Step 4 — Verify Installation

Run these read-only smoke checks and report the exact outputs:

1. **Zero-CLI Contract:** Run `<PATH_TO_UNDOCY_MCP_BINARY> scan` and confirm exit code is `2` with `0` bytes on `stdout`.
2. **MCP Handshake (Option A or B):** Send `initialize` (`protocolVersion: "2025-03-26"`), `tools/list`, `prompts/list`, and `resources/list` over stdio and confirm:
   - `serverInfo.name == "undocy"` and `serverInfo.version == "0.1.1"`
   - `23` model-visible tools (`14` `undocy_*` + `9` `ur_*`) + `39` app-only `undocy_app_*` tools = **`62` total** in `tools/list`
   - `4` prompts, `5` static resources (`4` `undocy://workspace/*` + `ui://undocy/hub.html`), plus `3` session resource templates
   - Zero non-JSON bytes emitted on `stdout`
3. **Zero Target-Repo Pollution:** Confirm `UNDOCY_WORKSPACE_HOME` (or default `<INSTALL_DIR>/workspaces/`) is writable and no `.undocy/` directory is created inside scanned projects.

## Step 5 — Finish & Notify User

Tell the user:
- Where `undocy-mcp`, the MCP config entry, the companion skill, and the centralized output workspace hub are located.
- To reload or restart their agent harness if required for newly registered MCP servers/skills to activate.
- Example prompts to try: *"Open Undocy Hub"* (calls `undocy_open_hub` for MCP Apps-capable hosts to explore graphs, deep review, and Local Git Studio) or *"Analyze this project, map wiring/cycles/orphans/config drift, and export reports + offline `index.html` to my Undocy workspace hub."*
