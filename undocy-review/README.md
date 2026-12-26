# undocy-review (`v0.1.0`)

Standalone, offline, **Pure-Rust (`std`-only, 0 external crates)** deep code review engine for Rust and Python codebases.

Produces two release binaries from a 23-crate isolated Cargo workspace (`Edition 2024`, `resolver = "3"`, `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used)]`):

- **`undocy-review`** — CLI backend for Undocy MCP App Hub and local CI gates
- **`undocy-review-mcp`** — Read-only JSON-RPC 2.0 MCP server over `stdio` (newline-delimited and `Content-Length` framing)

> **Scope (`v0.1.0`):** Read-only analysis and proof-of-concept witness synthesis only. It does not modify target repositories, does not write `.undocy/` into scanned repos, and does not execute synthesized PoC scripts.

## Workspace Layout

```text
undocy-review/
├── Cargo.toml                  # Virtual workspace (23 crates, 0 external dependencies)
├── config/default_rules.toml   # Scoring weights, critical caps, layers, redaction & pattern rules
├── crates/
│   ├── ur-core/                # Shared domain types, flat UIR arena, RFC 8259 JSON, TOML subset, Xoshiro256++
│   ├── ur-sha256/              # FIPS 180-4 SHA-256 (streaming + hex helpers)
│   ├── ur-fs/                  # PathJail (UNC/ADS/.git/hooks/symlink guards), BOM, LineIndex, Win32 atomic write
│   ├── ur-pool/                # Bounded std::thread + Mutex/Condvar pool & scoped par_map
│   ├── ur-lexer/               # Iterative &[u8] lexer (Rust lifetimes/raw strings & Python indent/dedent/f-strings)
│   ├── ur-parser-rs/           # Iterative heap-stack Rust parser -> flat UIR
│   ├── ur-parser-py/           # Iterative heap-stack Python parser -> flat UIR
│   ├── ur-ir/                  # Deterministic SymId/FileId interner, complexity scorer, SHA-256 atomic cache
│   ├── ur-effects/             # Two-pass cross-file effect index (async -> blocking I/O, optional returns)
│   ├── ur-graph/               # CSR Vec<u32> graph, iterative Tarjan SCC, min cut-edge ranker, layer checks
│   ├── ur-diff/                # Unified diff, SHA-256 manifest diff (no-.git), git churn x complexity hotspots
│   ├── ur-taint/               # 4-point taint lattice + u8 sanitizer bitset + diamond join + loop fixed-point
│   ├── ur-ownership/           # AB-BA lock-order SCC (CONC-001), lock-across-await (CONC-002), Python leaks (RES-001)
│   ├── ur-invariant/           # i128 interval bounds, guarded div/index checks, cross-file Option/None deref
│   ├── ur-clones/              # Alpha-normalized k-gram winnowing + Xoshiro256++ MinHash/LSH clustering
│   ├── ur-rules/               # EFF/ARCH/LAYER/CLONE/BUG/SEC-TIMING/STATE/BRIDGE/SLOP + Mini-Semgrep pattern matcher
│   ├── ur-dossier/             # Rule rationale, CWE references, blast radius, and safe-fix patterns (33 rules)
│   ├── ur-poc/                 # Read-only PoC witness script synthesizer (18 built-in rules + fallback)
│   ├── ur-redact/              # Prefix + Shannon entropy (H > 4.2, len >= 20) fail-closed redaction airlock
│   ├── ur-verdict/             # Sublinear exponential scoring, critical circuit breaker, what_if_fix, prove_fix
│   ├── ur-export/              # Verdict JSON, Threads JSONL, Graph JSON, Hotspots JSON, SARIF 2.1.0, MD, offline HTML
│   ├── ur-cli/                 # Binary: `undocy-review`
│   └── ur-mcp/                 # Binary: `undocy-review-mcp`
└── tests/
    ├── corpus/                 # Golden Rust & Python TP/TN fixtures
    ├── stress_gen/             # Seeded mixed Rust+Python stress repo generator
    └── integration_suite.rs    # 8-layer adversarial suite (L1-L8)
```

## Build & Verify

```powershell
Set-Location L:\Tool\Undocy\undocy-review
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --release -p ur-cli --test integration_suite -- --nocapture
cargo build --release --workspace
```

Verified release binary sizes (`rustc 1.100.0`, `x86_64-pc-windows-msvc`):

| Binary | Size |
| :--- | ---: |
| `target\release\undocy-review.exe` | 3,410,432 bytes (3.25 MiB) |
| `target\release\undocy-review-mcp.exe` | 966,144 bytes (943.5 KiB) |

`Cargo.lock` contains **0** external (`crates.io`) packages (`source =` count: `0`).

## CLI Usage (`undocy-review`)

```powershell
# Deep scan writing all 7 artifacts + review_manifest.json + review_meta.json outside <repo>
.\target\release\undocy-review.exe scan <repo> --mode deep --out <out_dir> --format all

# Optional flags: --threads <N>, --config <path>, --cache-dir <dir>, --no-cache,
#                 --max-critical <N>, --min-score <N>, --timestamp <rfc3339>, --json-stdout

# Manifest-based diff (works without .git)
.\target\release\undocy-review.exe diff <base_manifest> <head_repo> --out <out_dir>

# Inspect a finding with taint trace, dossier, and redacted PoC witness
.\target\release\undocy-review.exe explain <fingerprint> --workspace <out_dir>

# Compute git churn x cognitive complexity hotspots (degrades gracefully without .git)
.\target\release\undocy-review.exe hotspots <repo> --out <out_dir>

# Anti-cheat fix proof checking (detects StillPresent, TestWeakened, FakeSuppression)
.\target\release\undocy-review.exe prove --before <dir> --after <dir> --targets <fp1,fp2>

# CI policy gate against an existing workspace or repo scan
.\target\release\undocy-review.exe check --workspace <out_dir> --max-critical 0 --min-score 70
```

Outputs written under `--out`: `review_verdict.json`, `review_threads.jsonl`, `review_graph.json` (includes `clones`), `review_hotspots.json`, `review.sarif` (SARIF 2.1.0), `review_report.md`, `review_report.html` (offline single-file, zero external URLs, HTML-escaped + `\u003c/script\u003e` JSON payload, capped at `153,600` bytes), `review_manifest.json`, and `review_meta.json`. Run logs are stored under `<out_parent>/logs/<repo_hash_prefix>/`.

Exit codes: `0` (`APPROVE` / `APPROVE_WITH_NOTES` / gate pass), `1` (`REQUEST_CHANGES` / below `--min-score` / unverified `prove`), `2` (`BLOCK` / critical finding or secret leak / exceeded `--max-critical`), `3` (invalid args, missing path, config error, or `PathJail` violation).

## MCP Server (`undocy-review-mcp`)

Add to `mcp_config.json`:

```json
{
  "mcpServers": {
    "undocy-review": {
      "command": "L:\\Tool\\Undocy\\undocy-review\\target\\release\\undocy-review-mcp.exe",
      "args": []
    }
  }
}
```

Supports `initialize`, `ping`, `tools/list`, and `tools/call`. Every tool sets `additionalProperties: false` and `annotations: { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true }`:

`ur_health_summary`, `ur_query_findings`, `ur_trace_taint`, `ur_explain_cycle`, `ur_what_if_fix`, `ur_prove_fix`, `ur_clone_clusters`, `ur_get_dossier`, `ur_synthesize_poc`.

Workspaces resolve from the tool's `workspace` argument or `UNDOCY_WORKSPACE_HOME` (checks `<dir>` and `<dir>/review/`).

## Verified Benchmarks & Test Evidence

Host: Windows 11 x64, `rustc 1.100.0`, default 8 worker threads (`--mode deep --format all`):

| Workload | Files | Raw Lines | SLOC | Before | After | Peak Working Set |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| L6 seeded stress (`integration_suite`, release) | 1,449 | 300,202 | 282,884 | 7,802 ms | **2,264 ms** | not sampled in-process |
| Standalone synthetic 300k LOC (`undocy-review.exe`, release) | 1,500 | 308,000 | 287,000 | 10,349 ms / 616.82 MiB | **3,695 ms** (profiled) / **5,068 ms** (fresh-binary cold run) | **330.79–333.76 MiB** |
| Self-inspection (`undocy-review.exe` scanning itself, release) | 112 | — | 60,277 | 3,261 ms | **735 ms** (warm) / **3,818 ms** (fresh-binary cold run) | not sampled |

Self-inspection false-positive reductions (before -> after, zero loss on L2 golden TP recall):
- `SEC-SECRET-001`: `88 -> 34` (doc URLs, identifier paths, bare `"-----BEGIN"`, and `!CRATE_VERSION.is_empty` cleared; 31 of 34 remaining hits are synthetic canary strings/PEM doc examples inside tests and `ur-redact` comments).
- `ARCH-CYCLE-001`: `16 -> 7` (all `lib.rs <-> tests.rs` and Rust `mod child;` ownership 2-cycles eliminated; remaining 7 are genuine mutual `use` / `crate::` re-export cycles).
- `INV-IDX-001`: `12 -> 5` (`slice[slice.len() - 1]` negative-index false positives cleared; remaining 5 = 1 golden TP in `tests/corpus/rust/golden_tp.rs:47` + 4 hits across 3 Rust short-circuit `i == 0 || ...` / `i > 0 && ...` sites).

- Workspace tests (`cargo test --workspace`): **`298 passed; 0 failed`** across all 23 crates + `integration_suite`.
- 8-layer adversarial suite (`integration_suite.rs`, release): **8/8 passed** — 10,000-level nesting + invalid UTF-8 + BOM + 50 MB single-line lex (L1), golden Rust/Python TP recall 20/20 rules and 0 TN false positives (L2), 10,000 `Xoshiro256++` scoring invariants (L3), taint/lock/2-hop Python effect/bounds convergence (L4), 1/4/16-thread byte-identical SHA-256 across JSONL/verdict/graph (L5), 300k LOC ground-truth stress (L6), secret canary zero-leak + HTML XSS neutralization (L7), Win11 CRLF/PathJail/no-`.git` + live `undocy-review` -> `undocy-review-mcp` stdio across all 9 tools (L8).

## Known Limitations (Honest `v0.1.0` Boundaries)

- **Fresh-binary Windows startup variance:** In-process L6 300k LOC scan completes in `2,264 ms` and standalone Peak Working Set stays at `330.79 MiB` (`< 512 MiB`). Standalone `undocy-review.exe` took `3,695 ms` on a repeat run and `5,068 ms` immediately after linking a fresh binary (consistent with cold Windows process/FS warmup).
- **Remaining self-inspection noise:** 3 Rust short-circuit expressions (`idx == 0 || !bytes[idx - 1]`, `i > 0 && tokens[i - 1]`, `i == 0 || !is_ident_char(h[i - 1])`) still trigger `INV-IDX-001`, 7 internal Rust module `use` cycles remain in `crates/`, and 3 benign Rust names plus 31 synthetic canary/doc lines still trigger `SEC-SECRET-001`.
- **Intraprocedural taint & intervals:** Cross-file reasoning covers effect flags (`ur-effects`), optional return nullability (`ur-invariant`), import/layer cycles (`ur-graph`), and lock-order deadlocks (`ur-ownership`), while full taint/interval summaries remain intraprocedural.
- **Read-only scope:** Automated patching/undo journal and OS-sandboxed PoC execution are out of scope for `v0.1.0`.
