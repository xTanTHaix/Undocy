# Anomaly Patterns, Wiring Risks & Quarantine Audit Reference — Undocy `0.1.0b`

Catalog of the exact 5 runtime `AnomalyKind` variants emitted by `undocy_hunt_anomalies`, temporal invariants, live replay verification, `undocy_quarantine_audit` interpretation, and the static wiring/drift/secret findings emitted by `undocy_analyze_wiring` on **Undocy `0.1.0b`** (crate version `0.1.0`, Pure MCP-Only, **Windows 11 x64** and **Linux x86_64** only).

**Language scope:** Python and Rust are officially supported and guaranteed for both static audits and live quarantined replay. JS/TS/TSX static AST analysis is best-effort and unguaranteed (no live behavioral probe driver).

## 1. Exact Runtime `AnomalyKind` Taxonomy

All anomalies are returned with `kind` (snake_case), `severity` (`"low" | "medium" | "high" | "critical"`), `description`, `minimal_repro_sequence`, `observed_output`, and `live_verified`.

| `AnomalyKind` | Wire Value | Default Severity | Detection Rule (`anomaly_hunter.rs`) |
| :--- | :--- | :--- | :--- |
| `AuthBypass` | `"auth_bypass"` | `critical` (or `InvariantSpec.severity`) | Built-in rule runs when `Σ` contains at least one auth action (tagged `auth` or name matching `login`, `auth`, `signin`, `authenticate`): BFS finds shortest path skipping all auth actions that emits a privileged output (`admin`, `secret`, `200_admin`, `priv`, `root_ok`, `granted`, case-insensitive). Also triggered by custom `InvariantSpec` violations. Inspects both deterministic and nondeterministic transitions. |
| `TrapState` | `"trap_state"` | `high` | Reachable state `s != initial_state` has no deterministic transition path back to `initial_state` (requires hard reset). `observed_output` is `null`. Skipped when only 1 state is reachable. |
| `BrokenIdempotency` | `"broken_idempotency"` | `high` on error/crash, `medium` otherwise | For actions tagged `idempotent` or named with `logout`, `cancel`, `reset`, `delete`, `close`, or `revoke`: executing `a` twice consecutively from a reachable state `(s --a--> s1 --a--> s2, o2)` either moves state (`s2 != s1`) or emits an error/crash output (HTTP `4xx`/`5xx`, `err`, `fail`, `denied`, `invalid`, `panic`, `exception`, or `crash`). Reported once per action. |
| `PartialMutationError` | `"partial_mutation_error"` | `high` | Deterministic transition `(s, a) -> (next, out)` emits an error output (HTTP `4xx`/`5xx` followed by end or non-alphanumeric, or `err`, `fail`, `denied`, `invalid`, `panic`, `exception`) yet silently transitions to a different state (`next != s`). Reported once per `(state, action)`. |
| `NondeterministicTransition` | `"nondeterministic_transition"` | `medium` | Same `(state, action)` or `(prefix, action)` produced conflicting outputs across probes. Machine-table conflicts emit `live_verified: false` with outputs joined by `" \| "`; recorded `nondet_events` emit `live_verified: true` unless that sequence was already emitted from the machine table. |

## 2. Custom Temporal Invariants (`InvariantSpec`)

Pass `invariants` to `undocy_hunt_anomalies` to enforce domain-specific ordering rules beyond the built-in auth heuristic:

```json
{
  "session_id": "<session_id>",
  "verify_live": true,
  "invariants": [
    {
      "name": "require_mfa_before_payout",
      "forbidden_output_contains": "payout_ok",
      "required_prior_action": "verify_mfa",
      "severity": "critical"
    }
  ]
}
```

Field contract (`additionalProperties: false`):
- `name`: invariant identifier shown in the anomaly `description`.
- `forbidden_output_contains`: case-insensitive substring; cannot be empty or whitespace.
- `required_prior_action`: exact action name in the session alphabet `Σ`; unknown names fail validation.
- `severity`: `"low" | "medium" | "high" | "critical"` (defaults to `"critical"`).

A violation reports `AuthBypass` with the shortest `minimal_repro_sequence` reaching `forbidden_output_contains` without traversing `required_prior_action`.

## 3. Live Replay Verification (`verify_live`) & Flakiness Checks

- `verify_live` defaults to `true` in `undocy_hunt_anomalies`.
- When enabled and anomalies exist, Undocy spawns a fresh driver using the session's `quarantine_mode` (timeout `5000` ms, coverage disabled), runs `reset()`, and replays each anomaly's `minimal_repro_sequence` using `ActionSpec` entries from the session alphabet:
  - If `observed_output` is present, `live_verified` is `true` only when the final replayed output matches `observed_output` exactly.
  - If `observed_output` is `null` (such as `TrapState`), `live_verified` is `true` when the replay returns any output.
- Replay side effects are merged back into the session's quarantine audit, and updated anomalies are pushed to subscribers of `undocy://session/{id}/anomalies` (or `undocy://session/*/anomalies`).
- For `NondeterministicTransition`, follow up with `undocy_probe_trace(target_id=..., sequence=[...], repeat_flakiness_check=5)` (range `1..=10`). The returned `flakiness` verdict reports:
  - `is_deterministic` (`true` iff all repetitions matched)
  - `divergence_rate` (fraction disagreeing with the modal output, `0.0..=1.0`)
  - `output_counts` (per-output frequency map)
  - `timing` (`min_us`, `max_us`, `mean_us`, `jitter_ratio`)
  - `timing_sensitive` (`true` when non-deterministic and `jitter_ratio >= 5.0`)
  - Caveat: `undocy_probe_trace` sends bare `ActionSpec` entries (`params: []`, `tags: []`), so parameterized CEGAR-split actions should be re-verified via `undocy_hunt_anomalies(..., verify_live=true)`.

## 4. Interpreting `undocy_quarantine_audit`

Every session persists a deduplicated `QuarantineAudit` inspected via `undocy_quarantine_audit(session_id=...)`:

| Field | What It Records | Action to Take |
| :--- | :--- | :--- |
| `fs_writes_intercepted` | Filesystem write, delete, or mkdir operations redirected/blocked. | Verify expected paths; document hidden disk mutations in the behavioral spec. |
| `net_egress_blocked` | Outbound socket or HTTP connection attempts denied by quarantine. | Report undocumented remote dependencies. Switch to `"allow_loopback"` only for legitimate local IPC/HTTP targets. |
| `env_reads` | Environment variable keys accessed by the target. | Highlight undocumented feature flags, secret keys, or mode toggles; note these are recorded, not counted as blocked actions. |
| `subprocesses_blocked` | Subprocess, exec, or fork attempts denied. | Flag shell-escape or external-binary assumptions that could break in sandboxed deployments. |
| `native_extension_warnings` | Warnings emitted when C-extensions, `ctypes`, or native FFI are detected. | Treat interpreter-level quarantine as incomplete: raw native syscalls bypass Python hooks. Document this gap explicitly and verify isolation layers below. |
| `os_isolation_layers` | Active OS-level containment layers (e.g., `win32_job_object_kill_on_close` on Windows 11 x64, `unix_process_group_killpg` on Linux x86_64). | Confirm expected OS process-tree enforcement is active; if empty or lacking kernel syscall filtering when `native_extension_warnings` is non-empty, avoid running untrusted targets outside an external sandbox/VM. |

Never describe a run as fully isolated when `native_extension_warnings` is non-empty or claim untested branches are safe when `converged` is `false` or `branch_coverage_pct` is incomplete.

## 5. Static Wiring, Config Drift & Masked Secret Findings (`undocy_analyze_wiring`)

Static findings complement runtime anomalies across any repo (old or new) without executing target code. Read full JSON from `undocy://workspace/wiring`, `undocy://workspace/contracts`, and `undocy://workspace/health`, or export `AUDIT_REPORT.md` / `AI_CONTEXT.md` / `index.html` into `UNDOCY_WORKSPACE_HOME` (defaults to `<undocy_install_root>/workspaces/`, falling back to `%USERPROFILE%\Undocy-Workspaces` on Windows or `$HOME/Undocy-Workspaces` on Linux only if read-only, then OS temp dir; zero files written inside scanned repos).

| Finding Field | Meaning | Remediation / Follow-Up |
| :--- | :--- | :--- |
| `cycles` | Non-trivial Tarjan strongly connected components in the import/call graph. | Inspect `in_cycle` edges; break tight mutual imports via interfaces/shared types. |
| `orphans` vs `possible_dynamic` | Unreferenced files (`orphans`) separated from files likely invoked dynamically (`possible_dynamic`, e.g., registries, plugins, entrypoints). | Verify `possible_dynamic` before deleting; investigate genuine `orphans` for dead code or missing wiring. |
| `dead_exports` / `test_only` | Exported symbols with zero internal consumers, or modules referenced only by tests. | Confirm whether part of an external public API; otherwise prune or document intentionally. |
| `layer_violations` | Lower-layer/core modules importing disallowed upper layers (e.g., MCP/UI/server/CLI). | Invert the dependency or extract shared contracts. |
| `untested_hotspots` | High `fan_in` or high cyclomatic complexity files lacking paired tests (`risk_score = fan_in * max(max_complexity, 1)`). | Prioritize these files for Track B behavioral learning or targeted unit tests. |
| `god_files` / `code_smells` / `unused_imports` / `duplicate_blocks` | Oversized/coupled files, static hygiene smells (e.g., `py_bare_except`, `py_mutable_default`, `rs_unwrap`, `ts_explicit_any`), unused imports, and normalized AST duplicates (`>= 24` tokens in `undocy-discover`, vs `>= 32` tokens for `ur-clones` `CLONE-001` in `undocy-review`, BLAKE3 hash match). | Refactor duplicates and high-severity smells; check blast radius first with `undocy_impact_analysis`. |
| `config_drift` | Compares env reads and declared manifests (`pyproject.toml`, `requirements*.txt`, `package.json`, `tsconfig.json`, Dockerfiles/compose) against `.env.example`/`.env.sample`/`.env.template` only (`missing_in_env_example`, `unused_in_env_example`, `declared_unused_deps`, `exposed_ports`). | Reconcile missing/stale template keys and unused dependencies. Real `.env*` files are never read. |
| `secret_findings` | Potential hardcoded credentials emitted strictly with `rule_id`, `file`, `line`, `variable_name`, `length`, and `masked_hint: "[REDACTED]"` — zero raw value field exists. | Rotate exposed keys immediately and move values into runtime env vars/secret managers. |

### Secret Scanner & `.env*` Guardrails
- Real `.env`, `.env.*`, `.pem`, and `.key` files are strictly refused (normalizing slashes, stripping NTFS `:stream` alternate data streams, and trimming whitespace/trailing dots).
- Only `.env.example`, `.env.sample`, and `.env.template` are read for `config_drift`; even those templates are skipped by `scan_file_for_secrets`.
- Symlinks, non-regular files, files larger than 2 MiB, and binary files containing NUL bytes are skipped before reading into memory.
- Detection rules cover `private_key_header`, `provider_api_key`, `aws_access_key`, `github_token`, `slack_token`, `hardcoded_secret_literal`, and `hardcoded_bearer_token` (excluding common placeholder strings such as `example`, `changeme`, `placeholder`, `dummy`, `sample`, `redacted`, `mock`).
- When `WorkspaceWatcher` detects edits, dirty files are re-scanned incrementally, stale runtime sessions are invalidated by BLAKE3 digest, and subscribed `undocy://workspace/*` resources receive update notifications.
