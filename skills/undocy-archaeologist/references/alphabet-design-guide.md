# Alphabet Design Guide (`Σ`) — Undocy `0.1.0b`

Practical rules for shaping the candidate input alphabet passed to `undocy_propose_alphabet`, `undocy_learn_automaton`, and `undocy_refine_abstraction` via the **Undocy `0.1.0b` Pure-MCP Server** (crate version `0.1.0`, Windows 11 x64 and Linux x86_64 only).

**Supported target languages for live learning:** **Python and Rust** (plus PyO3 boundaries exposed through Python/Rust drivers) are officially supported and guaranteed. JS/TS/TSX support in Undocy is static AST best-effort/unguaranteed only — there is no live probe driver for JS/TS/TSX targets.

Before designing `Σ`, you can use `undocy_analyze_wiring` and `undocy_impact_analysis` to identify high fan-in, untested, or cross-language Python/Rust modules worth active probing. Undocy's live `WorkspaceWatcher` automatically invalidates stored sessions when a target file's BLAKE3 digest changes, so re-propose or re-learn after target edits.

## 1. Keep Pass 1 Bounded (`|Σ| <= 16`)

- `undocy_propose_alphabet` accepts `max_actions` in `1..=64` (default `16`). Keep `|Σ| <= 16` on the first pass to avoid combinatorial blowup during TTT learning and Wp-method conformance checking.
- Note default mismatch: `undocy_propose_alphabet` defaults to `abstraction: "standard"`, whereas calling `undocy_learn_automaton` without `alphabet_override` internally synthesizes at most `16` actions at `abstraction: "coarse"`. Always call `undocy_propose_alphabet` first, review the list, and pass your curated list via `alphabet_override` (must be non-empty, unique `name` values).
- If a target has many endpoints or methods, split archaeology into focused subsystems (one `alphabet_override` session per workflow slice such as auth, billing, or admin).
- Private helper actions prefixed with `_` are omitted automatically unless the target has zero public actions.

## 2. Prune Monotonic Counters & Noise Actions

Prune actions that increment unbounded internal counters or emit purely informational telemetry before learning:
- Examples: `increment_call_count`, `metrics_scrape`, `heartbeat`, `audit_log_append`, `next_seq_id`.
- **Why:** If output depends on a monotonic counter (e.g., `count=1`, `count=2`, `count=3`, ...), every step looks like a distinct Myhill-Nerode state, causing state explosion until `query_budget` (range `100..=100000`, default `5000`) is exhausted with `converged: false`.
- Keep state-changing lifecycle actions (`auth`, `mutating`, `revoke_auth`), privileged operations (`privileged`), and idempotency candidates (`idempotent`).

## 3. Parameter Equivalence Classes (`coarse | standard | fine`)

`undocy_propose_alphabet` expands only the first parameter (`params[0]`) to keep `|Σ|` bounded, pinning remaining parameters (`params[1..]`) to their default values (or `"0"` when unset):

| `abstraction` | Variants per action | Best used when |
| :--- | :--- | :--- |
| `"coarse"` | `1` (default value, or `"\"sample\""` if unset) | First pass on large surfaces to map control flow fast |
| `"standard"` (default) | Up to `2` (bounded by remaining `max_actions` slots) | General archaeology with top AST literals seeded |
| `"fine"` | Up to `4` (bounded by remaining `max_actions` slots) | Small targets with multi-branch parameter validation |

Default representative classes emitted by `default_param_classes_for_hint` (based on parameter type hints):
- **Integers** (`int`, `i32`, `i64`, `u32`, `u64`, `usize`, `isize`): `negative` (`-1`), `zero` (`0`), `positive_small` (`1`), `boundary_max` (`2147483647`).
- **Booleans** (`bool`): `false` (`false`), `true` (`true`).
- **Strings / other**: `empty` (`""`), `valid_token` (`"token_alpha"`), `malformed` (`"!@#$%"`).

## 4. AST-Extracted Magic Literal Seeding

Black-box Wp-method probing and edge coverage cannot guess magic constants such as `if code == 847291:` or `if role == "superadmin":`.
- `undocy_propose_alphabet` pulls up to `4` literal constants per parameter from the target/action AST and labels them `lit_<sanitized>` (alphanumeric + `_`, truncated to 16 chars).
- `lit_*` classes are sorted **before** generic type classes so magic-value guards enter `Σ` immediately under `standard` and `fine`.
- Inspect `pruned_count` in the `undocy_propose_alphabet` response: if non-zero, raise `max_actions` selectively or manually keep critical `lit_*` entries inside `alphabet_override`.
- **Secret hygiene:** Never embed real credentials from local `.env*` files as `sample_value` literals; Undocy strictly excludes real `.env*`/`.pem`/`.key` files (only `.env.example`, `.env.sample`, `.env.template` are parsed for config drift), and `alphabet_override` should only use synthetic test values.

## 5. `ActionSpec` Shape for `alphabet_override`

Each entry in `alphabet_override` enforces strict schema (`additionalProperties: false`):
- `name`: unique action identifier in `Σ`.
- `entrypoint`: callable, method, or route invoked by the target driver.
- `params`: list of `{ name, class_label, sample_value }` (`sample_value` is a JSON literal string).
- `tags`: subset of `["auth", "privileged", "idempotent", "mutating", "revoke_auth", "read_only"]`. Setting `auth` and `idempotent` explicitly ensures `undocy_hunt_anomalies` does not rely solely on name heuristics.
- `refined_from`: optional parent action name (populated automatically by CEGAR splits).

## 6. CEGAR Parameter Splitting via `undocy_refine_abstraction`

When a coarse action hides a parameter-dependent branch (e.g., `withdraw` succeeds for `<= 1000` and fails for `> 1000`), split that single action instead of expanding the entire alphabet:

```json
{
  "session_id": "<session_id>",
  "action": "withdraw",
  "split_predicates": [
    {
      "param_name": "amount",
      "class_label": "small",
      "expression": "<= 1000",
      "sample_value": "100"
    },
    {
      "param_name": "amount",
      "class_label": "large",
      "expression": "> 1000",
      "sample_value": "2500"
    }
  ],
  "resume_budget": 2500
}
```

Validation and behavior rules:
- `split_predicates` must be non-empty; every predicate requires non-empty `param_name` and `class_label`.
- Duplicate `class_label` values or duplicate `(param_name, expression)` pairs are rejected.
- `resume_budget` must be within `100..=100000` (default `2500`).
- Each predicate replaces `action` with `<action>__<class_label>` (inheriting `entrypoint` and `tags`, setting `refined_from` to the base action name) and leaves all other actions unchanged.
- At the MCP handler layer, `undocy_refine_abstraction` re-runs learning with the refined `alphabet_override` using the prior session's `oracle` and `quarantine_mode` (timeout `15000` ms) and returns a new `session_id`, `created_actions`, `updated_states_count`, `resolved_nondeterminism`, `new_coverage_pct`, and `resource_uri`.
- If `nondeterministic_edges` persist after splitting all relevant parameters, test the sequence with `undocy_probe_trace(..., repeat_flakiness_check=5)` to separate real timing/random flakiness from unmodeled inputs.

## 7. Choosing `quarantine_mode`: `strict` vs `allow_loopback`

| Mode | Filesystem Writes & Subprocesses | Outbound Network | When to use |
| :--- | :--- | :--- | :--- |
| `"strict"` (default) | Blocked / redirected | 100% blocked | Python classes/modules, pure Rust binaries, anything touching unknown side effects |
| `"allow_loopback"` | Blocked / redirected | Permits `127.0.0.0/8`, `::1`, and `localhost`; blocks external egress | Local HTTP/IPC targets (`python_http_app`, `rust_http_service`) or targets whose static hints show `127.0.0.1` |

`undocy_propose_alphabet` returns `quarantine_policy` (`mode`, `native_extension_risk`, `reasons`). Always default to `"strict"` unless the target genuinely requires loopback IPC/HTTP, and check `undocy_quarantine_audit` after every run.

## 8. Fusing Learned Sessions into Centralized Hub Reports

After learning converged models for Python/Rust targets, call `undocy_export_report(fuse_runtime_sessions=true)` (or `undocy_analyze_wiring(fuse_runtime_sessions=true)`). Undocy fuses live coverage and state-model summaries into `WIRING_GRAPH.md`, `STATE_MODELS.md`, `index.html`, and `project_graph_ir.json` strictly under `UNDOCY_WORKSPACE_HOME` (defaults to `<undocy_install_root>/workspaces/`, falling back to `%USERPROFILE%\Undocy-Workspaces` on Windows or `$HOME/Undocy-Workspaces` on Linux only if read-only, then OS temp dir) without writing any files into the scanned repository.
