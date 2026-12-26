//! Architecture, complexity, and hygiene dossier entries covering dependency
//! structure, layering, clones, panic/suppression hygiene, implicit state, and
//! cross-language bridge boundaries.

use ur_core::Pillar;

use crate::RawDossier;

/// Curated dossiers for `ARCH-*`, `LAYER-*`, `CLONE-*`, `SLOP-*`, `STATE-*`,
/// and `BRIDGE-*` rules.
pub(crate) const ENTRIES: &[RawDossier] = &[
    RawDossier {
        rule_id: "ARCH-CYCLE-001",
        title: "Circular Dependency Cycle Between Modules",
        cwe: None,
        pillar: Pillar::Architecture,
        root_cause: "Two or more modules form a strongly connected component in the import or \
                     dependency graph (A depends on B, directly or transitively, and B depends back \
                     on A). In Python, circular imports cause partially initialized module errors \
                     (`ImportError`/`AttributeError`) depending on import order; in Rust, cycles \
                     prevent clean crate decomposition, inflate incremental rebuild scope, and couple \
                     unrelated invariants.",
        blast_radius: "Fragile startup and import-order failures in Python; inability to reason about \
                       or unit-test modules in isolation; wider blast radius for every change because \
                       edits anywhere in the strongly connected component can invalidate the whole cycle.",
        real_world_casualties: "Cyclic module graphs routinely cause import-time production crashes after \
                                benign refactors in Python services and create tightly tangled monoliths \
                                that slow reviews, hide ownership boundaries, and resist modular extraction.",
        safe_fix_pattern: "Break the recommended cut edge using dependency inversion: extract shared \
                           value types, traits, or `Protocol` interfaces into a lower-level leaf module \
                           that both sides depend on, or move orchestration logic upward into a coordinator \
                           module so dependencies form a directed acyclic graph (DAG).",
        references: &[
            "https://en.wikipedia.org/wiki/Dependency_inversion_principle",
            "https://docs.python.org/3/reference/import.html",
        ],
    },
    RawDossier {
        rule_id: "LAYER-001",
        title: "Architectural Layer Boundary Violation",
        cwe: None,
        pillar: Pillar::Architecture,
        root_cause: "A lower-level or core module (such as `domain` or `application`) imports directly \
                     from a higher-level or outer-edge layer (such as `infra`, `cli`, or `mcp`), \
                     reversing the configured dependency direction. This typically happens when \
                     convenience helpers, concrete I/O clients, or CLI formatting types leak inward \
                     instead of sitting behind ports/interfaces.",
        blast_radius: "Core business logic becomes coupled to transport, CLI, database, or MCP details; \
                       pure unit tests start requiring I/O fixtures or environment setup; changing an \
                       adapter ripples into domain code and degrades architectural integrity across the \
                       repository.",
        real_world_casualties: "Gradual layer erosion is a primary cause of architectural drift in growing \
                                codebases, leading to brittle deployments where transport upgrades, schema \
                                changes, or new entry points unexpectedly break core domain workflows.",
        safe_fix_pattern: "Define minimal traits (Rust) or `Protocol`/abstract base interfaces (Python) \
                           inside the inner layer (`domain`/`application`), and implement those adapters \
                           in the outer layer (`infra`/`cli`/`mcp`). Wire concrete implementations at \
                           the composition root so arrows always point inward.",
        references: &[
            "https://en.wikipedia.org/wiki/Hexagonal_architecture_(software)",
            "https://en.wikipedia.org/wiki/Dependency_inversion_principle",
        ],
    },
    RawDossier {
        rule_id: "CLONE-001",
        title: "Structurally Duplicated Code Clone Cluster",
        cwe: None,
        pillar: Pillar::Complexity,
        root_cause: "Multiple functions share highly similar normalized token sequences (typically \
                     created via copy-paste and variable renaming). While superficially decoupled, \
                     the clones duplicate business rules, validation checks, or security sanitizers \
                     without sharing a single authoritative implementation.",
        blast_radius: "Bug fixes and security patches applied to one copy silently miss sibling clones, \
                       producing divergent behavior and re-opened defects across code paths that appear \
                       consistent during local review.",
        real_world_casualties: "Incomplete patching of duplicated parsing, authorization, or crypto \
                                helpers is a common pattern in regression bugs and security re-introductions \
                                where one endpoint is hardened while a copied sibling remains vulnerable.",
        safe_fix_pattern: "Consolidate genuine behavioral duplicates into one well-named shared helper \
                           parameterized over the differing policies or types. Leave code separate only \
                           when similarity is purely coincidental and the two concepts evolve for \
                           independent domain reasons; document that boundary clearly.",
        references: &[
            "https://en.wikipedia.org/wiki/Duplicate_code",
            "https://en.wikipedia.org/wiki/Don%27t_repeat_yourself",
        ],
    },
    RawDossier {
        rule_id: "SLOP-UNWRAP-001",
        title: "Unjustified `.unwrap()` Panic Site in Production Code",
        cwe: None,
        pillar: Pillar::Hygiene,
        root_cause: "A Rust `Option` or `Result` is unwrapped via bare `.unwrap()` outside test code, \
                     discarding recoverable error information and converting absence or failure into \
                     an unwinding panic (or immediate abort under `panic = \"abort\"`). Even when an \
                     invariant currently holds locally, future refactors can silently invalidate it \
                     with no failure context left in the panic message.",
        blast_radius: "Unexpected runtime crashes on edge-case inputs, malformed files, lock poisoning, \
                       or transient I/O errors; degraded availability in servers where a single request \
                       panic drops the connection or poisons shared mutexes.",
        real_world_casualties: "Bare `.unwrap()` calls on parsed payloads, regex captures, locks, or \
                                environment data have been a recurring trigger for panic-based outages and \
                                denial-of-service defects in Rust CLI tools and network services.",
        safe_fix_pattern: "Propagate errors cleanly with `?` and explicit error types, or handle absence \
                           with `match` / `if let` / `unwrap_or_else`. Reserve `.expect(\"concrete invariant\")` \
                           solely for mathematically proven invariants that cannot fail through external \
                           input, and enforce `#![deny(clippy::unwrap_used)]` on library and binary crates.",
        references: &[
            "https://doc.rust-lang.org/book/ch09-03-to-panic-or-not-to-panic.html",
            "https://rust-lang.github.io/rust-clippy/master/index.html#unwrap_used",
        ],
    },
    RawDossier {
        rule_id: "SLOP-SUPPRESS-001",
        title: "Broad Lint, Type, or Diagnostic Suppression",
        cwe: None,
        pillar: Pillar::Hygiene,
        root_cause: "Blanket suppression directives (`#[allow(warnings)]`, `#![allow(clippy::all)]`, \
                     bare `# type: ignore`, or `# noqa` without a specific rule code) silence static \
                     analyzers instead of resolving the underlying defect. Suppressing an entire \
                     category also hides newly introduced bugs added later in the same scope.",
        blast_radius: "Real type errors, security warnings, dead-code clues, and soundness lints go \
                       unreported during code review and CI, creating blind spots that accumulate \
                       technical debt and allow regressions to ship silently.",
        real_world_casualties: "Blanket warning suppressions frequently mask real defects—including \
                                unused error results, shadowed variables, and unsafe casts—when code \
                                evolves beneath an outdated ignore marker.",
        safe_fix_pattern: "Remove the suppression and fix the root cause. When a false positive or \
                           intentional exception is unavoidable, narrow the directive to the single \
                           exact rule code and smallest expression/line, and include a concise reason \
                           explaining why the invariant still holds.",
        references: &[
            "https://doc.rust-lang.org/rustc/lints/levels.html",
            "https://typing.python.org/en/latest/spec/directives.html#type-ignore",
        ],
    },
    RawDossier {
        rule_id: "SLOP-COMPLEX-001",
        title: "Excessive Cognitive or Cyclomatic Complexity",
        cwe: None,
        pillar: Pillar::Complexity,
        root_cause: "A single function mixes deep conditional nesting, repeated boolean branching, \
                     loop-carried flags, and multiple responsibilities, pushing cognitive complexity \
                     past maintainable comprehension limits. High branching explodes the number of \
                     independent execution paths that reviewers and tests must cover.",
        blast_radius: "Increased defect density in obscure branch combinations, brittle changes where \
                       fixing one path breaks another, incomplete test coverage, and slow code reviews \
                       that let subtle edge-case bugs slip through.",
        real_world_casualties: "Industry code-quality studies and defect audits consistently correlate \
                                deeply nested, high-complexity functions with elevated post-release bug \
                                rates, security logic flaws (such as missed authorization checks on one \
                                branch), and costly incident debugging.",
        safe_fix_pattern: "Flatten control flow with early returns and guard clauses, replace long \
                           flag-driven branches with explicit enums/state transitions or dispatch tables, \
                           and decompose cohesive sub-steps into focused pure helper functions with \
                           unit tests targeting boundary cases.",
        references: &[
            "https://en.wikipedia.org/wiki/Cyclomatic_complexity",
            "https://rust-lang.github.io/rust-clippy/master/index.html#cognitive_complexity",
        ],
    },
    RawDossier {
        rule_id: "STATE-001",
        title: "Fragile Implicit State Machine or Unsealed Lifecycle Flags",
        cwe: None,
        pillar: Pillar::Correctness,
        root_cause: "An object or workflow tracks mutually exclusive lifecycle phases using multiple \
                     independent booleans, optional fields, or unchecked string tags (for example \
                     `is_started`, `is_closed`, `has_error` simultaneously). Because the Cartesian \
                     product permits impossible combinations ('ghost states'), methods rely on ad-hoc \
                     checks that easily drift out of sync across branches.",
        blast_radius: "Illegal transitions (using a resource after close, skipping auth verification, \
                       double-committing or double-freeing logical state), inconsistent error recovery, \
                       and hard-to-reproduce bugs triggered only by unexpected event ordering.",
        real_world_casualties: "State-confusion and illegal-transition bugs are a recurring source of \
                                authentication bypasses, protocol parser failures, and double-processing \
                                defects in payment flows, async jobs, and connection pools.",
        safe_fix_pattern: "Make illegal states unrepresentable: model lifecycle phases as a single Rust \
                           `enum` whose variants own only the data valid in that phase (optionally using \
                           typestate transitions), or use explicit Python `Enum` + validated transition \
                           tables that reject disallowed `(state, event)` pairs with explicit errors.",
        references: &[
            "https://doc.rust-lang.org/book/ch06-01-defining-an-enum.html",
            "https://rust-unofficial.github.io/patterns/patterns/behavioural/newtype.html",
        ],
    },
    RawDossier {
        rule_id: "BRIDGE-001",
        title: "Unverified Cross-Language Bridge or FFI Boundary Contract",
        cwe: None,
        pillar: Pillar::Architecture,
        root_cause: "Calls across a Python-to-Rust boundary (such as PyO3, ctypes, or C ABI shims) \
                     cross two distinct memory, error, and concurrency models: Python relies on the \
                     GIL, dynamic typing, garbage collection, and exceptions, whereas Rust enforces \
                     static types, ownership, `Send`/`Sync`, and panic/Result semantics. Missing ABI \
                     checks, uncaught panics across `extern \"C\"`, invalid UTF-8/lifetime assumptions, \
                     or GIL misuse break contracts silently.",
        blast_radius: "Process aborts from panics unwinding across FFI, memory corruption or use-after-free \
                       on borrowed Python buffers, deadlocks from holding the GIL while acquiring Rust \
                       locks (or vice versa), and silent signature drift between Python wrappers and \
                       compiled native extensions.",
        real_world_casualties: "FFI and native-extension boundary defects regularly cause hard-to-diagnose \
                                interpreter crashes, segmentation faults, deadlocks, and security-relevant \
                                type-confusion bugs whenever wrapper signatures or lifetime rules drift from \
                                the native implementation.",
        safe_fix_pattern: "Validate types, buffer lengths, nullability, and encodings strictly at the \
                           bridge boundary; convert Rust errors into typed Python exceptions instead of \
                           panicking; release the GIL (`py.detach` / `allow_threads` depending on PyO3 \
                           version) only when no Python objects are touched while avoiding GIL/Mutex \
                           lock-order inversions; and keep bridge contract tests covering both sides.",
        references: &[
            "https://doc.rust-lang.org/nomicon/ffi.html",
            "https://pyo3.rs/",
            "https://docs.python.org/3/library/ctypes.html",
        ],
    },
];
