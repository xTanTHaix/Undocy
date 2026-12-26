//! Declarative pattern dossier entries matching `config/default_rules.toml`,
//! plus the fallback entry for custom `PAT-*` user rules.

use ur_core::Pillar;

use crate::RawDossier;

/// Fallback dossier returned for custom declarative `PAT-*` rules not listed
/// individually in [`ENTRIES`].
pub(crate) const FALLBACK_PATTERN: RawDossier = RawDossier {
    rule_id: "PAT-*",
    title: "Custom Declarative Pattern Rule Match",
    cwe: None,
    pillar: Pillar::Hygiene,
    root_cause: "Source code matched a repository-configured declarative AST/token pattern rule \
                 (`[[patterns]]` in configuration). Custom pattern rules capture project-specific \
                 banned APIs, unsafe idioms, deprecation invariants, or security policies that fall \
                 outside the built-in semantic analyzers.",
    blast_radius: "Depends on the matched policy rule configured in `default_rules.toml` or project \
                   overrides; review the finding's message, severity, and pillar to assess whether \
                   the violation carries security, correctness, or maintainability risk.",
    real_world_casualties: "Custom policy violations frequently reflect local footguns that already \
                            caused regressions, deprecated-API misuse, or security review findings \
                            within a codebase or organization.",
    safe_fix_pattern: "Read the finding message and replace the matched call or construct with the \
                       approved safe alternative defined by the repository's rule configuration. Add \
                       or update a dedicated dossier entry if the rule becomes permanent policy.",
    references: &["https://cheatsheetseries.owasp.org/"],
};

/// Curated dossiers for built-in `PAT-*` rules defined in `config/default_rules.toml`.
pub(crate) const ENTRIES: &[RawDossier] = &[
    RawDossier {
        rule_id: "PAT-PY-EVAL",
        title: "Dynamic Code Evaluation via Python `eval()`",
        cwe: Some("CWE-94"),
        pillar: Pillar::Security,
        root_cause: "Python's `eval()` parses and executes an arbitrary Python expression string in \
                     the caller's global and local namespaces at runtime. Filtering keywords or passing \
                     restricted `__builtins__` dicts does not create a sandbox: object-graph traversal \
                     through dunder attributes (`__class__`, `__mro__`, `__subclasses__`) escapes \
                     pure-Python restrictions reliably.",
        blast_radius: "Arbitrary code execution with full process privileges, allowing credential theft, \
                       file access, network pivoting, and complete compromise of the Python runtime \
                       whenever any part of the expression is influenced by untrusted input.",
        real_world_casualties: "Unsafe `eval()` usage in calculators, rule engines, templating utilities, \
                                and query filters is a well-known source of critical remote code execution \
                                findings in web services and data-processing pipelines.",
        safe_fix_pattern: "Use `ast.literal_eval()` when parsing literal Python data structures (strings, \
                           numbers, tuples, lists, dicts, booleans, `None`), or JSON decoding for data \
                           exchange. For legitimate expression languages, write a small explicit parser \
                           and evaluator over an allow-listed AST subset without invoking `eval()`.",
        references: &[
            "https://cwe.mitre.org/data/definitions/94.html",
            "https://docs.python.org/3/library/ast.html#ast.literal_eval",
        ],
    },
    RawDossier {
        rule_id: "PAT-PY-EXEC",
        title: "Dynamic Statement Execution via Python `exec()`",
        cwe: Some("CWE-94"),
        pillar: Pillar::Security,
        root_cause: "Python's `exec()` compiles and executes arbitrary statements—including imports, \
                     function definitions, and OS calls—mutating the supplied namespace at runtime. \
                     It completely bypasses static analysis, type checking, code review, and supply-chain \
                     verification; restricting globals/locals does not sandbox Python bytecode execution.",
        blast_radius: "Unrestricted arbitrary code execution inside the host process, runtime tampering \
                       with loaded modules or security checks, and severe difficulty auditing actual \
                       executed behavior during incident response.",
        real_world_casualties: "Dynamic `exec()` calls in plugin loaders, config evaluators, and notebook \
                                or automation runners routinely enable remote code execution and lateral \
                                compromise when external inputs or writable configs reach the statement string.",
        safe_fix_pattern: "Replace dynamic code generation with explicit dispatch dictionaries mapping \
                           allow-listed names to reviewed callables, declarative configuration formats \
                           (JSON/TOML), or structured data schemas. If extensibility is required, isolate \
                           untrusted workloads in an OS-level sandbox process with minimal permissions.",
        references: &[
            "https://cwe.mitre.org/data/definitions/94.html",
            "https://docs.python.org/3/library/functions.html#exec",
        ],
    },
    RawDossier {
        rule_id: "PAT-PY-PICKLE",
        title: "Arbitrary Code Execution Risk in `pickle.loads()`",
        cwe: Some("CWE-502"),
        pillar: Pillar::Security,
        root_cause: "Python's `pickle` format is a stack-based virtual machine whose opcode stream can \
                     import arbitrary modules and invoke callables via `__reduce__` during \
                     `pickle.loads()` / `pickle.load()`. There is no safe mode for deserializing \
                     untrusted pickle data; even custom `Unpickler.find_class` allow-lists are brittle \
                     against gadget chains.",
        blast_radius: "Immediate arbitrary code execution the moment crafted bytes are decoded from \
                       network sockets, HTTP bodies, caches (such as shared Redis instances), queues, \
                       or downloaded model artifacts.",
        real_world_casualties: "Untrusted `pickle` deserialization is one of the most heavily exploited \
                                Python vulnerability classes across web session stores, distributed task \
                                queues, and machine-learning model distribution workflows.",
        safe_fix_pattern: "Switch to safe data-only formats such as JSON, MessagePack, Protocol Buffers, \
                           or `safetensors` for numerical tensors. Reserve `pickle` strictly for trusted \
                           local data you both produced and fully control, and never accept pickled bytes \
                           over network or multi-tenant storage boundaries.",
        references: &[
            "https://cwe.mitre.org/data/definitions/502.html",
            "https://docs.python.org/3/library/pickle.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
        ],
    },
    RawDossier {
        rule_id: "PAT-PY-SHELL-TRUE",
        title: "Subprocess Invocation Risk (`shell=True` / Unchecked Argv)",
        cwe: Some("CWE-78"),
        pillar: Pillar::Security,
        root_cause: "Calling `subprocess.run()` (or sibling `subprocess` helpers) with `shell=True` \
                     or unvalidated command strings delegates parsing to the system shell (`/bin/sh` \
                     or `cmd.exe`). Any interpolated metacharacter breaks out of the intended argument \
                     position and executes attacker-chosen commands; platform quoting differences also \
                     make manual string escaping unreliable.",
        blast_radius: "OS command injection granting arbitrary execution under the Python service's \
                       identity, along with portability bugs and unexpected glob or environment-variable \
                       expansion even on benign filenames containing spaces or symbols.",
        real_world_casualties: "Unsafe `subprocess(..., shell=True)` patterns remain a staple root cause \
                                of command-injection vulnerabilities in Python web APIs, DevOps tooling, \
                                media converters, and CLI wrappers.",
        safe_fix_pattern: "Keep `shell=False` (the default) and pass a list of string arguments with an \
                           explicit executable name or absolute path (for example \
                           `subprocess.run([\"git\", \"status\", \"--\", path], shell=False, check=True)`). \
                           Avoid passing user-controlled strings as the command executable or option flags.",
        references: &[
            "https://cwe.mitre.org/data/definitions/78.html",
            "https://docs.python.org/3/library/subprocess.html#security-considerations",
        ],
    },
    RawDossier {
        rule_id: "PAT-RS-MEM-TRANSMUTE",
        title: "Type-Punning Safety Bypass via `std::mem::transmute`",
        cwe: Some("CWE-704"),
        pillar: Pillar::Correctness,
        root_cause: "`std::mem::transmute` reinterprets the raw bit pattern of one type as another \
                     checking only that their sizes match. It bypasses validity invariants (such as \
                     non-null references, valid `bool`/`char`/`enum` discriminants, UTF-8 validity, \
                     pointer provenance, initialized bytes, and struct layout stability across \
                     `#[repr(Rust)]` builds).",
        blast_radius: "Immediate undefined behavior causing optimizer miscompilation, silent memory \
                       corruption, type confusion across lifetimes or trait objects, out-of-bounds \
                       access, or exploitable vulnerabilities in otherwise safe Rust callers.",
        real_world_casualties: "Misused `transmute` calls—especially extending lifetimes, casting between \
                                enums or structs with unguaranteed layouts, or manufacturing references from \
                                uninitialized bytes—are a frequent source of soundness bugs caught in Rust \
                                crate audits and Miri testing.",
        safe_fix_pattern: "Use safe standard conversions (`From`/`Into`, `TryFrom`/`TryInto`, \
                           `to_ne_bytes`/`from_ne_bytes`, `str::from_utf8`, `as` casts for primitive \
                           numbers, or `bytemuck`-style trait-checked casts). If `transmute` is truly \
                           unavoidable, enforce `#[repr(C)]`/`#[repr(transparent)]`, document every bit \
                           validity invariant with `// SAFETY:`, and verify with Miri.",
        references: &[
            "https://cwe.mitre.org/data/definitions/704.html",
            "https://doc.rust-lang.org/std/mem/fn.transmute.html",
            "https://doc.rust-lang.org/nomicon/transmutes.html",
        ],
    },
    RawDossier {
        rule_id: "PAT-RS-UNWRAP",
        title: "Bare `.unwrap()` Call Detected by Declarative Pattern",
        cwe: None,
        pillar: Pillar::Hygiene,
        root_cause: "A bare `.unwrap()` call terminates the current thread or task with a generic \
                     panic message whenever an `Option` is `None` or a `Result` is `Err`. Unlike `?` \
                     or `.expect(\"reason\")`, it communicates no proof of why failure is impossible \
                     and loses structured error context.",
        blast_radius: "Runtime panics under unexpected input, lock poisoning, I/O errors, or future \
                       code changes that invalidate implicit assumptions; degraded service stability \
                       and harder post-mortem diagnostics.",
        real_world_casualties: "Unchecked `.unwrap()` calls in library and service paths are among the \
                                most common causes of avoidable panic crashes and availability regressions \
                                in production Rust binaries.",
        safe_fix_pattern: "Propagate errors with `?` and explicit error types, provide safe defaults \
                           with `unwrap_or` / `unwrap_or_else`, or match explicitly. Use \
                           `.expect(\"concrete invariant\")` only where impossibility is structurally \
                           guaranteed (or inside `#[cfg(test)]` modules).",
        references: &[
            "https://doc.rust-lang.org/book/ch09-03-to-panic-or-not-to-panic.html",
            "https://rust-lang.github.io/rust-clippy/master/index.html#unwrap_used",
        ],
    },
    RawDossier {
        rule_id: "PAT-RS-TODO",
        title: "Unfinished `todo!()` Macro Left in Codebase",
        cwe: None,
        pillar: Pillar::Hygiene,
        root_cause: "A `todo!()` placeholder macro remains in reachable code. In Rust, `todo!()` \
                     type-checks as the never type `!` so unfinished branches compile cleanly, yet \
                     executing that branch unconditionally panics at runtime.",
        blast_radius: "Guaranteed runtime panic and request/process crash whenever execution hits \
                       the unfinished branch—often rare error handling, alternate enum variants, or \
                       edge-case configurations missed by happy-path smoke tests.",
        real_world_casualties: "Unimplemented placeholder branches accidentally merged into production \
                                code routinely cause sudden crash-looping bugs as soon as real user data \
                                or upgraded protocol variants traverse the incomplete path.",
        safe_fix_pattern: "Implement the complete logic before merging, or return an explicit \
                           recoverable error variant (such as `Err(Error::UnsupportedFeature(...))`) if a \
                           capability is intentionally deferred. Enable `clippy::todo = \"deny\"` in CI \
                           to prevent unfinished macros from shipping.",
        references: &[
            "https://doc.rust-lang.org/std/macro.todo.html",
            "https://rust-lang.github.io/rust-clippy/master/index.html#todo",
        ],
    },
];
