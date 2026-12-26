//! Correctness pillar dossier entries covering concurrency, resources,
//! runtime invariants, async effects, and language-level defect patterns.

use ur_core::Pillar;

use crate::RawDossier;

/// Curated dossiers for `CONC-*`, `RES-*`, `INV-*`, `EFF-*`, and `BUG-*` rules.
pub(crate) const ENTRIES: &[RawDossier] = &[
    RawDossier {
        rule_id: "CONC-001",
        title: "Potential AB-BA Deadlock from Inconsistent Lock Ordering",
        cwe: Some("CWE-833"),
        pillar: Pillar::Correctness,
        root_cause: "Two or more execution paths acquire the same pair of locks in opposite orders \
                     (Thread 1 locks A then B while Thread 2 locks B then A). Neither Rust's borrow \
                     checker nor Python's GIL prevents lock-order inversion: Rust's `Mutex` guarantees \
                     data-race freedom, not deadlock freedom, and Python releases or re-acquires locks \
                     across bytecode boundaries and I/O calls.",
        blast_radius: "Participating threads block indefinitely, halting request workers, background \
                       schedulers, or entire services until external restart. Under burst load, blocked \
                       waiters pile up behind either lock and exhaust thread pools, file descriptors, \
                       and upstream timeouts.",
        real_world_casualties: "Lock-order inversion deadlocks are a classic cause of silent production \
                                outages and hung worker fleets in databases, caches, telemetry pipelines, and \
                                multi-threaded microservices, often surfacing only under rare timing \
                                interleavings during peak traffic.",
        safe_fix_pattern: "Establish a single global partial order over locks and acquire them in strictly \
                           ascending order everywhere. Where possible, narrow critical sections so only \
                           one lock is held at a time, extract data into local owned values before locking \
                           the next resource, or use atomic lock-free structures / message-passing channels \
                           to eliminate nested locking altogether.",
        references: &[
            "https://cwe.mitre.org/data/definitions/833.html",
            "https://doc.rust-lang.org/std/sync/struct.Mutex.html",
            "https://docs.python.org/3/library/threading.html#lock-objects",
        ],
    },
    RawDossier {
        rule_id: "CONC-002",
        title: "Synchronous Lock Guard Held Across Async `.await` Point",
        cwe: Some("CWE-833 / CWE-667"),
        pillar: Pillar::Correctness,
        root_cause: "A blocking mutex guard (`std::sync::MutexGuard` or `RwLockReadGuard` / \
                     `RwLockWriteGuard`) remains alive across an `.await` suspension point inside an \
                     `async fn`. Because the executor may suspend the task and schedule another task \
                     on the same OS thread that tries to lock the same mutex, a single worker thread \
                     can deadlock against itself. On work-stealing executors, holding non-`Send` guards \
                     also breaks task portability.",
        blast_radius: "Self-deadlock of async worker threads, severe tail-latency spikes across unrelated \
                       concurrent requests sharing the executor pool, and full service stalls when all \
                       executor workers block waiting for a suspended task that can never resume.",
        real_world_casualties: "Holding synchronous lock guards across `.await` is among the most frequent \
                                concurrency bugs in async Rust services, routinely causing load-dependent \
                                freezes and cascading timeout storms in RPC gateways and network proxies.",
        safe_fix_pattern: "Scope synchronous locks tightly inside a bare block so the guard drops before \
                           any `.await`, cloning or extracting only the minimal owned data needed for the \
                           async operation. If a lock must legitimately remain held across `.await`, use \
                           an async-aware mutex (such as `tokio::sync::Mutex`) and document the lock \
                           order to prevent deadlock.",
        references: &[
            "https://cwe.mitre.org/data/definitions/833.html",
            "https://cwe.mitre.org/data/definitions/667.html",
            "https://tokio.rs/tokio/tutorial/shared-state",
        ],
    },
    RawDossier {
        rule_id: "RES-001",
        title: "Resource Leak from Unmanaged Handle Lifetime",
        cwe: Some("CWE-404 / CWE-772"),
        pillar: Pillar::Correctness,
        root_cause: "A Python file handle, socket, database connection, lock, or subprocess stream is \
                     opened without a `with` context manager (or guaranteed `try`/`finally` cleanup). \
                     Python's reference-counting collector closes objects deterministically only on \
                     CPython when no reference cycle exists; exceptions, tracebacks holding frame \
                     locals, alternative runtimes (PyPy), and circular references delay or prevent \
                     timely release.",
        blast_radius: "Progressive exhaustion of OS file descriptors (`EMFILE`), database connection \
                       pools, ephemeral ports, or locked files on Windows (preventing rename/delete \
                       operations). Buffered writes may also stay unflushed or be lost on process exit.",
        real_world_casualties: "Unmanaged handle leaks routinely trigger gradual production degradation, \
                                connection-pool starvation, and 'too many open files' crashes in long-running \
                                web workers, data-ingestion daemons, and test runners—often escaping short \
                                unit tests.",
        safe_fix_pattern: "Wrap every acquirable resource in a `with` / `async with` statement (using \
                           `contextlib.ExitStack` / `AsyncExitStack` when managing a dynamic collection of \
                           handles). For custom resource classes, implement `__enter__`/`__exit__` (or \
                           `__aenter__`/`__aexit__`) rather than relying on `__del__` finalizers.",
        references: &[
            "https://cwe.mitre.org/data/definitions/404.html",
            "https://cwe.mitre.org/data/definitions/772.html",
            "https://docs.python.org/3/reference/compound_stmts.html#with",
        ],
    },
    RawDossier {
        rule_id: "INV-DIV-001",
        title: "Unchecked Division or Modulo by Possibly Zero Denominator",
        cwe: Some("CWE-369"),
        pillar: Pillar::Correctness,
        root_cause: "An arithmetic division (`/`, `//`) or remainder (`%`) executes with a denominator \
                     whose value domain includes `0` along a reachable control-flow path. In Python, \
                     this raises `ZeroDivisionError`; in Rust integer arithmetic, it panics (or aborts \
                     if `panic = \"abort\"`), while floating-point division yields `inf`/`NaN` that \
                     silently poisons downstream scoring, physics, or financial calculations.",
        blast_radius: "Request crashes or process panics on edge-case inputs (empty collections, zero \
                       elapsed durations, zero totals), denial of service via crafted parameters, or \
                       corrupted numeric outputs when `NaN`/`inf` propagates into persistence or UI.",
        real_world_casualties: "Divide-by-zero defects frequently cause availability outages in analytics \
                                pipelines, rate limiters, telemetry aggregators, and billing estimators \
                                whenever traffic drops to zero or an empty input cohort bypasses an implicit \
                                non-empty assumption.",
        safe_fix_pattern: "Guard the denominator explicitly before dividing (`if denom == 0: ...` in Python; \
                           `checked_div`/`checked_rem` returning `Option` in Rust) and define the domain \
                           semantics for zero (returning an explicit validation error, `None`, or a \
                           mathematically justified fallback). Encode non-zero invariants via types such as \
                           `std::num::NonZeroUsize` where applicable.",
        references: &[
            "https://cwe.mitre.org/data/definitions/369.html",
            "https://doc.rust-lang.org/std/num/struct.NonZero.html",
        ],
    },
    RawDossier {
        rule_id: "INV-IDX-001",
        title: "Unchecked Indexing or Slicing Outside Verified Bounds",
        cwe: Some("CWE-125 / CWE-787"),
        pillar: Pillar::Correctness,
        root_cause: "A sequence, slice, or buffer is indexed directly (`xs[i]`) using an index not \
                     proven to satisfy `0 <= i < len(xs)`. In safe Rust, out-of-bounds indexing panics \
                     immediately instead of reading invalid memory, whereas in `unsafe` Rust or FFI \
                     buffers (`get_unchecked`, raw pointer offsets) it causes memory-corruption UB. \
                     In Python, positive overflow raises `IndexError`, while unintended negative indices \
                     silently wrap around to the end of the sequence.",
        blast_radius: "Denial of service via panics or unhandled `IndexError` crashes on malformed or \
                       empty inputs; silent logic corruption from negative index wraparound in Python; \
                       or out-of-bounds memory disclosure/corruption when paired with `unsafe` Rust or \
                       C/FFI extensions.",
        real_world_casualties: "Out-of-bounds reads and writes remain a leading source of memory-safety \
                                vulnerabilities in systems software and FFI layers, while unchecked indexing \
                                in safe Rust and Python services regularly causes crash loops on truncated \
                                protocol frames or empty query results.",
        safe_fix_pattern: "Prefer iterators, slice pattern matching, or bounds-checked accessors \
                           (`slice.get(i)` / `slice.first()` / `split_first()` in Rust; explicit `0 <= i < len(seq)` \
                           checks in Python when negative wraparound is not intended). Validate external \
                           offsets and lengths before indexing or slicing.",
        references: &[
            "https://cwe.mitre.org/data/definitions/125.html",
            "https://cwe.mitre.org/data/definitions/787.html",
            "https://doc.rust-lang.org/std/primitive.slice.html#method.get",
        ],
    },
    RawDossier {
        rule_id: "INV-NULL-001",
        title: "Unchecked Optional or `None` Value Dereference",
        cwe: Some("CWE-476"),
        pillar: Pillar::Correctness,
        root_cause: "A value whose type or data-flow analysis allows `None` (Python) or null raw \
                     pointers / `Option::None` (Rust) is dereferenced, accessed for attributes, or \
                     unwrapped without proving presence on all incoming paths. Optional return values \
                     from lookups (`dict.get`, `re.search`, `find`, ORM queries) are frequently assumed \
                     non-empty based on happy-path tests alone.",
        blast_radius: "Unhandled `AttributeError`/`TypeError` crashes in Python, process panics in Rust \
                       when unwrapping `None`, or undefined behavior and segmentation faults when \
                       dereferencing null raw pointers across `unsafe` or FFI boundaries.",
        real_world_casualties: "Null and optional-value dereferences are among the most widespread runtime \
                                defects across production software, causing request failures, crash-looping \
                                microservices, and remote denial-of-service defects whenever missing fields, \
                                deleted records, or partial payloads arrive.",
        safe_fix_pattern: "Handle absence explicitly at the boundary: use `if x is None: return ...` \
                           guards in Python (and enable strict `None` checking with mypy/pyright), and \
                           use `match`, `if let Some(v)`, `ok_or(...)?`, or combinators in Rust. For raw \
                           pointers in FFI, convert via `ptr.as_ref()` / `NonNull` after validating \
                           alignment and lifetime invariants.",
        references: &[
            "https://cwe.mitre.org/data/definitions/476.html",
            "https://doc.rust-lang.org/std/option/enum.Option.html",
        ],
    },
    RawDossier {
        rule_id: "EFF-ASYNC-BLOCK-001",
        title: "Blocking I/O or CPU-Heavy Call Inside Async Function",
        cwe: Some("CWE-400"),
        pillar: Pillar::Correctness,
        root_cause: "An `async fn` / `async def` invokes a synchronous blocking call (such as `std::fs`, \
                     `std::thread::sleep`, synchronous sockets, `requests.get`, or `time.sleep`) \
                     directly—possibly transitively through a helper callee. Cooperative async \
                     runtimes multiplex thousands of tasks onto a small thread pool (or a single event \
                     loop thread in Python `asyncio`); blocking inside a poll step prevents the \
                     executor from driving every other ready task on that thread.",
        blast_radius: "Event-loop starvation, soaring p99 latency across completely unrelated endpoints, \
                       missed heartbeat/health-check deadlines, false cascading timeouts, and eventual \
                       service unresponsiveness under modest concurrency.",
        real_world_casualties: "Transitive blocking calls inside async handlers are a frequent source of \
                                production latency collapses in Python `asyncio` and async Rust services \
                                because a single synchronous file read, DNS lookup, or sleep stalls the \
                                shared executor thread.",
        safe_fix_pattern: "Use native non-blocking async APIs (such as `tokio::fs`/async sockets in Rust \
                           or `asyncio.sleep`/`httpx.AsyncClient` in Python). When calling unavoidable \
                           blocking libraries or CPU-bound kernels, offload work to a bounded blocking \
                           pool (`tokio::task::spawn_blocking` in Rust; `asyncio.to_thread` or a bounded \
                           executor in Python).",
        references: &[
            "https://cwe.mitre.org/data/definitions/400.html",
            "https://docs.python.org/3/library/asyncio-dev.html#running-blocking-code",
            "https://tokio.rs/tokio/tutorial/spawning",
        ],
    },
    RawDossier {
        rule_id: "BUG-MUT-DEFAULT-001",
        title: "Mutable Default Argument Shared Across Python Calls",
        cwe: None,
        pillar: Pillar::Correctness,
        root_cause: "In Python's runtime execution model, default argument expressions in `def f(x=[])` \
                     are evaluated exactly once when the `def` statement creates the function object, \
                     not on each invocation. Binding a mutable object (`list`, `dict`, `set`, or mutable \
                     instance) stores a single shared reference inside `__defaults__` / `__kwdefaults__`, \
                     so mutations from one call leak into every subsequent call that omits the argument.",
        blast_radius: "Silent cross-request state contamination, unbounded memory growth as accumulated \
                       entries stay pinned on the function object for the process lifetime, flaky \
                       order-dependent tests, and authorization bugs if security filters or user lists \
                       persist across callers.",
        real_world_casualties: "Mutable default arguments are one of Python's most notorious language traps, \
                                causing subtle data-leakage bugs in web handlers, duplicated entries in batch \
                                processors, and nondeterministic CI failures when state bleeds between calls.",
        safe_fix_pattern: "Default optional mutable parameters to `None` and allocate a fresh container \
                           inside the function body (`def add(item, items=None): items = [] if items is None \
                           else items`). Where an empty immutable default suffices, prefer `tuple` or \
                           `frozenset`. In dataclasses, use `field(default_factory=list)`.",
        references: &[
            "https://docs.python.org/3/faq/programming.html#why-are-default-values-shared-between-objects",
            "https://docs.python.org/3/library/dataclasses.html#mutable-default-values",
        ],
    },
    RawDossier {
        rule_id: "BUG-GLOBAL-MUT-001",
        title: "Unsynchronized Global Mutable State (`static mut` / Module Global)",
        cwe: Some("CWE-362"),
        pillar: Pillar::Correctness,
        root_cause: "Mutable state lives at module or static lifetime without explicit synchronization. \
                     In Rust, `static mut` bypasses alias-XOR-mutability checking: creating concurrent \
                     shared references or mutable references to it is immediate undefined behavior \
                     (Rust 2024 restricts taking references to `static mut` for this reason). In Python, \
                     mutating module-level dicts/lists/globals across threads or async tasks introduces \
                     check-then-act races and hidden cross-request coupling.",
        blast_radius: "Data races and undefined behavior in Rust (torn reads, optimizer miscompilation, \
                       memory corruption), lost updates and inconsistent invariants under concurrency \
                       in Python, and order-dependent test failures caused by leaked global state.",
        real_world_casualties: "Improperly synchronized global state regularly causes intermittent \
                                race conditions, corrupted caches, and cross-tenant data bleed in concurrent \
                                servers, C/Rust libraries, and multi-worker Python applications.",
        safe_fix_pattern: "Pass explicit state references through function parameters or struct fields. \
                           When process-wide shared state is truly required in Rust, replace `static mut` \
                           with safe interior mutability (`OnceLock`, `LazyLock`, atomics with explicit \
                           ordering, or `Mutex`/`RwLock`). In Python, guard shared mutable globals with \
                           `threading.Lock`, isolate request state with `contextvars.ContextVar`, or keep \
                           globals immutable.",
        references: &[
            "https://cwe.mitre.org/data/definitions/362.html",
            "https://doc.rust-lang.org/edition-guide/rust-2024/static-mut-references.html",
            "https://doc.rust-lang.org/std/sync/struct.LazyLock.html",
        ],
    },
    RawDossier {
        rule_id: "BUG-EXCEPT-SWALLOW-001",
        title: "Broad Exception Handler Silently Swallowing Failures",
        cwe: Some("CWE-396 / CWE-390"),
        pillar: Pillar::Correctness,
        root_cause: "A bare `except:`, broad `except Exception: pass`, or ignored `Err(_)` branch catches \
                     failures without logging, re-raising, or preserving error context. Broad Python \
                     bare `except:` blocks even intercept control-flow exceptions (`KeyboardInterrupt`, \
                     `SystemExit`, `GeneratorExit`), trapping termination signals and turning genuine \
                     programming errors (`TypeError`, `KeyError`) into silent corruption.",
        blast_radius: "Failed writes, authentication errors, broken invariants, or corrupted partial \
                       results masquerade as success. Root causes become invisible during incident \
                       response, allowing silent data loss to persist unnoticed until downstream audits \
                       or users report missing state.",
        real_world_casualties: "Silent error swallowing routinely turns minor recoverable bugs into \
                                prolonged outages and irreversible data-corruption incidents because \
                                monitoring, alerting, and rollback logic never observe the underlying failure.",
        safe_fix_pattern: "Catch only the narrowest concrete exception types you can legitimately recover \
                           from, preserve traceback/context (`raise ... from err` in Python; `Result` \
                           propagation with context in Rust), and emit structured diagnostics before any \
                           intentional fallback. Never swallow `BaseException` subclasses like \
                           `KeyboardInterrupt` or `SystemExit`.",
        references: &[
            "https://cwe.mitre.org/data/definitions/396.html",
            "https://cwe.mitre.org/data/definitions/390.html",
            "https://docs.python.org/3/tutorial/errors.html#handling-exceptions",
        ],
    },
    RawDossier {
        rule_id: "BUG-UNSAFE-001",
        title: "Rust `unsafe` Block Requiring Manual Soundness Proof",
        cwe: None,
        pillar: Pillar::Correctness,
        root_cause: "An `unsafe` block disables five compiler-enforced invariants (raw pointer \
                     dereference, calling `unsafe fn`/FFI, accessing `static mut`, implementing \
                     `unsafe trait`, and reading union fields) and shifts soundness verification onto \
                     the programmer. Any violated precondition—dangling pointer, unaligned read, \
                     aliasing `&mut`, uninitialized memory, or unwind across FFI—triggers immediate \
                     undefined behavior across the entire program, not only inside the block.",
        blast_radius: "Arbitrary memory corruption, optimizer-induced miscompilation, information \
                       disclosure, or exploitable vulnerabilities across safe code that trusts the \
                       unsound module's API boundary.",
        real_world_casualties: "Audits of the Rust ecosystem show that memory-safety vulnerabilities in \
                                Rust applications and crates arise overwhelmingly inside or at the boundary \
                                of `unsafe` blocks and FFI shims whose safety invariants were undocumented, \
                                violated by safe wrappers, or broken during later refactors.",
        safe_fix_pattern: "Eliminate `unsafe` whenever a safe standard-library abstraction suffices. If \
                           `unsafe` is required for FFI or measured performance, isolate it inside the \
                           smallest possible safe-encapsulated module, add a `// SAFETY:` comment proving \
                           every precondition, reject invalid inputs before entering `unsafe`, and test \
                           under Miri and sanitizers.",
        references: &[
            "https://doc.rust-lang.org/nomicon/",
            "https://doc.rust-lang.org/reference/unsafe-keyword.html",
            "https://rust-lang.github.io/unsafe-code-guidelines/",
        ],
    },
];
