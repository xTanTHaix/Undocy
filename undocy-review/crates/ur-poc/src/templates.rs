//! Deterministic read-only PoC witness script templates for built-in and fallback rules.

use ur_core::{Language, PocWitness};

use crate::sanitize::{
    escape_py_str, escape_rs_str, infer_language, sanitize_inline, witness_fingerprint,
};

/// Canonical sorted list of rule IDs that have dedicated witness templates.
pub(crate) const SUPPORTED_RULES: &[&str] = &[
    "BUG-MUT-DEFAULT-001",
    "CONC-001",
    "CONC-002",
    "EFF-ASYNC-BLOCK-001",
    "INV-DIV-001",
    "INV-IDX-001",
    "INV-NULL-001",
    "PAT-PY-EVAL",
    "PAT-PY-EXEC",
    "PAT-PY-PICKLE",
    "PAT-PY-SHELL-TRUE",
    "RES-001",
    "SEC-CMDI-001",
    "SEC-DESER-001",
    "SEC-PATH-001",
    "SEC-SQLI-001",
    "SEC-TIMING-001",
    "SEC-XSS-001",
];

/// Immutable metadata bundled while assembling a [`PocWitness`].
struct WitnessSpec {
    rule_id: String,
    language: Language,
    title: String,
    safe_to_execute: bool,
    rationale: String,
    expected_signal: String,
    fingerprint: String,
    body: String,
}

/// Builds a deterministic [`PocWitness`] without executing any external code or process.
pub(crate) fn build_witness(file_path: &str, rule_id: &str, line: u32) -> PocWitness {
    let inferred_lang = infer_language(file_path);
    let trimmed_rule = rule_id.trim();
    let upper_rule = trimmed_rule.to_ascii_uppercase();
    let safe_file = sanitize_inline(file_path);
    let py_file = escape_py_str(file_path);
    let rs_file = escape_rs_str(file_path);

    let fp_for =
        |rule_key: &str, lang: Language| witness_fingerprint(rule_key, lang, file_path, line);

    let spec = match upper_rule.as_str() {
        "BUG-MUT-DEFAULT-001" => spec_mut_default(fp_for("BUG-MUT-DEFAULT-001", Language::Python)),
        "INV-DIV-001" => spec_inv_div(inferred_lang, fp_for("INV-DIV-001", inferred_lang)),
        "INV-IDX-001" => spec_inv_idx(inferred_lang, fp_for("INV-IDX-001", inferred_lang)),
        "INV-NULL-001" => spec_inv_null(inferred_lang, fp_for("INV-NULL-001", inferred_lang)),
        "EFF-ASYNC-BLOCK-001" => {
            spec_async_block(inferred_lang, fp_for("EFF-ASYNC-BLOCK-001", inferred_lang))
        }
        "SEC-TIMING-001" => spec_timing(inferred_lang, fp_for("SEC-TIMING-001", inferred_lang)),
        "RES-001" => spec_res_leak(inferred_lang, fp_for("RES-001", inferred_lang)),
        "SEC-SQLI-001" => spec_sqli(
            inferred_lang,
            &py_file,
            &rs_file,
            fp_for("SEC-SQLI-001", inferred_lang),
        ),
        "SEC-CMDI-001" => spec_cmdi(
            inferred_lang,
            &py_file,
            &rs_file,
            fp_for("SEC-CMDI-001", inferred_lang),
        ),
        "SEC-PATH-001" => spec_path_traversal(
            inferred_lang,
            &py_file,
            &rs_file,
            fp_for("SEC-PATH-001", inferred_lang),
        ),
        "SEC-XSS-001" => spec_xss(
            inferred_lang,
            &py_file,
            &rs_file,
            fp_for("SEC-XSS-001", inferred_lang),
        ),
        "SEC-DESER-001" => spec_deser(
            inferred_lang,
            &py_file,
            &rs_file,
            fp_for("SEC-DESER-001", inferred_lang),
        ),
        "CONC-001" => spec_conc_deadlock(
            inferred_lang,
            &py_file,
            &rs_file,
            fp_for("CONC-001", inferred_lang),
        ),
        "CONC-002" => spec_conc_lock_across_wait(
            inferred_lang,
            &py_file,
            &rs_file,
            fp_for("CONC-002", inferred_lang),
        ),
        "PAT-PY-EVAL" => spec_py_eval(&py_file, fp_for("PAT-PY-EVAL", Language::Python)),
        "PAT-PY-EXEC" => spec_py_exec(&py_file, fp_for("PAT-PY-EXEC", Language::Python)),
        "PAT-PY-PICKLE" => spec_py_pickle(&py_file, fp_for("PAT-PY-PICKLE", Language::Python)),
        "PAT-PY-SHELL-TRUE" => {
            spec_py_shell_true(&py_file, fp_for("PAT-PY-SHELL-TRUE", Language::Python))
        }
        _ => spec_fallback(
            inferred_lang,
            trimmed_rule,
            &safe_file,
            line,
            &py_file,
            &rs_file,
            fp_for(trimmed_rule, inferred_lang),
        ),
    };

    let header = match spec.language {
        Language::Python => format_py_header(
            &spec.rule_id,
            &safe_file,
            line,
            spec.safe_to_execute,
            &spec.fingerprint,
            &spec.expected_signal,
        ),
        Language::Rust => format_rs_header(
            &spec.rule_id,
            &safe_file,
            line,
            spec.safe_to_execute,
            &spec.fingerprint,
            &spec.expected_signal,
        ),
    };
    let script = format!("{header}{}\n", spec.body);

    PocWitness {
        rule_id: spec.rule_id,
        language: spec.language,
        file_path: safe_file,
        line,
        title: spec.title,
        safe_to_execute: spec.safe_to_execute,
        rationale: spec.rationale,
        script,
        expected_signal: spec.expected_signal,
    }
}

fn format_py_header(
    safe_rule: &str,
    safe_file: &str,
    line: u32,
    safe_to_execute: bool,
    fingerprint: &str,
    expected_signal: &str,
) -> String {
    format!(
        "# undocy-review PoC witness (READ-ONLY TEMPLATE; not executed automatically)\n\
         # Rule: {safe_rule}\n\
         # Target: {safe_file}:{line}\n\
         # Safe-to-execute: {safe_to_execute}\n\
         # Witness-ID: {fingerprint}\n\
         # Expected signal: {expected_signal}\n\n"
    )
}

fn format_rs_header(
    safe_rule: &str,
    safe_file: &str,
    line: u32,
    safe_to_execute: bool,
    fingerprint: &str,
    expected_signal: &str,
) -> String {
    format!(
        "// undocy-review PoC witness (READ-ONLY TEMPLATE; not executed automatically)\n\
         // Rule: {safe_rule}\n\
         // Target: {safe_file}:{line}\n\
         // Safe-to-execute: {safe_to_execute}\n\
         // Witness-ID: {fingerprint}\n\
         // Expected signal: {expected_signal}\n\n"
    )
}

fn spec_mut_default(fingerprint: String) -> WitnessSpec {
    WitnessSpec {
        rule_id: "BUG-MUT-DEFAULT-001".to_string(),
        language: Language::Python,
        title: "Mutable default argument shares state across calls".to_string(),
        safe_to_execute: true,
        rationale: "Pure in-memory Python check demonstrating that default mutable containers are created once at definition time and reused across calls.".to_string(),
        expected_signal: "Stdout contains WITNESS_TRIGGERED: shared mutable default container ['a', 'b']".to_string(),
        fingerprint,
        body: [
            "def append_item(item, bucket=[]):",
            "    bucket.append(item)",
            "    return bucket",
            "",
            "",
            "def main() -> None:",
            "    first = append_item(\"a\")",
            "    second = append_item(\"b\")",
            "    assert first is second and second == [\"a\", \"b\"], f\"unexpected state: {second!r}\"",
            "    print(f\"WITNESS_TRIGGERED: shared mutable default container {second!r}\")",
            "",
            "",
            "if __name__ == \"__main__\":",
            "    main()",
            "# Safe fix: default to None and allocate a fresh container inside the function body.",
        ]
        .join("\n"),
    }
}

fn spec_inv_div(language: Language, fingerprint: String) -> WitnessSpec {
    match language {
        Language::Python => WitnessSpec {
            rule_id: "INV-DIV-001".to_string(),
            language,
            title: "Unchecked division by zero".to_string(),
            safe_to_execute: true,
            rationale: "Pure in-memory arithmetic check showing that an unguarded zero divisor raises ZeroDivisionError.".to_string(),
            expected_signal: "Stdout contains WITNESS_TRIGGERED: ZeroDivisionError on divisor=0".to_string(),
            fingerprint,
            body: [
                "def ratio(numerator: int, denominator: int) -> float:",
                "    return numerator / denominator",
                "",
                "",
                "def main() -> None:",
                "    try:",
                "        ratio(10, 0)",
                "    except ZeroDivisionError:",
                "        print(\"WITNESS_TRIGGERED: ZeroDivisionError on divisor=0\")",
                "        return",
                "    raise AssertionError(\"expected ZeroDivisionError for denominator=0\")",
                "",
                "",
                "if __name__ == \"__main__\":",
                "    main()",
                "# Safe fix: guard denominator == 0 before dividing and return an error or explicit fallback.",
            ]
            .join("\n"),
        },
        Language::Rust => WitnessSpec {
            rule_id: "INV-DIV-001".to_string(),
            language,
            title: "Unchecked division by zero".to_string(),
            safe_to_execute: true,
            rationale: "Pure in-memory arithmetic check catching an integer division-by-zero panic via std::panic::catch_unwind.".to_string(),
            expected_signal: "Stdout contains WITNESS_TRIGGERED: panic on zero divisor".to_string(),
            fingerprint,
            body: [
                "fn ratio(numerator: i64, denominator: i64) -> i64 {",
                "    numerator / denominator",
                "}",
                "",
                "fn main() {",
                "    let denominator = std::hint::black_box(0_i64);",
                "    let outcome = std::panic::catch_unwind(|| ratio(10, denominator));",
                "    assert!(outcome.is_err(), \"expected panic for zero divisor\");",
                "    println!(\"WITNESS_TRIGGERED: panic on zero divisor\");",
                "}",
                "// Safe fix: use checked_div() and handle None explicitly (harness requires panic=unwind).",
            ]
            .join("\n"),
        },
    }
}

fn spec_inv_idx(language: Language, fingerprint: String) -> WitnessSpec {
    match language {
        Language::Python => WitnessSpec {
            rule_id: "INV-IDX-001".to_string(),
            language,
            title: "Unchecked sequence index out of bounds".to_string(),
            safe_to_execute: true,
            rationale: "Pure in-memory list access showing that indexing at len(items) raises IndexError without bounds checking.".to_string(),
            expected_signal: "Stdout contains WITNESS_TRIGGERED: IndexError at idx=3 for len=3".to_string(),
            fingerprint,
            body: [
                "def element_at(items: list[int], index: int) -> int:",
                "    return items[index]",
                "",
                "",
                "def main() -> None:",
                "    items = [1, 2, 3]",
                "    idx = len(items)",
                "    try:",
                "        element_at(items, idx)",
                "    except IndexError:",
                "        print(f\"WITNESS_TRIGGERED: IndexError at idx={idx} for len={len(items)}\")",
                "        return",
                "    raise AssertionError(\"expected IndexError for out-of-bounds index\")",
                "",
                "",
                "if __name__ == \"__main__\":",
                "    main()",
                "# Safe fix: validate 0 <= index < len(items) before indexing.",
            ]
            .join("\n"),
        },
        Language::Rust => WitnessSpec {
            rule_id: "INV-IDX-001".to_string(),
            language,
            title: "Unchecked sequence index out of bounds".to_string(),
            safe_to_execute: true,
            rationale: "Pure in-memory slice access catching an out-of-bounds panic at index == slice.len() via std::panic::catch_unwind.".to_string(),
            expected_signal: "Stdout contains WITNESS_TRIGGERED: index out of bounds panic at idx=3".to_string(),
            fingerprint,
            body: [
                "fn element_at(items: &[i32], index: usize) -> i32 {",
                "    items[index]",
                "}",
                "",
                "fn main() {",
                "    let items = [1_i32, 2, 3];",
                "    let idx = std::hint::black_box(items.len());",
                "    let outcome = std::panic::catch_unwind(|| element_at(&items, idx));",
                "    assert!(outcome.is_err(), \"expected panic for out-of-bounds index\");",
                "    println!(\"WITNESS_TRIGGERED: index out of bounds panic at idx={idx}\");",
                "}",
                "// Safe fix: use items.get(index) and handle None explicitly (harness requires panic=unwind).",
            ]
            .join("\n"),
        },
    }
}

fn spec_inv_null(language: Language, fingerprint: String) -> WitnessSpec {
    match language {
        Language::Python => WitnessSpec {
            rule_id: "INV-NULL-001".to_string(),
            language,
            title: "Unchecked None dereference".to_string(),
            safe_to_execute: true,
            rationale: "Pure in-memory optional check showing that calling a method on None without a guard raises AttributeError.".to_string(),
            expected_signal: "Stdout contains WITNESS_TRIGGERED: AttributeError dereferencing None".to_string(),
            fingerprint,
            body: [
                "from typing import Optional",
                "",
                "",
                "def normalize(value: Optional[str]) -> str:",
                "    return value.strip()  # type: ignore[union-attr]",
                "",
                "",
                "def main() -> None:",
                "    try:",
                "        normalize(None)",
                "    except AttributeError:",
                "        print(\"WITNESS_TRIGGERED: AttributeError dereferencing None\")",
                "        return",
                "    raise AssertionError(\"expected AttributeError for None dereference\")",
                "",
                "",
                "if __name__ == \"__main__\":",
                "    main()",
                "# Safe fix: guard `if value is None:` before accessing attributes or methods.",
            ]
            .join("\n"),
        },
        Language::Rust => WitnessSpec {
            rule_id: "INV-NULL-001".to_string(),
            language,
            title: "Unchecked Option::None dereference".to_string(),
            safe_to_execute: true,
            rationale: "Pure in-memory Option check catching an unconditional expect() panic on None via std::panic::catch_unwind.".to_string(),
            expected_signal: "Stdout contains WITNESS_TRIGGERED: panic dereferencing None Option".to_string(),
            fingerprint,
            body: [
                "fn require_label(value: Option<&str>) -> &str {",
                "    value.expect(\"missing optional label\")",
                "}",
                "",
                "fn main() {",
                "    let value: Option<&str> = std::hint::black_box(None);",
                "    let outcome = std::panic::catch_unwind(|| require_label(value));",
                "    assert!(outcome.is_err(), \"expected panic for None dereference\");",
                "    println!(\"WITNESS_TRIGGERED: panic dereferencing None Option\");",
                "}",
                "// Safe fix: handle None via match, if let, or ok_or(...) (harness requires panic=unwind).",
            ]
            .join("\n"),
        },
    }
}

fn spec_async_block(language: Language, fingerprint: String) -> WitnessSpec {
    match language {
        Language::Python => WitnessSpec {
            rule_id: "EFF-ASYNC-BLOCK-001".to_string(),
            language,
            title: "Blocking call stalls async event loop".to_string(),
            safe_to_execute: true,
            rationale: "Bounded 50 ms asyncio timing probe showing how synchronous sleep inside a coroutine delays a sibling task.".to_string(),
            expected_signal: "Stdout contains WITNESS_TRIGGERED: sibling_latency_ms= (expected >= 50 ms)".to_string(),
            fingerprint,
            body: [
                "import asyncio",
                "import time",
                "",
                "",
                "async def blocking_task(delay_s: float) -> None:",
                "    # Synchronous sleep holds the event loop thread until completion.",
                "    time.sleep(delay_s)",
                "",
                "",
                "async def sibling_task(started: float) -> float:",
                "    await asyncio.sleep(0.005)",
                "    return (time.perf_counter() - started) * 1000.0",
                "",
                "",
                "async def main() -> None:",
                "    started = time.perf_counter()",
                "    blocker = asyncio.create_task(blocking_task(0.05))",
                "    sibling = asyncio.create_task(sibling_task(started))",
                "    _, sibling_ms = await asyncio.gather(blocker, sibling)",
                "    print(f\"WITNESS_TRIGGERED: sibling_latency_ms={sibling_ms:.2f}\")",
                "",
                "",
                "if __name__ == \"__main__\":",
                "    asyncio.run(main())",
                "# Safe fix: use awaitable I/O or offload blocking work via asyncio.to_thread(...).",
            ]
            .join("\n"),
        },
        Language::Rust => WitnessSpec {
            rule_id: "EFF-ASYNC-BLOCK-001".to_string(),
            language,
            title: "Blocking call stalls async executor thread".to_string(),
            safe_to_execute: true,
            rationale: "Bounded 50 ms std::time timing probe illustrating worker-thread starvation when blocking sleep runs inside an async poll.".to_string(),
            expected_signal: "Stdout contains WITNESS_TRIGGERED: executor_stall_ms= (expected >= 50 ms)".to_string(),
            fingerprint,
            body: [
                "use std::time::{Duration, Instant};",
                "",
                "fn blocking_step(delay: Duration) {",
                "    // Synchronous sleep stalls the current worker thread for the full delay.",
                "    std::thread::sleep(delay);",
                "}",
                "",
                "fn main() {",
                "    let started = Instant::now();",
                "    blocking_step(Duration::from_millis(50));",
                "    let stall_ms = started.elapsed().as_secs_f64() * 1000.0;",
                "    println!(\"WITNESS_TRIGGERED: executor_stall_ms={stall_ms:.2f}\");",
                "}",
                "// Safe fix: use non-blocking async I/O or offload blocking work to a dedicated blocking pool.",
            ]
            .join("\n"),
        },
    }
}

fn spec_timing(language: Language, fingerprint: String) -> WitnessSpec {
    match language {
        Language::Python => WitnessSpec {
            rule_id: "SEC-TIMING-001".to_string(),
            language,
            title: "Non-constant-time secret comparison".to_string(),
            safe_to_execute: true,
            rationale: "Pure local timing micro-benchmark using synthetic dummy buffers (no real secrets) comparing early-exit equality against hmac.compare_digest.".to_string(),
            expected_signal: "Stdout contains WITNESS_OBSERVED with early_exit_delta_ns and const_time_delta_ns".to_string(),
            fingerprint,
            body: [
                "import hmac",
                "import time",
                "",
                "",
                "def early_exit_eq(left: bytes, right: bytes) -> bool:",
                "    return left == right",
                "",
                "",
                "def measure_ns(fn, left: bytes, right: bytes, iterations: int = 20000) -> int:",
                "    start = time.perf_counter_ns()",
                "    for _ in range(iterations):",
                "        fn(left, right)",
                "    return time.perf_counter_ns() - start",
                "",
                "",
                "def main() -> None:",
                "    # Synthetic fixed-length buffers; never embed real credentials.",
                "    expected = b\"A\" * 64",
                "    mismatch_first = b\"B\" + (b\"A\" * 63)",
                "    mismatch_last = (b\"A\" * 63) + b\"B\"",
                "    early_delta = measure_ns(early_exit_eq, expected, mismatch_last) - measure_ns(",
                "        early_exit_eq, expected, mismatch_first",
                "    )",
                "    const_delta = measure_ns(hmac.compare_digest, expected, mismatch_last) - measure_ns(",
                "        hmac.compare_digest, expected, mismatch_first",
                "    )",
                "    print(",
                "        f\"WITNESS_OBSERVED: early_exit_delta_ns={early_delta} const_time_delta_ns={const_delta}\"",
                "    )",
                "",
                "",
                "if __name__ == \"__main__\":",
                "    main()",
                "# Safe fix: compare equal-length digests and tokens using hmac.compare_digest().",
            ]
            .join("\n"),
        },
        Language::Rust => WitnessSpec {
            rule_id: "SEC-TIMING-001".to_string(),
            language,
            title: "Non-constant-time secret comparison".to_string(),
            safe_to_execute: true,
            rationale: "Pure local timing micro-benchmark using synthetic dummy buffers (no real secrets) comparing early-exit slice equality against an XOR-fold constant-time helper.".to_string(),
            expected_signal: "Stdout contains WITNESS_OBSERVED with early_exit_delta_ns and const_time_delta_ns".to_string(),
            fingerprint,
            body: [
                "use std::hint::black_box;",
                "use std::time::Instant;",
                "",
                "/// Constant-time equality for equal-length digest/token buffers.",
                "fn ct_eq(left: &[u8], right: &[u8]) -> bool {",
                "    if left.len() != right.len() {",
                "        return false;",
                "    }",
                "    let mut diff = 0_u8;",
                "    for (&a, &b) in left.iter().zip(right.iter()) {",
                "        diff |= a ^ b;",
                "    }",
                "    diff == 0",
                "}",
                "",
                "fn measure_ns(f: fn(&[u8], &[u8]) -> bool, left: &[u8], right: &[u8], iters: usize) -> u128 {",
                "    let start = Instant::now();",
                "    for _ in 0..iters {",
                "        let _ = black_box(f(black_box(left), black_box(right)));",
                "    }",
                "    start.elapsed().as_nanos()",
                "}",
                "",
                "fn main() {",
                "    let expected = [b'A'; 64];",
                "    let mut mismatch_first = expected;",
                "    mismatch_first[0] = b'B';",
                "    let mut mismatch_last = expected;",
                "    mismatch_last[63] = b'B';",
                "    let iters = 20_000;",
                "    let early_delta = measure_ns(|a, b| a == b, &expected, &mismatch_last, iters) as i128",
                "        - measure_ns(|a, b| a == b, &expected, &mismatch_first, iters) as i128;",
                "    let const_delta = measure_ns(ct_eq, &expected, &mismatch_last, iters) as i128",
                "        - measure_ns(ct_eq, &expected, &mismatch_first, iters) as i128;",
                "    println!(",
                "        \"WITNESS_OBSERVED: early_exit_delta_ns={early_delta} const_time_delta_ns={const_delta}\"",
                "    );",
                "}",
                "// Safe fix: compare fixed-length digests and tokens using a constant-time XOR fold.",
            ]
            .join("\n"),
        },
    }
}

fn spec_res_leak(language: Language, fingerprint: String) -> WitnessSpec {
    match language {
        Language::Python => WitnessSpec {
            rule_id: "RES-001".to_string(),
            language,
            title: "Unclosed file or temporary resource handle".to_string(),
            safe_to_execute: true,
            rationale: "Self-cleaning Python temp-file leak probe note showing that an unguarded open() leaves the handle open until explicit close or GC; uses TemporaryDirectory and finally for guaranteed cleanup.".to_string(),
            expected_signal: "Stdout contains WITNESS_TRIGGERED: handle remained open without context manager".to_string(),
            fingerprint,
            body: [
                "import os",
                "import tempfile",
                "",
                "",
                "def main() -> None:",
                "    # Uses an isolated temporary directory and closes the handle in finally.",
                "    with tempfile.TemporaryDirectory(prefix=\"ur_poc_res_\") as tmpdir:",
                "        probe_path = os.path.join(tmpdir, \"probe.txt\")",
                "        handle = open(probe_path, \"w\", encoding=\"utf-8\")",
                "        try:",
                "            handle.write(\"probe\\n\")",
                "            if not handle.closed:",
                "                print(\"WITNESS_TRIGGERED: handle remained open without context manager\")",
                "        finally:",
                "            handle.close()",
                "",
                "",
                "if __name__ == \"__main__\":",
                "    main()",
                "# Safe fix: open files with `with open(...) as handle:` so descriptors close deterministically.",
            ]
            .join("\n"),
        },
        Language::Rust => WitnessSpec {
            rule_id: "RES-001".to_string(),
            language,
            title: "Unclosed file or temporary resource handle".to_string(),
            safe_to_execute: true,
            rationale: "Self-cleaning Rust temp-file probe note demonstrating deterministic handle release via RAII Drop guard.".to_string(),
            expected_signal: "Stdout contains WITNESS_OBSERVED: temp file handle scoped via RAII guard".to_string(),
            fingerprint,
            body: [
                "use std::fs::{self, File};",
                "use std::io::Write;",
                "use std::path::PathBuf;",
                "",
                "struct TempGuard {",
                "    path: PathBuf,",
                "}",
                "",
                "impl Drop for TempGuard {",
                "    fn drop(&mut self) {",
                "        let _ = fs::remove_file(&self.path);",
                "    }",
                "}",
                "",
                "fn main() -> std::io::Result<()> {",
                "    let path = std::env::temp_dir().join(format!(\"ur_poc_res_{}.tmp\", std::process::id()));",
                "    let _guard = TempGuard { path: path.clone() };",
                "    let mut handle = File::create(&path)?;",
                "    handle.write_all(b\"probe\\n\")?;",
                "    drop(handle);",
                "    println!(\"WITNESS_OBSERVED: temp file handle scoped via RAII guard\");",
                "    Ok(())",
                "}",
                "// Safe fix: keep OS handles bound to RAII guards and avoid leaking via mem::forget.",
            ]
            .join("\n"),
        },
    }
}

fn spec_sqli(language: Language, py_file: &str, rs_file: &str, fingerprint: String) -> WitnessSpec {
    let title = "SQL injection via unparameterized query construction".to_string();
    let rationale = "Manual-review-only template (safe_to_execute=false): executing SQL injection inputs against live databases can exfiltrate, mutate, or destroy records.".to_string();
    let expected_signal = "Manual inspection confirms untrusted input alters SQL syntax tokens rather than binding as a parameter".to_string();
    let body = match language {
        Language::Python => [
            format!("TARGET_FILE = \"{py_file}\""),
            "# DO NOT EXECUTE AGAINST PRODUCTION OR SHARED DATABASES.".to_string(),
            "# Manual check: trace whether untrusted input is interpolated into SQL text.".to_string(),
            "# Inert shape comparison (no database driver is opened):".to_string(),
            "sample_input = \"<untrusted_filter>\"".to_string(),
            "vulnerable_shape = \"SELECT id FROM users WHERE name = '\" + sample_input + \"'\"".to_string(),
            "safe_query = \"SELECT id FROM users WHERE name = ?\"".to_string(),
            "safe_params = (sample_input,)".to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} safe_query={safe_query} params={safe_params}\")".to_string(),
            "# Avoid concatenating strings into SQL (vulnerable_shape); always bind parameters.".to_string(),
        ]
        .join("\n"),
        Language::Rust => [
            format!("const TARGET_FILE: &str = \"{rs_file}\";"),
            "// DO NOT EXECUTE AGAINST PRODUCTION OR SHARED DATABASES.".to_string(),
            "// Manual check: verify untrusted input is bound as a query parameter, never formatted into SQL.".to_string(),
            "fn main() {".to_string(),
            "    let safe_query = \"SELECT id FROM users WHERE name = $1\";".to_string(),
            "    println!(\"REVIEW_TEMPLATE target={TARGET_FILE} safe_query={safe_query}\");".to_string(),
            "}".to_string(),
        ]
        .join("\n"),
    };
    WitnessSpec {
        rule_id: "SEC-SQLI-001".to_string(),
        language,
        title,
        safe_to_execute: false,
        rationale,
        expected_signal,
        fingerprint,
        body,
    }
}

fn spec_cmdi(language: Language, py_file: &str, rs_file: &str, fingerprint: String) -> WitnessSpec {
    let title = "OS command injection via shell interpolation".to_string();
    let rationale = "Manual-review-only template (safe_to_execute=false): passing untrusted input into a shell risks arbitrary command execution.".to_string();
    let expected_signal = "Manual inspection confirms untrusted input reaches shell parsing without strict argv separation".to_string();
    let body = match language {
        Language::Python => [
            format!("TARGET_FILE = \"{py_file}\""),
            "# DO NOT EXECUTE UNTRUSTED COMMAND STRINGS.".to_string(),
            "# Manual check: confirm callers pass an explicit argv list with shell=False.".to_string(),
            "safe_argv_example = [\"tool_binary\", \"--input\", \"<validated_arg>\"]".to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} argv={safe_argv_example}\")".to_string(),
            "# Safe fix: validate input against an allowlist and never invoke a shell interpreter.".to_string(),
        ]
        .join("\n"),
        Language::Rust => [
            format!("const TARGET_FILE: &str = \"{rs_file}\";"),
            "// DO NOT EXECUTE UNTRUSTED COMMAND STRINGS.".to_string(),
            "// Manual check: avoid invoking sh -c / cmd /C with concatenated user input.".to_string(),
            "fn main() {".to_string(),
            "    let safe_argv = [\"tool_binary\", \"--input\", \"<validated_arg>\"];".to_string(),
            "    println!(\"REVIEW_TEMPLATE target={TARGET_FILE} argv={safe_argv:?}\");".to_string(),
            "}".to_string(),
            "// Safe fix: pass each argument separately without a shell wrapper and enforce an allowlist.".to_string(),
        ]
        .join("\n"),
    };
    WitnessSpec {
        rule_id: "SEC-CMDI-001".to_string(),
        language,
        title,
        safe_to_execute: false,
        rationale,
        expected_signal,
        fingerprint,
        body,
    }
}

fn spec_path_traversal(
    language: Language,
    py_file: &str,
    rs_file: &str,
    fingerprint: String,
) -> WitnessSpec {
    let title = "Path traversal via unvalidated file path".to_string();
    let rationale = "Manual-review-only template (safe_to_execute=false): probing traversal paths against real filesystems risks disclosing sensitive host files.".to_string();
    let expected_signal = "Manual inspection confirms parent-directory segments escape the intended base root before file access".to_string();
    let body = match language {
        Language::Python => [
            format!("TARGET_FILE = \"{py_file}\""),
            "# DO NOT PROBE LIVE FILESYSTEM PATHS.".to_string(),
            "# Inert review check (performs zero filesystem reads or writes):".to_string(),
            "sandbox_root = \"/sandbox/root\"".to_string(),
            "candidate_rel = \"../outside.txt\"".to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} root={sandbox_root} candidate={candidate_rel}\")".to_string(),
            "# Safe fix: canonicalize both paths and assert candidate.resolve().is_relative_to(root.resolve()).".to_string(),
        ]
        .join("\n"),
        Language::Rust => [
            format!("const TARGET_FILE: &str = \"{rs_file}\";"),
            "// DO NOT PROBE LIVE FILESYSTEM PATHS.".to_string(),
            "// Inert review check (performs zero filesystem reads or writes):".to_string(),
            "fn main() {".to_string(),
            "    let sandbox_root = \"/sandbox/root\";".to_string(),
            "    let candidate_rel = \"../outside.txt\";".to_string(),
            "    println!(\"REVIEW_TEMPLATE target={TARGET_FILE} root={sandbox_root} candidate={candidate_rel}\");".to_string(),
            "}".to_string(),
            "// Safe fix: reject ParentDir components and verify canonicalized path starts_with(canonical_root).".to_string(),
        ]
        .join("\n"),
    };
    WitnessSpec {
        rule_id: "SEC-PATH-001".to_string(),
        language,
        title,
        safe_to_execute: false,
        rationale,
        expected_signal,
        fingerprint,
        body,
    }
}

fn spec_xss(language: Language, py_file: &str, rs_file: &str, fingerprint: String) -> WitnessSpec {
    let title = "Cross-site scripting (XSS) via unescaped HTML output".to_string();
    let rationale = "Manual-review-only template (safe_to_execute=false): unescaped HTML output must only be reviewed in isolated fixtures, never rendered for live user sessions.".to_string();
    let expected_signal =
        "Manual inspection confirms HTML metacharacters appear unescaped inside markup output"
            .to_string();
    let body = match language {
        Language::Python => [
            format!("TARGET_FILE = \"{py_file}\""),
            "import html".to_string(),
            "# DO NOT RENDER RAW MARKUP IN LIVE BROWSER SESSIONS.".to_string(),
            "marker = \"<b data-witness='xss'>marker</b>\"".to_string(),
            "escaped = html.escape(marker, quote=True)".to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} escaped={escaped}\")".to_string(),
            "# Safe fix: rely on auto-escaping templates or html.escape(..., quote=True) for HTML text.".to_string(),
        ]
        .join("\n"),
        Language::Rust => [
            format!("const TARGET_FILE: &str = \"{rs_file}\";"),
            "// DO NOT RENDER RAW MARKUP IN LIVE BROWSER SESSIONS.".to_string(),
            "fn escape_html(raw: &str) -> String {".to_string(),
            "    raw.replace('&', \"&amp;\")".to_string(),
            "        .replace('<', \"&lt;\")".to_string(),
            "        .replace('>', \"&gt;\")".to_string(),
            "        .replace('\"', \"&quot;\")".to_string(),
            "        .replace('\\'', \"&#x27;\")".to_string(),
            "}".to_string(),
            "fn main() {".to_string(),
            "    let escaped = escape_html(\"<b data-witness='xss'>marker</b>\");".to_string(),
            "    println!(\"REVIEW_TEMPLATE target={TARGET_FILE} escaped={escaped}\");".to_string(),
            "}".to_string(),
        ]
        .join("\n"),
    };
    WitnessSpec {
        rule_id: "SEC-XSS-001".to_string(),
        language,
        title,
        safe_to_execute: false,
        rationale,
        expected_signal,
        fingerprint,
        body,
    }
}

fn spec_deser(
    language: Language,
    py_file: &str,
    rs_file: &str,
    fingerprint: String,
) -> WitnessSpec {
    let title = "Unsafe deserialization of untrusted input".to_string();
    let rationale = "Manual-review-only template (safe_to_execute=false): dynamic object deserializers can invoke arbitrary constructors or exhaust memory on untrusted payloads.".to_string();
    let expected_signal = "Manual inspection confirms untrusted bytes reach a dynamic object loader without schema validation".to_string();
    let body = match language {
        Language::Python => [
            format!("TARGET_FILE = \"{py_file}\""),
            "# DO NOT PASS UNTRUSTED BYTES TO DYNAMIC DESERIALIZERS.".to_string(),
            "# Checklist:".to_string(),
            "# 1. Trace input source to deserializer boundary.".to_string(),
            "# 2. Enforce strict byte-size and nesting-depth caps before parsing.".to_string(),
            "# 3. Replace dynamic object loaders with JSON + explicit schema validation.".to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} action=replace_with_schema_validated_json\")".to_string(),
        ]
        .join("\n"),
        Language::Rust => [
            format!("const TARGET_FILE: &str = \"{rs_file}\";"),
            "// DO NOT PASS UNTRUSTED BYTES TO UNBOUNDED OR UNSAFE DESERIALIZERS.".to_string(),
            "// Checklist:".to_string(),
            "// 1. Trace input source to deserializer boundary.".to_string(),
            "// 2. Enforce explicit byte-size and nesting-depth limits before parsing.".to_string(),
            "// 3. Deserialize strictly into typed allowlisted structs (no arbitrary type tags).".to_string(),
            "fn main() {".to_string(),
            "    println!(\"REVIEW_TEMPLATE target={TARGET_FILE} action=enforce_schema_and_limits\");".to_string(),
            "}".to_string(),
        ]
        .join("\n"),
    };
    WitnessSpec {
        rule_id: "SEC-DESER-001".to_string(),
        language,
        title,
        safe_to_execute: false,
        rationale,
        expected_signal,
        fingerprint,
        body,
    }
}

fn spec_conc_deadlock(
    language: Language,
    py_file: &str,
    rs_file: &str,
    fingerprint: String,
) -> WitnessSpec {
    let title = "Potential deadlock via lock-order inversion".to_string();
    let rationale = "Manual-review-only template (safe_to_execute=false): reproducing lock-order inversion can hang threads or stall worker pools indefinitely.".to_string();
    let expected_signal = "Manual or lock-graph review confirms two paths acquire lock A and lock B in opposite orders".to_string();
    let body = match language {
        Language::Python => [
            format!("TARGET_FILE = \"{py_file}\""),
            "# DO NOT SPAWN DEADLOCKING THREADS IN SHARED ENVIRONMENTS.".to_string(),
            "# Lock-order inversion checklist:".to_string(),
            "# - Path 1: acquire(lock_a) -> acquire(lock_b)".to_string(),
            "# - Path 2: acquire(lock_b) -> acquire(lock_a)".to_string(),
            "# Safe fix: enforce a single canonical lock acquisition order across all threads.".to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} check=ab_ba_lock_order\")".to_string(),
        ]
        .join("\n"),
        Language::Rust => [
            format!("const TARGET_FILE: &str = \"{rs_file}\";"),
            "// DO NOT SPAWN DEADLOCKING THREADS IN SHARED ENVIRONMENTS.".to_string(),
            "// Lock-order inversion checklist:".to_string(),
            "// - Path 1: lock(mutex_a) -> lock(mutex_b)".to_string(),
            "// - Path 2: lock(mutex_b) -> lock(mutex_a)".to_string(),
            "// Safe fix: enforce a single global lock order or drop the first guard before locking the second.".to_string(),
            "fn main() {".to_string(),
            "    println!(\"REVIEW_TEMPLATE target={TARGET_FILE} check=ab_ba_lock_order\");".to_string(),
            "}".to_string(),
        ]
        .join("\n"),
    };
    WitnessSpec {
        rule_id: "CONC-001".to_string(),
        language,
        title,
        safe_to_execute: false,
        rationale,
        expected_signal,
        fingerprint,
        body,
    }
}

fn spec_conc_lock_across_wait(
    language: Language,
    py_file: &str,
    rs_file: &str,
    fingerprint: String,
) -> WitnessSpec {
    let title = "Lock held across blocking call or async suspension point".to_string();
    let rationale = "Manual-review-only template (safe_to_execute=false): inducing contention across blocking or await boundaries can stall schedulers or trigger re-entrant deadlocks.".to_string();
    let expected_signal = "Manual trace confirms a lock guard stays alive across blocking I/O or an await/suspension point".to_string();
    let body = match language {
        Language::Python => [
            format!("TARGET_FILE = \"{py_file}\""),
            "# DO NOT CONTEND PRODUCTION LOCKS ACROSS BLOCKING OR AWAIT POINTS.".to_string(),
            "# Review checklist:".to_string(),
            "# 1. Snapshot required state while holding the lock.".to_string(),
            "# 2. Exit the `with lock:` block before awaiting or performing blocking I/O."
                .to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} check=lock_across_suspend\")"
                .to_string(),
        ]
        .join("\n"),
        Language::Rust => [
            format!("const TARGET_FILE: &str = \"{rs_file}\";"),
            "// DO NOT CONTEND PRODUCTION LOCKS ACROSS BLOCKING OR .await POINTS.".to_string(),
            "// Review checklist:".to_string(),
            "// 1. Clone or extract needed values inside a narrow lock scope.".to_string(),
            "// 2. Drop the MutexGuard/RwLockGuard explicitly before .await or blocking I/O."
                .to_string(),
            "fn main() {".to_string(),
            "    println!(\"REVIEW_TEMPLATE target={TARGET_FILE} check=lock_across_suspend\");"
                .to_string(),
            "}".to_string(),
        ]
        .join("\n"),
    };
    WitnessSpec {
        rule_id: "CONC-002".to_string(),
        language,
        title,
        safe_to_execute: false,
        rationale,
        expected_signal,
        fingerprint,
        body,
    }
}

fn spec_py_eval(py_file: &str, fingerprint: String) -> WitnessSpec {
    WitnessSpec {
        rule_id: "PAT-PY-EVAL".to_string(),
        language: Language::Python,
        title: "Dynamic expression evaluation via eval()".to_string(),
        safe_to_execute: false,
        rationale: "Manual-review-only template (safe_to_execute=false): eval() executes arbitrary Python expressions with caller privileges.".to_string(),
        expected_signal: "Manual inspection confirms dynamic or untrusted text reaches eval()".to_string(),
        fingerprint,
        body: [
            format!("TARGET_FILE = \"{py_file}\""),
            "# DO NOT INVOKE eval() ON DYNAMIC OR UNTRUSTED INPUT.".to_string(),
            "# Safe fix: use ast.literal_eval() for data literals or a strict allowlisted AST parser.".to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} pattern=PAT-PY-EVAL\")".to_string(),
        ]
        .join("\n"),
    }
}

fn spec_py_exec(py_file: &str, fingerprint: String) -> WitnessSpec {
    WitnessSpec {
        rule_id: "PAT-PY-EXEC".to_string(),
        language: Language::Python,
        title: "Dynamic statement execution via exec()".to_string(),
        safe_to_execute: false,
        rationale: "Manual-review-only template (safe_to_execute=false): exec() compiles and executes arbitrary Python statements with full process privileges.".to_string(),
        expected_signal: "Manual inspection confirms dynamic source text reaches exec()".to_string(),
        fingerprint,
        body: [
            format!("TARGET_FILE = \"{py_file}\""),
            "# DO NOT INVOKE exec() ON DYNAMIC OR UNTRUSTED INPUT.".to_string(),
            "# Safe fix: replace dynamic code execution with static dispatch maps or declarative config.".to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} pattern=PAT-PY-EXEC\")".to_string(),
        ]
        .join("\n"),
    }
}

fn spec_py_pickle(py_file: &str, fingerprint: String) -> WitnessSpec {
    WitnessSpec {
        rule_id: "PAT-PY-PICKLE".to_string(),
        language: Language::Python,
        title: "Unsafe pickle deserialization".to_string(),
        safe_to_execute: false,
        rationale: "Manual-review-only template (safe_to_execute=false): unpickling untrusted bytes can invoke arbitrary callables and execute code.".to_string(),
        expected_signal: "Manual inspection confirms untrusted bytes reach pickle.load()/pickle.loads()".to_string(),
        fingerprint,
        body: [
            format!("TARGET_FILE = \"{py_file}\""),
            "# DO NOT CALL pickle.load() OR pickle.loads() ON UNTRUSTED DATA.".to_string(),
            "# Safe fix: deserialize JSON or another non-executable schema-validated format.".to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} pattern=PAT-PY-PICKLE\")".to_string(),
        ]
        .join("\n"),
    }
}

fn spec_py_shell_true(py_file: &str, fingerprint: String) -> WitnessSpec {
    WitnessSpec {
        rule_id: "PAT-PY-SHELL-TRUE".to_string(),
        language: Language::Python,
        title: "Subprocess invoked with shell=True".to_string(),
        safe_to_execute: false,
        rationale: "Manual-review-only template (safe_to_execute=false): shell=True delegates parsing to the OS shell, risking command injection.".to_string(),
        expected_signal: "Manual inspection confirms shell=True is set on a command invocation with dynamic input".to_string(),
        fingerprint,
        body: [
            format!("TARGET_FILE = \"{py_file}\""),
            "# DO NOT RUN COMMANDS WITH shell=True ON DYNAMIC INPUT.".to_string(),
            "# Safe fix: pass an explicit argv sequence with shell=False and allowlisted arguments.".to_string(),
            "print(f\"REVIEW_TEMPLATE target={TARGET_FILE} pattern=PAT-PY-SHELL-TRUE\")".to_string(),
        ]
        .join("\n"),
    }
}

fn spec_fallback(
    language: Language,
    raw_rule: &str,
    safe_file: &str,
    line: u32,
    py_file: &str,
    rs_file: &str,
    fingerprint: String,
) -> WitnessSpec {
    let safe_rule = sanitize_inline(raw_rule);
    let title = format!("Manual review witness template ({safe_rule})");
    let rationale = "No dedicated automated PoC template exists for this rule ID; synthesized a deterministic read-only manual review checklist marked safe_to_execute=false.".to_string();
    let expected_signal = format!(
        "Manual confirmation against {safe_file}:{line} for rule {safe_rule} (witness {fingerprint})"
    );
    let body = match language {
        Language::Python => {
            let py_rule = escape_py_str(raw_rule);
            [
                format!("TARGET_FILE = \"{py_file}\""),
                format!("RULE_ID = \"{py_rule}\""),
                format!("WITNESS_ID = \"{fingerprint}\""),
                "# Manual verification checklist:".to_string(),
                "# 1. Inspect the flagged expression and surrounding preconditions.".to_string(),
                "# 2. Write a targeted, isolated unit test reproducing the defect.".to_string(),
                "# 3. Confirm the remediation resolves the root cause without side effects.".to_string(),
                "print(f\"MANUAL_REVIEW rule={RULE_ID} target={TARGET_FILE} witness={WITNESS_ID}\")".to_string(),
            ]
            .join("\n")
        }
        Language::Rust => {
            let rs_rule = escape_rs_str(raw_rule);
            [
                format!("const TARGET_FILE: &str = \"{rs_file}\";"),
                format!("const RULE_ID: &str = \"{rs_rule}\";"),
                format!("const WITNESS_ID: &str = \"{fingerprint}\";"),
                "// Manual verification checklist:".to_string(),
                "// 1. Inspect the flagged expression and surrounding preconditions.".to_string(),
                "// 2. Write a targeted, isolated unit test reproducing the defect.".to_string(),
                "// 3. Confirm the remediation resolves the root cause without side effects.".to_string(),
                "fn main() {".to_string(),
                "    println!(\"MANUAL_REVIEW rule={RULE_ID} target={TARGET_FILE} witness={WITNESS_ID}\");".to_string(),
                "}".to_string(),
            ]
            .join("\n")
        }
    };

    WitnessSpec {
        rule_id: safe_rule,
        language,
        title,
        safe_to_execute: false,
        rationale,
        expected_signal,
        fingerprint,
        body,
    }
}
