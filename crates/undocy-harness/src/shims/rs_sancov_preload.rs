//! Zero-dependency Rust 2024 SanitizerCoverage (`trace-pc-guard`) preload template.
//!
//! Embedded via `include_str!` and compiled into instrumented target binaries to report hit edge
//! buckets to the parent harness's shared-memory bitmap pointed to by `UNDOCY_SHM_PATH`.

use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

const COVERAGE_MAP_SIZE: u64 = 65_536;
const UNDOCY_SHM_PATH_ENV: &str = "UNDOCY_SHM_PATH";

// Guard ID `0` is reserved by SanitizerCoverage to represent an uninitialized/disabled edge.
static NEXT_EDGE_ID: AtomicU32 = AtomicU32::new(1);
static SHM_STATE: OnceLock<Option<Mutex<File>>> = OnceLock::new();

thread_local! {
    static IN_TRACE_HOOK: Cell<bool> = const { Cell::new(false) };
}

/// Assign unique non-zero edge IDs to an LLVM SanitizerCoverage guard array `[start, stop)`.
///
/// Uses `#[unsafe(no_mangle)]` as required by Rust 2024 (`BUG-RS-003`). Null, unaligned, empty,
/// inverted, misaligned-span, or oversized ranges are ignored without panicking.
#[unsafe(no_mangle)]
// LLVM emits calls to this fixed C-ABI symbol directly; signature stays non-`unsafe` per spec.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn __sanitizer_cov_trace_pc_guard_init(start: *mut u32, stop: *mut u32) {
    if start.is_null() || stop.is_null() || !start.is_aligned() || !stop.is_aligned() {
        return;
    }

    let start_addr = start.addr();
    let stop_addr = stop.addr();
    if stop_addr <= start_addr {
        return;
    }

    let diff_bytes = stop_addr - start_addr;
    let elem_size = std::mem::size_of::<u32>();
    if diff_bytes % elem_size != 0 || diff_bytes > isize::MAX as usize {
        return;
    }
    let count = diff_bytes / elem_size;
    if count == 0 {
        return;
    }

    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `start` and `stop` are non-null, aligned to `u32` (matching `AtomicU32`),
        // satisfy `start < stop`, and span `diff_bytes <= isize::MAX` bytes divisible by
        // `size_of::<u32>()`. Per the LLVM SanitizerCoverage contract, `[start, stop)` denotes a
        // live writable guard array owned by the instrumented module.
        unsafe {
            // Re-initialization of an already-populated DSO guard table must remain a no-op.
            if AtomicU32::from_ptr(start).load(Ordering::Acquire) != 0 {
                return;
            }
            for offset in 0..count {
                let slot = start.add(offset);
                AtomicU32::from_ptr(slot).store(next_edge_id(), Ordering::Release);
            }
        }
    }));
}

/// Record execution of a single LLVM SanitizerCoverage edge identified by `*guard`.
///
/// Uses `#[unsafe(no_mangle)]` as required by Rust 2024 (`BUG-RS-003`). Null or unaligned guard
/// pointers, disabled (`0`) guards, missing SHM configuration, and I/O errors degrade cleanly to
/// no-ops without unwinding across the C-ABI boundary.
#[unsafe(no_mangle)]
// LLVM emits calls to this fixed C-ABI symbol directly; signature stays non-`unsafe` per spec.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn __sanitizer_cov_trace_pc_guard(guard: *mut u32) {
    if guard.is_null() || !guard.is_aligned() {
        return;
    }

    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `guard` was checked non-null and aligned to `u32` (matching `AtomicU32`). LLVM
        // SanitizerCoverage guarantees `guard` points to a live `u32` slot initialized by
        // `__sanitizer_cov_trace_pc_guard_init`. Atomic load avoids races with guard setup.
        let edge_id = unsafe { AtomicU32::from_ptr(guard).load(Ordering::Relaxed) };
        if edge_id != 0 {
            record_edge_id(edge_id);
        }
    }));
}

/// Record `edge_id % 65_536` into the shared-memory coverage file at `UNDOCY_SHM_PATH`.
///
/// Lazily opens the existing `65,536`-byte file on first call using pure `std` APIs and degrades
/// cleanly to a no-op when `UNDOCY_SHM_PATH` is unset, inaccessible, or mismatched in size.
pub fn record_edge_id(edge_id: u32) {
    // Re-entrancy guard prevents infinite recursion if standard-library paths are instrumented.
    let entered = IN_TRACE_HOOK.try_with(|flag| {
        if flag.get() {
            false
        } else {
            flag.set(true);
            true
        }
    });
    if !matches!(entered, Ok(true)) {
        return;
    }

    struct ResetGuard;
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            let _ = IN_TRACE_HOOK.try_with(|flag| flag.set(false));
        }
    }
    let _reset = ResetGuard;

    let Some(shm_mutex) = SHM_STATE.get_or_init(open_shm_file).as_ref() else {
        return;
    };
    let Ok(mut file) = shm_mutex.lock() else {
        return;
    };

    let bucket = u64::from(edge_id) % COVERAGE_MAP_SIZE;
    if file.seek(SeekFrom::Start(bucket)).is_ok() {
        // Write a constant non-zero marker byte rather than a non-atomic read-modify-write bump so
        // concurrent processes hitting the same bucket can never wrap or lose a hit.
        let _ = file.write_all(&[1u8]);
    }
}

fn next_edge_id() -> u32 {
    let raw = NEXT_EDGE_ID.fetch_add(1, Ordering::Relaxed);
    if raw == 0 {
        NEXT_EDGE_ID.fetch_add(1, Ordering::Relaxed).max(1)
    } else {
        raw
    }
}

fn open_shm_file() -> Option<Mutex<File>> {
    let path = std::env::var_os(UNDOCY_SHM_PATH_ENV)?;
    if path.is_empty() {
        return None;
    }
    let file = OpenOptions::new().read(true).write(true).open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len != COVERAGE_MAP_SIZE {
        return None;
    }
    Some(Mutex::new(file))
}
