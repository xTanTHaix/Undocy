//! Bounded deterministic thread pool and scoped parallel map utilities.
//!
//! Pure `std` implementation with strict panic isolation, exact input-order
//! output assembly, and deterministic lowest-index panic reporting.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::any::Any;
use std::collections::VecDeque;
use std::fmt;
use std::num::NonZeroUsize;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

/// Crate version string exposed by the workspace scaffold.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Lower bound for clamped pool and `par_map` thread counts.
const MIN_THREADS: usize = 1;

/// Upper bound for clamped pool and `par_map` thread counts.
const MAX_THREADS: usize = 256;

/// Error returned by [`ThreadPool::map_indexed`] and [`par_map`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolError {
    /// A worker task panicked while executing the task at `task_index`.
    Panic {
        /// Zero-based input index of the panicking task (lowest index if several panic).
        task_index: usize,
        /// Extracted panic message payload.
        message: String,
    },
    /// An internal synchronization mutex was poisoned.
    MutexPoisoned,
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Panic {
                task_index,
                message,
            } => write!(f, "worker task {task_index} panicked: {message}"),
            Self::MutexPoisoned => write!(f, "thread pool mutex was poisoned"),
        }
    }
}

impl std::error::Error for PoolError {}

type Job = Box<dyn FnOnce() + Send + 'static>;

struct QueueState {
    queue: VecDeque<Job>,
    shutdown: bool,
}

struct Shared {
    state: Mutex<QueueState>,
    cv: Condvar,
}

struct BatchState<T, R> {
    inputs: VecDeque<T>,
    next_index: usize,
    slots: Vec<Option<R>>,
    remaining: usize,
    first_panic: Option<(usize, String)>,
    poisoned: bool,
}

struct Batch<T, R, F> {
    func: F,
    state: Mutex<BatchState<T, R>>,
    cv: Condvar,
}

/// Bounded persistent thread pool backed by a `Mutex` + `Condvar` job queue.
///
/// All worker threads are signaled to drain and exit, then joined cleanly in `Drop`.
pub struct ThreadPool {
    shared: Arc<Shared>,
    workers: Vec<JoinHandle<()>>,
}

impl fmt::Debug for ThreadPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ThreadPool")
            .field("thread_count", &self.workers.len())
            .finish()
    }
}

impl Default for ThreadPool {
    fn default() -> Self {
        Self::with_default_threads()
    }
}

impl ThreadPool {
    /// Creates a new thread pool clamping `num_threads` to `1..=256`.
    ///
    /// Spawns up to the clamped count of persistent worker threads. If the OS refuses
    /// to spawn an additional thread, spawning stops with the threads already created;
    /// if zero workers could be spawned, [`Self::map_indexed`] falls back to inline
    /// execution with `catch_unwind`.
    pub fn new(num_threads: usize) -> Self {
        let target = clamp_thread_count(num_threads);
        let shared = Arc::new(Shared {
            state: Mutex::new(QueueState {
                queue: VecDeque::new(),
                shutdown: false,
            }),
            cv: Condvar::new(),
        });

        let mut workers = Vec::with_capacity(target);
        for worker_id in 0..target {
            let worker_shared = Arc::clone(&shared);
            let spawned = thread::Builder::new()
                .name(format!("ur-pool-worker-{worker_id}"))
                .spawn(move || worker_loop(worker_shared));
            match spawned {
                Ok(handle) => workers.push(handle),
                Err(_) => break,
            }
        }

        Self { shared, workers }
    }

    /// Creates a thread pool sized to `std::thread::available_parallelism()`, falling back to `1`.
    pub fn with_default_threads() -> Self {
        let count = thread::available_parallelism()
            .map(NonZeroUsize::get)
            .unwrap_or(MIN_THREADS);
        Self::new(count)
    }

    /// Returns the number of live worker threads spawned in this pool.
    pub fn thread_count(&self) -> usize {
        self.workers.len()
    }

    /// Maps `f(index, item)` over `items`, preserving exact input index order.
    ///
    /// Empty input returns `Ok(Vec::new())`. Single-item inputs and pools with at most
    /// one worker execute inline with `catch_unwind`. Every task runs under
    /// `catch_unwind`; if multiple tasks panic concurrently, the panic with the lowest
    /// `task_index` is returned deterministically after the batch drains.
    ///
    /// Avoid calling `map_indexed` recursively on the same `ThreadPool` from within `f`,
    /// because occupying all workers while waiting for inner jobs can deadlock.
    pub fn map_indexed<T, R, F>(&self, items: Vec<T>, f: F) -> Result<Vec<R>, PoolError>
    where
        T: Send + 'static,
        R: Send + 'static,
        F: Fn(usize, T) -> R + Send + Sync + 'static,
    {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if items.len() == 1 || self.workers.len() <= 1 {
            return map_indexed_inline(items, &f);
        }

        let total = items.len();
        let worker_tasks = self.workers.len().min(total);
        let mut slots = Vec::with_capacity(total);
        slots.resize_with(total, || None);

        let batch = Arc::new(Batch {
            func: f,
            state: Mutex::new(BatchState {
                inputs: VecDeque::from(items),
                next_index: 0,
                slots,
                remaining: total,
                first_panic: None,
                poisoned: false,
            }),
            cv: Condvar::new(),
        });

        {
            let mut queue_guard = self
                .shared
                .state
                .lock()
                .map_err(|_| PoolError::MutexPoisoned)?;
            for _ in 0..worker_tasks {
                let batch_ref = Arc::clone(&batch);
                queue_guard
                    .queue
                    .push_back(Box::new(move || run_batch_worker(batch_ref)));
            }
        }
        self.shared.cv.notify_all();

        let mut guard = batch.state.lock().map_err(|_| PoolError::MutexPoisoned)?;
        while guard.remaining > 0 {
            guard = batch.cv.wait(guard).map_err(|_| PoolError::MutexPoisoned)?;
        }
        if guard.poisoned {
            return Err(PoolError::MutexPoisoned);
        }
        if let Some((task_index, message)) = guard.first_panic.take() {
            return Err(PoolError::Panic {
                task_index,
                message,
            });
        }
        let filled_slots = std::mem::take(&mut guard.slots);
        drop(guard);

        assemble_slots(filled_slots)
    }
}

impl Drop for ThreadPool {
    fn drop(&mut self) {
        // Recover poison rather than skipping shutdown so worker joins never deadlock.
        let mut guard = match self.shared.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.shutdown = true;
        drop(guard);
        self.shared.cv.notify_all();

        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

/// Maps `f(index, &item)` over `items` using `std::thread::scope` and an `AtomicUsize` cursor.
///
/// `threads` is clamped to `1..=256` and bounded by `items.len()`. Output order always
/// matches input order, every invocation is wrapped in `catch_unwind`, and concurrent
/// panics report the lowest `task_index` deterministically.
pub fn par_map<T, R, F>(threads: usize, items: &[T], f: F) -> Result<Vec<R>, PoolError>
where
    T: Sync,
    R: Send,
    F: Fn(usize, &T) -> R + Sync,
{
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let worker_count = clamp_thread_count(threads).min(items.len());
    if worker_count == 1 {
        let mut out = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            match std::panic::catch_unwind(AssertUnwindSafe(|| f(idx, item))) {
                Ok(value) => out.push(value),
                Err(payload) => {
                    return Err(PoolError::Panic {
                        task_index: idx,
                        message: panic_payload_to_string(payload),
                    });
                }
            }
        }
        return Ok(out);
    }

    let total = items.len();
    let next_index = AtomicUsize::new(0);
    let mut first_panic: Option<(usize, String)> = None;
    let mut collected: Vec<(usize, R)> = Vec::with_capacity(total);

    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count.saturating_sub(1));
        for worker_id in 1..worker_count {
            let next_ref = &next_index;
            let func_ref = &f;
            let spawned = thread::Builder::new()
                .name(format!("ur-pool-scope-{worker_id}"))
                .spawn_scoped(scope, move || run_scope_worker(next_ref, items, func_ref));
            if let Ok(handle) = spawned {
                handles.push(handle);
            }
        }

        // Calling thread participates as worker 0, guaranteeing progress even if spawns fail.
        let local_output = run_scope_worker(&next_index, items, &f);
        merge_first_panic(&mut first_panic, local_output.first_panic);
        if first_panic.is_none() {
            collected.extend(local_output.items);
        }

        for handle in handles {
            match handle.join() {
                Ok(worker_output) => {
                    merge_first_panic(&mut first_panic, worker_output.first_panic);
                    if first_panic.is_none() {
                        collected.extend(worker_output.items);
                    }
                }
                Err(payload) => {
                    // Only reachable if a panic occurred outside `f` (e.g., dropping `R`).
                    record_first_panic(&mut first_panic, 0, panic_payload_to_string(payload));
                }
            }
        }
    });

    if let Some((task_index, message)) = first_panic {
        return Err(PoolError::Panic {
            task_index,
            message,
        });
    }

    let mut slots = Vec::with_capacity(total);
    slots.resize_with(total, || None);
    for (idx, value) in collected {
        if let Some(slot) = slots.get_mut(idx) {
            *slot = Some(value);
        }
    }
    assemble_slots(slots)
}

fn clamp_thread_count(requested: usize) -> usize {
    requested.clamp(MIN_THREADS, MAX_THREADS)
}

fn worker_loop(shared: Arc<Shared>) {
    loop {
        let job = {
            let mut guard = match shared.state.lock() {
                Ok(g) => g,
                Err(_) => break,
            };
            loop {
                if let Some(job) = guard.queue.pop_front() {
                    break Some(job);
                }
                if guard.shutdown {
                    break None;
                }
                guard = match shared.cv.wait(guard) {
                    Ok(g) => g,
                    Err(_) => return,
                };
            }
        };
        let Some(job) = job else {
            break;
        };
        // Defense-in-depth so an unexpected panic cannot kill a persistent worker thread.
        let _ = std::panic::catch_unwind(AssertUnwindSafe(job));
    }
}

fn run_batch_worker<T, R, F>(batch: Arc<Batch<T, R, F>>)
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(usize, T) -> R + Send + Sync + 'static,
{
    let mut pending_result: Option<(usize, Result<R, String>)> = None;
    loop {
        let next_item = {
            // Recover poison inside worker so `remaining` still hits zero and wakes caller.
            let mut guard = match batch.state.lock() {
                Ok(g) => g,
                Err(poisoned) => {
                    let mut g = poisoned.into_inner();
                    g.poisoned = true;
                    g
                }
            };
            if let Some((idx, outcome)) = pending_result.take() {
                match outcome {
                    Ok(value) => {
                        if let Some(slot) = guard.slots.get_mut(idx) {
                            *slot = Some(value);
                        }
                    }
                    Err(msg) => record_first_panic(&mut guard.first_panic, idx, msg),
                }
                guard.remaining = guard.remaining.saturating_sub(1);
            }
            if let Some(item) = guard.inputs.pop_front() {
                let idx = guard.next_index;
                guard.next_index += 1;
                Some((idx, item))
            } else {
                let done = guard.remaining == 0;
                drop(guard);
                if done {
                    batch.cv.notify_one();
                }
                None
            }
        };

        let Some((idx, item)) = next_item else {
            break;
        };
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| (batch.func)(idx, item)))
            .map_err(panic_payload_to_string);
        pending_result = Some((idx, outcome));
    }
}

struct ScopeWorkerOutput<R> {
    items: Vec<(usize, R)>,
    first_panic: Option<(usize, String)>,
}

fn run_scope_worker<T, R, F>(next_index: &AtomicUsize, items: &[T], f: &F) -> ScopeWorkerOutput<R>
where
    T: Sync,
    R: Send,
    F: Fn(usize, &T) -> R + Sync,
{
    let mut local_ok = Vec::new();
    let mut local_panic: Option<(usize, String)> = None;
    loop {
        let idx = next_index.fetch_add(1, Ordering::Relaxed);
        let Some(item) = items.get(idx) else {
            break;
        };
        match std::panic::catch_unwind(AssertUnwindSafe(|| f(idx, item))) {
            Ok(value) => local_ok.push((idx, value)),
            Err(payload) => {
                record_first_panic(&mut local_panic, idx, panic_payload_to_string(payload));
            }
        }
    }
    ScopeWorkerOutput {
        items: local_ok,
        first_panic: local_panic,
    }
}

fn map_indexed_inline<T, R, F>(items: Vec<T>, f: &F) -> Result<Vec<R>, PoolError>
where
    F: Fn(usize, T) -> R,
{
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        match std::panic::catch_unwind(AssertUnwindSafe(|| f(idx, item))) {
            Ok(value) => out.push(value),
            Err(payload) => {
                return Err(PoolError::Panic {
                    task_index: idx,
                    message: panic_payload_to_string(payload),
                });
            }
        }
    }
    Ok(out)
}

fn assemble_slots<R>(slots: Vec<Option<R>>) -> Result<Vec<R>, PoolError> {
    let mut out = Vec::with_capacity(slots.len());
    for (idx, slot) in slots.into_iter().enumerate() {
        match slot {
            Some(value) => out.push(value),
            None => {
                return Err(PoolError::Panic {
                    task_index: idx,
                    message: "task did not produce a result".to_string(),
                });
            }
        }
    }
    Ok(out)
}

fn record_first_panic(slot: &mut Option<(usize, String)>, task_index: usize, message: String) {
    match slot {
        Some((existing_idx, _)) if *existing_idx <= task_index => {}
        _ => *slot = Some((task_index, message)),
    }
}

fn merge_first_panic(slot: &mut Option<(usize, String)>, candidate: Option<(usize, String)>) {
    if let Some((idx, msg)) = candidate {
        record_first_panic(slot, idx, msg);
    }
}

fn panic_payload_to_string(payload: Box<dyn Any + Send + 'static>) -> String {
    if let Some(msg) = payload.downcast_ref::<&'static str>() {
        return (*msg).to_string();
    }
    match payload.downcast::<String>() {
        Ok(msg) => *msg,
        Err(_) => "non-string panic payload".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn deterministic_mix(idx: usize, value: u64) -> u64 {
        let mut x = value ^ ((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        x = x.rotate_left(17).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 31;
        x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^ (x >> 29)
    }

    #[test]
    fn crate_version_is_non_empty() {
        assert!(!CRATE_VERSION.is_empty());
    }

    #[test]
    fn pool_error_traits_and_display() {
        let panic_err = PoolError::Panic {
            task_index: 7,
            message: "boom".to_string(),
        };
        let panic_clone = panic_err.clone();
        assert_eq!(panic_err, panic_clone);
        assert_eq!(panic_err.to_string(), "worker task 7 panicked: boom");
        let err_ref: &dyn std::error::Error = &panic_err;
        assert!(err_ref.source().is_none());

        let poison_err = PoolError::MutexPoisoned;
        assert_eq!(poison_err, PoolError::MutexPoisoned);
        assert_ne!(poison_err, panic_err);
        assert_eq!(poison_err.to_string(), "thread pool mutex was poisoned");
    }

    #[test]
    fn clamp_bounds_and_default_threads() {
        assert_eq!(clamp_thread_count(0), 1);
        assert_eq!(clamp_thread_count(1), 1);
        assert_eq!(clamp_thread_count(8), 8);
        assert_eq!(clamp_thread_count(256), 256);
        assert_eq!(clamp_thread_count(1024), 256);

        let zero_pool = ThreadPool::new(0);
        assert_eq!(zero_pool.thread_count(), 1);
        let zero_out = zero_pool
            .map_indexed(vec![10, 20, 30], |i, v| (i, v * 2))
            .expect("zero-clamped pool should run");
        assert_eq!(zero_out, vec![(0, 20), (1, 40), (2, 60)]);

        let default_pool = ThreadPool::default();
        assert!((1..=MAX_THREADS).contains(&default_pool.thread_count()));

        let par_zero = par_map(0, &[1, 2, 3], |i, v| i + *v).expect("par_map(0) should clamp");
        assert_eq!(par_zero, vec![1, 3, 5]);
        let par_huge =
            par_map(999, &[4, 5, 6], |i, v| i * 10 + *v).expect("par_map(999) should clamp");
        assert_eq!(par_huge, vec![4, 15, 26]);
    }

    #[test]
    fn empty_input_returns_empty_vec() {
        let pool = ThreadPool::new(4);
        let res: Vec<i32> = pool
            .map_indexed(Vec::<i32>::new(), |_, x| x)
            .expect("empty map_indexed");
        assert!(res.is_empty());

        let par_res: Vec<i32> = par_map(4, &[] as &[i32], |_, x| *x).expect("empty par_map");
        assert!(par_res.is_empty());
    }

    #[test]
    fn single_item_runs_inline_and_captures_panic() {
        let caller = thread::current().id();
        let pool = ThreadPool::new(4);

        let out = pool
            .map_indexed(vec![42_u64], move |idx, value| {
                assert_eq!(thread::current().id(), caller);
                (idx, value + 1)
            })
            .expect("single item should run inline");
        assert_eq!(out, vec![(0, 43)]);

        let panic_res: Result<Vec<u64>, PoolError> =
            pool.map_indexed(vec![1_u64], |_, _| panic!("inline boom"));
        assert_eq!(
            panic_res,
            Err(PoolError::Panic {
                task_index: 0,
                message: "inline boom".to_string(),
            })
        );

        let par_out = par_map(4, &[99_u64], |idx, value| {
            assert_eq!(thread::current().id(), caller);
            (idx, *value * 2)
        })
        .expect("single par_map should run inline");
        assert_eq!(par_out, vec![(0, 198)]);

        let par_panic: Result<Vec<u64>, PoolError> =
            par_map(4, &[1_u64], |_, _| panic!("par inline boom"));
        assert_eq!(
            par_panic,
            Err(PoolError::Panic {
                task_index: 0,
                message: "par inline boom".to_string(),
            })
        );
    }

    #[test]
    fn reversed_duration_preserves_order_for_1_4_8_threads() {
        let count = 16_usize;
        let expected: Vec<(usize, u64)> = (0..count).map(|i| (i, (i as u64) * 10)).collect();

        for threads in [1, 4, 8] {
            let pool = ThreadPool::new(threads);
            let inputs: Vec<u64> = (0..count).map(|i| (i as u64) * 10).collect();
            let got = pool
                .map_indexed(inputs, move |idx, val| {
                    let delay_ms = (count - 1 - idx) as u64 * 2;
                    thread::sleep(Duration::from_millis(delay_ms));
                    (idx, val)
                })
                .expect("map_indexed reversed duration");
            assert_eq!(got, expected, "map_indexed mismatch for {threads} threads");

            let borrowed: Vec<u64> = (0..count).map(|i| (i as u64) * 10).collect();
            let par_got = par_map(threads, &borrowed, |idx, val| {
                let delay_ms = (count - 1 - idx) as u64 * 2;
                thread::sleep(Duration::from_millis(delay_ms));
                (idx, *val)
            })
            .expect("par_map reversed duration");
            assert_eq!(par_got, expected, "par_map mismatch for {threads} threads");
        }
    }

    #[test]
    fn thousand_items_match_sequential_deterministically() {
        let inputs: Vec<u64> = (0..1000_u64)
            .map(|i| i.wrapping_mul(37).wrapping_add(13))
            .collect();
        let expected: Vec<u64> = inputs
            .iter()
            .enumerate()
            .map(|(i, &v)| deterministic_mix(i, v))
            .collect();

        let pool = ThreadPool::new(8);
        let pool_out = pool
            .map_indexed(inputs.clone(), deterministic_mix)
            .expect("pool 1000 items");
        assert_eq!(pool_out, expected);

        let par_out =
            par_map(8, &inputs, |idx, &val| deterministic_mix(idx, val)).expect("par 1000 items");
        assert_eq!(par_out, expected);
    }

    #[test]
    fn worker_panics_captured_without_deadlock_and_pool_recovers() {
        let pool = ThreadPool::new(4);

        let str_err: Result<Vec<usize>, PoolError> =
            pool.map_indexed((0..16).collect(), |idx, v| {
                if idx == 5 {
                    panic!("static boom");
                }
                v * 2
            });
        assert_eq!(
            str_err,
            Err(PoolError::Panic {
                task_index: 5,
                message: "static boom".to_string(),
            })
        );

        let string_err: Result<Vec<usize>, PoolError> =
            pool.map_indexed((0..16).collect(), |idx, v| {
                if idx == 9 {
                    panic!("dynamic boom {idx}");
                }
                v
            });
        assert_eq!(
            string_err,
            Err(PoolError::Panic {
                task_index: 9,
                message: "dynamic boom 9".to_string(),
            })
        );

        let non_str_err: Result<Vec<usize>, PoolError> =
            pool.map_indexed((0..8).collect(), |idx, v| {
                if idx == 3 {
                    std::panic::panic_any(42_u32);
                }
                v
            });
        assert_eq!(
            non_str_err,
            Err(PoolError::Panic {
                task_index: 3,
                message: "non-string panic payload".to_string(),
            })
        );

        // Multiple concurrent panics must deterministically report the lowest task index.
        let multi_err: Result<Vec<usize>, PoolError> =
            pool.map_indexed((0..12).collect(), |idx, v| {
                if idx == 7 {
                    panic!("later index");
                }
                if idx == 2 {
                    thread::sleep(Duration::from_millis(15));
                    panic!("earlier index");
                }
                v
            });
        assert_eq!(
            multi_err,
            Err(PoolError::Panic {
                task_index: 2,
                message: "earlier index".to_string(),
            })
        );

        // Pool must remain fully operational after worker panics.
        let recovered = pool
            .map_indexed((0..32_usize).collect(), |idx, v| idx + v)
            .expect("pool should recover after panics");
        let expected: Vec<usize> = (0..32).map(|i| i * 2).collect();
        assert_eq!(recovered, expected);

        // Verify par_map lowest-index deterministic panic capture as well.
        let slice: Vec<usize> = (0..12).collect();
        let par_multi_err: Result<Vec<usize>, PoolError> = par_map(4, &slice, |idx, v| {
            if idx == 8 {
                panic!("par later");
            }
            if idx == 1 {
                thread::sleep(Duration::from_millis(15));
                panic!("par earlier");
            }
            *v
        });
        assert_eq!(
            par_multi_err,
            Err(PoolError::Panic {
                task_index: 1,
                message: "par earlier".to_string(),
            })
        );
    }

    #[test]
    fn drop_joins_all_workers_and_releases_shared_state() {
        let pool = ThreadPool::new(4);
        assert_eq!(pool.thread_count(), 4);
        let weak = Arc::downgrade(&pool.shared);
        assert_eq!(weak.strong_count(), 5);

        let res = pool
            .map_indexed(vec![1, 2, 3, 4], |i, x| i + x)
            .expect("pre-drop batch");
        assert_eq!(res, vec![1, 3, 5, 7]);

        drop(pool);
        assert_eq!(weak.strong_count(), 0);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn poisoned_mutex_returns_error_and_drop_does_not_deadlock() {
        let pool = ThreadPool::new(4);
        let shared = Arc::clone(&pool.shared);
        let poisoner = thread::spawn(move || {
            let _guard = shared.state.lock().expect("lock for poisoning");
            panic!("intentional mutex poison");
        });
        assert!(poisoner.join().is_err());

        let err = pool.map_indexed(vec![1, 2, 3, 4], |_, x| x);
        assert_eq!(err, Err(PoolError::MutexPoisoned));

        let weak = Arc::downgrade(&pool.shared);
        drop(pool);
        assert_eq!(weak.strong_count(), 0);
    }

    #[test]
    fn concurrent_map_indexed_calls_share_pool_cleanly() {
        let pool = Arc::new(ThreadPool::new(4));
        let mut handles = Vec::new();
        for batch_id in 0..4_usize {
            let pool_ref = Arc::clone(&pool);
            handles.push(thread::spawn(move || {
                let inputs: Vec<u64> = (0..100_u64).map(|i| i + (batch_id as u64) * 1000).collect();
                let expected: Vec<u64> = inputs
                    .iter()
                    .enumerate()
                    .map(|(i, &v)| deterministic_mix(i, v))
                    .collect();
                let got = pool_ref
                    .map_indexed(inputs, deterministic_mix)
                    .expect("concurrent batch");
                assert_eq!(got, expected);
            }));
        }
        for handle in handles {
            handle.join().expect("caller thread should succeed");
        }
    }

    #[test]
    fn par_map_supports_non_static_borrows() {
        let prefix = String::from("item");
        let values = vec![10_usize, 20, 30, 40, 50, 60];
        let out = par_map(4, &values, |idx, val| format!("{prefix}-{idx}={val}"))
            .expect("borrowed par_map");
        assert_eq!(
            out,
            vec![
                "item-0=10",
                "item-1=20",
                "item-2=30",
                "item-3=40",
                "item-4=50",
                "item-5=60",
            ]
        );
    }
}
