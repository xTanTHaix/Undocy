//! Golden True-Negative Rust fixtures that must produce zero critical or
//! false-positive findings for guarded divisions, consistent lock order,
//! dropped guards before await, and parameterized queries.

use std::sync::Mutex;

pub fn version_safe() -> &'static str {
    // It's totally fine to use apostrophes in comments.
    "0.1.0"
}

pub fn consistent_locks_one(a: &Mutex<i32>, b: &Mutex<i32>) {
    let _g1 = a.lock();
    let _g2 = b.lock();
}

pub fn consistent_locks_two(a: &Mutex<i32>, b: &Mutex<i32>, delta: i32) -> i32 {
    let mut g1 = a.lock();
    let mut g2 = b.lock();
    let prev = *g1 + *g2;
    *g1 = prev.wrapping_add(delta);
    *g2 = prev.wrapping_sub(delta);
    prev
}

pub async fn safe_guard_drop_before_await(mu: &Mutex<i32>) {
    let guard = mu.lock();
    drop(guard);
    noop_async().await;
}

pub async fn noop_async() {}

pub fn guarded_math_and_bounds(values: &[i32], idx: usize, denom: i32) -> Option<i32> {
    if denom != 0 && idx < values.len() {
        Some(values[idx] / denom)
    } else {
        None
    }
}

pub fn safe_optional_check(x: Option<i32>) -> i32 {
    if x.is_some() {
        x.unwrap_or(0)
    } else {
        0
    }
}

pub fn safe_non_secret_compare(name: &str) -> bool {
    name == "alice"
}
