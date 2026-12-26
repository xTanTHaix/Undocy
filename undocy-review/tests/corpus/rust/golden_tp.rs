//! Golden True-Positive Rust fixtures covering concurrency, invariants,
//! cross-file blocking, layer boundaries, unsafe/global/unwrap, and taint.

use std::fs;
use std::sync::Mutex;

static mut GLOBAL_COUNTER: usize = 0;

pub fn version_with_lifetime() -> &'static str {
    // don't trip BUG-RS-004 on apostrophes or lifetimes
    "0.1.0"
}

pub fn lock_order_a_then_b(a: &Mutex<i32>, b: &Mutex<i32>) {
    let _g1 = a.lock();
    let _g2 = b.lock();
}

pub fn lock_order_b_then_a(a: &Mutex<i32>, b: &Mutex<i32>) {
    let _g1 = b.lock();
    let _g2 = a.lock();
}

pub async fn holds_guard_across_await(mu: &Mutex<i32>) {
    let guard = mu.lock();
    do_async_work().await;
    drop(guard);
}

pub async fn do_async_work() {}

pub fn blocking_leaf() {
    let _ = fs::read_to_string("cfg.toml");
}

pub fn sync_bridge() {
    blocking_leaf();
}

pub async fn async_calls_blocking_cross_fn() {
    sync_bridge();
}

pub fn bad_math_and_bounds() -> i32 {
    let denom = 0;
    let items = [1, 2, 3];
    let _x = items[5];
    let _y = 10 / denom;
    let maybe_val: Option<i32> = maybe_find();
    maybe_val.unwrap()
}

pub fn maybe_find() -> Option<i32> {
    None
}

pub fn sqli_tainted() {
    let user_id = std::env::var("USER_ID").unwrap_or_default();
    let query = format!("SELECT * FROM users WHERE id = {}", user_id);
    sqlx::query(&query);
}

pub fn timing_compare(secret_token: &str, candidate: &str) -> bool {
    secret_token == candidate
}

pub fn clone_alpha(values: &[i32]) -> i32 {
    let mut total = 0;
    let mut count = 0;
    for item in values {
        if *item > 0 {
            total += *item * 2;
            count += 1;
        } else {
            total -= *item;
        }
    }
    if count != 0 {
        total / count
    } else {
        0
    }
}

pub fn clone_beta(entries: &[i32]) -> i32 {
    let mut acc = 0;
    let mut seen = 0;
    for elem in entries {
        if *elem > 0 {
            acc += *elem * 2;
            seen += 1;
        } else {
            acc -= *elem;
        }
    }
    if seen != 0 {
        acc / seen
    } else {
        0
    }
}

pub fn unsafe_and_global() -> usize {
    unsafe {
        GLOBAL_COUNTER += 1;
        GLOBAL_COUNTER
    }
}
