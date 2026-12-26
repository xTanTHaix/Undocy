//! Seeded synthetic 100k-300k LOC repository generator for L6 stress testing.

use std::fs;
use std::path::Path;

use ur_core::Xoshiro256PlusPlus;

/// Summary of ground-truth anomalies injected into a synthetic repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratedRepoStats {
    pub files: usize,
    pub total_lines: usize,
    pub injected_cycles: usize,
    pub injected_clones: usize,
    pub injected_async_blocks: usize,
    pub injected_taint_bugs: usize,
    pub canary_count: usize,
}

/// Generates a deterministic mixed Rust + Python repository reaching at least `target_loc`.
///
/// Canaries are constructed at runtime so this generator source file stays free of
/// secret prefixes during repository self-inspection.
pub fn generate_synthetic_repo(
    root: &Path,
    seed: u64,
    target_loc: usize,
) -> std::io::Result<GeneratedRepoStats> {
    fs::create_dir_all(root.join("src/domain"))?;
    fs::create_dir_all(root.join("src/infra"))?;
    fs::create_dir_all(root.join("py"))?;

    let mut rng = Xoshiro256PlusPlus::new(seed);
    let mut files = 0usize;
    let mut total_lines = 0usize;
    let mut injected_cycles = 0usize;
    let mut injected_clones = 0usize;
    let mut injected_async_blocks = 0usize;
    let mut injected_taint_bugs = 0usize;
    let mut canary_count = 0usize;

    // 1. Inject a guaranteed Rust module cycle (`domain/cycle_a <-> infra/cycle_b`)
    // plus a Clean Architecture layer violation (`domain -> infra`).
    let cycle_a = "use crate::infra::cycle_b;\n\npub fn alpha_step(v: i32) -> i32 {\n    if v > 0 { cycle_b::beta_step(v - 1) } else { 0 }\n}\n";
    let cycle_b = "use crate::domain::cycle_a;\n\npub fn beta_step(v: i32) -> i32 {\n    if v > 1 { cycle_a::alpha_step(v - 1) } else { 1 }\n}\n";
    write_and_count(
        &root.join("src/domain/cycle_a.rs"),
        cycle_a,
        &mut files,
        &mut total_lines,
    )?;
    write_and_count(
        &root.join("src/infra/cycle_b.rs"),
        cycle_b,
        &mut files,
        &mut total_lines,
    )?;
    injected_cycles += 1;

    // 2. Inject ground-truth async blocking helper chain + taint + secret canary.
    let aws_prefix = ["AK", "IA"].concat();
    let aws_canary = format!("{aws_prefix}STRESS9876543210");
    let injected_rs = format!(
        "use std::fs;\n\
         pub fn io_leaf() {{ let _ = fs::read_to_string(\"x.txt\"); }}\n\
         pub async fn async_bad() {{ io_leaf(); }}\n\
         pub fn sqli_bad() {{\n\
             let uid = std::env::var(\"UID\").unwrap_or_default();\n\
             let q = format!(\"SELECT * FROM t WHERE id = {{}}\", uid);\n\
             sqlx::query(&q);\n\
         }}\n\
         pub const STRESS_TOKEN: &str = \"{aws_canary}\";\n"
    );
    write_and_count(
        &root.join("src/infra/injected.rs"),
        &injected_rs,
        &mut files,
        &mut total_lines,
    )?;
    injected_async_blocks += 1;
    injected_taint_bugs += 1;
    canary_count += 1;

    // 3. Inject a 3-way Type-2 clone pair across separate files.
    for (idx, var_a, var_b) in [
        (0usize, "sum", "cnt"),
        (1, "acc", "seen"),
        (2, "tot", "num"),
    ] {
        let code = format!(
            "pub fn clone_fn_{idx}(items: &[i32]) -> i32 {{\n\
                 let mut {var_a} = 0;\n\
                 let mut {var_b} = 0;\n\
                 for elem in items {{\n\
                     if *elem > 0 {{\n\
                         {var_a} += *elem * 2;\n\
                         {var_b} += 1;\n\
                     }} else {{\n\
                         {var_a} -= *elem;\n\
                     }}\n\
                 }}\n\
                 if {var_b} != 0 {{ {var_a} / {var_b} }} else {{ 0 }}\n\
             }}\n"
        );
        write_and_count(
            &root.join(format!("src/domain/clone_{idx}.rs")),
            &code,
            &mut files,
            &mut total_lines,
        )?;
    }
    injected_clones += 1;

    // 4. Fill remaining LOC deterministically with realistic mixed Rust and Python modules.
    let mut mod_idx = 0usize;
    while total_lines < target_loc {
        let is_python = mod_idx % 3 == 0;
        let funcs_in_file = 12usize;
        let mut buf = String::with_capacity(8192);
        if is_python {
            for f in 0..funcs_in_file {
                let k1 = (rng.next_u64() % 17) + 1;
                let k2 = (rng.next_u64() % 13) + 2;
                let k3 = (rng.next_u64() % 7) + 1;
                buf.push_str(&format!(
                    "def compute_{mod_idx}_{f}(values, scale):\n\
                         total = {k1}\n\
                         limit = {k2}\n\
                         for idx, item in enumerate(values):\n\
                             if idx < limit and item > 0:\n\
                                 total = total + item * scale + {k3}\n\
                             elif item < 0:\n\
                                 total = total - item\n\
                             else:\n\
                                 total = total + 1\n\
                         if scale != 0:\n\
                             return total // scale\n\
                         return total\n\n"
                ));
            }
            write_and_count(
                &root.join(format!("py/mod_{mod_idx:04}.py")),
                &buf,
                &mut files,
                &mut total_lines,
            )?;
        } else {
            for f in 0..funcs_in_file {
                let k1 = (rng.next_u64() % 19) + 1;
                let k2 = (rng.next_u64() % 23) + 3;
                let k3 = (rng.next_u64() % 11) + 1;
                buf.push_str(&format!(
                    "pub fn compute_{mod_idx}_{f}(values: &[i64], scale: i64) -> i64 {{\n\
                         let mut total: i64 = {k1};\n\
                         let limit: usize = {k2};\n\
                         for (idx, item) in values.iter().enumerate() {{\n\
                             if idx < limit && *item > 0 {{\n\
                                 total = total.wrapping_add((*item).wrapping_mul(scale)).wrapping_add({k3});\n\
                             }} else if *item < 0 {{\n\
                                 total = total.wrapping_sub(*item);\n\
                             }} else {{\n\
                                 total = total.wrapping_add(1);\n\
                             }}\n\
                         }}\n\
                         if scale != 0 {{\n\
                             total / scale\n\
                         }} else {{\n\
                             total\n\
                         }}\n\
                     }}\n\n"
                ));
            }
            write_and_count(
                &root.join(format!("src/domain/mod_{mod_idx:04}.rs")),
                &buf,
                &mut files,
                &mut total_lines,
            )?;
        }
        mod_idx += 1;
    }

    Ok(GeneratedRepoStats {
        files,
        total_lines,
        injected_cycles,
        injected_clones,
        injected_async_blocks,
        injected_taint_bugs,
        canary_count,
    })
}

fn write_and_count(
    path: &Path,
    content: &str,
    files: &mut usize,
    total_lines: &mut usize,
) -> std::io::Result<()> {
    fs::write(path, content)?;
    *files += 1;
    *total_lines += content.lines().count();
    Ok(())
}
