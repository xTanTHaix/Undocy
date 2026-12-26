use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ur_fs::{
    CRATE_VERSION, DEFAULT_MAX_FILE_BYTES, FsError, LineIndex, PathJail, WalkOptions,
    atomic_write_bytes, atomic_write_str, decode_utf8_lossy_stripped, derive_isolated_log_dir,
    is_forbidden_windows_path, read_file_bounded, strip_utf8_bom, walk_repo,
};

static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("ur_fs_test_{label}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, bytes).expect("write test file");
}

#[test]
fn crate_version_and_error_traits() {
    assert!(!CRATE_VERSION.is_empty());

    let pv = FsError::PathViolation("bad".to_owned());
    assert!(pv.to_string().contains("bad"));
    assert!(pv.source().is_none());

    let io_err = FsError::Io {
        path: PathBuf::from("missing.rs"),
        source: io::Error::new(io::ErrorKind::NotFound, "not found"),
    };
    assert!(io_err.to_string().contains("missing.rs"));
    assert!(io_err.source().is_some());

    let big = FsError::FileTooLarge {
        path: PathBuf::from("huge.rs"),
        size: 100,
        limit: 10,
    };
    let msg = big.to_string();
    assert!(msg.contains("100") && msg.contains("10"));
    assert!(big.source().is_none());
}

#[test]
fn forbidden_windows_paths_blocked_and_safe_paths_allowed() {
    let forbidden = [
        "foo\0bar.rs",
        r"\\server\share\file.rs",
        "//server/share/file.rs",
        r"\\?\UNC\server\share\file.rs",
        "//?/unc/server/share/file.rs",
        r"\\?\C:\repo\src\lib.rs",
        r"\\.\pipe\docker_engine",
        r"\\.\COM1",
        "file.txt:stream",
        "file.txt::$DATA",
        r"C:\repo\file.txt:Zone.Identifier",
        "C:relative.txt",
        "C:",
        ".git/hooks",
        ".git/hooks/pre-commit",
        r".GIT\HOOKS\post-merge",
        "sub/.Git/Hooks/update",
        ".git/x/../hooks/pre-push",
        ".git/hooks/../config",
        ".git/./hooks",
        ".git./hooks",
        "CON",
        "src/nul.rs",
        "src/AUX.txt",
        "src/com1.py",
        "src/LPT9 .rs",
        "src/prn.",
    ];
    for case in forbidden {
        assert!(
            is_forbidden_windows_path(case).is_some(),
            "expected forbidden path to be rejected: {case:?}"
        );
    }

    let allowed = [
        "src/lib.rs",
        "src/nested/module.py",
        r"C:\repo\src\lib.rs",
        "C:/repo/src/lib.rs",
        ".git/config",
        ".gitignore",
        ".github/workflows/ci.yml",
        "src/console.rs",
        "src/null_check.py",
        "src/auxiliary.rs",
        "src/com10.rs",
    ];
    for case in allowed {
        assert!(
            is_forbidden_windows_path(case).is_none(),
            "expected valid path to be allowed: {case:?}"
        );
    }
}

#[test]
fn path_jail_validates_nested_nonexistent_and_blocks_escapes() {
    let root_guard = TempDirGuard::new("jail_root");
    let sibling_guard = TempDirGuard::new("jail_sibling");
    let root = root_guard.path();

    let src_file = root.join("src").join("nested").join("lib.rs");
    write_file(&src_file, b"pub fn ok() {}\n");
    write_file(&root.join(".git").join("config"), b"[core]\n");
    let sibling_file = sibling_guard.path().join("outside.rs");
    write_file(&sibling_file, b"pub fn secret() {}\n");

    let jail = PathJail::new(root).expect("construct PathJail");

    // Existing nested relative path (both slash styles).
    let validated = jail
        .validate_relative("src/nested/lib.rs")
        .expect("valid nested relative path");
    assert_eq!(
        jail.relative_posix(&validated).expect("relative posix"),
        "src/nested/lib.rs"
    );
    let validated_backslash = jail
        .validate_relative(r"src\nested\lib.rs")
        .expect("valid backslash relative path");
    assert_eq!(validated_backslash, validated);

    // Relative path with benign `..` staying inside jail.
    let via_dotdot = jail
        .validate_relative("src/nested/../nested/lib.rs")
        .expect("valid internal dotdot");
    assert_eq!(via_dotdot, validated);

    // Non-existing nested target inside jail resolves cleanly.
    let future = jail
        .validate_relative("src/new_dir/future_file.rs")
        .expect("nonexistent path inside jail should be allowed");
    assert_eq!(
        jail.relative_posix(&future).expect("relative posix future"),
        "src/new_dir/future_file.rs"
    );

    // `.git/config` allowed, `.git/hooks` rejected.
    assert!(jail.validate_relative(".git/config").is_ok());

    // Blocked relative inputs.
    let bad_rel = [
        "",
        "../outside.rs",
        "src/../../outside.rs",
        "src/new_dir/../../../outside.rs",
        "a\0b.rs",
        r"\\server\share\a.rs",
        "//server/share/a.rs",
        r"\\?\UNC\server\share\a.rs",
        r"\\.\pipe\x",
        "src/file.rs:stream",
        "src/file.rs::$DATA",
        ".git/hooks",
        ".GIT/Hooks/pre-commit",
        "/etc/passwd",
        r"\Windows\System32\cmd.exe",
        r"C:\Windows\System32\cmd.exe",
        "C:rel.rs",
        "src/NUL.rs",
    ];
    for rel in bad_rel {
        assert!(
            jail.validate_relative(rel).is_err(),
            "validate_relative should reject {rel:?}"
        );
    }

    // Valid absolute path inside jail (and case-folded variant on Windows).
    let abs_ok = jail
        .validate_path(&src_file)
        .expect("valid absolute path inside jail");
    assert_eq!(abs_ok, validated);
    assert!(jail.validate_path(&future).is_ok());

    #[cfg(windows)]
    {
        let upper = src_file.to_string_lossy().to_uppercase();
        let lower = src_file.to_string_lossy().to_lowercase();
        let upper_res = jail.validate_path(&upper).expect("uppercase Windows path");
        let lower_res = jail.validate_path(&lower).expect("lowercase Windows path");
        assert_eq!(
            jail.relative_posix(&upper_res).expect("rel upper"),
            "src/nested/lib.rs"
        );
        assert_eq!(
            jail.relative_posix(&lower_res).expect("rel lower"),
            "src/nested/lib.rs"
        );

        // Ensure sibling prefix collision (`repo` vs `repo_evil`) is rejected.
        let evil_dir = PathBuf::from(format!("{}_evil", jail.root().display()));
        let _ = fs::remove_dir_all(&evil_dir);
        fs::create_dir_all(&evil_dir).expect("create evil sibling");
        let evil_file = evil_dir.join("lib.rs");
        write_file(&evil_file, b"evil");
        let evil_check = jail.validate_path(&evil_file);
        let _ = fs::remove_dir_all(&evil_dir);
        assert!(evil_check.is_err(), "sibling prefix collision must fail");

        // Verbatim prefix passed directly to validate_path is rejected.
        let verbatim = format!(r"\\?\{}", src_file.display());
        assert!(jail.validate_path(&verbatim).is_err());

        // Verbatim output from fs::canonicalize works in relative_posix.
        let canon = fs::canonicalize(&src_file).expect("canonicalize src file");
        assert_eq!(
            jail.relative_posix(&canon).expect("relative_posix canon"),
            "src/nested/lib.rs"
        );
    }

    // Outside absolute path rejected.
    assert!(jail.validate_path(&sibling_file).is_err());
    assert!(jail.validate_path(r"\\server\share\x.rs").is_err());
    assert!(jail.validate_path(r"\\.\pipe\x").is_err());
    assert!(
        jail.validate_path(root.join(".git").join("hooks").join("x"))
            .is_err()
    );
    assert!(jail.relative_posix(&sibling_file).is_err());
}

#[test]
fn path_jail_blocks_symlinks_when_os_permits() {
    let root_guard = TempDirGuard::new("jail_sym_root");
    let outside_guard = TempDirGuard::new("jail_sym_out");
    let root = root_guard.path();
    let outside_file = outside_guard.path().join("secret.rs");
    write_file(&outside_file, b"secret");
    write_file(
        &root.join(".git").join("hooks").join("pre-commit"),
        b"#!/bin/sh\n",
    );

    let escape_link = root.join("escape.rs");
    let hooks_link = root.join("hooks_alias");
    let loop_a = root.join("loop_a");
    let loop_b = root.join("loop_b");

    #[cfg(windows)]
    let created = std::os::windows::fs::symlink_file(&outside_file, &escape_link);
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(&outside_file, &escape_link);

    if let Err(err) = created {
        // Without Developer Mode or elevation on Windows, symlink creation returns ERROR_PRIVILEGE_NOT_HELD (1314).
        if err.raw_os_error() == Some(1314) {
            eprintln!("NOTE: symlink assertions skipped (OS error 1314: privilege not held)");
            return;
        }
        panic!("unexpected symlink creation error: {err}");
    }

    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(root.join(".git").join("hooks"), &hooks_link)
            .expect("create hooks symlink");
        std::os::windows::fs::symlink_file(&loop_b, &loop_a).expect("create loop_a");
        std::os::windows::fs::symlink_file(&loop_a, &loop_b).expect("create loop_b");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join(".git").join("hooks"), &hooks_link)
            .expect("create hooks symlink");
        std::os::unix::fs::symlink(&loop_b, &loop_a).expect("create loop_a");
        std::os::unix::fs::symlink(&loop_a, &loop_b).expect("create loop_b");
    }

    let jail = PathJail::new(root).expect("construct jail");
    assert!(jail.validate_relative("escape.rs").is_err());
    assert!(jail.validate_path(&escape_link).is_err());
    assert!(jail.validate_relative("hooks_alias/pre-commit").is_err());
    assert!(jail.validate_relative("loop_a").is_err());
}

#[test]
fn bom_stripping_bounded_read_and_lossy_decode() {
    let bom_valid = [0xEF, 0xBB, 0xBF, b'h', b'e', b'l', b'l', b'o'];
    let (stripped, had_bom) = strip_utf8_bom(&bom_valid);
    assert!(had_bom);
    assert_eq!(stripped, b"hello");

    let (text, bom_flag, invalid_flag) = decode_utf8_lossy_stripped(&bom_valid);
    assert_eq!(text, "hello");
    assert!(bom_flag);
    assert!(!invalid_flag);

    let bom_only = [0xEF, 0xBB, 0xBF];
    let (text, bom_flag, invalid_flag) = decode_utf8_lossy_stripped(&bom_only);
    assert_eq!(text, "");
    assert!(bom_flag);
    assert!(!invalid_flag);

    let bom_invalid = [0xEF, 0xBB, 0xBF, b'a', 0xFF, b'b'];
    let (text, bom_flag, invalid_flag) = decode_utf8_lossy_stripped(&bom_invalid);
    assert_eq!(text, "a\u{FFFD}b");
    assert!(bom_flag);
    assert!(invalid_flag);

    let plain_invalid = [b'x', 0xFE, 0xFF, b'y'];
    let (text, bom_flag, invalid_flag) = decode_utf8_lossy_stripped(&plain_invalid);
    assert_eq!(text, "x\u{FFFD}\u{FFFD}y");
    assert!(!bom_flag);
    assert!(invalid_flag);

    let plain_valid = b"rust";
    let (stripped, had_bom) = strip_utf8_bom(plain_valid);
    assert!(!had_bom);
    assert_eq!(stripped, b"rust");

    // Bounded read exact limit and oversized failure.
    let guard = TempDirGuard::new("bounded_read");
    let file = guard.path().join("sample.bin");
    write_file(&file, &bom_valid);

    let ok = read_file_bounded(&file, 8).expect("exact limit should succeed");
    assert_eq!(ok, bom_valid);

    let err = read_file_bounded(&file, 7).expect_err("over limit should fail");
    assert!(matches!(
        err,
        FsError::FileTooLarge {
            size: 8,
            limit: 7,
            ..
        }
    ));
}

#[test]
fn line_index_handles_empty_lf_crlf_cr_mixed_and_eof() {
    // Empty input.
    let empty = LineIndex::new(b"");
    assert_eq!(empty.line_count(), 0);
    assert_eq!(empty.line_col(0), (1, 1));
    assert_eq!(empty.line_col(10), (1, 1));
    assert_eq!(empty.line_byte_range(0), None);
    assert_eq!(empty.line_byte_range(1), None);
    assert!(LineIndex::split_lines_lossy("").is_empty());

    // Mixed CRLF, LF, standalone CR, and trailing LF.
    let text = "ab\r\ncd\ref\ngh\n";
    let idx = LineIndex::new(text.as_bytes());
    assert_eq!(idx.line_count(), 4);
    assert_eq!(idx.line_byte_range(0), None);
    assert_eq!(idx.line_byte_range(1), Some((0, 2)));
    assert_eq!(idx.line_byte_range(2), Some((4, 6)));
    assert_eq!(idx.line_byte_range(3), Some((7, 9)));
    assert_eq!(idx.line_byte_range(4), Some((10, 12)));
    assert_eq!(idx.line_byte_range(5), None);

    assert_eq!(
        LineIndex::split_lines_lossy(text),
        vec!["ab", "cd", "ef", "gh"]
    );

    // Byte-offset -> (line, col) checks including middle of CRLF and EOF.
    assert_eq!(idx.line_col(0), (1, 1)); // 'a'
    assert_eq!(idx.line_col(2), (1, 3)); // '\r'
    assert_eq!(idx.line_col(3), (1, 4)); // '\n' inside CRLF stays on line 1
    assert_eq!(idx.line_col(4), (2, 1)); // 'c'
    assert_eq!(idx.line_col(6), (2, 3)); // '\r'
    assert_eq!(idx.line_col(7), (3, 1)); // 'e'
    assert_eq!(idx.line_col(9), (3, 3)); // '\n'
    assert_eq!(idx.line_col(10), (4, 1)); // 'g'
    assert_eq!(idx.line_col(12), (4, 3)); // '\n'
    assert_eq!(idx.line_col(13), (5, 1)); // EOF right after trailing '\n'
    assert_eq!(idx.line_col(999), (5, 1)); // Clamped to EOF

    // No trailing terminator.
    let no_eof_nl = "x\r\ny";
    let idx2 = LineIndex::new(no_eof_nl.as_bytes());
    assert_eq!(idx2.line_count(), 2);
    assert_eq!(idx2.line_byte_range(1), Some((0, 1)));
    assert_eq!(idx2.line_byte_range(2), Some((3, 4)));
    assert_eq!(idx2.line_col(3), (2, 1));
    assert_eq!(idx2.line_col(4), (2, 2));
    assert_eq!(LineIndex::split_lines_lossy(no_eof_nl), vec!["x", "y"]);

    // Consecutive blank lines with mixed terminators.
    let blanks = "\r\r\n\n";
    let idx3 = LineIndex::new(blanks.as_bytes());
    assert_eq!(idx3.line_count(), 3);
    assert_eq!(LineIndex::split_lines_lossy(blanks), vec!["", "", ""]);
}

#[test]
fn atomic_write_creates_parents_overwrites_and_leaves_no_temp_files() {
    let guard = TempDirGuard::new("atomic_write");
    let nested_dir = guard.path().join("a").join("b");
    let target = nested_dir.join("state.txt");

    atomic_write_str(&target, "first version").expect("initial atomic write");
    assert_eq!(
        fs::read_to_string(&target).expect("read initial"),
        "first version"
    );

    let payload = b"second version\x00\x01\x02";
    atomic_write_bytes(&target, payload).expect("overwrite atomic write");
    assert_eq!(fs::read(&target).expect("read overwritten"), payload);

    let names: Vec<String> = fs::read_dir(&nested_dir)
        .expect("read dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["state.txt".to_owned()]);
}

#[test]
fn walk_repo_sorts_deterministically_and_applies_filters() {
    let guard = TempDirGuard::new("walk_repo");
    let root = guard.path();

    let defaults = WalkOptions::default();
    assert_eq!(defaults.max_file_bytes, DEFAULT_MAX_FILE_BYTES);
    assert!(!defaults.follow_symlinks);
    assert!(defaults.skip_env_files);
    assert!(defaults.extensions.contains("rs"));
    assert!(defaults.extensions.contains("py"));
    for skip in [
        "target",
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
        ".tox",
        ".cargo",
    ] {
        assert!(
            defaults.skip_dirs.contains(skip),
            "missing default skip dir: {skip}"
        );
    }

    write_file(&root.join("z_last.rs"), b"fn z() {}");
    write_file(&root.join("a_first.py"), b"def a(): pass");
    write_file(&root.join("src").join("mod.rs"), b"pub mod m;");
    write_file(&root.join("src").join("ignored.txt"), b"not code");
    write_file(&root.join(".env"), b"SECRET=1");
    write_file(&root.join(".env.local.py"), b"SECRET=2");
    write_file(&root.join("target").join("gen.rs"), b"fn gen() {}");
    write_file(&root.join(".git").join("hooks").join("hook.py"), b"pass");
    write_file(&root.join("node_modules").join("pkg").join("x.py"), b"pass");
    write_file(&root.join("__pycache__").join("c.py"), b"pass");
    write_file(&root.join("big.rs"), &[b'a'; 64]);

    let opts = WalkOptions {
        max_file_bytes: 32,
        ..Default::default()
    };

    let (entries, warnings) = walk_repo(root, &opts).expect("walk_repo succeeds");
    let rels: Vec<&str> = entries.iter().map(|e| e.rel_path.as_str()).collect();
    assert_eq!(rels, vec!["a_first.py", "src/mod.rs", "z_last.rs"]);
    assert!(entries[0].abs_path.exists());
    assert_eq!(entries[0].size_bytes, 13);

    // Oversized file and .env* files should be reported deterministically.
    assert!(warnings.iter().any(|w| w.contains("big.rs")));
    assert!(warnings.iter().any(|w| w.contains(".env")));
    assert!(warnings.windows(2).all(|pair| pair[0] <= pair[1]));

    // Ensure custom extensions filter works with uppercase / leading dot.
    let custom = WalkOptions {
        extensions: BTreeSet::from([".TXT".to_owned()]),
        ..Default::default()
    };
    let (txt_entries, _) = walk_repo(root, &custom).expect("walk custom ext");
    let txt_rels: Vec<&str> = txt_entries.iter().map(|e| e.rel_path.as_str()).collect();
    assert_eq!(txt_rels, vec!["src/ignored.txt"]);

    // Even when `.git` is removed from `skip_dirs`, PathJail must block `.git/hooks`.
    let no_skip = WalkOptions {
        skip_dirs: BTreeSet::new(),
        ..Default::default()
    };
    let (no_skip_entries, no_skip_warnings) =
        walk_repo(root, &no_skip).expect("walk with empty skip_dirs");
    assert!(
        !no_skip_entries
            .iter()
            .any(|e| e.rel_path.contains(".git/hooks"))
    );
    assert!(
        no_skip_warnings
            .iter()
            .any(|w| w.contains(".git/hooks") || w.contains(".git\\hooks"))
    );
}

#[test]
fn derive_isolated_log_dir_sanitizes_prefix() {
    let base = Path::new("hub_out");
    let clean = derive_isolated_log_dir(base, "AbC123_def-9");
    assert_eq!(clean, base.join("logs").join("abc123_def-9"));

    let hostile = derive_isolated_log_dir(base, "../../evil:stream/x");
    assert_eq!(hostile, base.join("logs").join("evilstreamx"));

    let empty = derive_isolated_log_dir(base, "../\\/:");
    assert_eq!(empty, base.join("logs").join("default"));
}

#[test]
fn walk_repo_skips_new_vendor_cache_and_md_dirs_and_exclude_dirs() {
    let guard = TempDirGuard::new("walk_skip_and_exclude");
    let root = guard.path();

    let defaults = WalkOptions::default();
    for skip in [
        "vendor",
        ".ruff_cache",
        ".private_refs",
        ".tauhaulity",
        ".benchmarks",
        ".md",
    ] {
        assert!(
            defaults.skip_dirs.contains(skip),
            "missing new default skip dir: {skip}"
        );
        write_file(&root.join(skip).join("ignored.py"), b"eval(x)\n");
    }

    // `.md` file extension must NOT be skipped when explicitly requested.
    write_file(&root.join("README.md"), b"# Title\n");
    write_file(&root.join("src").join("ok.py"), b"def ok(): return 1\n");
    let excluded = root.join("workspaces").join("self_review");
    write_file(&excluded.join("generated.py"), b"eval(x)\n");

    let opts = WalkOptions {
        exclude_dirs: BTreeSet::from([excluded]),
        ..Default::default()
    };
    let (entries, _) = walk_repo(root, &opts).expect("walk_repo succeeds");
    let rels: Vec<&str> = entries.iter().map(|e| e.rel_path.as_str()).collect();
    assert_eq!(rels, vec!["src/ok.py"]);

    let md_opts = WalkOptions {
        extensions: BTreeSet::from(["md".to_owned()]),
        ..Default::default()
    };
    let (md_entries, _) = walk_repo(root, &md_opts).expect("walk_repo md ext succeeds");
    let md_rels: Vec<&str> = md_entries.iter().map(|e| e.rel_path.as_str()).collect();
    assert_eq!(md_rels, vec!["README.md"]);
}
