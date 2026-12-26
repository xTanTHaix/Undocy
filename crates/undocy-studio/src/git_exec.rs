//! Safe, bounded subprocess execution helpers for Git and allowlisted Studio commands.
//!
//! Security invariants:
//! - Every process is spawned via an explicit argv array (`Command::new(bin).args(...)`),
//!   never through a shell (`cmd /c`, `sh -c`).
//! - On Windows, `CREATE_NO_WINDOW` prevents console window flashes inside MCP stdio hosts.
//! - Pipes are drained concurrently so large stdout/stderr streams cannot deadlock.
//! - Wall-clock timeouts and byte caps immediately terminate runaway children.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::StudioError;

/// Windows process creation flag hiding transient console windows for child processes.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Chunk size used by [`run_git_streaming`] when forwarding stdout bytes.
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum stderr bytes captured alongside stdout to bound memory under noisy failures.
const MAX_STDERR_BYTES: usize = 64 * 1024;

/// Bounded stdout/stderr output produced by [`run_git_bounded`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitOutput {
    /// Process exit status code (or `-1` if terminated without a status code).
    pub status_code: i32,
    /// Lossy UTF-8 decoded stdout payload (capped at `max_bytes`).
    pub stdout: String,
    /// Lossy UTF-8 decoded stderr payload (capped at `MAX_STDERR_BYTES`).
    pub stderr: String,
    /// True when stdout or stderr hit its configured byte budget and the child was killed.
    pub truncated: bool,
}

/// Internal bounded execution outcome reused by [`crate::runner`].
#[derive(Debug, Clone)]
pub(crate) struct ProcessOutcome {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub timed_out: bool,
    pub duration_ms: u64,
}

/// Configure common hardening options on a child [`Command`].
pub(crate) fn harden_command(cmd: &mut Command) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GCM_INTERACTIVE", "never")
        .env("GIT_OPTIONAL_LOCKS", "0");

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
}

/// Return `true` if a callable `git` executable responds to `git --version`.
#[must_use]
pub fn is_git_available() -> bool {
    let mut cmd = Command::new("git");
    cmd.arg("--version");
    harden_command(&mut cmd);
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    let start = Instant::now();
    let deadline = Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if start.elapsed() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// Execute an allowlisted program with explicit argv tokens, wall-clock timeout, and byte cap.
///
/// Never invokes a shell. Returns `Err(StudioError::Io)` / `GitUnavailable` only if spawning
/// itself fails; timeouts and byte-cap terminations are reported in [`ProcessOutcome`].
pub(crate) fn run_process_bounded(
    program: &str,
    args: &[&str],
    cwd: &Path,
    timeout_ms: u64,
    max_bytes: usize,
) -> Result<ProcessOutcome, StudioError> {
    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(cwd);
    harden_command(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if program == "git" {
                return Err(StudioError::GitUnavailable(err.to_string()));
            }
            return Err(StudioError::CommandFailed {
                cmd: program.to_owned(),
                detail: format!("executable not found on PATH: {err}"),
            });
        }
        Err(err) => return Err(StudioError::Io(err)),
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let overflow_flag = Arc::new(AtomicBool::new(false));

    let stdout_stop = Arc::clone(&stop_flag);
    let stdout_overflow = Arc::clone(&overflow_flag);
    let stdout_handle = thread::spawn(move || {
        read_pipe_bounded(stdout_pipe, max_bytes, &stdout_stop, &stdout_overflow)
    });

    let stderr_limit = MAX_STDERR_BYTES.min(max_bytes.max(16 * 1024));
    let stderr_stop = Arc::clone(&stop_flag);
    let stderr_overflow = Arc::clone(&overflow_flag);
    let stderr_handle = thread::spawn(move || {
        read_pipe_bounded(stderr_pipe, stderr_limit, &stderr_stop, &stderr_overflow)
    });

    let deadline = Duration::from_millis(timeout_ms.max(1));
    let mut timed_out = false;
    let mut exit_code = None;
    let mut killed_for_overflow = false;

    loop {
        if overflow_flag.load(Ordering::Acquire) {
            stop_flag.store(true, Ordering::Release);
            let _ = child.kill();
            let _ = child.wait();
            killed_for_overflow = true;
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if start.elapsed() >= deadline {
                    stop_flag.store(true, Ordering::Release);
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                let sleep_ms = if start.elapsed() < Duration::from_millis(50) {
                    2
                } else {
                    10
                };
                thread::sleep(Duration::from_millis(sleep_ms));
            }
            Err(_) => {
                stop_flag.store(true, Ordering::Release);
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    // Do NOT set `stop_flag` on normal child exit: the child may exit while unread bytes
    // remain in the OS pipe buffer, so reader threads must drain cleanly to EOF.
    // Abort branches (overflow, timeout, wait error) already set `stop_flag`.
    let (stdout_bytes, stdout_trunc) = stdout_handle.join().unwrap_or_default();
    let (stderr_bytes, stderr_trunc) = stderr_handle.join().unwrap_or_default();
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(ProcessOutcome {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        truncated: stdout_trunc || stderr_trunc || killed_for_overflow,
        timed_out,
        duration_ms,
    })
}

/// Run `git -c core.quotepath=false -C <repo_dir> <args...>` with hard timeout and byte caps.
///
/// # Errors
/// Returns [`StudioError::NotGitRepo`] if `repo_dir` is missing, [`StudioError::GitUnavailable`]
/// if `git` cannot be spawned, or [`StudioError::Timeout`] if the deadline elapses.
pub fn run_git_bounded(
    repo_dir: &Path,
    args: &[&str],
    timeout_ms: u64,
    max_bytes: usize,
) -> Result<GitOutput, StudioError> {
    if !repo_dir.is_dir() {
        return Err(StudioError::NotGitRepo(
            repo_dir.to_string_lossy().replace('\\', "/"),
        ));
    }
    let repo_dir_str = repo_dir.to_string_lossy().into_owned();
    let mut full_args: Vec<&str> = Vec::with_capacity(args.len() + 4);
    full_args.extend_from_slice(&["-c", "core.quotepath=false", "-C", &repo_dir_str]);
    full_args.extend_from_slice(args);

    let outcome = run_process_bounded("git", &full_args, repo_dir, timeout_ms, max_bytes)?;
    tracing::debug!(
        cmd = %format_cmd_label("git", args),
        exit_code = ?outcome.exit_code,
        duration_ms = outcome.duration_ms,
        truncated = outcome.truncated,
        timed_out = outcome.timed_out,
        "git command completed"
    );
    if outcome.timed_out {
        return Err(StudioError::Timeout {
            cmd: format_cmd_label("git", args),
            timeout_ms,
        });
    }
    Ok(GitOutput {
        status_code: outcome.exit_code.unwrap_or(-1),
        stdout: outcome.stdout,
        stderr: outcome.stderr,
        truncated: outcome.truncated,
    })
}

/// Stream `git -c core.quotepath=false -C <repo_dir> <args...>` stdout in 64 KiB chunks.
///
/// Stops and terminates the child immediately if `on_chunk` returns `false`, `max_bytes` is
/// reached, or `timeout_ms` expires. Returns `(exit_code, truncated_or_stopped)`.
///
/// # Errors
/// Returns [`StudioError::NotGitRepo`], [`StudioError::GitUnavailable`], or
/// [`StudioError::Timeout`] on missing directory, missing binary, or wall-clock expiry.
pub fn run_git_streaming(
    repo_dir: &Path,
    args: &[&str],
    timeout_ms: u64,
    max_bytes: usize,
    on_chunk: &mut dyn FnMut(&[u8]) -> bool,
) -> Result<(i32, bool), StudioError> {
    if !repo_dir.is_dir() {
        return Err(StudioError::NotGitRepo(
            repo_dir.to_string_lossy().replace('\\', "/"),
        ));
    }
    let repo_dir_str = repo_dir.to_string_lossy().into_owned();
    let mut cmd = Command::new("git");
    cmd.args(["-c", "core.quotepath=false", "-C", &repo_dir_str])
        .args(args)
        .current_dir(repo_dir);
    harden_command(&mut cmd);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(StudioError::GitUnavailable(err.to_string()));
        }
        Err(err) => return Err(StudioError::Io(err)),
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stderr_overflow = Arc::new(AtomicBool::new(false));

    let stderr_stop = Arc::clone(&stop_flag);
    let stderr_ov = Arc::clone(&stderr_overflow);
    let stderr_handle = thread::spawn(move || {
        let _ = read_pipe_bounded(stderr_pipe, MAX_STDERR_BYTES, &stderr_stop, &stderr_ov);
    });

    // Bounded channel caps buffered in-flight stdout at 256 KiB while enabling recv_timeout.
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(4);
    let stdout_stop = Arc::clone(&stop_flag);
    let stdout_handle = thread::spawn(move || {
        let Some(mut reader) = stdout_pipe else {
            return;
        };
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        while !stdout_stop.load(Ordering::Acquire) {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });

    let start = Instant::now();
    let deadline = Duration::from_millis(timeout_ms.max(1));
    let mut bytes_seen = 0usize;
    let mut stopped_early = false;
    let mut timed_out = false;

    loop {
        let Some(remaining) = deadline.checked_sub(start.elapsed()) else {
            timed_out = true;
            break;
        };
        match rx.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(chunk) => {
                let remaining_budget = max_bytes.saturating_sub(bytes_seen);
                if remaining_budget == 0 {
                    stopped_early = true;
                    break;
                }
                let slice = if chunk.len() > remaining_budget {
                    stopped_early = true;
                    &chunk[..remaining_budget]
                } else {
                    chunk.as_slice()
                };
                bytes_seen = bytes_seen.saturating_add(slice.len());
                if !on_chunk(slice) || stopped_early {
                    stopped_early = true;
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if start.elapsed() >= deadline {
                    timed_out = true;
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    // Drop receiver before joining stdout thread so a blocked sender exits immediately.
    drop(rx);
    stop_flag.store(true, Ordering::Release);

    let status_code = if stopped_early || timed_out {
        terminate_and_reap(&mut child)
    } else {
        wait_with_deadline(&mut child, start, deadline).unwrap_or_else(|| {
            timed_out = true;
            terminate_and_reap(&mut child)
        })
    };

    let _ = stdout_handle.join();
    let _ = stderr_handle.join();

    if timed_out && !stopped_early {
        return Err(StudioError::Timeout {
            cmd: format_cmd_label("git", args),
            timeout_ms,
        });
    }
    Ok((status_code, stopped_early))
}

fn read_pipe_bounded<R: Read>(
    pipe: Option<R>,
    max_bytes: usize,
    stop: &AtomicBool,
    overflow: &AtomicBool,
) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;

    while !stop.load(Ordering::Acquire) {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if n > remaining {
                    if remaining > 0 {
                        out.extend_from_slice(&buf[..remaining]);
                    }
                    truncated = true;
                    overflow.store(true, Ordering::Release);
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (out, truncated)
}

fn terminate_and_reap(child: &mut Child) -> i32 {
    let _ = child.kill();
    child.wait().ok().and_then(|s| s.code()).unwrap_or(-1)
}

fn wait_with_deadline(child: &mut Child, start: Instant, deadline: Duration) -> Option<i32> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.code().unwrap_or(-1)),
            Ok(None) => {
                if start.elapsed() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return Some(-1),
        }
    }
}

fn format_cmd_label(program: &str, args: &[&str]) -> String {
    let sub = args.first().copied().unwrap_or("");
    if sub.is_empty() {
        program.to_owned()
    } else {
        format!("{program} {sub}")
    }
}

#[cfg(test)]
pub(crate) fn init_temp_git_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("create tempdir");
    let run = |args: &[&str]| {
        let out = run_git_bounded(dir.path(), args, 10_000, 64 * 1024).expect("git setup command");
        assert_eq!(out.status_code, 0, "git {:?} failed: {}", args, out.stderr);
    };
    run(&["init"]);
    run(&["config", "user.name", "Undocy Test"]);
    run(&["config", "user.email", "test@example.invalid"]);
    dir
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn git_is_available_and_runs_bounded_commands() {
        assert!(is_git_available());
        let repo = init_temp_git_repo();
        fs::write(repo.path().join("hello.txt"), "hello studio\n").unwrap();
        let add = run_git_bounded(repo.path(), &["add", "--", "hello.txt"], 5_000, 16_384).unwrap();
        assert_eq!(add.status_code, 0);
        let commit = run_git_bounded(
            repo.path(),
            &["commit", "-m", "initial commit"],
            5_000,
            16_384,
        )
        .unwrap();
        assert_eq!(commit.status_code, 0);

        let log =
            run_git_bounded(repo.path(), &["log", "-n", "1", "--oneline"], 5_000, 16_384).unwrap();
        assert_eq!(log.status_code, 0);
        assert!(log.stdout.contains("initial commit"));
        assert!(!log.truncated);
    }

    #[test]
    fn truncates_oversized_stdout_and_kills_child() {
        let repo = init_temp_git_repo();
        let payload = "A".repeat(40_000);
        fs::write(repo.path().join("big.txt"), &payload).unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "big.txt"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(repo.path(), &["commit", "-m", "add big"], 5_000, 16_384).unwrap();

        let out = run_git_bounded(repo.path(), &["show", "HEAD:big.txt"], 5_000, 2048).unwrap();
        assert!(out.truncated);
        assert!(out.stdout.len() <= 2048);
    }

    #[test]
    fn streaming_stops_on_callback_and_budget() {
        let repo = init_temp_git_repo();
        let payload = "B".repeat(160_000);
        fs::write(repo.path().join("stream.txt"), &payload).unwrap();
        let _ = run_git_bounded(repo.path(), &["add", "--", "stream.txt"], 5_000, 16_384).unwrap();
        let _ = run_git_bounded(repo.path(), &["commit", "-m", "stream"], 5_000, 16_384).unwrap();

        let mut total = 0usize;
        let (_code, stopped) = run_git_streaming(
            repo.path(),
            &["show", "HEAD:stream.txt"],
            5_000,
            10 * 1024,
            &mut |chunk| {
                total += chunk.len();
                true
            },
        )
        .unwrap();
        assert!(stopped);
        assert_eq!(total, 10 * 1024);

        let mut chunks = 0usize;
        let (_code, early) = run_git_streaming(
            repo.path(),
            &["show", "HEAD:stream.txt"],
            5_000,
            512 * 1024,
            &mut |_chunk| {
                chunks += 1;
                false
            },
        )
        .unwrap();
        assert!(early);
        assert_eq!(chunks, 1);
    }

    #[test]
    fn rejects_missing_repo_dir() {
        let missing = Path::new("L:/__definitely_missing_undocy_studio_dir__");
        assert!(matches!(
            run_git_bounded(missing, &["status"], 1_000, 1024),
            Err(StudioError::NotGitRepo(_))
        ));
    }
}
