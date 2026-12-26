//! Cross-OS hermetic side-effect quarantine policies, audit records, ephemeral workdirs,
//! and OS process-tree lifetime containment (Win32 Job Objects / Unix `killpg` + `PR_SET_PDEATHSIG`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Child;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;

/// Network/isolation strictness mode enforced during active probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineMode {
    /// Block all real FS writes, subprocess spawns, and outbound network connections (100%).
    #[default]
    Strict,
    /// Block real FS writes, subprocess spawns, and external egress, allowing `127.0.0.1`/`::1`.
    AllowLoopback,
}

/// Complete policy passed to Python and Rust target drivers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantinePolicy {
    /// Network strictness mode.
    pub mode: QuarantineMode,
    /// Hard per-step timeout in milliseconds (Trap #11).
    pub step_timeout_ms: u64,
    /// Optional memory cap in megabytes enforced via OS JobObject / rlimit where supported.
    pub memory_limit_mb: Option<u64>,
    /// Freeze virtual clock (`time`/`datetime`) inside Python worker.
    pub freeze_clock: bool,
    /// Deterministic PRNG/UUID seed injected into worker.
    pub deterministic_seed: u64,
}

impl Default for QuarantinePolicy {
    fn default() -> Self {
        Self {
            mode: QuarantineMode::Strict,
            step_timeout_ms: 2_000,
            memory_limit_mb: Some(512),
            freeze_clock: true,
            deterministic_seed: 0x554E_444F_4359_0001,
        }
    }
}

/// Aggregated report of all side-effect attempts intercepted by Undocy quarantine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineAudit {
    /// Filesystem write/delete/mkdir operations redirected or blocked.
    pub fs_writes_intercepted: Vec<String>,
    /// Outbound socket/HTTP connection attempts blocked.
    pub net_egress_blocked: Vec<String>,
    /// Environment variable keys read by the target (often reveals secret feature flags!).
    pub env_reads: Vec<String>,
    /// Subprocess/exec/fork attempts blocked.
    pub subprocesses_blocked: Vec<String>,
    /// Warnings emitted when C-extensions, `ctypes`, or native FFI were detected (Trap #2).
    pub native_extension_warnings: Vec<String>,
    /// OS-level sandbox layers active (`win32_job_object`, `unix_pdeathsig`, `seccomp_bpf`, etc.).
    pub os_isolation_layers: Vec<String>,
}

impl QuarantineAudit {
    /// Merge events from another audit snapshot, deduplicating while preserving sorted order.
    pub fn merge(&mut self, other: &Self) {
        merge_dedup(
            &mut self.fs_writes_intercepted,
            &other.fs_writes_intercepted,
        );
        merge_dedup(&mut self.net_egress_blocked, &other.net_egress_blocked);
        merge_dedup(&mut self.env_reads, &other.env_reads);
        merge_dedup(&mut self.subprocesses_blocked, &other.subprocesses_blocked);
        merge_dedup(
            &mut self.native_extension_warnings,
            &other.native_extension_warnings,
        );
        merge_dedup(&mut self.os_isolation_layers, &other.os_isolation_layers);
    }

    /// Total count of blocked or redirected side-effect attempts (excluding env reads).
    #[must_use]
    pub fn total_blocked_actions(&self) -> usize {
        self.fs_writes_intercepted.len()
            + self.net_egress_blocked.len()
            + self.subprocesses_blocked.len()
    }
}

fn merge_dedup(dst: &mut Vec<String>, src: &[String]) {
    let mut set: BTreeSet<String> = dst.iter().cloned().collect();
    for item in src {
        set.insert(item.clone());
    }
    *dst = set.into_iter().collect();
}

/// RAII ephemeral working directory isolated per probe session.
pub struct EphemeralSandbox {
    tempdir: TempDir,
}

impl EphemeralSandbox {
    /// Allocate a fresh session-scoped temporary directory.
    ///
    /// # Errors
    /// Returns [`std::io::Error`] if OS temp creation fails.
    pub fn new(prefix: &str) -> std::io::Result<Self> {
        let tempdir = tempfile::Builder::new().prefix(prefix).tempdir()?;
        Ok(Self { tempdir })
    }

    /// Return the sandbox filesystem root path.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.tempdir.path()
    }

    /// Convert sandbox path to an owned [`PathBuf`].
    #[must_use]
    pub fn to_path_buf(&self) -> PathBuf {
        self.tempdir.path().to_path_buf()
    }
}

/// Return true if `host` parses as a strict loopback IP (`127.0.0.0/8`, `::1`) or exact `localhost`.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// OS process-tree guard guaranteeing child trees terminate cleanly on drop or timeout (Trap #7).
pub struct ProcessGuard {
    #[cfg(windows)]
    job_handle: *mut core::ffi::c_void,
    #[cfg(unix)]
    pgid: Option<i32>,
    active_layers: Vec<String>,
}

// Win32 job handles are kernel-synchronized and safe to transfer across threads.
#[cfg(windows)]
unsafe impl Send for ProcessGuard {}
#[cfg(windows)]
unsafe impl Sync for ProcessGuard {}

impl ProcessGuard {
    /// Create a fresh process-tree guard configured with optional `memory_limit_mb`.
    #[must_use]
    pub fn new(memory_limit_mb: Option<u64>) -> Self {
        #[cfg(windows)]
        {
            Self::new_windows(memory_limit_mb)
        }
        #[cfg(unix)]
        {
            let _ = memory_limit_mb;
            Self {
                pgid: None,
                active_layers: vec!["unix_process_group_killpg".to_owned()],
            }
        }
    }

    #[cfg(windows)]
    fn new_windows(memory_limit_mb: Option<u64>) -> Self {
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };
        let active_layers = Vec::new();
        // SAFETY: Passing null security attributes and null name creates an anonymous Job Object.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Self {
                job_handle: std::ptr::null_mut(),
                active_layers,
            };
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(mb) = memory_limit_mb
            && mb > 0
        {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            info.ProcessMemoryLimit = (mb as usize).saturating_mul(1024 * 1024);
        }

        // SAFETY: `info` is properly initialized and sized for JobObjectExtendedLimitInformation.
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            // SAFETY: Close handle on configuration failure to avoid handle leak.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(handle);
            }
            return Self {
                job_handle: std::ptr::null_mut(),
                active_layers,
            };
        }
        Self {
            job_handle: handle,
            active_layers,
        }
    }

    /// Attach a freshly spawned child process to this guard so its entire descendant tree is
    /// terminated when the guard is dropped or killed.
    pub fn assign(&mut self, child: &Child) {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
            if !self.job_handle.is_null() {
                let proc_handle = child.as_raw_handle();
                // SAFETY: Both `self.job_handle` and `proc_handle` are valid live kernel handles.
                let ok = unsafe { AssignProcessToJobObject(self.job_handle, proc_handle) };
                if ok != 0
                    && !self
                        .active_layers
                        .iter()
                        .any(|l| l == "win32_job_object_kill_on_close")
                {
                    self.active_layers
                        .push("win32_job_object_kill_on_close".to_owned());
                }
            }
        }
        #[cfg(unix)]
        {
            self.pgid = Some(child.id() as i32);
        }
    }

    /// Force-kill the entire attached process group / job object immediately.
    pub fn kill_tree(&mut self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::JobObjects::TerminateJobObject;
            if !self.job_handle.is_null() {
                // SAFETY: Valid live Job Object handle; terminates all assigned processes/children.
                let _ = unsafe { TerminateJobObject(self.job_handle, 1) };
            }
        }
        #[cfg(unix)]
        {
            if let Some(pgid) = self.pgid {
                use nix::sys::signal::{Signal, killpg};
                use nix::unistd::Pid;
                let _ = killpg(Pid::from_raw(pgid), Signal::SIGKILL);
            }
        }
    }

    /// Report which OS-level isolation layers are active.
    #[must_use]
    pub fn active_layers(&self) -> &[String] {
        &self.active_layers
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            if !self.job_handle.is_null() {
                // SAFETY: Closing a Job Object with KILL_ON_JOB_CLOSE reaps all descendant processes.
                unsafe {
                    CloseHandle(self.job_handle);
                }
                self.job_handle = std::ptr::null_mut();
            }
        }
        #[cfg(unix)]
        {
            self.kill_tree();
        }
    }
}

/// Apply best-effort Unix pre-exec containment (`setpgid` + `PR_SET_PDEATHSIG` on Linux).
#[cfg(unix)]
pub fn configure_unix_pre_exec(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: Only async-signal-safe syscalls are invoked inside `pre_exec`.
    unsafe {
        cmd.pre_exec(|| {
            let _ =
                nix::unistd::setpgid(nix::unistd::Pid::from_raw(0), nix::unistd::Pid::from_raw(0));
            #[cfg(target_os = "linux")]
            {
                let _ = nix::libc::prctl(nix::libc::PR_SET_PDEATHSIG, nix::libc::SIGKILL, 0, 0, 0);
            }
            Ok(())
        });
    }
}
