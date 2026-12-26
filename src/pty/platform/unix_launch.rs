//! Qualified direct Unix `fork` + async-signal-safe `execve` launch path,
//! staged checked descriptor remapping/closure, and `CLOEXEC` error-pipe
//! handoff classification.

use std::collections::BTreeMap;
use std::ffi::{CString, c_char, c_int};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::ptr;

use super::super::{ChildExitStatus, ProcessSupervisor, WaitProbe};
use super::{
    CancelPipe, FD_FORK_LOCK, UnixProcessSupervisor, create_cloexec_pipe,
    ensure_sigchld_default, set_nonblock,
};

const PHASE_SETSID: u32 = 1;
const PHASE_TIOCSCTTY: u32 = 2;
const PHASE_DUP2: u32 = 3;
const PHASE_CHDIR: u32 = 4;
const PHASE_EXECVE: u32 = 5;
const PHASE_CLOSE_FDS: u32 = 6;

/// Strategy governing post-fork closure of unrelated descriptors (`>= 4`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FdCloseMode {
    /// Use OS bulk closure (`close_range` on Linux) with checked async-safe
    /// fallback when unavailable.
    #[default]
    Auto,
    /// Skip `close_range` and exercise the checked fallback descriptor closer
    /// directly.
    FallbackOnly,
    /// Force descriptor closure failure before `execve` (verifies fail-closed
    /// error reporting without executing the target binary).
    ForceFail,
}

/// Pre-validated launch specification passed to [`spawn_direct_unix`].
pub struct UnixLaunchSpec<'a> {
    /// Canonical UTF-8 executable path passed to `execve`.
    pub executable: &'a Path,
    /// Original requested command string for `argv[0]`.
    pub requested_command: &'a str,
    /// Runtime arguments (`argv[1..]`).
    pub args: &'a [String],
    /// Canonical effective working directory passed to `chdir`.
    pub cwd: &'a Path,
    /// Exact policy-filtered environment passed to `execve`.
    pub env: &'a BTreeMap<String, String>,
    /// PTY slave fd transferred to the child.
    pub slave_fd: OwnedFd,
    /// PTY master raw fd closed in the child before `execve`.
    pub master_fd_raw: RawFd,
}

/// Result of the parent-side qualified Unix launch handoff.
#[derive(Debug)]
pub enum UnixSpawnOutcome {
    /// Clean 0-byte EOF, child running, and `getpgid(pid) == pid` verified.
    Live {
        /// Child process ID (equals its verified positive PGID).
        pid: u32,
    },
    /// Clean 0-byte EOF and child already exited normally (`CLD_EXITED`).
    ExitedFast {
        /// Child process ID (still unreaped/pinned).
        pid: u32,
        /// Observed exit status.
        exit_status: ChildExitStatus,
        /// `true` iff `getpgid(pid) == pid` confirmed owned-group authority.
        verified_group: bool,
    },
    /// Definite setup or `execve` error record read from the `CLOEXEC` pipe;
    /// failed child has ALREADY been reaped cleanly.
    ExecFailed {
        /// Launch phase name (`setsid`, `tiocsctty`, `dup2`, `chdir`,
        /// `execve`, `close_fds`).
        phase: &'static str,
        /// OS `errno`.
        errno: i32,
    },
    /// Clean 0-byte EOF but `waitid(WEXITED|WNOWAIT|WNOHANG)` observed a
    /// signal death (`CLD_KILLED`/`CLD_DUMPED`); child is STILL UNREAPED so
    /// bounded owned-group cleanup can run before reaping when
    /// `verified_group` is `true`.
    IndeterminateSignal {
        /// Unreaped child PID.
        pid: u32,
        /// Observed terminating signal.
        signal: i32,
        /// `true` iff `getpgid(pid) == pid` confirmed `setsid()` ran before
        /// signal death.
        verified_group: bool,
    },
    /// `waitid` returned `ECHILD` at handoff: numeric PID/PGID authority is
    /// already terminally lost and MUST NEVER be signaled or reaped again.
    OwnershipLostAtHandoff {
        /// Diagnostic reason.
        reason: String,
    },
    /// Truncated/malformed error-pipe record, pipe I/O failure, `waitid`
    /// error, unverified group, or caller cancellation; child is STILL
    /// UNREAPED and must transfer to bounded cleanup.
    IndeterminateCleanupRequired {
        /// Unreaped child PID.
        pid: u32,
        /// Whether `getpgid(pid) == pid` verified an owned group.
        verified_group: bool,
        /// Diagnostic reason.
        reason: String,
    },
}

/// Qualified direct Unix child launch using [`FdCloseMode::Auto`].
///
/// # Errors
///
/// Returns an `io::Error` only for pre-fork preparation failures (`SIGCHLD`
/// setup, invalid `CString`, `pipe(2)`, or `fork(2)` failure). Post-fork
/// outcomes are returned in [`UnixSpawnOutcome`].
pub fn spawn_direct_unix(
    spec: UnixLaunchSpec<'_>,
    cancel: &CancelPipe,
) -> io::Result<UnixSpawnOutcome> {
    spawn_direct_unix_with_mode(spec, cancel, FdCloseMode::Auto)
}

/// Qualified direct Unix child launch with an explicit [`FdCloseMode`].
///
/// # Errors
///
/// Returns an `io::Error` only for pre-fork preparation failures.
pub fn spawn_direct_unix_with_mode(
    spec: UnixLaunchSpec<'_>,
    cancel: &CancelPipe,
    close_mode: FdCloseMode,
) -> io::Result<UnixSpawnOutcome> {
    let UnixLaunchSpec {
        executable,
        requested_command,
        args,
        cwd,
        env,
        slave_fd,
        master_fd_raw,
    } = spec;
    ensure_sigchld_default()?;
    let exec_c = cstring_from_path(executable)?;
    let cwd_c = cstring_from_path(cwd)?;

    let mut argv_storage = Vec::with_capacity(args.len() + 1);
    argv_storage.push(cstring_from_str(requested_command)?);
    for arg in args {
        argv_storage.push(cstring_from_str(arg)?);
    }
    let mut argv_ptrs: Vec<*const c_char> =
        argv_storage.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(ptr::null());

    let mut env_storage = Vec::with_capacity(env.len());
    for (k, v) in env {
        let mut kv = String::with_capacity(k.len() + 1 + v.len());
        kv.push_str(k);
        kv.push('=');
        kv.push_str(v);
        env_storage.push(cstring_from_str(&kv)?);
    }
    let mut env_ptrs: Vec<*const c_char> =
        env_storage.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(ptr::null());

    let (err_r, err_w) = create_cloexec_pipe(false)?;
    set_nonblock(err_r.as_raw_fd())?;

    let slave_raw = slave_fd.as_raw_fd();
    let err_r_raw = err_r.as_raw_fd();
    let err_w_raw = err_w.as_raw_fd();

    let fork_guard = FD_FORK_LOCK
        .lock()
        .map_err(|_| io::Error::other("fork fd lock poisoned"))?;
    let fork_pid = unsafe { libc::fork() };
    if fork_pid < 0 {
        let err = io::Error::last_os_error();
        drop(fork_guard);
        return Err(err);
    }
    if fork_pid == 0 {
        // SAFETY: Never drop a Rust MutexGuard in the forked child; enter
        // strictly async-signal-safe POSIX setup and execve/_exit.
        std::mem::forget(fork_guard);
        unsafe {
            child_post_fork_exec(
                exec_c.as_ptr(),
                argv_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
                cwd_c.as_ptr(),
                slave_raw,
                master_fd_raw,
                err_r_raw,
                err_w_raw,
                close_mode,
            );
        }
    }
    drop(fork_guard);

    drop(slave_fd);
    drop(err_w);
    let child_pid = fork_pid as u32;

    Ok(classify_error_pipe_handoff(
        err_r.as_raw_fd(),
        child_pid,
        cancel,
        &UnixProcessSupervisor,
    ))
}

/// Reads the `CLOEXEC` launch error pipe under `cancel` and exhaustively
/// classifies the handoff outcome, distinguishing valid setup/`execve` error
/// records from malformed complete records, truncated reads, cancellation,
/// lost ownership, and clean 0-byte EOF.
pub fn classify_error_pipe_handoff(
    err_r: RawFd,
    child_pid: u32,
    cancel: &CancelPipe,
    supervisor: &dyn ProcessSupervisor,
) -> UnixSpawnOutcome {
    match read_error_pipe_cancellable(err_r, cancel) {
        ErrorPipeRead::CleanEof => {
            classify_clean_eof_handoff_with_supervisor(child_pid, supervisor)
        },
        ErrorPipeRead::Record(phase, errno) => {
            reap_failed_child_blocking(child_pid as libc::pid_t);
            UnixSpawnOutcome::ExecFailed { phase, errno }
        },
        ErrorPipeRead::MalformedRecord { phase, errno } => {
            let verified_group = is_verified_owned_group(child_pid);
            UnixSpawnOutcome::IndeterminateCleanupRequired {
                pid: child_pid,
                verified_group,
                reason: format!(
                    "malformed exec-error record (phase={phase}, errno={errno})"
                ),
            }
        },
        ErrorPipeRead::Truncated(n) => {
            let verified_group = is_verified_owned_group(child_pid);
            UnixSpawnOutcome::IndeterminateCleanupRequired {
                pid: child_pid,
                verified_group,
                reason: format!(
                    "truncated exec-error record ({n} bytes of 8)"
                ),
            }
        },
        ErrorPipeRead::Cancelled => {
            let verified_group = is_verified_owned_group(child_pid);
            UnixSpawnOutcome::IndeterminateCleanupRequired {
                pid: child_pid,
                verified_group,
                reason: "spawn cancelled while awaiting exec-error pipe"
                    .to_string(),
            }
        },
        ErrorPipeRead::IoError(err) => {
            let verified_group = is_verified_owned_group(child_pid);
            UnixSpawnOutcome::IndeterminateCleanupRequired {
                pid: child_pid,
                verified_group,
                reason: format!("exec-error pipe read failed: {err}"),
            }
        },
    }
}

/// Checks whether the kernel confirms `getpgid(pid) == pid` while `pid` is
/// live or pinned as an unreaped zombie.
#[must_use]
pub fn is_verified_owned_group(pid: u32) -> bool {
    let pgid = unsafe { libc::getpgid(pid as libc::pid_t) };
    pgid > 0 && pgid == pid as libc::pid_t
}

/// Classifies a clean 0-byte EOF handoff via non-blocking
/// `waitid(WEXITED | WNOWAIT | WNOHANG)`.
#[must_use]
pub fn classify_clean_eof_handoff(child_pid: u32) -> UnixSpawnOutcome {
    classify_clean_eof_handoff_with_supervisor(
        child_pid,
        &UnixProcessSupervisor,
    )
}

fn classify_clean_eof_handoff_with_supervisor(
    child_pid: u32,
    supervisor: &dyn ProcessSupervisor,
) -> UnixSpawnOutcome {
    match supervisor.probe_exit_no_reap(child_pid) {
        WaitProbe::Running => {
            if is_verified_owned_group(child_pid) {
                UnixSpawnOutcome::Live { pid: child_pid }
            } else {
                UnixSpawnOutcome::IndeterminateCleanupRequired {
                    pid: child_pid,
                    verified_group: false,
                    reason: "clean EOF without verified process group \
                             ownership"
                        .to_string(),
                }
            }
        },
        WaitProbe::Exited(status) => {
            if status.code.is_some() {
                let verified_group = is_verified_owned_group(child_pid);
                UnixSpawnOutcome::ExitedFast {
                    pid: child_pid,
                    exit_status: status,
                    verified_group,
                }
            } else {
                let signal = status.signal.unwrap_or(0);
                let verified_group = is_verified_owned_group(child_pid);
                UnixSpawnOutcome::IndeterminateSignal {
                    pid: child_pid,
                    signal,
                    verified_group,
                }
            }
        },
        WaitProbe::OwnershipLost => UnixSpawnOutcome::OwnershipLostAtHandoff {
            reason: "child ownership lost (ECHILD) at handoff".to_string(),
        },
        WaitProbe::Error(errno) => {
            let verified_group = is_verified_owned_group(child_pid);
            UnixSpawnOutcome::IndeterminateCleanupRequired {
                pid: child_pid,
                verified_group,
                reason: format!("waitid failed at handoff (errno {errno})"),
            }
        },
    }
}

enum ErrorPipeRead {
    CleanEof,
    Record(&'static str, i32),
    MalformedRecord { phase: u32, errno: i32 },
    Truncated(usize),
    Cancelled,
    IoError(io::Error),
}

fn read_error_pipe_cancellable(
    err_r: RawFd,
    cancel: &CancelPipe,
) -> ErrorPipeRead {
    let mut buf = [0u8; 8];
    let mut filled = 0usize;
    loop {
        if cancel.is_triggered() {
            return ErrorPipeRead::Cancelled;
        }
        let mut fds = [
            libc::pollfd {
                fd: err_r,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: cancel.read_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return ErrorPipeRead::IoError(err);
        }
        if (fds[1].revents & libc::POLLIN) != 0 || cancel.is_triggered() {
            return ErrorPipeRead::Cancelled;
        }
        if (fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR))
            != 0
        {
            let n = unsafe {
                libc::read(
                    err_r,
                    buf[filled..].as_mut_ptr().cast(),
                    buf.len() - filled,
                )
            };
            if n > 0 {
                filled += n as usize;
                if filled == 8 {
                    let phase =
                        u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let errno =
                        i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                    if let Some(name) = known_phase_name(phase)
                        && errno > 0
                    {
                        return ErrorPipeRead::Record(name, errno);
                    }
                    return ErrorPipeRead::MalformedRecord { phase, errno };
                }
            } else if n == 0 {
                return if filled == 0 {
                    ErrorPipeRead::CleanEof
                } else {
                    ErrorPipeRead::Truncated(filled)
                };
            } else {
                let err = io::Error::last_os_error();
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EINTR | libc::EAGAIN)
                ) {
                    continue;
                }
                return ErrorPipeRead::IoError(err);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn child_post_fork_exec(
    exec_path: *const c_char,
    argv: *const *const c_char,
    envp: *const *const c_char,
    cwd: *const c_char,
    slave_fd: RawFd,
    master_fd: RawFd,
    err_r: RawFd,
    err_w: RawFd,
    close_mode: FdCloseMode,
) -> ! {
    unsafe {
        let mut empty_mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut empty_mask);
        let _ = libc::sigprocmask(
            libc::SIG_SETMASK,
            &raw const empty_mask,
            ptr::null_mut(),
        );
        for sig in [
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGPIPE,
            libc::SIGCHLD,
            libc::SIGTSTP,
            libc::SIGTTIN,
            libc::SIGTTOU,
        ] {
            let _ = libc::signal(sig, libc::SIG_DFL);
        }
        let _ = libc::close(err_r);
        let _ = libc::close(master_fd);

        // Stage BOTH err_w and slave_fd strictly >= 4 so remapping onto
        // {0, 1, 2, 3} can never collide with or clobber either source fd.
        let staged_err = if err_w < 4 {
            let dup = libc::fcntl(err_w, libc::F_DUPFD_CLOEXEC, 4);
            if dup < 0 {
                write_err_and_exit(err_w, PHASE_DUP2, last_errno());
            }
            let _ = libc::close(err_w);
            dup
        } else {
            err_w
        };
        let staged_slave = if slave_fd < 4 {
            let dup = libc::fcntl(slave_fd, libc::F_DUPFD_CLOEXEC, 4);
            if dup < 0 {
                write_err_and_exit(staged_err, PHASE_DUP2, last_errno());
            }
            let _ = libc::close(slave_fd);
            dup
        } else {
            slave_fd
        };

        if libc::dup2(staged_err, 3) < 0 {
            write_err_and_exit(staged_err, PHASE_DUP2, last_errno());
        }
        if libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
            write_err_and_exit(staged_err, PHASE_DUP2, last_errno());
        }
        let _ = libc::close(staged_err);

        if libc::setsid() < 0 {
            write_err_and_exit(3, PHASE_SETSID, last_errno());
        }
        if libc::ioctl(staged_slave, libc::TIOCSCTTY as _, 0) < 0 {
            write_err_and_exit(3, PHASE_TIOCSCTTY, last_errno());
        }
        for target_std in [0, 1, 2] {
            if libc::dup2(staged_slave, target_std) < 0 {
                write_err_and_exit(3, PHASE_DUP2, last_errno());
            }
        }
        let _ = libc::close(staged_slave);

        if let Err(errno) = close_unrelated_fds(close_mode) {
            write_err_and_exit(3, PHASE_CLOSE_FDS, errno);
        }

        if libc::chdir(cwd) < 0 {
            write_err_and_exit(3, PHASE_CHDIR, last_errno());
        }
        libc::execve(exec_path, argv, envp);
        write_err_and_exit(3, PHASE_EXECVE, last_errno());
    }
}

/// Closes ALL descriptors `>= 4` strictly async-signal-safely using a
/// verified whole-table OS mechanism, failing closed on any uncertainty so
/// child processes never inherit unrelated descriptors (including descriptors
/// above a lowered soft `RLIMIT_NOFILE`).
unsafe fn close_unrelated_fds(close_mode: FdCloseMode) -> Result<(), i32> {
    if close_mode == FdCloseMode::ForceFail {
        return Err(libc::ENOSYS);
    }
    #[cfg(target_os = "linux")]
    {
        if close_mode == FdCloseMode::Auto {
            let rc = unsafe {
                libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32)
            };
            if rc == 0 {
                return Ok(());
            }
        }
        // Complete async-signal-safe fallback; propagate any error rather than
        // scanning up to rlim_cur (which cannot bound already-open FDs).
        unsafe { close_via_proc_self_fd() }
    }
    #[cfg(target_os = "macos")]
    {
        // Complete async-signal-safe whole-table closer via PROC_PIDLISTFDS;
        // refuses launch on any error rather than trusting rlim_cur.
        unsafe { close_via_darwin_proc_listfds() }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(libc::ENOSYS)
    }
}

#[cfg(target_os = "macos")]
unsafe fn close_via_darwin_proc_listfds() -> Result<(), i32> {
    const BATCH_LEN: usize = 512;
    let pid = unsafe { libc::getpid() };
    let entry_size = std::mem::size_of::<libc::proc_fdinfo>();
    let buf_bytes = (BATCH_LEN * entry_size) as c_int;
    let mut entries: [libc::proc_fdinfo; BATCH_LEN] =
        unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                entries.as_mut_ptr().cast(),
                buf_bytes,
            )
        };
        if rc < 0 {
            return Err(unsafe { last_errno() });
        }
        let n = (rc as usize) / entry_size;
        let mut closed_any = false;
        for entry in &entries[..n] {
            let fd = entry.proc_fd;
            if fd >= 4 {
                let c_rc = unsafe { libc::close(fd) };
                if c_rc == 0 {
                    closed_any = true;
                } else {
                    let err = unsafe { last_errno() };
                    if err != libc::EBADF && err != libc::EINTR {
                        return Err(err);
                    }
                }
            }
        }
        if n < BATCH_LEN && !closed_any {
            return Ok(());
        }
        if !closed_any {
            return Err(libc::EMFILE);
        }
    }
}

#[cfg(target_os = "linux")]
unsafe fn close_via_proc_self_fd() -> Result<(), i32> {
    const PROC_SELF_FD: &[u8] = b"/proc/self/fd\0";
    let dir_fd = unsafe {
        libc::open(
            PROC_SELF_FD.as_ptr().cast(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(unsafe { last_errno() });
    }
    let mut buf = [0u8; 4096];
    loop {
        let mut closed_any = false;
        if unsafe { libc::lseek(dir_fd, 0, libc::SEEK_SET) } < 0 {
            let err = unsafe { last_errno() };
            unsafe {
                let _ = libc::close(dir_fd);
            }
            return Err(err);
        }
        loop {
            let n = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    dir_fd,
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            if n < 0 {
                let err = unsafe { last_errno() };
                if err == libc::EINTR {
                    continue;
                }
                unsafe {
                    let _ = libc::close(dir_fd);
                }
                return Err(err);
            }
            if n == 0 {
                break;
            }
            let total = n as usize;
            let mut off = 0usize;
            while off + 19 <= total {
                let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]])
                    as usize;
                if reclen == 0 || off + reclen > total {
                    unsafe {
                        let _ = libc::close(dir_fd);
                    }
                    return Err(libc::EIO);
                }
                let name_bytes = &buf[off + 19..off + reclen];
                if let Some(fd) = parse_ascii_fd(name_bytes)
                    && fd >= 4
                    && fd != dir_fd
                {
                    let rc = unsafe { libc::close(fd) };
                    if rc == 0 {
                        closed_any = true;
                    } else {
                        let err = unsafe { last_errno() };
                        if err != libc::EBADF && err != libc::EINTR {
                            unsafe {
                                let _ = libc::close(dir_fd);
                            }
                            return Err(err);
                        }
                    }
                }
                off += reclen;
            }
        }
        if !closed_any {
            break;
        }
    }
    unsafe {
        let _ = libc::close(dir_fd);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn parse_ascii_fd(bytes: &[u8]) -> Option<RawFd> {
    let mut val: u32 = 0;
    let mut any = false;
    for &b in bytes {
        if b == 0 {
            break;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        any = true;
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    if !any || val > RawFd::MAX as u32 {
        return None;
    }
    Some(val as RawFd)
}

unsafe fn write_err_and_exit(err_w: RawFd, phase: u32, errno: i32) -> ! {
    let mut rec = [0u8; 8];
    rec[0..4].copy_from_slice(&phase.to_le_bytes());
    rec[4..8].copy_from_slice(&errno.to_le_bytes());
    let mut off = 0usize;
    while off < 8 {
        let n =
            unsafe { libc::write(err_w, rec[off..].as_ptr().cast(), 8 - off) };
        if n > 0 {
            off += n as usize;
        } else if n < 0 && unsafe { last_errno() } == libc::EINTR {
            continue;
        } else {
            break;
        }
    }
    unsafe {
        let _ = libc::close(err_w);
        libc::_exit(127);
    }
}

unsafe fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn reap_failed_child_blocking(pid: libc::pid_t) {
    let mut status: c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if rc < 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
        {
            continue;
        }
        break;
    }
}

const fn known_phase_name(phase: u32) -> Option<&'static str> {
    match phase {
        PHASE_SETSID => Some("setsid"),
        PHASE_TIOCSCTTY => Some("tiocsctty"),
        PHASE_DUP2 => Some("dup2"),
        PHASE_CHDIR => Some("chdir"),
        PHASE_EXECVE => Some("execve"),
        PHASE_CLOSE_FDS => Some("close_fds"),
        _ => None,
    }
}

fn cstring_from_str(s: &str) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "string contains interior NUL byte",
        )
    })
}

fn cstring_from_path(p: &Path) -> io::Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(p.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains interior NUL byte",
        )
    })
}
