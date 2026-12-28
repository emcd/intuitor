//! Unix PTY allocation, pollable owned FDs, cancel pipe, and POSIX process
//! group supervision.

#[path = "unix_launch.rs"]
pub mod launch;
#[path = "unix_pgrp.rs"]
mod pgrp;

use std::ffi::c_int;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use launch::{
    FdCloseMode, UnixLaunchSpec, UnixSpawnOutcome, classify_clean_eof_handoff,
    classify_error_pipe_handoff, is_verified_owned_group, spawn_direct_unix,
    spawn_direct_unix_with_mode,
};
pub use pgrp::{DarwinPidProbe, classify_darwin_pgrp_with, classify_proc_dir};

use super::{
    ChildExitStatus, GroupState, ProcessSupervisor, PtySize, ReapProbe,
    SignalKind, WaitProbe,
};

static SIGCHLD_READY: Mutex<bool> = Mutex::new(false);

/// Serializes non-atomic fd-creation-plus-`FD_CLOEXEC` sections (`openpty`,
/// non-`pipe2` `pipe`) against `fork(2)` so parallel launches can never
/// inherit another launch's not-yet-`CLOEXEC` descriptors.
pub(super) static FD_FORK_LOCK: Mutex<()> = Mutex::new(());

/// Ensures process-wide `SIGCHLD = SIG_DFL` with `SA_NOCLDWAIT` cleared
/// before spawning any PTY child so exclusive `waitid`/`waitpid` reaping is
/// never defeated.
///
/// # Errors
///
/// Returns an `io::Error` if `sigaction(SIGCHLD)` fails; failures are NOT
/// cached so subsequent calls retry rather than assuming establishment.
pub fn ensure_sigchld_default() -> io::Result<()> {
    let mut ready = SIGCHLD_READY
        .lock()
        .map_err(|_| io::Error::other("SIGCHLD init lock poisoned"))?;
    if *ready {
        return Ok(());
    }
    let rc = unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&raw mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGCHLD, &raw const sa, ptr::null_mut())
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    *ready = true;
    Ok(())
}

/// Non-blocking self-pipe waking `poll(2)` loops immediately on cancellation.
#[derive(Debug)]
pub struct CancelPipe {
    read_fd: OwnedFd,
    write_fd: OwnedFd,
    triggered: AtomicBool,
}

impl CancelPipe {
    /// Creates a new `O_CLOEXEC | O_NONBLOCK` cancellation pipe pair.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if `pipe(2)` or `fcntl(2)` fails.
    pub fn new() -> io::Result<Arc<Self>> {
        let (r, w) = create_cloexec_pipe(true)?;
        Ok(Arc::new(Self {
            read_fd: r,
            write_fd: w,
            triggered: AtomicBool::new(false),
        }))
    }

    /// Triggers cancellation, waking any thread polling [`Self::read_raw_fd`].
    pub fn trigger(&self) {
        if !self.triggered.swap(true, Ordering::AcqRel) {
            let byte: [u8; 1] = [1];
            unsafe {
                let _ = libc::write(
                    self.write_fd.as_raw_fd(),
                    byte.as_ptr().cast(),
                    1,
                );
            }
        }
    }

    /// Reports whether cancellation has been triggered.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    /// Returns the raw read file descriptor for `poll(2)` registration.
    #[must_use]
    pub fn read_raw_fd(&self) -> RawFd {
        self.read_fd.as_raw_fd()
    }
}

/// Owned pollable Unix PTY master/reader/writer descriptors.
#[derive(Debug)]
pub struct OwnedPty {
    /// Master fd retained for `TIOCSWINSZ` resize ioctls.
    pub master_fd: OwnedFd,
    /// Independent `O_NONBLOCK | FD_CLOEXEC` reader fd owned by the reader
    /// thread.
    pub reader_fd: OwnedFd,
    /// Independent `O_NONBLOCK | FD_CLOEXEC` writer fd owned by the writer
    /// path.
    pub writer_fd: OwnedFd,
    /// Slave fd transferred exclusively to the child during `fork()`.
    pub slave_fd: OwnedFd,
}

/// Allocates a Unix PTY pair via `openpty(3)` with `FD_CLOEXEC` and produces
/// independent pollable `O_NONBLOCK` reader/writer `OwnedFd` handles.
///
/// # Errors
///
/// Returns an `io::Error` if PTY allocation, `TIOCSWINSZ`, or `fcntl` fails.
pub fn open_owned_pty(size: PtySize) -> io::Result<OwnedPty> {
    let mut master_raw: c_int = -1;
    let mut slave_raw: c_int = -1;
    let mut ws = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: size.pixel_width,
        ws_ypixel: size.pixel_height,
    };
    let (master_fd, slave_fd) = {
        let _guard = FD_FORK_LOCK
            .lock()
            .map_err(|_| io::Error::other("fork fd lock poisoned"))?;
        let rc = unsafe {
            libc::openpty(
                &raw mut master_raw,
                &raw mut slave_raw,
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut ws,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let master_fd = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let slave_fd = unsafe { OwnedFd::from_raw_fd(slave_raw) };
        set_cloexec(master_fd.as_raw_fd())?;
        set_cloexec(slave_fd.as_raw_fd())?;
        set_nonblock(master_fd.as_raw_fd())?;
        (master_fd, slave_fd)
    };

    let reader_fd = dup_cloexec_nonblock(master_fd.as_raw_fd())?;
    let writer_fd = dup_cloexec_nonblock(master_fd.as_raw_fd())?;
    Ok(OwnedPty {
        master_fd,
        reader_fd,
        writer_fd,
        slave_fd,
    })
}

/// Updates the OS PTY window size (`TIOCSWINSZ`) on `master_fd`.
///
/// # Errors
///
/// Returns an `io::Error` if `ioctl(TIOCSWINSZ)` fails.
pub fn resize_pty(master_fd: &OwnedFd, size: PtySize) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: size.pixel_width,
        ws_ypixel: size.pixel_height,
    };
    let rc = unsafe {
        libc::ioctl(master_fd.as_raw_fd(), libc::TIOCSWINSZ, &raw const ws)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Re-exported platform-neutral pollable read outcome.
pub use super::PollRead;

/// Waits for readability on `fd` OR cancellation on `cancel`, reading into
/// `buf` without blocking past cancellation.
pub fn read_pollable(
    fd: &OwnedFd,
    cancel: &CancelPipe,
    buf: &mut [u8],
) -> PollRead {
    loop {
        if cancel.is_triggered() {
            return PollRead::Cancelled;
        }
        let mut fds = [
            libc::pollfd {
                fd: fd.as_raw_fd(),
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
            return PollRead::Error(err);
        }
        if (fds[1].revents & libc::POLLIN) != 0 || cancel.is_triggered() {
            return PollRead::Cancelled;
        }
        if (fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR))
            != 0
        {
            let n = unsafe {
                libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
            };
            if n > 0 {
                return PollRead::Data(n as usize);
            }
            if n == 0 {
                return PollRead::Eof;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR | libc::EAGAIN) => continue,
                Some(libc::EIO) => return PollRead::Eof,
                _ => return PollRead::Error(err),
            }
        }
    }
}

/// Writes `data` to `fd` using `O_NONBLOCK` + `poll(2)` bounded by `timeout`
/// and `cancel` so a stalled child input buffer can never deadlock teardown.
///
/// # Errors
///
/// Returns an `io::Error` on cancellation, timeout, or write error.
pub fn write_pollable(
    fd: &OwnedFd,
    cancel: &CancelPipe,
    data: &[u8],
    timeout: Duration,
) -> io::Result<usize> {
    let deadline = Instant::now() + timeout;
    let mut written = 0usize;
    while written < data.len() {
        if cancel.is_triggered() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "pty write cancelled",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pty write timed out",
            ));
        }
        let rem_ms = (deadline - now).as_millis().min(i32::MAX as u128) as i32;
        let mut fds = [
            libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            },
            libc::pollfd {
                fd: cancel.read_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, rem_ms.max(1)) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            continue;
        }
        if (fds[1].revents & libc::POLLIN) != 0 || cancel.is_triggered() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "pty write cancelled",
            ));
        }
        if (fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL))
            != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "pty master closed during write",
            ));
        }
        if (fds[0].revents & libc::POLLOUT) != 0 {
            let n = unsafe {
                libc::write(
                    fd.as_raw_fd(),
                    data[written..].as_ptr().cast(),
                    data.len() - written,
                )
            };
            if n > 0 {
                written += n as usize;
            } else if n < 0 {
                let err = io::Error::last_os_error();
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EINTR | libc::EAGAIN)
                ) {
                    continue;
                }
                return Err(err);
            }
        }
    }
    Ok(written)
}

/// Production Unix [`ProcessSupervisor`] using `waitid(WNOWAIT|WNOHANG)`,
/// `waitpid(WNOHANG)`, positive-PGID `killpg`, and `/proc` inspection.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnixProcessSupervisor;

impl ProcessSupervisor for UnixProcessSupervisor {
    fn probe_exit_no_reap(&self, pid: u32) -> WaitProbe {
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &raw mut info,
                    libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
                )
            };
            if rc != 0 {
                let errno =
                    io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::EINTR {
                    continue;
                }
                if errno == libc::ECHILD {
                    return WaitProbe::OwnershipLost;
                }
                return WaitProbe::Error(errno);
            }
            let si_pid = unsafe { info.si_pid() };
            if si_pid == 0 {
                return WaitProbe::Running;
            }
            let si_status = unsafe { info.si_status() };
            return match info.si_code {
                libc::CLD_EXITED => WaitProbe::Exited(ChildExitStatus {
                    code: Some(si_status),
                    signal: None,
                }),
                libc::CLD_KILLED | libc::CLD_DUMPED => {
                    WaitProbe::Exited(ChildExitStatus {
                        code: None,
                        signal: Some(si_status),
                    })
                },
                _ => WaitProbe::Running,
            };
        }
    }

    fn try_reap(&self, pid: u32) -> ReapProbe {
        let mut raw_status: c_int = 0;
        let rc = unsafe {
            libc::waitpid(
                pid as libc::pid_t,
                &raw mut raw_status,
                libc::WNOHANG,
            )
        };
        if rc == 0 {
            return ReapProbe::StillRunning;
        }
        if rc < 0 {
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::ECHILD {
                return ReapProbe::OwnershipLost;
            }
            return ReapProbe::StillRunning;
        }
        ReapProbe::Reaped(decode_wait_status(raw_status))
    }

    fn signal_group(&self, pgid: u32, signal: SignalKind) -> Result<(), i32> {
        let sig = unix_signal_number(signal);
        let rc = unsafe { libc::killpg(pgid as libc::pid_t, sig) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().raw_os_error().unwrap_or(0))
        }
    }

    fn signal_child(&self, pid: u32, signal: SignalKind) -> Result<(), i32> {
        let sig = unix_signal_number(signal);
        let rc = unsafe { libc::kill(pid as libc::pid_t, sig) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().raw_os_error().unwrap_or(0))
        }
    }

    fn inspect_group(
        &self,
        pgid: u32,
        leader_pid: u32,
        leader_exited: bool,
    ) -> GroupState {
        pgrp::inspect_unix_process_group(pgid, leader_pid, leader_exited)
    }
}

const fn unix_signal_number(signal: SignalKind) -> c_int {
    match signal {
        SignalKind::SigTerm => libc::SIGTERM,
        SignalKind::SigKill => libc::SIGKILL,
        SignalKind::SigHup => libc::SIGHUP,
        SignalKind::SigInt => libc::SIGINT,
    }
}

fn decode_wait_status(raw: c_int) -> ChildExitStatus {
    if libc::WIFEXITED(raw) {
        ChildExitStatus {
            code: Some(libc::WEXITSTATUS(raw)),
            signal: None,
        }
    } else if libc::WIFSIGNALED(raw) {
        ChildExitStatus {
            code: None,
            signal: Some(libc::WTERMSIG(raw)),
        }
    } else {
        ChildExitStatus {
            code: None,
            signal: None,
        }
    }
}

pub(super) fn create_cloexec_pipe(
    nonblock: bool,
) -> io::Result<(OwnedFd, OwnedFd)> {
    #[cfg(target_os = "linux")]
    {
        let mut fds: [c_int; 2] = [-1, -1];
        let mut flags = libc::O_CLOEXEC;
        if nonblock {
            flags |= libc::O_NONBLOCK;
        }
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), flags) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        Ok((r, w))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _guard = FD_FORK_LOCK
            .lock()
            .map_err(|_| io::Error::other("fork fd lock poisoned"))?;
        let mut fds: [c_int; 2] = [-1, -1];
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        set_cloexec(r.as_raw_fd())?;
        set_cloexec(w.as_raw_fd())?;
        if nonblock {
            set_nonblock(r.as_raw_fd())?;
            set_nonblock(w.as_raw_fd())?;
        }
        Ok((r, w))
    }
}

pub(super) fn set_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc =
        unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn set_nonblock(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc =
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn dup_cloexec_nonblock(fd: RawFd) -> io::Result<OwnedFd> {
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(dup) };
    set_nonblock(owned.as_raw_fd())?;
    Ok(owned)
}

/// Converts a [`UnixSpawnOutcome`] into a platform-neutral [`super::SpawnOutcome`].
#[must_use]
pub fn from_unix_spawn_outcome(out: UnixSpawnOutcome) -> super::SpawnOutcome {
    match out {
        UnixSpawnOutcome::Live { pid } => super::SpawnOutcome::Live {
            pid,
            supervisor: None,
        },
        UnixSpawnOutcome::ExitedFast {
            pid,
            exit_status,
            verified_group,
        } => super::SpawnOutcome::ExitedFast {
            pid,
            exit_status,
            verified_group,
            supervisor: None,
        },
        UnixSpawnOutcome::ExecFailed { phase, errno } => {
            super::SpawnOutcome::ExecFailed {
                phase,
                os_error: Some(errno),
                pending_waits: Vec::new(),
            }
        },
        UnixSpawnOutcome::OwnershipLostAtHandoff { reason } => {
            super::SpawnOutcome::OwnershipLostAtHandoff {
                reason,
                os_error: Some(libc::ECHILD),
            }
        },
        UnixSpawnOutcome::IndeterminateSignal {
            pid,
            signal,
            verified_group,
        } => super::SpawnOutcome::IndeterminateSignal {
            pid,
            signal,
            verified_group,
            supervisor: None,
        },
        UnixSpawnOutcome::IndeterminateCleanupRequired {
            pid,
            verified_group,
            reason,
        } => super::SpawnOutcome::IndeterminateCleanupRequired {
            pid,
            verified_group,
            reason,
            supervisor: None,
        },
    }
}

/// Runs the production direct Unix launch path from a platform-neutral
/// [`super::LaunchSpec`].
///
/// # Errors
///
/// Returns an `io::Error` if pre-fork preparation fails.
pub fn spawn_direct_unix_platform(
    spec: super::LaunchSpec<'_>,
    cancel: &super::PlatformCancel,
) -> io::Result<super::SpawnOutcome> {
    let unix_spec = UnixLaunchSpec {
        executable: spec.executable,
        requested_command: spec.requested_command,
        args: spec.args,
        cwd: spec.cwd,
        env: spec.env,
        slave_fd: spec.child_end.slave_fd,
        master_fd_raw: spec.child_end.master_fd_raw,
    };
    let out = spawn_direct_unix(unix_spec, cancel.as_unix())?;
    Ok(from_unix_spawn_outcome(out))
}
