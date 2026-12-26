//! Platform-neutral PTY, signal, cancellable queue, and process supervision
//! boundaries designed for Unix (v1) and future Windows ConPTY + Job Objects.

#[cfg(unix)]
pub mod unix;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Terminal grid and pixel dimensions applied to a PTY.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtySize {
    /// Columns (`[10, 500]`).
    pub cols: u16,
    /// Rows (`[5, 200]`).
    pub rows: u16,
    /// Viewport pixel width (`cols * cell_width`).
    pub pixel_width: u16,
    /// Viewport pixel height (`rows * cell_height`).
    pub pixel_height: u16,
}

/// Signal kind accepted by `close_session`.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
pub enum SignalKind {
    /// Graceful termination (`SIGTERM`).
    #[default]
    #[serde(rename = "SIGTERM")]
    SigTerm,
    /// Immediate forced termination (`SIGKILL`).
    #[serde(rename = "SIGKILL")]
    SigKill,
    /// Hangup (`SIGHUP`).
    #[serde(rename = "SIGHUP")]
    SigHup,
    /// Interrupt (`SIGINT`).
    #[serde(rename = "SIGINT")]
    SigInt,
}

/// Observed direct-child termination status.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
pub struct ChildExitStatus {
    /// Normal exit code (`0..=255`), when exited normally.
    pub code: Option<i32>,
    /// Terminating signal number, when killed by signal.
    pub signal: Option<i32>,
}

impl ChildExitStatus {
    /// Returns a compact numeric exit status (`code`, or `128 + signal` when
    /// terminated by signal).
    #[must_use]
    pub const fn as_numeric(self) -> Option<i32> {
        if let Some(c) = self.code {
            Some(c)
        } else if let Some(sig) = self.signal {
            Some(128 + sig)
        } else {
            None
        }
    }
}

/// Tri-state result of inspecting whether any live members remain in an owned
/// process group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupState {
    /// Positively confirmed that no live non-zombie members remain in `pgid`.
    Empty,
    /// At least one live member still occupies `pgid`.
    Occupied,
    /// Group membership could not be positively confirmed (inspection error
    /// or partial visibility). MUST NEVER be treated as [`GroupState::Empty`].
    Unknown(String),
}

/// Reported group-clearance state returned by `close_session`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum GroupClearance {
    /// Owned process group was positively confirmed empty before reaping.
    Cleared,
    /// Group clearance could not be confirmed (inspection failure or lost
    /// ownership).
    Unknown,
    /// Owned group still had live members when the teardown deadline expired.
    OccupiedAtDeadline,
}

/// Outcome of a non-blocking `waitid(WEXITED | WNOWAIT | WNOHANG)` probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitProbe {
    /// Child is still running.
    Running,
    /// Child has terminated (still unreaped / pinned).
    Exited(ChildExitStatus),
    /// Child ownership was lost (`ECHILD`).
    OwnershipLost,
    /// Non-`ECHILD` `waitid` failure carrying OS `errno` (MUST NOT be treated
    /// as [`Self::Running`]).
    Error(i32),
}

/// Outcome of a non-blocking `waitpid(WNOHANG)` reap attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReapProbe {
    /// Child has not yet exited.
    StillRunning,
    /// Direct child was reaped with observed exit status.
    Reaped(ChildExitStatus),
    /// Child ownership was lost (`ECHILD`).
    OwnershipLost,
}

/// Narrow process-supervision trait enabling deterministic lifecycle testing
/// (e.g., `ECHILD` ownership loss and `GroupState::Unknown`) alongside the
/// production OS implementation.
pub trait ProcessSupervisor: Send + Sync {
    /// Non-blocking, non-reaping exit probe (`waitid(WEXITED|WNOWAIT|WNOHANG)`).
    fn probe_exit_no_reap(&self, pid: u32) -> WaitProbe;

    /// Non-blocking direct-child reap (`waitpid(pid, WNOHANG)`).
    fn try_reap(&self, pid: u32) -> ReapProbe;

    /// Sends `signal` to positive process group `pgid` (`killpg(pgid, sig)`).
    fn signal_group(&self, pgid: u32, signal: SignalKind) -> Result<(), i32>;

    /// Sends `signal` to the direct unreaped child `pid` only (`kill(pid, sig)`),
    /// used when terminating a live child whose process group was never
    /// established (`setsid` not yet confirmed) without ever signaling an
    /// unverified group.
    fn signal_child(&self, _pid: u32, _signal: SignalKind) -> Result<(), i32> {
        Ok(())
    }

    /// Inspects tri-state membership of owned process group `pgid`.
    fn inspect_group(
        &self,
        pgid: u32,
        leader_pid: u32,
        leader_exited: bool,
    ) -> GroupState;
}

/// Platform runtime seam coordinating process supervision, qualified direct
/// Unix child launch, and session helper threads.
#[cfg(unix)]
pub trait PtyRuntime: Send + Sync {
    /// Returns the process supervisor governing direct-child observation,
    /// positive-PGID signaling, and reaping.
    fn supervisor(&self) -> Arc<dyn ProcessSupervisor>;

    /// Launches a pre-validated child attached to the allocated PTY slave.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` for pre-fork preparation failures.
    fn spawn_child(
        &self,
        spec: unix::UnixLaunchSpec<'_>,
        cancel: &unix::CancelPipe,
    ) -> std::io::Result<unix::UnixSpawnOutcome> {
        unix::spawn_direct_unix(spec, cancel)
    }

    /// Spawns the cancellable PTY reader thread owning `reader_fd`.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if OS thread creation fails.
    fn spawn_reader_thread(
        &self,
        label: &str,
        reader_fd: std::os::fd::OwnedFd,
        cancel: Arc<unix::CancelPipe>,
        mailbox: Arc<super::worker::WorkerMailbox>,
    ) -> std::io::Result<super::worker::TimedThread> {
        super::worker::spawn_pty_reader_thread(
            label, reader_fd, cancel, mailbox,
        )
    }

    /// Spawns the dedicated `!Send` VT worker thread.
    ///
    /// # Errors
    ///
    /// Returns [`super::PtyError`] if VT initialization or thread spawn fails.
    fn spawn_vt_worker(
        &self,
        config: super::worker::VtWorkerConfig,
    ) -> Result<super::worker::TimedThread, super::PtyError> {
        super::worker::spawn_vt_worker_thread(config)
    }

    /// Spawns an OS thread for the exclusive lifecycle owner.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if OS thread creation fails.
    fn spawn_lifecycle_thread(
        &self,
        name: String,
        body: Box<dyn FnOnce() + Send>,
    ) -> std::io::Result<std::thread::JoinHandle<()>> {
        std::thread::Builder::new().name(name).spawn(body)
    }
}

/// Production Unix [`PtyRuntime`] backed by direct `execve` and
/// [`unix::UnixProcessSupervisor`].
#[cfg(unix)]
pub struct UnixPtyRuntime {
    supervisor: Arc<dyn ProcessSupervisor>,
}

#[cfg(unix)]
impl Default for UnixPtyRuntime {
    fn default() -> Self {
        Self {
            supervisor: Arc::new(unix::UnixProcessSupervisor),
        }
    }
}

#[cfg(unix)]
impl UnixPtyRuntime {
    /// Constructs a [`UnixPtyRuntime`] using a custom [`ProcessSupervisor`].
    #[must_use]
    pub fn with_supervisor(supervisor: Arc<dyn ProcessSupervisor>) -> Self {
        Self { supervisor }
    }
}

#[cfg(unix)]
impl PtyRuntime for UnixPtyRuntime {
    fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
        Arc::clone(&self.supervisor)
    }
}

/// Error returned when sending to a [`CancellableQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueSendError {
    /// Queue was cancelled during teardown or shutdown.
    Cancelled,
}

/// Error returned when receiving from a [`CancellableQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueRecvError {
    /// Timed out before an item arrived.
    Timeout,
    /// Queue was closed/cancelled and is completely drained.
    Closed,
}

#[derive(Debug)]
struct QueueInner<T> {
    buf: VecDeque<T>,
    cancelled: bool,
    eof: bool,
}

/// Bounded MPSC-style queue whose blocked `send` wakes IMMEDIATELY upon
/// `cancel()`, preventing a full reader-to-VT channel from stalling teardown.
#[derive(Debug)]
pub struct CancellableQueue<T> {
    capacity: usize,
    inner: Mutex<QueueInner<T>>,
    not_full: Condvar,
    not_empty: Condvar,
    cancelled_flag: AtomicBool,
}

impl<T> CancellableQueue<T> {
    /// Creates a bounded cancellable queue holding up to `capacity` items.
    #[must_use]
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity: capacity.max(1),
            inner: Mutex::new(QueueInner {
                buf: VecDeque::with_capacity(capacity.max(1)),
                cancelled: false,
                eof: false,
            }),
            not_full: Condvar::new(),
            not_empty: Condvar::new(),
            cancelled_flag: AtomicBool::new(false),
        })
    }

    /// Cancels all blocked senders immediately and signals closure once
    /// drained.
    pub fn cancel(&self) {
        self.cancelled_flag.store(true, Ordering::Release);
        if let Ok(mut guard) = self.inner.lock() {
            guard.cancelled = true;
            self.not_full.notify_all();
            self.not_empty.notify_all();
        }
    }

    /// Marks the producer side finished (EOF) without discarding already
    /// accepted queued items.
    pub fn close_sender(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.eof = true;
            self.not_empty.notify_all();
        }
    }

    /// Reports whether cancellation has been triggered.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled_flag.load(Ordering::Acquire)
    }

    /// Sends `item`, blocking while full unless `cancel()` is triggered.
    ///
    /// # Errors
    ///
    /// Returns [`QueueSendError::Cancelled`] immediately when cancelled.
    pub fn send_cancellable(&self, item: T) -> Result<(), QueueSendError> {
        let mut guard =
            self.inner.lock().map_err(|_| QueueSendError::Cancelled)?;
        while guard.buf.len() >= self.capacity && !guard.cancelled {
            guard = self
                .not_full
                .wait(guard)
                .map_err(|_| QueueSendError::Cancelled)?;
        }
        if guard.cancelled {
            return Err(QueueSendError::Cancelled);
        }
        guard.buf.push_back(item);
        self.not_empty.notify_one();
        Ok(())
    }

    /// Non-blocking pop of one already-accepted queued item.
    pub fn try_recv(&self) -> Option<T> {
        let mut guard = self.inner.lock().ok()?;
        let item = guard.buf.pop_front();
        if item.is_some() {
            self.not_full.notify_one();
        }
        item
    }

    /// Receives one item waiting up to `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`QueueRecvError::Timeout`] or [`QueueRecvError::Closed`].
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<T, QueueRecvError> {
        let deadline = Instant::now() + timeout;
        let mut guard =
            self.inner.lock().map_err(|_| QueueRecvError::Closed)?;
        loop {
            if let Some(item) = guard.buf.pop_front() {
                self.not_full.notify_one();
                return Ok(item);
            }
            if guard.eof || guard.cancelled {
                return Err(QueueRecvError::Closed);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(QueueRecvError::Timeout);
            }
            let (next, _) = self
                .not_empty
                .wait_timeout(guard, deadline - now)
                .map_err(|_| QueueRecvError::Closed)?;
            guard = next;
        }
    }

    /// Drains all currently accepted items without blocking.
    pub fn drain_ready(&self) -> Vec<T> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let items: Vec<T> = guard.buf.drain(..).collect();
        if !items.is_empty() {
            self.not_full.notify_all();
        }
        items
    }
}
