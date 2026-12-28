//! Platform-neutral PTY, signal, cancellable queue, and process supervision
//! boundaries for Unix (`execve` + POSIX process groups) and Windows (ConPTY +
//! Job Objects).

mod queue;
#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub use queue::{CancellableQueue, QueueRecvError, QueueSendError};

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
    /// Normal exit code (`0..=255` on Unix; 32-bit exit code on Windows),
    /// when exited normally.
    pub code: Option<i32>,
    /// Terminating signal number, when killed by signal on Unix.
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
/// process group or Win32 Job Object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupState {
    /// Positively confirmed that no live non-zombie members remain.
    Empty,
    /// At least one live member still occupies the group/job.
    Occupied,
    /// Membership could not be positively confirmed (inspection error or
    /// partial visibility). MUST NEVER be treated as [`GroupState::Empty`].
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
    /// Owned process group or Job Object was positively confirmed empty before
    /// reaping.
    Cleared,
    /// Clearance could not be confirmed (inspection failure or lost
    /// ownership).
    Unknown,
    /// Owned group/job still had live members when the teardown deadline
    /// expired.
    OccupiedAtDeadline,
}

/// Outcome of a non-blocking, non-reaping direct-child exit probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitProbe {
    /// Child is still running.
    Running,
    /// Child has terminated (still unreaped / pinned).
    Exited(ChildExitStatus),
    /// Child ownership was lost (`ECHILD`).
    OwnershipLost,
    /// Non-`ECHILD` probe failure carrying OS error code (MUST NOT be treated
    /// as [`Self::Running`]).
    Error(i32),
}

/// Outcome of a non-blocking direct-child reap attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReapProbe {
    /// Child has not yet exited.
    StillRunning,
    /// Direct child was reaped with observed exit status.
    Reaped(ChildExitStatus),
    /// Child ownership was lost (`ECHILD`).
    OwnershipLost,
}

/// Outcome of a cancellable read on an owned PTY reader handle.
#[derive(Debug)]
pub enum PollRead {
    /// Read `n` bytes into buffer.
    Data(usize),
    /// PTY EOF or slave/console close.
    Eof,
    /// Cancel signal was triggered.
    Cancelled,
    /// Unexpected OS I/O error.
    Error(io::Error),
}

/// Shared launch-delivery state synchronized between caller cancellation,
/// `shutdown_all`, and pre-resume / publication commit barriers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchDelivery {
    /// Launch has not yet been published or cancelled.
    InProgress,
    /// Caller dropped or `shutdown_all` requested cancellation.
    CancelledByCaller,
    /// Session was atomically published to the registry.
    Delivered,
}

/// OS-agnostic cancellation signal waking blocked PTY reads, writes, and
/// launch handoff waits immediately.
#[derive(Debug)]
pub struct PlatformCancel {
    #[cfg(unix)]
    inner: Arc<unix::CancelPipe>,
    #[cfg(windows)]
    inner: Arc<windows::CancelEvent>,
}

impl PlatformCancel {
    /// Creates a new platform cancellation handle.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if OS pipe/event creation fails.
    pub fn new() -> io::Result<Arc<Self>> {
        #[cfg(unix)]
        {
            Ok(Arc::new(Self {
                inner: unix::CancelPipe::new()?,
            }))
        }
        #[cfg(windows)]
        {
            Ok(Arc::new(Self {
                inner: windows::CancelEvent::new()?,
            }))
        }
    }

    /// Triggers cancellation, waking all waiters immediately.
    pub fn trigger(&self) {
        self.inner.trigger();
    }

    /// Reports whether cancellation has been triggered.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        self.inner.is_triggered()
    }

    /// Exposes the underlying Unix [`unix::CancelPipe`] reference.
    #[cfg(unix)]
    #[must_use]
    pub fn as_unix(&self) -> &unix::CancelPipe {
        &self.inner
    }

    /// Exposes a cloned [`Arc`] to the underlying Unix [`unix::CancelPipe`].
    #[cfg(unix)]
    #[must_use]
    pub fn clone_unix(&self) -> Arc<unix::CancelPipe> {
        Arc::clone(&self.inner)
    }

    /// Exposes the underlying Windows [`windows::CancelEvent`] reference.
    #[cfg(windows)]
    #[must_use]
    pub fn as_windows(&self) -> &windows::CancelEvent {
        &self.inner
    }
}

/// Owned PTY control handle retained by `SessionEntry` for resizing and
/// platform teardown coordination.
#[derive(Debug)]
pub struct PlatformPtyControl {
    #[cfg(unix)]
    master_fd: std::os::fd::OwnedFd,
    #[cfg(windows)]
    inner: Arc<windows::WindowsPtyControl>,
}

impl PlatformPtyControl {
    /// Updates the OS PTY viewport size.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying OS resize fails.
    pub fn resize(&self, size: PtySize) -> io::Result<()> {
        #[cfg(unix)]
        {
            unix::resize_pty(&self.master_fd, size)
        }
        #[cfg(windows)]
        {
            self.inner.resize(size)
        }
    }

    /// Initiates asynchronous platform PTY close (no-op on Unix; guarantees
    /// guarded single independent `ClosePseudoConsole` on Windows).
    pub fn begin_closing(&self) {
        #[cfg(windows)]
        {
            self.inner.begin_closing();
        }
    }

    /// Registers the session's [`super::worker::WorkerMailbox`] with the
    /// platform PTY controller so teardown drain switches the reader out of
    /// mailbox backpressure immediately on Windows ConPTY.
    pub fn attach_mailbox(&self, _mailbox: Arc<super::worker::WorkerMailbox>) {
        #[cfg(windows)]
        {
            self.inner.attach_mailbox(_mailbox);
        }
    }

    /// Returns completion signals for any asynchronously running platform PTY
    /// helpers (`ResizePseudoConsole` / `ClosePseudoConsole` on Windows) that
    /// must finish before releasing the session slot permit.
    #[must_use]
    pub fn pending_waits(&self) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
        #[cfg(unix)]
        {
            Vec::new()
        }
        #[cfg(windows)]
        {
            self.inner.pending_waits()
        }
    }
}

/// Owned cancellable PTY reader handle transferred exclusively to the PTY
/// reader thread.
#[derive(Debug)]
pub struct PlatformPtyReader {
    #[cfg(unix)]
    reader_fd: std::os::fd::OwnedFd,
    #[cfg(windows)]
    inner: windows::WindowsPtyReader,
}

impl PlatformPtyReader {
    /// Waits for readability or cancellation and reads into `buf`.
    pub fn read_cancellable(
        &mut self,
        cancel: &PlatformCancel,
        buf: &mut [u8],
    ) -> PollRead {
        #[cfg(unix)]
        {
            unix::read_pollable(&self.reader_fd, cancel.as_unix(), buf)
        }
        #[cfg(windows)]
        {
            self.inner.read_cancellable(cancel.as_windows(), buf)
        }
    }

    /// Reports whether the reader should continue draining and discarding bytes
    /// after mailbox cancellation so OS pseudo-console close never stalls on
    /// full output pipes (false on Unix, true on Windows ConPTY).
    #[must_use]
    pub fn should_drain_on_mailbox_cancel(&self) -> bool {
        #[cfg(unix)]
        {
            false
        }
        #[cfg(windows)]
        {
            true
        }
    }

    /// Returns any detached I/O completion signals created by delayed
    /// `CancelIoEx` completion so the session slot remains charged through
    /// terminal kernel completion.
    #[must_use]
    pub fn pending_waits(&self) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
        #[cfg(unix)]
        {
            Vec::new()
        }
        #[cfg(windows)]
        {
            self.inner.pending_waits()
        }
    }

    /// Consumes this reader and extracts the raw Unix `OwnedFd` for Unix-only
    /// test helpers.
    #[cfg(unix)]
    #[must_use]
    pub fn into_unix_fd(self) -> std::os::fd::OwnedFd {
        self.reader_fd
    }

    /// Wraps a Unix `OwnedFd` into a [`PlatformPtyReader`].
    #[cfg(unix)]
    #[must_use]
    pub fn from_unix_fd(reader_fd: std::os::fd::OwnedFd) -> Self {
        Self { reader_fd }
    }
}

/// Owned cancellable PTY writer handle shared between VT query replies and
/// caller input writes.
#[derive(Debug)]
pub struct PlatformPtyWriter {
    #[cfg(unix)]
    writer_fd: std::os::fd::OwnedFd,
    #[cfg(windows)]
    inner: windows::WindowsPtyWriter,
}

impl PlatformPtyWriter {
    /// Writes `data` bounded by `timeout` and `cancel`.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` on cancellation, timeout, or write error.
    pub fn write_cancellable(
        &self,
        cancel: &PlatformCancel,
        data: &[u8],
        timeout: Duration,
    ) -> io::Result<usize> {
        #[cfg(unix)]
        {
            unix::write_pollable(
                &self.writer_fd,
                cancel.as_unix(),
                data,
                timeout,
            )
        }
        #[cfg(windows)]
        {
            self.inner
                .write_cancellable(cancel.as_windows(), data, timeout)
        }
    }

    /// Returns any detached I/O completion signals created by delayed
    /// `CancelIoEx` completion on timed-out or cancelled writes.
    #[must_use]
    pub fn pending_waits(&self) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
        #[cfg(unix)]
        {
            Vec::new()
        }
        #[cfg(windows)]
        {
            self.inner.pending_waits()
        }
    }
}

/// Child-side PTY attachment state transferred exclusively to
/// [`PtyRuntime::spawn_child`].
#[derive(Debug)]
pub struct PlatformPtyChildEnd {
    #[cfg(unix)]
    pub(crate) slave_fd: std::os::fd::OwnedFd,
    #[cfg(unix)]
    pub(crate) master_fd_raw: std::os::fd::RawFd,
    #[cfg(windows)]
    pub(crate) inner: windows::WindowsPtyChildEnd,
}

#[cfg(unix)]
impl PlatformPtyChildEnd {
    /// Returns the raw Unix slave fd for Unix-only launch test harnesses.
    #[must_use]
    pub fn as_unix_slave_raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.slave_fd.as_raw_fd()
    }
}

/// Complete allocated OS PTY split into independent control, reader, writer,
/// and child-attachment handles.
#[derive(Debug)]
pub struct PlatformPty {
    /// Control handle retained by `SessionEntry` for resizing and teardown.
    pub control: PlatformPtyControl,
    /// Reader handle moved exclusively into the PTY reader thread.
    pub reader: PlatformPtyReader,
    /// Shared writer handle used by the VT worker and query reply callback.
    pub writer: Arc<PlatformPtyWriter>,
    /// Child-attachment handle transferred into [`LaunchSpec`].
    pub child_end: PlatformPtyChildEnd,
}

/// Allocates an OS PTY pair with the requested initial dimensions.
///
/// # Errors
///
/// Returns an `io::Error` if OS PTY allocation fails.
pub fn open_platform_pty(size: PtySize) -> io::Result<PlatformPty> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let owned = unix::open_owned_pty(size)?;
        let master_fd_raw = owned.master_fd.as_raw_fd();
        Ok(PlatformPty {
            control: PlatformPtyControl {
                master_fd: owned.master_fd,
            },
            reader: PlatformPtyReader {
                reader_fd: owned.reader_fd,
            },
            writer: Arc::new(PlatformPtyWriter {
                writer_fd: owned.writer_fd,
            }),
            child_end: PlatformPtyChildEnd {
                slave_fd: owned.slave_fd,
                master_fd_raw,
            },
        })
    }
    #[cfg(windows)]
    {
        windows::open_windows_pty(size)
    }
}

/// Platform-neutral specification for qualified direct child launch.
pub struct LaunchSpec<'a> {
    /// Policy-verified canonical executable path.
    pub executable: &'a Path,
    /// Original command token passed as `argv[0]`.
    pub requested_command: &'a str,
    /// Validated runtime arguments.
    pub args: &'a [String],
    /// Policy-verified canonical effective working directory.
    pub cwd: &'a Path,
    /// Explicit child environment map.
    pub env: &'a BTreeMap<String, String>,
    /// Child-side PTY attachment handle.
    pub child_end: PlatformPtyChildEnd,
    /// Synchronized launch-delivery lock for pre-resume cancellation barriers.
    pub delivery: &'a Mutex<LaunchDelivery>,
    /// Atomic manager-shutdown flag checked under the pre-resume barrier.
    pub shutting_down: &'a AtomicBool,
    /// Bounded cleanup deadline used if pre-resume cancellation or failure
    /// requires confirmed process termination before returning.
    pub cleanup_deadline: Instant,
}

/// Platform-neutral outcome of qualified direct child launch.
pub enum SpawnOutcome {
    /// Child launched cleanly and is still running.
    Live {
        /// Child process ID.
        pid: u32,
        /// Optional per-session supervisor (Windows uses a handle-backed
        /// supervisor per child; `None` falls back to `runtime.supervisor()`).
        supervisor: Option<Arc<dyn ProcessSupervisor>>,
    },
    /// Child exited normally before launch handoff returned.
    ExitedFast {
        /// Child process ID.
        pid: u32,
        /// Observed normal exit status.
        exit_status: ChildExitStatus,
        /// Whether an owned process group / Job Object was established.
        verified_group: bool,
        /// Optional per-session supervisor.
        supervisor: Option<Arc<dyn ProcessSupervisor>>,
    },
    /// Direct launch or setup failed before/during child start.
    ExecFailed {
        /// Failing phase name (`execve`, `create_process`, `resume`, etc.).
        phase: &'static str,
        /// OS error code, if known.
        os_error: Option<i32>,
        /// Detached cleanup completion signals that must retain the session
        /// slot in `unresolved_teardown_count` until confirmed completion.
        pending_waits: Vec<Arc<(Mutex<bool>, Condvar)>>,
    },
    /// Launch was cancelled cleanly before publication or child resume.
    Cancelled {
        /// Detached cleanup completion signals, if termination/close outlasted
        /// the bounded cleanup deadline.
        pending_waits: Vec<Arc<(Mutex<bool>, Condvar)>>,
    },
    /// Direct-child ownership was lost (`ECHILD`) at handoff; numeric PID/PGID
    /// authority is permanently invalidated.
    OwnershipLostAtHandoff {
        /// Diagnostic description.
        reason: String,
        /// OS error code (`ECHILD` on Unix).
        os_error: Option<i32>,
    },
    /// Child terminated by signal at handoff without a confirmed-exec claim;
    /// caller MUST run bounded cleanup before reaping.
    IndeterminateSignal {
        /// Child process ID.
        pid: u32,
        /// Terminating signal number.
        signal: i32,
        /// Whether a verified owned process group was established.
        verified_group: bool,
        /// Optional per-session supervisor.
        supervisor: Option<Arc<dyn ProcessSupervisor>>,
    },
    /// Indeterminate handoff state requiring bounded cleanup before reaping.
    IndeterminateCleanupRequired {
        /// Child process ID.
        pid: u32,
        /// Whether a verified owned process group was established.
        verified_group: bool,
        /// Failure diagnostic.
        reason: String,
        /// Optional per-session supervisor.
        supervisor: Option<Arc<dyn ProcessSupervisor>>,
    },
}

/// Narrow process-supervision trait enabling deterministic lifecycle testing
/// alongside production Unix and Windows implementations.
pub trait ProcessSupervisor: Send + Sync {
    /// Non-blocking, non-reaping direct-child exit probe.
    fn probe_exit_no_reap(&self, pid: u32) -> WaitProbe;

    /// Non-blocking direct-child reap.
    fn try_reap(&self, pid: u32) -> ReapProbe;

    /// Sends `signal` to the owned process group or Win32 Job Object.
    fn signal_group(&self, pgid: u32, signal: SignalKind) -> Result<(), i32>;

    /// Sends `signal` to the direct unreaped child `pid` only without ever
    /// signaling an unverified process group.
    fn signal_child(&self, _pid: u32, _signal: SignalKind) -> Result<(), i32> {
        Ok(())
    }

    /// Inspects tri-state membership of the owned process group or Job Object.
    fn inspect_group(
        &self,
        pgid: u32,
        leader_pid: u32,
        leader_exited: bool,
    ) -> GroupState;

    /// Returns any completion signals for asynchronous platform teardown
    /// helpers owned by this supervisor (e.g., Windows `ClosePseudoConsole` or
    /// `Ctrl+C` write helpers) so a single slot permit covers all helpers.
    fn pending_waits(&self) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
        Vec::new()
    }
}

/// Platform runtime seam coordinating PTY allocation, process supervision,
/// qualified direct child launch, and session helper threads.
pub trait PtyRuntime: Send + Sync {
    /// Returns the default process supervisor when [`SpawnOutcome`] does not
    /// supply a per-session handle-backed supervisor.
    fn supervisor(&self) -> Arc<dyn ProcessSupervisor>;

    /// Allocates an OS PTY pair with `size`.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if OS PTY allocation fails.
    fn open_pty(&self, size: PtySize) -> io::Result<PlatformPty> {
        open_platform_pty(size)
    }

    /// Launches a pre-validated child attached to the allocated PTY.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` for pre-launch preparation failures.
    fn spawn_child(
        &self,
        spec: LaunchSpec<'_>,
        cancel: &PlatformCancel,
    ) -> io::Result<SpawnOutcome> {
        #[cfg(unix)]
        {
            spawn_direct_unix_platform(spec, cancel)
        }
        #[cfg(windows)]
        {
            windows::spawn_direct_windows(spec, cancel)
        }
    }

    /// Spawns the cancellable PTY reader thread owning `reader`.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if OS thread creation fails.
    fn spawn_reader_thread(
        &self,
        label: &str,
        reader: PlatformPtyReader,
        cancel: Arc<PlatformCancel>,
        mailbox: Arc<super::worker::WorkerMailbox>,
    ) -> io::Result<super::worker::TimedThread> {
        super::worker::spawn_pty_reader_thread(label, reader, cancel, mailbox)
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
    ) -> io::Result<std::thread::JoinHandle<()>> {
        std::thread::Builder::new().name(name).spawn(body)
    }
}

#[cfg(unix)]
pub use unix::{from_unix_spawn_outcome, spawn_direct_unix_platform};

/// Production platform [`PtyRuntime`] backed by direct Unix `execve` on Unix
/// and direct Win32 ConPTY + Job Objects on Windows.
pub struct DefaultPtyRuntime {
    supervisor: Arc<dyn ProcessSupervisor>,
}

impl Default for DefaultPtyRuntime {
    fn default() -> Self {
        #[cfg(unix)]
        let supervisor: Arc<dyn ProcessSupervisor> =
            Arc::new(unix::UnixProcessSupervisor);
        #[cfg(windows)]
        let supervisor: Arc<dyn ProcessSupervisor> =
            Arc::new(windows::NullWindowsSupervisor);
        Self { supervisor }
    }
}

impl DefaultPtyRuntime {
    /// Constructs a [`DefaultPtyRuntime`] using a custom
    /// [`ProcessSupervisor`].
    #[must_use]
    pub fn with_supervisor(supervisor: Arc<dyn ProcessSupervisor>) -> Self {
        Self { supervisor }
    }
}

impl PtyRuntime for DefaultPtyRuntime {
    fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
        Arc::clone(&self.supervisor)
    }
}

/// Backward-compatible alias for the Unix production [`PtyRuntime`].
#[cfg(unix)]
pub type UnixPtyRuntime = DefaultPtyRuntime;
