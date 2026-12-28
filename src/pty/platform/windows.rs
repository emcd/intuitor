//! Windows ConPTY allocation, synchronized `HPCON` guard, asynchronous single
//! `ClosePseudoConsole` ownership, overlapped cancellable I/O wrappers, and
//! deterministic fault-injection hooks for native Windows qualification tests.

#[path = "windows_io.rs"]
pub mod io_ops;
#[path = "windows_launch.rs"]
pub mod launch;
#[path = "windows_supervisor.rs"]
pub mod supervisor;

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};

pub use io_ops::{CancelEvent, WinHandle};
pub use launch::{build_windows_command_line, build_windows_env_block};
pub use supervisor::{NullWindowsSupervisor, WindowsProcessSupervisor};

use super::super::worker::WorkerMailbox;
use super::{
    LaunchSpec, PlatformCancel, PlatformPty, PlatformPtyChildEnd,
    PlatformPtyControl, PlatformPtyReader, PlatformPtyWriter, PollRead,
    ProcessSupervisor, PtyRuntime, PtySize, SpawnOutcome,
};

/// Completion barrier pair registered with unified teardown permit retention.
pub type DoneSignal = Arc<(Mutex<bool>, Condvar)>;

/// Deterministic fault-injection hooks for qualifying Windows ConPTY,
/// `PROC_THREAD_ATTRIBUTE_JOB_LIST`, pre-resume barriers, delayed
/// `CancelIoEx`, blocked `ClosePseudoConsole`, and stalled
/// `ResizePseudoConsole` invariants.
#[derive(Default)]
pub struct WindowsFaultHooks {
    /// Reject `CreateProcessW` at the `JOB_LIST` attribute stage.
    pub reject_job_list_create: AtomicBool,
    /// Fail `ResumeThread` with `(DWORD)-1`.
    pub fail_resume: AtomicBool,
    /// Simulate failed/delayed `TerminateProcess` during unresumed cleanup.
    pub fail_or_delay_terminate: AtomicBool,
    /// Gate releasing detached `TerminateProcess` cleanup.
    pub terminate_release: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Optional callback invoked at the suspended pre-resume barrier with the
    /// suspended child PID.
    pub pre_resume_hook: Option<Arc<dyn Fn(u32) + Send + Sync>>,
    /// Simulate delayed `CancelIoEx` completion past the inline grace window.
    pub delay_cancel_io: AtomicBool,
    /// Gate releasing detached `CancelIoEx` completion.
    pub cancel_io_release: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Gate blocking `ClosePseudoConsole` helper across the grace/deadline.
    pub close_console_entered: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Gate releasing the blocked `ClosePseudoConsole` helper.
    pub close_console_release: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Gate signaling `ResizePseudoConsole` has acquired the `HPCON` guard.
    pub resize_entered: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Gate releasing the stalled `ResizePseudoConsole` holding the `HPCON`
    /// guard.
    pub resize_release: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Total number of actual `ClosePseudoConsole` invocations observed across
    /// all sessions created under this runtime.
    pub close_console_count: AtomicUsize,
}

impl std::fmt::Debug for WindowsFaultHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsFaultHooks")
            .field(
                "close_console_count",
                &self.close_console_count.load(Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

impl WindowsFaultHooks {
    pub(super) fn should_reject_job_list_create(&self) -> bool {
        self.reject_job_list_create.load(Ordering::Acquire)
    }

    pub(super) fn should_fail_resume(&self) -> bool {
        self.fail_resume.load(Ordering::Acquire)
    }

    pub(super) fn should_fail_or_delay_terminate(&self) -> bool {
        self.fail_or_delay_terminate.load(Ordering::Acquire)
    }

    pub(super) fn wait_terminate_release(&self) {
        if let Some(gate) = &self.terminate_release {
            wait_gate(gate);
        }
    }

    pub(super) fn on_pre_resume_barrier(&self, pid: u32) {
        if let Some(cb) = &self.pre_resume_hook {
            cb(pid);
        }
    }

    pub(super) fn should_delay_cancel_io(&self) -> bool {
        self.delay_cancel_io.load(Ordering::Acquire)
    }

    pub(super) fn wait_cancel_io_release(&self) {
        if let Some(gate) = &self.cancel_io_release {
            wait_gate(gate);
        }
    }

    fn wait_close_console_hook(&self) {
        if let Some(entered) = &self.close_console_entered {
            signal_gate(entered);
        }
        if let Some(release) = &self.close_console_release {
            wait_gate(release);
        }
    }

    fn wait_resize_hook(&self) {
        if let Some(entered) = &self.resize_entered {
            signal_gate(entered);
        }
        if let Some(release) = &self.resize_release {
            wait_gate(release);
        }
    }
}

fn signal_gate(gate: &(Mutex<bool>, Condvar)) {
    if let Ok(mut g) = gate.0.lock() {
        *g = true;
        gate.1.notify_all();
    }
}

fn wait_gate(gate: &(Mutex<bool>, Condvar)) {
    if let Ok(mut g) = gate.0.lock() {
        while !*g {
            match gate.1.wait(g) {
                Ok(next) => g = next,
                Err(_) => break,
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum HpconState {
    Open(HPCON),
    Closing,
    Closed,
}

unsafe impl Send for HpconState {}

/// Synchronized ConPTY state shared among control, reader, writer, and
/// supervisor so:
/// - `closing` rejects new resizes immediately without taking `hpcon_guard`,
/// - `ClosePseudoConsole` runs **exactly once** on an independent helper
///   thread (NEVER on the lifecycle/deadline owner), and
/// - all detached helper completion signals stay unified under one slot
///   permit.
pub(super) struct WindowsPtyShared {
    closing: AtomicBool,
    close_started: AtomicBool,
    close_count: AtomicUsize,
    hpcon_guard: Mutex<HpconState>,
    mailbox: Mutex<Option<Arc<WorkerMailbox>>>,
    detached_waits: Mutex<Vec<DoneSignal>>,
    hooks: Option<Arc<WindowsFaultHooks>>,
}

impl std::fmt::Debug for WindowsPtyShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsPtyShared")
            .field("closing", &self.closing.load(Ordering::Acquire))
            .field("close_count", &self.close_count.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl WindowsPtyShared {
    fn new(hpc: HPCON, hooks: Option<Arc<WindowsFaultHooks>>) -> Arc<Self> {
        Arc::new(Self {
            closing: AtomicBool::new(false),
            close_started: AtomicBool::new(false),
            close_count: AtomicUsize::new(0),
            hpcon_guard: Mutex::new(HpconState::Open(hpc)),
            mailbox: Mutex::new(None),
            detached_waits: Mutex::new(Vec::new()),
            hooks,
        })
    }

    pub(super) fn open_hpcon_handle(&self) -> Option<HPCON> {
        if self.closing.load(Ordering::Acquire) {
            return None;
        }
        let guard = self.hpcon_guard.lock().ok()?;
        match *guard {
            HpconState::Open(h) => Some(h),
            HpconState::Closing | HpconState::Closed => None,
        }
    }

    pub(super) fn attach_mailbox(&self, mailbox: Arc<WorkerMailbox>) {
        if let Ok(mut slot) = self.mailbox.lock() {
            *slot = Some(mailbox);
        }
        if self.closing.load(Ordering::Acquire)
            && let Ok(slot) = self.mailbox.lock()
            && let Some(mb) = slot.as_ref()
        {
            mb.cancel_pty_input();
        }
    }

    /// Resizes ConPTY while `Open`, rejecting immediately once `closing` is
    /// set without blocking the lifecycle/deadline owner.
    pub(super) fn resize(&self, size: PtySize) -> io::Result<()> {
        if self.closing.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "pseudo-console is closing",
            ));
        }
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        if let Ok(mut list) = self.detached_waits.lock() {
            list.push(Arc::clone(&done));
        }
        struct ResizeDoneGuard(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for ResizeDoneGuard {
            fn drop(&mut self) {
                signal_gate(&self.0);
            }
        }
        let _done_guard = ResizeDoneGuard(done);

        let guard = self
            .hpcon_guard
            .lock()
            .map_err(|_| io::Error::other("HPCON guard poisoned"))?;
        let HpconState::Open(hpc) = *guard else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "pseudo-console already closing or closed",
            ));
        };
        if let Some(h) = &self.hooks {
            h.wait_resize_hook();
        }
        let coord = COORD {
            X: size.cols as i16,
            Y: size.rows as i16,
        };
        let hr = unsafe { ResizePseudoConsole(hpc, coord) };
        if hr < 0 {
            return Err(io::Error::from_raw_os_error(hr));
        }
        Ok(())
    }

    /// Sets atomic `closing`, switches the reader into saturation-immune drain
    /// mode via the attached mailbox, and spawns the independent
    /// `ClosePseudoConsole` helper **at most once** without ever acquiring
    /// `hpcon_guard` on the calling (lifecycle/deadline) thread.
    pub(super) fn begin_closing(self: &Arc<Self>) {
        self.closing.store(true, Ordering::Release);
        if let Ok(slot) = self.mailbox.lock()
            && let Some(mb) = slot.as_ref()
        {
            mb.cancel_pty_input();
        }
        if self.close_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        if let Ok(mut list) = self.detached_waits.lock() {
            list.push(Arc::clone(&done));
        }
        let shared = Arc::clone(self);
        let done_t = Arc::clone(&done);
        let spawned = std::thread::Builder::new()
            .name("intuitor-win-close-conpty".to_string())
            .spawn(move || {
                shared.execute_single_close_hpcon();
                signal_gate(&done_t);
            });
        if spawned.is_err() {
            self.execute_single_close_hpcon();
            signal_gate(&done);
        }
    }

    fn execute_single_close_hpcon(&self) {
        let taken = {
            let Ok(mut guard) = self.hpcon_guard.lock() else {
                return;
            };
            match *guard {
                HpconState::Open(hpc) => {
                    *guard = HpconState::Closing;
                    Some(hpc)
                },
                HpconState::Closing | HpconState::Closed => None,
            }
        };
        if let Some(hpc) = taken {
            if let Some(h) = &self.hooks {
                h.wait_close_console_hook();
                h.close_console_count.fetch_add(1, Ordering::AcqRel);
            }
            self.close_count.fetch_add(1, Ordering::AcqRel);
            unsafe {
                ClosePseudoConsole(hpc);
            }
            if let Ok(mut guard) = self.hpcon_guard.lock() {
                *guard = HpconState::Closed;
            }
        }
    }

    pub(super) fn pending_waits(&self) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
        self.detached_waits
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl Drop for WindowsPtyShared {
    fn drop(&mut self) {
        // Belt-and-suspenders: if dropped without begin_closing() (e.g., error
        // before spawning), still close HPCON once.
        let taken = {
            let Ok(mut guard) = self.hpcon_guard.lock() else {
                return;
            };
            match *guard {
                HpconState::Open(hpc) => {
                    *guard = HpconState::Closed;
                    Some(hpc)
                },
                HpconState::Closing | HpconState::Closed => None,
            }
        };
        if let Some(hpc) = taken {
            if let Some(h) = &self.hooks {
                h.close_console_count.fetch_add(1, Ordering::AcqRel);
            }
            self.close_count.fetch_add(1, Ordering::AcqRel);
            unsafe {
                ClosePseudoConsole(hpc);
            }
        }
    }
}

/// Windows control handle wrapped by [`PlatformPtyControl`].
#[derive(Debug)]
pub struct WindowsPtyControl {
    shared: Arc<WindowsPtyShared>,
}

impl WindowsPtyControl {
    pub(super) fn resize(&self, size: PtySize) -> io::Result<()> {
        self.shared.resize(size)
    }

    pub(super) fn begin_closing(&self) {
        self.shared.begin_closing();
    }

    pub(super) fn attach_mailbox(&self, mailbox: Arc<WorkerMailbox>) {
        self.shared.attach_mailbox(mailbox);
    }

    pub(super) fn pending_waits(&self) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
        self.shared.pending_waits()
    }
}

/// Windows overlapped ConPTY output reader wrapped by [`PlatformPtyReader`].
#[derive(Debug)]
pub struct WindowsPtyReader {
    pipe: Arc<WinHandle>,
    shared: Arc<WindowsPtyShared>,
}

impl WindowsPtyReader {
    pub(super) fn read_cancellable(
        &mut self,
        cancel: &CancelEvent,
        buf: &mut [u8],
    ) -> PollRead {
        io_ops::read_overlapped_cancellable(
            &self.pipe,
            cancel,
            buf,
            self.shared.hooks.as_ref(),
            &self.shared.detached_waits,
        )
    }

    pub(super) fn pending_waits(&self) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
        self.shared.pending_waits()
    }
}

/// Windows overlapped ConPTY input writer wrapped by [`PlatformPtyWriter`].
#[derive(Debug)]
pub struct WindowsPtyWriter {
    pipe: Arc<WinHandle>,
    shared: Arc<WindowsPtyShared>,
}

impl WindowsPtyWriter {
    pub(super) fn write_cancellable(
        &self,
        cancel: &CancelEvent,
        data: &[u8],
        timeout: Duration,
    ) -> io::Result<usize> {
        io_ops::write_overlapped_cancellable(
            &self.pipe,
            cancel,
            data,
            timeout,
            self.shared.hooks.as_ref(),
            &self.shared.detached_waits,
        )
    }

    pub(super) fn pending_waits(&self) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
        self.shared.pending_waits()
    }
}

/// Child-side ConPTY state transferred to [`spawn_direct_windows`].
#[derive(Debug)]
pub struct WindowsPtyChildEnd {
    pub(super) shared: Arc<WindowsPtyShared>,
    pub(super) writer: Arc<WindowsPtyWriter>,
}

/// Allocates overlapped private local named pipes and creates a ConPTY
/// (`CreatePseudoConsole`), immediately closing child-side pipe ends in the
/// parent.
pub fn open_windows_pty(size: PtySize) -> io::Result<PlatformPty> {
    open_windows_pty_with_hooks(size, None)
}

pub(super) fn open_windows_pty_with_hooks(
    size: PtySize,
    hooks: Option<Arc<WindowsFaultHooks>>,
) -> io::Result<PlatformPty> {
    let (parent_read, child_write) =
        io_ops::create_overlapped_pipe_pair("out", true)?;
    let (parent_write, child_read) =
        io_ops::create_overlapped_pipe_pair("in", false)?;

    let coord = COORD {
        X: size.cols as i16,
        Y: size.rows as i16,
    };
    let mut hpc: HPCON = 0;
    let hr = unsafe {
        CreatePseudoConsole(
            coord,
            child_read.raw(),
            child_write.raw(),
            0,
            &raw mut hpc,
        )
    };
    // Immediately close ConPTY child-side ends in the parent regardless of
    // CreatePseudoConsole result so EOF propagates cleanly.
    drop(child_read);
    drop(child_write);
    if hr < 0 {
        return Err(io::Error::from_raw_os_error(hr));
    }

    let shared = WindowsPtyShared::new(hpc, hooks);
    let writer_inner = Arc::new(WindowsPtyWriter {
        pipe: Arc::clone(&parent_write),
        shared: Arc::clone(&shared),
    });
    let writer = Arc::new(PlatformPtyWriter {
        inner: WindowsPtyWriter {
            pipe: parent_write,
            shared: Arc::clone(&shared),
        },
    });
    let control = PlatformPtyControl {
        inner: Arc::new(WindowsPtyControl {
            shared: Arc::clone(&shared),
        }),
    };
    let reader = PlatformPtyReader {
        inner: WindowsPtyReader {
            pipe: parent_read,
            shared: Arc::clone(&shared),
        },
    };
    let child_end = PlatformPtyChildEnd {
        inner: WindowsPtyChildEnd {
            shared,
            writer: writer_inner,
        },
    };
    Ok(PlatformPty {
        control,
        reader,
        writer,
        child_end,
    })
}

/// Production direct Windows ConPTY + Job Object launch entrypoint.
pub fn spawn_direct_windows(
    spec: LaunchSpec<'_>,
    cancel: &PlatformCancel,
) -> io::Result<SpawnOutcome> {
    launch::spawn_direct_windows_with_hooks(spec, cancel, None)
}

/// Configurable Windows [`PtyRuntime`] supporting deterministic fault
/// injection for native Windows qualification tests.
pub struct WindowsPtyRuntime {
    hooks: Arc<WindowsFaultHooks>,
}

impl WindowsPtyRuntime {
    /// Creates a Windows runtime wired with `hooks`.
    #[must_use]
    pub fn with_hooks(hooks: Arc<WindowsFaultHooks>) -> Self {
        Self { hooks }
    }
}

impl PtyRuntime for WindowsPtyRuntime {
    fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
        Arc::new(NullWindowsSupervisor)
    }

    fn open_pty(&self, size: PtySize) -> io::Result<PlatformPty> {
        open_windows_pty_with_hooks(size, Some(Arc::clone(&self.hooks)))
    }

    fn spawn_child(
        &self,
        spec: LaunchSpec<'_>,
        cancel: &PlatformCancel,
    ) -> io::Result<SpawnOutcome> {
        launch::spawn_direct_windows_with_hooks(
            spec,
            cancel,
            Some(&self.hooks),
        )
    }
}
