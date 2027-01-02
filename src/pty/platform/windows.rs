//! Windows ConPTY allocation, pre-reserved independent `ClosePseudoConsole`
//! and detached overlapped I/O reapers, transitive [`LiveWorkTracker`]
//! ownership, synchronized `HPCON` guard, and deterministic fault-injection
//! hooks for native Windows qualification tests.

#[path = "windows_io.rs"]
pub mod io_ops;
#[path = "windows_launch.rs"]
pub mod launch;
#[path = "windows_reaper.rs"]
pub mod reaper;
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
    LaunchSpec, LiveWorkGuard, LiveWorkTracker, PlatformCancel, PlatformPty,
    PlatformPtyChildEnd, PlatformPtyControl, PlatformPtyReader,
    PlatformPtyWriter, PollRead, ProcessSupervisor, PtyRuntime, PtySize,
    SpawnOutcome,
};
use io_ops::ReadDrainContext;
use reaper::DetachedIoReaper;

/// Deterministic fault-injection hooks for qualifying Windows ConPTY,
/// `PROC_THREAD_ATTRIBUTE_JOB_LIST`, pre-resume barriers, helper-reservation
/// failures, delayed `CancelIoEx`, blocked `ClosePseudoConsole` (including
/// continuous output draining under mailbox saturation), and stalled
/// `ResizePseudoConsole` invariants.
#[derive(Default)]
pub struct WindowsFaultHooks {
    /// Reject pre-reserved `ClosePseudoConsole` helper spawn before
    /// `CreatePseudoConsole`.
    pub fail_hpcon_closer_spawn: AtomicBool,
    /// Reject pre-reserved detached I/O reaper spawn before
    /// `CreatePseudoConsole`.
    pub fail_io_reaper_spawn: AtomicBool,
    /// Reject pre-reserved unresumed-termination reaper spawn before
    /// `CreateProcessW`.
    pub fail_term_reaper_spawn: AtomicBool,
    /// Reject `CreateProcessW` at the `JOB_LIST` attribute stage.
    pub reject_job_list_create: AtomicBool,
    /// Fail `ResumeThread` with `(DWORD)-1`.
    pub fail_resume: AtomicBool,
    /// Simulate failed/delayed `TerminateProcess` during unresumed cleanup.
    pub fail_or_delay_terminate: AtomicBool,
    /// Gate signaled when detached unresumed-termination reaper enters.
    pub terminate_entered: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Gate releasing detached `TerminateProcess` cleanup.
    pub terminate_release: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Optional callback invoked at the suspended pre-resume barrier with the
    /// suspended child PID.
    pub pre_resume_hook: Option<Arc<dyn Fn(u32) + Send + Sync>>,
    /// Optional callback invoked strictly AFTER `ResumeThread` succeeds and
    /// BEFORE launch returns for publication (exercising early post-resume
    /// cancellation before `begin_closing()`).
    pub post_resume_hook: Option<Arc<dyn Fn(u32) + Send + Sync>>,
    /// Simulate delayed `CancelIoEx` completion past the inline grace window.
    pub delay_cancel_io: AtomicBool,
    /// Gate signaled strictly when an overlapped `WriteFile` returns
    /// `ERROR_IO_PENDING` in `windows_io.rs`.
    pub write_io_pending_entered: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Gate signaled when detached `CancelIoEx` reaper actually receives a
    /// delayed overlapped IRP.
    pub cancel_io_entered: Option<Arc<(Mutex<bool>, Condvar)>>,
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
    /// Total ConPTY output bytes drained while `closing == true`.
    pub drained_bytes_during_close: AtomicUsize,
}

impl std::fmt::Debug for WindowsFaultHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsFaultHooks")
            .field(
                "close_console_count",
                &self.close_console_count.load(Ordering::Acquire),
            )
            .field(
                "drained_bytes_during_close",
                &self.drained_bytes_during_close.load(Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

impl WindowsFaultHooks {
    pub(super) fn should_fail_hpcon_closer_spawn(&self) -> bool {
        self.fail_hpcon_closer_spawn.load(Ordering::Acquire)
    }

    pub(super) fn should_fail_io_reaper_spawn(&self) -> bool {
        self.fail_io_reaper_spawn.load(Ordering::Acquire)
    }

    pub(super) fn should_fail_term_reaper_spawn(&self) -> bool {
        self.fail_term_reaper_spawn.load(Ordering::Acquire)
    }

    pub(super) fn should_reject_job_list_create(&self) -> bool {
        self.reject_job_list_create.load(Ordering::Acquire)
    }

    pub(super) fn should_fail_resume(&self) -> bool {
        self.fail_resume.load(Ordering::Acquire)
    }

    pub(super) fn should_fail_or_delay_terminate(&self) -> bool {
        self.fail_or_delay_terminate.load(Ordering::Acquire)
    }

    pub(super) fn signal_terminate_entered(&self) {
        if let Some(entered) = &self.terminate_entered {
            signal_gate(entered);
        }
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

    pub(super) fn on_post_resume_barrier(&self, pid: u32) {
        if let Some(cb) = &self.post_resume_hook {
            cb(pid);
        }
    }

    pub(super) fn should_delay_cancel_io(&self) -> bool {
        self.delay_cancel_io.load(Ordering::Acquire)
    }

    pub(super) fn signal_write_io_pending(&self) {
        if let Some(entered) = &self.write_io_pending_entered {
            signal_gate(entered);
        }
    }

    pub(super) fn signal_cancel_io_entered(&self) {
        if let Some(entered) = &self.cancel_io_entered {
            signal_gate(entered);
        }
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

enum HpconCloserCmd {
    Idle,
    Close {
        shared: Arc<WindowsPtyShared>,
        _work_guard: LiveWorkGuard,
    },
    Disarm,
}

/// Pre-reserved dedicated `ClosePseudoConsole` executor thread spawned BEFORE
/// `CreatePseudoConsole` so `begin_closing()` is O(1), infallible, never
/// spawns OS threads at teardown, and never acquires `hpcon_guard` on the
/// lifecycle/deadline owner thread.
struct PreReservedHpconCloser {
    state: Arc<(Mutex<HpconCloserCmd>, Condvar)>,
}

impl PreReservedHpconCloser {
    fn spawn(hooks: Option<&Arc<WindowsFaultHooks>>) -> io::Result<Self> {
        if hooks.is_some_and(|h| h.should_fail_hpcon_closer_spawn()) {
            return Err(io::Error::other(
                "injected HPCON closer thread spawn failure",
            ));
        }
        let state =
            Arc::new((Mutex::new(HpconCloserCmd::Idle), Condvar::new()));
        let state_t = Arc::clone(&state);
        std::thread::Builder::new()
            .name("intuitor-win-close-conpty".to_string())
            .spawn(move || {
                let (lock, cvar) = &*state_t;
                let cmd = {
                    let Ok(mut guard) = lock.lock() else {
                        return;
                    };
                    loop {
                        match std::mem::replace(
                            &mut *guard,
                            HpconCloserCmd::Idle,
                        ) {
                            HpconCloserCmd::Idle => {
                                let Ok(next) = cvar.wait(guard) else {
                                    return;
                                };
                                guard = next;
                            },
                            other => break other,
                        }
                    }
                };
                if let HpconCloserCmd::Close {
                    shared,
                    _work_guard,
                } = cmd
                {
                    shared.execute_single_close_hpcon();
                    drop(_work_guard);
                }
            })?;
        Ok(Self { state })
    }

    fn trigger_close(
        &self,
        shared: Arc<WindowsPtyShared>,
        work_guard: LiveWorkGuard,
    ) {
        let (lock, cvar) = &*self.state;
        if let Ok(mut guard) = lock.lock()
            && matches!(*guard, HpconCloserCmd::Idle)
        {
            *guard = HpconCloserCmd::Close {
                shared,
                _work_guard: work_guard,
            };
            cvar.notify_all();
        }
    }

    fn disarm(&self) {
        let (lock, cvar) = &*self.state;
        if let Ok(mut guard) = lock.lock()
            && matches!(*guard, HpconCloserCmd::Idle)
        {
            *guard = HpconCloserCmd::Disarm;
            cvar.notify_all();
        }
    }
}

/// Synchronized ConPTY state shared among control, reader, writer, and
/// supervisor so:
/// - `closing` rejects new resizes immediately without taking `hpcon_guard`,
/// - `ClosePseudoConsole` runs **exactly once** on the pre-reserved closer
///   thread (NEVER on the lifecycle/deadline owner),
/// - `close_finished` keeps the output-pipe reader draining continuously while
///   `ClosePseudoConsole` is pending, and
/// - all in-flight helpers hold transitive [`LiveWorkGuard`] tokens against
///   one shared [`LiveWorkTracker`] (zero unbounded signal retention).
pub(super) struct WindowsPtyShared {
    closing: AtomicBool,
    close_started: AtomicBool,
    close_count: AtomicUsize,
    drained_during_close: AtomicUsize,
    close_finished: Arc<CancelEvent>,
    hpcon_guard: Mutex<HpconState>,
    hpcon_closer: PreReservedHpconCloser,
    io_reaper: Arc<DetachedIoReaper>,
    work_tracker: Arc<LiveWorkTracker>,
    mailbox: Mutex<Option<Arc<WorkerMailbox>>>,
    hooks: Option<Arc<WindowsFaultHooks>>,
    force_cancel_pending_write: Option<Arc<AtomicBool>>,
}

impl std::fmt::Debug for WindowsPtyShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowsPtyShared")
            .field("closing", &self.closing.load(Ordering::Acquire))
            .field("close_count", &self.close_count.load(Ordering::Acquire))
            .field("active_helpers", &self.work_tracker.active_count())
            .finish_non_exhaustive()
    }
}

impl WindowsPtyShared {
    fn new(
        hpc: HPCON,
        hpcon_closer: PreReservedHpconCloser,
        io_reaper: Arc<DetachedIoReaper>,
        close_finished: Arc<CancelEvent>,
        hooks: Option<Arc<WindowsFaultHooks>>,
        force_cancel_pending_write: Option<Arc<AtomicBool>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            closing: AtomicBool::new(false),
            close_started: AtomicBool::new(false),
            close_count: AtomicUsize::new(0),
            drained_during_close: AtomicUsize::new(0),
            close_finished,
            hpcon_guard: Mutex::new(HpconState::Open(hpc)),
            hpcon_closer,
            io_reaper,
            work_tracker: LiveWorkTracker::new(),
            mailbox: Mutex::new(None),
            hooks,
            force_cancel_pending_write,
        })
    }

    pub(super) fn work_tracker(&self) -> Arc<LiveWorkTracker> {
        Arc::clone(&self.work_tracker)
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
    /// set without blocking the lifecycle/deadline owner. Tracks live work via
    /// an RAII [`LiveWorkGuard`] that drops immediately upon completion (zero
    /// memory growth across long sessions).
    pub(super) fn resize(&self, size: PtySize) -> io::Result<()> {
        if self.closing.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "pseudo-console is closing",
            ));
        }
        let _work_guard = self.work_tracker.track();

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
    /// mode via the attached mailbox, and dispatches the pre-reserved
    /// `ClosePseudoConsole` helper **at most once** without spawning threads
    /// or acquiring `hpcon_guard` on the calling (lifecycle/deadline) thread.
    pub(super) fn begin_closing(self: &Arc<Self>) {
        // Acquire live-work guard BEFORE publishing `close_started` so no
        // concurrent teardown check can observe `close_started == true` with
        // `active_count == 0` before the closer holds its guard.
        let work_guard = self.work_tracker.track();
        self.closing.store(true, Ordering::Release);
        if let Ok(slot) = self.mailbox.lock()
            && let Some(mb) = slot.as_ref()
        {
            mb.cancel_pty_input();
        }
        if self.close_started.swap(true, Ordering::AcqRel) {
            drop(work_guard);
            return;
        }
        self.hpcon_closer
            .trigger_close(Arc::clone(self), work_guard);
    }

    fn execute_single_close_hpcon(&self) {
        let taken = {
            let Ok(mut guard) = self.hpcon_guard.lock() else {
                self.close_finished.trigger();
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
        self.close_finished.trigger();
    }
}

impl Drop for WindowsPtyShared {
    fn drop(&mut self) {
        self.hpcon_closer.disarm();
        let taken = {
            let Ok(mut guard) = self.hpcon_guard.lock() else {
                self.close_finished.trigger();
                self.io_reaper.request_shutdown();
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
        self.close_finished.trigger();
        self.io_reaper.request_shutdown();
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

    pub(super) fn work_tracker(&self) -> Arc<LiveWorkTracker> {
        self.shared.work_tracker()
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
        let ctx = ReadDrainContext {
            closing: &self.shared.closing,
            close_finished: &self.shared.close_finished,
            drained_during_close: &self.shared.drained_during_close,
            mailbox: &self.shared.mailbox,
            hooks: self.shared.hooks.as_ref(),
            io_reaper: &self.shared.io_reaper,
            work_tracker: &self.shared.work_tracker,
        };
        io_ops::read_overlapped_cancellable(&self.pipe, cancel, buf, &ctx)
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
            self.shared.force_cancel_pending_write.as_deref(),
            &self.shared.io_reaper,
            &self.shared.work_tracker,
        )
    }
}

/// Child-side ConPTY state transferred to [`spawn_direct_windows`].
#[derive(Debug)]
pub struct WindowsPtyChildEnd {
    pub(super) shared: Arc<WindowsPtyShared>,
    pub(super) writer: Arc<WindowsPtyWriter>,
}

/// Allocates pre-reserved cleanup helpers, overlapped private local named
/// pipes, and a ConPTY (`CreatePseudoConsole`), immediately closing child-side
/// pipe ends in the parent.
pub fn open_windows_pty(size: PtySize) -> io::Result<PlatformPty> {
    open_windows_pty_with_hooks(size, None, None)
}

pub(super) fn open_windows_pty_with_hooks(
    size: PtySize,
    hooks: Option<Arc<WindowsFaultHooks>>,
    force_cancel_pending_write: Option<Arc<AtomicBool>>,
) -> io::Result<PlatformPty> {
    // Reserve independent ClosePseudoConsole and detached overlapped I/O
    // cleanup threads BEFORE acquiring any HPCON so teardown never needs to
    // spawn OS threads or fall back inline.
    let hpcon_closer = PreReservedHpconCloser::spawn(hooks.as_ref())?;
    let io_reaper = match DetachedIoReaper::spawn(hooks.clone()) {
        Ok(r) => r,
        Err(err) => {
            hpcon_closer.disarm();
            return Err(err);
        },
    };
    let close_finished = match CancelEvent::new() {
        Ok(ev) => ev,
        Err(err) => {
            hpcon_closer.disarm();
            io_reaper.request_shutdown();
            return Err(err);
        },
    };

    let (parent_read, child_write) =
        match io_ops::create_overlapped_pipe_pair("out", true) {
            Ok(pair) => pair,
            Err(err) => {
                hpcon_closer.disarm();
                io_reaper.request_shutdown();
                return Err(err);
            },
        };
    let (parent_write, child_read) =
        match io_ops::create_overlapped_pipe_pair("in", false) {
            Ok(pair) => pair,
            Err(err) => {
                hpcon_closer.disarm();
                io_reaper.request_shutdown();
                return Err(err);
            },
        };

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
        hpcon_closer.disarm();
        io_reaper.request_shutdown();
        return Err(io::Error::from_raw_os_error(hr));
    }

    let shared = WindowsPtyShared::new(
        hpc,
        hpcon_closer,
        io_reaper,
        close_finished,
        hooks,
        force_cancel_pending_write,
    );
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
    force_cancel_pending_write: Option<Arc<AtomicBool>>,
}

impl WindowsPtyRuntime {
    /// Creates a Windows runtime wired with `hooks`.
    #[must_use]
    pub fn with_hooks(hooks: Arc<WindowsFaultHooks>) -> Self {
        Self {
            hooks,
            force_cancel_pending_write: None,
        }
    }

    /// Creates a Windows runtime wired with `hooks` and a flag forcing the
    /// cancel/detach branch immediately after an overlapped `WriteFile`
    /// returns `ERROR_IO_PENDING`.
    #[must_use]
    pub fn with_hooks_and_pending_write_cancel(
        hooks: Arc<WindowsFaultHooks>,
        force_cancel_pending_write: Arc<AtomicBool>,
    ) -> Self {
        Self {
            hooks,
            force_cancel_pending_write: Some(force_cancel_pending_write),
        }
    }
}

impl PtyRuntime for WindowsPtyRuntime {
    fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
        Arc::new(NullWindowsSupervisor)
    }

    fn open_pty(&self, size: PtySize) -> io::Result<PlatformPty> {
        open_windows_pty_with_hooks(
            size,
            Some(Arc::clone(&self.hooks)),
            self.force_cancel_pending_write.clone(),
        )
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
