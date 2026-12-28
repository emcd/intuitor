//! Pre-reserved detached overlapped I/O reaper for Windows ConPTY named pipes.
//!
//! Allocated BEFORE `CreatePseudoConsole` so `cancel_or_detach_overlapped`
//! never spawns OS threads or blocks inline past teardown deadlines, while
//! retaining heap-pinned `OVERLAPPED` buffers, pipe handles, and transitive
//! [`LiveWorkGuard`] ownership until positive terminal kernel completion.
//!
//! The worker thread owns an independent strong [`Arc<WinHandle>`] clone of
//! `wake_event` through its final wait and exit so dropping the last sender
//! never closes a handle while `WaitForMultipleObjects` may use it.

use std::collections::VecDeque;
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_INCOMPLETE,
    ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_NOT_CONNECTED, GetHandleInformation, GetLastError, HANDLE,
    WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, OVERLAPPED,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject,
};

use super::super::LiveWorkGuard;
use super::WindowsFaultHooks;
use super::io_ops::WinHandle;

/// Maximum handles supported by a single `WaitForMultipleObjects` call.
const MAX_WAIT_HANDLES: usize = 64;

/// Heap-owned overlapped I/O state whose addresses remain pinned even when
/// transferred to [`DetachedIoReaper`] upon delayed `CancelIoEx`.
pub(super) struct OverlappedOp {
    pub(super) overlapped: Box<OVERLAPPED>,
    pub(super) io_event: WinHandle,
    pub(super) buf: Vec<u8>,
}

unsafe impl Send for OverlappedOp {}

impl OverlappedOp {
    pub(super) fn new(buf: Vec<u8>) -> io::Result<Self> {
        let io_event = WinHandle::from_raw(unsafe {
            CreateEventW(ptr::null(), 1, 0, ptr::null())
        })?;
        let mut overlapped =
            Box::new(unsafe { std::mem::zeroed::<OVERLAPPED>() });
        overlapped.hEvent = io_event.raw();
        Ok(Self {
            overlapped,
            io_event,
            buf,
        })
    }
}

/// Checks whether a signaled `OVERLAPPED` IRP has reached positive terminal
/// kernel completion (`TRUE`, or `FALSE` with a terminal non-pending status
/// such as `ERROR_OPERATION_ABORTED` / `ERROR_BROKEN_PIPE`). Returns `false`
/// when `GetOverlappedResult` reports `ERROR_IO_INCOMPLETE` or
/// `ERROR_IO_PENDING`.
pub(super) fn is_overlapped_terminal(
    pipe: &WinHandle,
    op: &mut OverlappedOp,
) -> bool {
    let mut transferred: u32 = 0;
    let ok = unsafe {
        GetOverlappedResult(
            pipe.raw(),
            &raw mut *op.overlapped,
            &raw mut transferred,
            0,
        )
    };
    if ok != 0 {
        return true;
    }
    let err = unsafe { GetLastError() };
    if matches!(err, ERROR_IO_INCOMPLETE | ERROR_IO_PENDING) {
        return false;
    }
    matches!(
        err,
        ERROR_OPERATION_ABORTED
            | ERROR_BROKEN_PIPE
            | ERROR_PIPE_NOT_CONNECTED
            | ERROR_HANDLE_EOF
            | ERROR_NO_DATA
    )
}

pub(super) struct DetachedIoItem {
    pub(super) pipe: Arc<WinHandle>,
    pub(super) op: OverlappedOp,
    pub(super) _work_guard: LiveWorkGuard,
    pub(super) delay_gated: bool,
}

#[derive(Default)]
struct ReaperQueue {
    incoming: VecDeque<DetachedIoItem>,
    shutdown: bool,
}

impl Drop for ReaperQueue {
    fn drop(&mut self) {
        // Belt-and-suspenders: never drop unconfirmed kernel-owned OVERLAPPED
        // buffers or prematurely release LiveWorkGuards if a queue were ever
        // destroyed with unprocessed items.
        for item in self.incoming.drain(..) {
            std::mem::forget(item);
        }
    }
}

/// Optional deterministic lifecycle probe hooks for qualifying
/// [`DetachedIoReaper`] sender-drop interleavings.
#[derive(Default)]
pub struct ReaperProbeHooks {
    /// Signaled after the worker samples `shutdown == false` with an empty
    /// active set and immediately BEFORE calling idle `WaitForMultipleObjects`.
    pub before_idle_wait_entered: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Blocks the worker right before idle `WaitForMultipleObjects` until
    /// opened by the test (after dropping the last sender).
    pub before_idle_wait_release: Option<Arc<(Mutex<bool>, Condvar)>>,
    /// Records whether `GetHandleInformation(wake_event)` succeeded at worker
    /// exit (proving the worker kept an independent valid handle lifetime).
    pub wake_handle_valid_at_exit: AtomicBool,
    /// Signaled once the reaper worker thread has finished its final wait and
    /// is exiting.
    pub worker_exited: Option<Arc<(Mutex<bool>, Condvar)>>,
}

fn signal_probe_gate(gate: &(Mutex<bool>, Condvar)) {
    if let Ok(mut g) = gate.0.lock() {
        *g = true;
        gate.1.notify_all();
    }
}

fn wait_probe_gate(gate: &(Mutex<bool>, Condvar)) {
    if let Ok(mut g) = gate.0.lock() {
        while !*g {
            match gate.1.wait(g) {
                Ok(next) => g = next,
                Err(_) => break,
            }
        }
    }
}

/// Pre-reserved per-session detached overlapped I/O completion reaper.
///
/// Both the sender (`DetachedIoReaper`) and the worker thread hold independent
/// [`Arc<WinHandle>`] references to `wake_event` (with zero cycle back to
/// `DetachedIoReaper`). Dropping the last sender signals `wake_event` and
/// returns immediately without blocking the deadline owner, while the kernel
/// event handle remains valid until the worker finishes its final wait and
/// exits.
pub(super) struct DetachedIoReaper {
    wake_event: Arc<WinHandle>,
    queue: Arc<Mutex<ReaperQueue>>,
}

impl std::fmt::Debug for DetachedIoReaper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetachedIoReaper").finish_non_exhaustive()
    }
}

impl DetachedIoReaper {
    /// Spawns the dedicated detached overlapped I/O reaper thread BEFORE
    /// acquiring `CreatePseudoConsole`.
    pub(super) fn spawn(
        hooks: Option<Arc<WindowsFaultHooks>>,
    ) -> io::Result<Arc<Self>> {
        Self::spawn_with_probe(hooks, None)
    }

    pub(super) fn spawn_with_probe(
        hooks: Option<Arc<WindowsFaultHooks>>,
        probe: Option<Arc<ReaperProbeHooks>>,
    ) -> io::Result<Arc<Self>> {
        if hooks
            .as_ref()
            .is_some_and(|h| h.should_fail_io_reaper_spawn())
        {
            return Err(io::Error::other(
                "injected detached I/O reaper spawn failure",
            ));
        }
        // Auto-reset event waking WaitForMultipleObjects on enqueue/shutdown.
        let wake_event = Arc::new(WinHandle::from_raw(unsafe {
            CreateEventW(ptr::null(), 0, 0, ptr::null())
        })?);
        let queue = Arc::new(Mutex::new(ReaperQueue::default()));
        let worker_wake = Arc::clone(&wake_event);
        let queue_t = Arc::clone(&queue);
        std::thread::Builder::new()
            .name("intuitor-win-io-reap".to_string())
            .spawn(move || {
                run_io_reaper(worker_wake, queue_t, hooks, probe);
            })?;
        Ok(Arc::new(Self { wake_event, queue }))
    }

    /// Enqueues a detached overlapped IRP and its transitive [`LiveWorkGuard`]
    /// in O(1) without spawning threads or blocking the caller.
    pub(super) fn enqueue(
        &self,
        pipe: Arc<WinHandle>,
        op: OverlappedOp,
        work_guard: LiveWorkGuard,
        delay_gated: bool,
    ) {
        if let Ok(mut q) = self.queue.lock() {
            q.incoming.push_back(DetachedIoItem {
                pipe,
                op,
                _work_guard: work_guard,
                delay_gated,
            });
        }
        unsafe {
            let _ = SetEvent(self.wake_event.raw());
        }
    }

    /// Signals the reaper thread that no future items will be enqueued so it
    /// can exit cleanly once all active detached IRPs reach terminal
    /// completion. Never blocks the calling thread.
    pub(super) fn request_shutdown(&self) {
        if let Ok(mut q) = self.queue.lock() {
            q.shutdown = true;
        }
        unsafe {
            let _ = SetEvent(self.wake_event.raw());
        }
    }
}

impl Drop for DetachedIoReaper {
    fn drop(&mut self) {
        self.request_shutdown();
    }
}

fn run_io_reaper(
    wake_event: Arc<WinHandle>,
    queue: Arc<Mutex<ReaperQueue>>,
    hooks: Option<Arc<WindowsFaultHooks>>,
    probe: Option<Arc<ReaperProbeHooks>>,
) {
    let mut active: Vec<DetachedIoItem> = Vec::new();
    let mut shutdown = false;
    let mut idle_probe_fired = false;

    loop {
        if let Ok(mut q) = queue.lock() {
            while let Some(item) = q.incoming.pop_front() {
                active.push(item);
            }
            shutdown = q.shutdown;
        }

        // First process any newly arrived fault-injected delay gates so
        // callers observe deterministic `unresolved_teardown_count` retention
        // BEFORE releasing kernel completion ownership.
        let mut any_gated = false;
        for item in &mut active {
            if item.delay_gated {
                item.delay_gated = false;
                any_gated = true;
            }
        }
        if any_gated && let Some(h) = &hooks {
            h.signal_cancel_io_entered();
            h.wait_cancel_io_release();
        }

        if active.is_empty() {
            if shutdown {
                break;
            }
            if !idle_probe_fired && let Some(p) = &probe {
                idle_probe_fired = true;
                if let Some(entered) = &p.before_idle_wait_entered {
                    signal_probe_gate(entered);
                }
                if let Some(release) = &p.before_idle_wait_release {
                    wait_probe_gate(release);
                }
            }
            let handles = [wake_event.raw()];
            let rc = unsafe {
                WaitForMultipleObjects(1, handles.as_ptr(), 0, INFINITE)
            };
            if rc == WAIT_FAILED {
                // Never abandon the queue on an unexpected idle wait failure:
                // poll briefly until shutdown so incoming/future IRPs always
                // retain an active consumer.
                std::thread::sleep(Duration::from_millis(25));
            }
            continue;
        }

        // Sweep any already-completed IRPs and re-issue CancelIoEx defensively.
        let mut idx = 0;
        while idx < active.len() {
            let item = &mut active[idx];
            if is_overlapped_terminal(&item.pipe, &mut item.op) {
                let completed = active.swap_remove(idx);
                drop(completed);
            } else {
                unsafe {
                    let _ = CancelIoEx(
                        item.pipe.raw(),
                        &raw mut *item.op.overlapped,
                    );
                }
                idx += 1;
            }
        }

        if active.is_empty() {
            continue;
        }

        // When `shutdown == true`, no new items can arrive; wait solely on the
        // active IRP event handles. Otherwise include `wake_event` at slot 0.
        let include_wake = !shutdown;
        let max_items = if include_wake {
            MAX_WAIT_HANDLES - 1
        } else {
            MAX_WAIT_HANDLES
        };
        let batch_len = active.len().min(max_items);
        let mut handles: Vec<HANDLE> =
            Vec::with_capacity(batch_len + usize::from(include_wake));
        if include_wake {
            handles.push(wake_event.raw());
        }
        for item in &active[..batch_len] {
            handles.push(item.op.io_event.raw());
        }
        let timeout_ms = if active.len() > batch_len { 50 } else { 100 };
        let rc = unsafe {
            WaitForMultipleObjects(
                handles.len() as u32,
                handles.as_ptr(),
                0,
                timeout_ms,
            )
        };
        if rc == WAIT_TIMEOUT {
            continue;
        }
        if include_wake && rc == WAIT_OBJECT_0 {
            continue;
        }
        let item_base = WAIT_OBJECT_0 + u32::from(include_wake);
        if rc >= item_base && rc < WAIT_OBJECT_0 + handles.len() as u32 {
            let item_idx = (rc - item_base) as usize;
            if let Some(item) = active.get_mut(item_idx)
                && is_overlapped_terminal(&item.pipe, &mut item.op)
            {
                let completed = active.swap_remove(item_idx);
                drop(completed);
            }
            continue;
        }
        if rc == WAIT_FAILED {
            // Probe each IRP individually so a single bad wait handle never
            // taints healthy sibling IRPs; retain unconfirmable items safely
            // via mem::forget so kernel buffers and LiveWorkGuards are never
            // released without positive confirmation.
            let mut idx = 0;
            while idx < active.len() {
                let item = &mut active[idx];
                let single_rc =
                    unsafe { WaitForSingleObject(item.op.io_event.raw(), 0) };
                if single_rc == WAIT_OBJECT_0
                    && is_overlapped_terminal(&item.pipe, &mut item.op)
                {
                    let completed = active.swap_remove(idx);
                    drop(completed);
                } else if single_rc == WAIT_FAILED {
                    let unconfirmable = active.swap_remove(idx);
                    std::mem::forget(unconfirmable);
                } else {
                    idx += 1;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    if let Some(p) = &probe {
        let mut flags: u32 = 0;
        let valid =
            unsafe { GetHandleInformation(wake_event.raw(), &raw mut flags) }
                != 0;
        p.wake_handle_valid_at_exit.store(valid, Ordering::Release);
        if let Some(exited) = &p.worker_exited {
            signal_probe_gate(exited);
        }
    }
    drop(wake_event);
}

/// Native Windows qualification helper exercising [`DetachedIoReaper`]
/// last-sender drop while the worker is paused right before idle
/// `WaitForMultipleObjects` AND while a real pending overlapped `ReadFile`
/// IRP is held inside the reaper.
pub fn exercise_reaper_sender_drop_invariants(
    before_idle_entered: Arc<(Mutex<bool>, Condvar)>,
    before_idle_release: Arc<(Mutex<bool>, Condvar)>,
    pending_entered: Arc<(Mutex<bool>, Condvar)>,
    pending_release: Arc<(Mutex<bool>, Condvar)>,
) -> io::Result<()> {
    use super::super::LiveWorkTracker;
    use super::io_ops::create_overlapped_pipe_pair;
    use windows_sys::Win32::Storage::FileSystem::ReadFile;

    // Case 1: Worker pauses after sampling `shutdown == false` and BEFORE
    // entering idle `WaitForMultipleObjects`; last sender drops immediately;
    // worker resumes with its own valid `Arc<WinHandle>`, wakes, verifies the
    // handle is still valid, and exits cleanly.
    {
        let exited = Arc::new((Mutex::new(false), Condvar::new()));
        let probe = Arc::new(ReaperProbeHooks {
            before_idle_wait_entered: Some(Arc::clone(&before_idle_entered)),
            before_idle_wait_release: Some(Arc::clone(&before_idle_release)),
            wake_handle_valid_at_exit: AtomicBool::new(false),
            worker_exited: Some(Arc::clone(&exited)),
        });
        let reaper = DetachedIoReaper::spawn_with_probe(
            None,
            Some(Arc::clone(&probe)),
        )?;
        wait_probe_gate(&before_idle_entered);

        let drop_start = std::time::Instant::now();
        drop(reaper);
        if drop_start.elapsed() >= Duration::from_millis(200) {
            return Err(io::Error::other(
                "DetachedIoReaper::drop blocked past 200ms",
            ));
        }

        signal_probe_gate(&before_idle_release);
        wait_probe_gate(&exited);
        if !probe.wake_handle_valid_at_exit.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "worker wake_event handle was invalid at exit after sender drop",
            ));
        }
    }

    // Case 2: Real pending overlapped ReadFile IRP enqueued with a real
    // LiveWorkGuard; last sender drops while IRP is held in the reaper;
    // tracker stays charged (active == 1) until gate opens, then terminal
    // completion drops active to 0 and worker exits with valid wake_event.
    {
        let exited = Arc::new((Mutex::new(false), Condvar::new()));
        let probe = Arc::new(ReaperProbeHooks {
            before_idle_wait_entered: None,
            before_idle_wait_release: None,
            wake_handle_valid_at_exit: AtomicBool::new(false),
            worker_exited: Some(Arc::clone(&exited)),
        });
        let hooks = Arc::new(WindowsFaultHooks {
            delay_cancel_io: AtomicBool::new(true),
            cancel_io_entered: Some(Arc::clone(&pending_entered)),
            cancel_io_release: Some(Arc::clone(&pending_release)),
            ..Default::default()
        });
        let reaper = DetachedIoReaper::spawn_with_probe(
            Some(hooks),
            Some(Arc::clone(&probe)),
        )?;
        let tracker = LiveWorkTracker::new();
        let (parent_read, _client_write) =
            create_overlapped_pipe_pair("reaper-test", true)?;
        let mut op = OverlappedOp::new(vec![0u8; 64])?;
        let ok = unsafe {
            ReadFile(
                parent_read.raw(),
                op.buf.as_mut_ptr(),
                op.buf.len() as u32,
                ptr::null_mut(),
                &raw mut *op.overlapped,
            )
        };
        if ok != 0 || unsafe { GetLastError() } != ERROR_IO_PENDING {
            return Err(io::Error::other(
                "expected ERROR_IO_PENDING for open pipe overlapped ReadFile",
            ));
        }
        unsafe {
            let _ = CancelIoEx(parent_read.raw(), &raw mut *op.overlapped);
        }
        let guard = tracker.track();
        reaper.enqueue(Arc::clone(&parent_read), op, guard, true);
        wait_probe_gate(&pending_entered);

        // Drop LAST sender while IRP is held inside the reaper.
        let drop_start = std::time::Instant::now();
        drop(reaper);
        if drop_start.elapsed() >= Duration::from_millis(200) {
            return Err(io::Error::other(
                "DetachedIoReaper::drop blocked with pending IRP",
            ));
        }
        if tracker.active_count() != 1 {
            return Err(io::Error::other(format!(
                "expected active_count == 1 while IRP held, got {}",
                tracker.active_count()
            )));
        }

        // Release reaper gate: terminal CancelIoEx completion releases guard
        // and worker exits cleanly with a still-valid wake_event handle.
        signal_probe_gate(&pending_release);
        let idle = tracker.wait_idle_until(
            std::time::Instant::now() + Duration::from_secs(3),
        );
        if !idle || tracker.active_count() != 0 {
            return Err(io::Error::other(
                "LiveWorkTracker did not reach 0 after terminal IRP completion",
            ));
        }
        wait_probe_gate(&exited);
        if !probe.wake_handle_valid_at_exit.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "worker wake_event handle was invalid at exit after pending IRP",
            ));
        }
    }

    Ok(())
}
