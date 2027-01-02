//! Win32 RAII handles, private current-user named-pipe DACLs, overlapped
//! local named pipes (`PIPE_REJECT_REMOTE_CLIENTS`), manual-reset cancel
//! events, continuous ConPTY close-drain reads, and exact-budget `CancelIoEx`
//! handoff into the pre-reserved [`DetachedIoReaper`].

#[path = "windows_pipe_sd.rs"]
mod pipe_sd;

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    OPEN_EXISTING, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, ReadFile,
    SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, OVERLAPPED,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject,
};

use pipe_sd::PipeSd;

use super::super::super::worker::WorkerMailbox;
use super::super::{LiveWorkGuard, LiveWorkTracker, PollRead};
use super::WindowsFaultHooks;
use super::reaper::{DetachedIoReaper, OverlappedOp, is_overlapped_terminal};

/// Bounded wait for kernel `CancelIoEx` completion before handing off
/// `OVERLAPPED`/buffer/handle/guard ownership to [`DetachedIoReaper`].
const CANCEL_IO_GRACE: Duration = Duration::from_millis(50);

/// Default pipe buffer size (64 KiB) for ConPTY named pipes.
const PIPE_BUFFER_SIZE: u32 = 65_536;

/// RAII wrapper around an owned Win32 kernel `HANDLE` (`Send + Sync`).
#[derive(Debug)]
pub struct WinHandle(HANDLE);

unsafe impl Send for WinHandle {}
unsafe impl Sync for WinHandle {}

impl WinHandle {
    /// Wraps a non-null, non-`INVALID_HANDLE_VALUE` handle.
    pub fn from_raw(handle: HANDLE) -> io::Result<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    /// Returns the raw Win32 `HANDLE`.
    #[must_use]
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for WinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Manual-reset Win32 event waking blocked overlapped I/O and launch waits.
#[derive(Debug)]
pub struct CancelEvent {
    event: WinHandle,
    triggered: AtomicBool,
}

impl CancelEvent {
    /// Creates an unsignaled manual-reset, non-inheritable Win32 event.
    pub fn new() -> io::Result<Arc<Self>> {
        let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        let event = WinHandle::from_raw(raw)?;
        Ok(Arc::new(Self {
            event,
            triggered: AtomicBool::new(false),
        }))
    }

    /// Signals cancellation, waking all `WaitForMultipleObjects` waiters.
    pub fn trigger(&self) {
        if !self.triggered.swap(true, Ordering::AcqRel) {
            unsafe {
                let _ = SetEvent(self.event.raw());
            }
        }
    }

    /// Reports whether cancellation has been triggered.
    #[must_use]
    pub fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    /// Returns the raw event `HANDLE` for `WaitForMultipleObjects`.
    #[must_use]
    pub fn raw_handle(&self) -> HANDLE {
        self.event.raw()
    }
}

fn wide_null_str(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Creates a connected single-instance local named pipe pair with
/// `PIPE_REJECT_REMOTE_CLIENTS` and a private current-user-only DACL:
/// - `parent_is_reader == true`: parent end is overlapped inbound (`ReadFile`),
///   client/ConPTY end is synchronous write-only (`GENERIC_WRITE`).
/// - `parent_is_reader == false`: parent end is overlapped outbound
///   (`WriteFile`), client/ConPTY end is synchronous read-only (`GENERIC_READ`).
///
/// Both handles are non-inheritable (`bInheritHandle = FALSE`).
pub(super) fn create_overlapped_pipe_pair(
    suffix: &str,
    parent_is_reader: bool,
) -> io::Result<(Arc<WinHandle>, WinHandle)> {
    let pipe_name =
        format!(r"\\.\pipe\intuitor-{}-{suffix}", Uuid::new_v4().simple());
    let wide_name = wide_null_str(&pipe_name);
    let mut pipe_sd = PipeSd::current_user_private()?;
    let sa = pipe_sd.security_attributes();

    let open_mode = if parent_is_reader {
        PIPE_ACCESS_INBOUND
            | FILE_FLAG_OVERLAPPED
            | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_OUTBOUND
            | FILE_FLAG_OVERLAPPED
            | FILE_FLAG_FIRST_PIPE_INSTANCE
    };
    let pipe_mode =
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS;

    let server_raw = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            pipe_mode,
            1,
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            &raw const sa,
        )
    };
    let server = Arc::new(WinHandle::from_raw(server_raw)?);

    let connect_event = WinHandle::from_raw(unsafe {
        CreateEventW(ptr::null(), 1, 0, ptr::null())
    })?;
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = connect_event.raw();
    let conn_ok = unsafe { ConnectNamedPipe(server.raw(), &raw mut ov) };
    let pending_connect = if conn_ok != 0 {
        false
    } else {
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            true
        } else if err == ERROR_PIPE_CONNECTED {
            false
        } else {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
    };

    let client_access = if parent_is_reader {
        GENERIC_WRITE
    } else {
        GENERIC_READ
    };
    let client_raw = unsafe {
        CreateFileW(
            wide_name.as_ptr(),
            client_access,
            0,
            ptr::null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            ptr::null_mut(),
        )
    };
    let client = match WinHandle::from_raw(client_raw) {
        Ok(h) => h,
        Err(err) => {
            if pending_connect {
                unsafe {
                    let _ = CancelIoEx(server.raw(), &raw mut ov);
                    let mut dummy: u32 = 0;
                    let _ = GetOverlappedResult(
                        server.raw(),
                        &raw mut ov,
                        &raw mut dummy,
                        1,
                    );
                }
            }
            return Err(err);
        },
    };

    if pending_connect {
        let mut dummy: u32 = 0;
        let ok = unsafe {
            GetOverlappedResult(server.raw(), &raw mut ov, &raw mut dummy, 1)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok((server, client))
}

/// Cancels an in-flight overlapped operation via `CancelIoEx`, waiting at most
/// `grace` (0 ms when a caller's deadline has already expired) for positive
/// terminal kernel completion; otherwise transfers `pipe`, `op`, and the
/// caller's transitive [`LiveWorkGuard`] into the pre-reserved
/// [`DetachedIoReaper`] in O(1) without spawning threads or blocking inline.
fn cancel_or_detach_overlapped(
    pipe: &Arc<WinHandle>,
    mut op: OverlappedOp,
    grace: Duration,
    hooks: Option<&Arc<WindowsFaultHooks>>,
    io_reaper: &DetachedIoReaper,
    work_guard: LiveWorkGuard,
) {
    unsafe {
        let _ = CancelIoEx(pipe.raw(), &raw mut *op.overlapped);
    }
    if hooks.is_some_and(|h| h.should_delay_cancel_io()) {
        io_reaper.enqueue(Arc::clone(pipe), op, work_guard, true);
        return;
    }
    let wait_ms = grace.as_millis().min(u128::from(u32::MAX - 1)) as u32;
    let rc = unsafe { WaitForSingleObject(op.io_event.raw(), wait_ms) };
    if rc == WAIT_OBJECT_0 && is_overlapped_terminal(pipe, &mut op) {
        drop(op);
        drop(work_guard);
    } else {
        io_reaper.enqueue(Arc::clone(pipe), op, work_guard, false);
    }
}

/// Parameters coordinating cancellable overlapped reads with pending
/// `ClosePseudoConsole` drain ownership.
pub(super) struct ReadDrainContext<'a> {
    pub(super) closing: &'a AtomicBool,
    pub(super) close_finished: &'a CancelEvent,
    pub(super) drained_during_close: &'a AtomicUsize,
    pub(super) mailbox: &'a Mutex<Option<Arc<WorkerMailbox>>>,
    pub(super) hooks: Option<&'a Arc<WindowsFaultHooks>>,
    pub(super) io_reaper: &'a DetachedIoReaper,
    pub(super) work_tracker: &'a Arc<LiveWorkTracker>,
}

impl ReadDrainContext<'_> {
    fn cancel_mailbox_pty_input(&self) {
        if let Ok(slot) = self.mailbox.lock()
            && let Some(mb) = slot.as_ref()
        {
            mb.cancel_pty_input();
        }
    }
}

/// Performs a cancellable overlapped `ReadFile` on `pipe` into `out_buf`.
///
/// On Windows ConPTY, the reader NEVER returns `PollRead::Cancelled` before
/// `ClosePseudoConsole` has finished (`close_finished.is_triggered()`): even
/// if early launch cancellation (`SpawnDropGuard` / `shutdown_all`) triggers
/// `cancel` before `begin_closing()`, the reader switches the mailbox into
/// discard-drain mode and keeps draining ConPTY output continuously through
/// pending `ClosePseudoConsole` until EOF or `close_finished` signals.
pub(super) fn read_overlapped_cancellable(
    pipe: &Arc<WinHandle>,
    cancel: &CancelEvent,
    out_buf: &mut [u8],
    ctx: &ReadDrainContext<'_>,
) -> PollRead {
    if cancel.is_triggered() {
        if ctx.close_finished.is_triggered() {
            return PollRead::Cancelled;
        }
        ctx.cancel_mailbox_pty_input();
    }

    let work_guard = ctx.work_tracker.track();
    let mut op = match OverlappedOp::new(vec![0u8; out_buf.len()]) {
        Ok(op) => op,
        Err(err) => return PollRead::Error(err),
    };
    let len = op.buf.len().min(u32::MAX as usize) as u32;
    let ok = unsafe {
        ReadFile(
            pipe.raw(),
            op.buf.as_mut_ptr(),
            len,
            ptr::null_mut(),
            &raw mut *op.overlapped,
        )
    };
    if ok != 0 {
        let mut transferred: u32 = 0;
        let res = unsafe {
            GetOverlappedResult(
                pipe.raw(),
                &raw mut *op.overlapped,
                &raw mut transferred,
                0,
            )
        };
        if res == 0 {
            return classify_read_error(unsafe { GetLastError() });
        }
        let n = transferred as usize;
        if n == 0 {
            return PollRead::Eof;
        }
        out_buf[..n].copy_from_slice(&op.buf[..n]);
        if cancel.is_triggered() {
            ctx.cancel_mailbox_pty_input();
        }
        record_close_drain(n, ctx);
        return PollRead::Data(n);
    }

    let err = unsafe { GetLastError() };
    if err != ERROR_IO_PENDING {
        return classify_read_error(err);
    }

    loop {
        if cancel.is_triggered() && !ctx.close_finished.is_triggered() {
            ctx.cancel_mailbox_pty_input();
        }
        let abort_handle = if ctx.close_finished.is_triggered() {
            cancel.raw_handle()
        } else {
            ctx.close_finished.raw_handle()
        };
        let handles = [op.io_event.raw(), abort_handle];
        let wait_rc = unsafe {
            WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE)
        };
        if wait_rc == WAIT_OBJECT_0 {
            let mut transferred: u32 = 0;
            let res = unsafe {
                GetOverlappedResult(
                    pipe.raw(),
                    &raw mut *op.overlapped,
                    &raw mut transferred,
                    0,
                )
            };
            if res == 0 {
                return classify_read_error(unsafe { GetLastError() });
            }
            let n = transferred as usize;
            if n == 0 {
                return PollRead::Eof;
            }
            out_buf[..n].copy_from_slice(&op.buf[..n]);
            if cancel.is_triggered() {
                ctx.cancel_mailbox_pty_input();
            }
            record_close_drain(n, ctx);
            return PollRead::Data(n);
        } else if wait_rc == WAIT_OBJECT_0 + 1 {
            if !ctx.close_finished.is_triggered() {
                continue;
            }
            if !cancel.is_triggered() {
                continue;
            }
            cancel_or_detach_overlapped(
                pipe,
                op,
                CANCEL_IO_GRACE,
                ctx.hooks,
                ctx.io_reaper,
                work_guard,
            );
            return PollRead::Cancelled;
        } else {
            let wait_err = io::Error::last_os_error();
            cancel_or_detach_overlapped(
                pipe,
                op,
                CANCEL_IO_GRACE,
                ctx.hooks,
                ctx.io_reaper,
                work_guard,
            );
            return PollRead::Error(wait_err);
        }
    }
}

fn record_close_drain(bytes: usize, ctx: &ReadDrainContext<'_>) {
    if ctx.closing.load(Ordering::Acquire) {
        ctx.drained_during_close.fetch_add(bytes, Ordering::AcqRel);
        if let Some(h) = ctx.hooks {
            h.drained_bytes_during_close
                .fetch_add(bytes, Ordering::AcqRel);
        }
    }
}

fn classify_read_error(err: u32) -> PollRead {
    match err {
        ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED => PollRead::Eof,
        ERROR_OPERATION_ABORTED => PollRead::Cancelled,
        other => PollRead::Error(io::Error::from_raw_os_error(other as i32)),
    }
}

/// Performs a strictly bounded cancellable overlapped `WriteFile` on `pipe`.
/// Never adds fixed grace past `timeout`; on cancellation, timeout, or wait
/// error hands off any non-terminal IRP and its transitive [`LiveWorkGuard`]
/// to [`DetachedIoReaper`].
#[allow(clippy::too_many_arguments)]
pub(super) fn write_overlapped_cancellable(
    pipe: &Arc<WinHandle>,
    cancel: &CancelEvent,
    data: &[u8],
    timeout: Duration,
    hooks: Option<&Arc<WindowsFaultHooks>>,
    force_cancel_pending_write: Option<&AtomicBool>,
    io_reaper: &DetachedIoReaper,
    work_tracker: &Arc<LiveWorkTracker>,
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
        let work_guard = work_tracker.track();
        let mut op = OverlappedOp::new(data[written..].to_vec())?;
        let len = op.buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe {
            WriteFile(
                pipe.raw(),
                op.buf.as_ptr(),
                len,
                ptr::null_mut(),
                &raw mut *op.overlapped,
            )
        };
        if ok != 0 {
            let mut transferred: u32 = 0;
            if unsafe {
                GetOverlappedResult(
                    pipe.raw(),
                    &raw mut *op.overlapped,
                    &raw mut transferred,
                    0,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if transferred == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "pty write transferred 0 bytes",
                ));
            }
            written += transferred as usize;
            continue;
        }
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        if let Some(h) = hooks {
            h.signal_write_io_pending();
        }

        let force_cancel = force_cancel_pending_write
            .is_some_and(|flag| flag.load(Ordering::Acquire));
        let wait_rc = if force_cancel {
            WAIT_OBJECT_0 + 1
        } else {
            let rem_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(u128::from(u32::MAX - 1)) as u32;
            let handles = [op.io_event.raw(), cancel.raw_handle()];
            unsafe {
                WaitForMultipleObjects(2, handles.as_ptr(), 0, rem_ms.max(1))
            }
        };
        if wait_rc == WAIT_OBJECT_0 {
            let mut transferred: u32 = 0;
            if unsafe {
                GetOverlappedResult(
                    pipe.raw(),
                    &raw mut *op.overlapped,
                    &raw mut transferred,
                    0,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            written += transferred as usize;
        } else if wait_rc == WAIT_OBJECT_0 + 1 {
            let grace = deadline
                .saturating_duration_since(Instant::now())
                .min(CANCEL_IO_GRACE);
            cancel_or_detach_overlapped(
                pipe, op, grace, hooks, io_reaper, work_guard,
            );
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "pty write cancelled",
            ));
        } else if wait_rc == WAIT_TIMEOUT {
            // Budget already reached: 0ms non-blocking cancel check, immediate
            // handoff to pre-reserved reaper if kernel hasn't completed yet.
            cancel_or_detach_overlapped(
                pipe,
                op,
                Duration::ZERO,
                hooks,
                io_reaper,
                work_guard,
            );
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pty write timed out",
            ));
        } else {
            debug_assert_eq!(wait_rc, WAIT_FAILED);
            let wait_err = io::Error::last_os_error();
            let grace = deadline
                .saturating_duration_since(Instant::now())
                .min(CANCEL_IO_GRACE);
            cancel_or_detach_overlapped(
                pipe, op, grace, hooks, io_reaper, work_guard,
            );
            return Err(wait_err);
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use std::sync::Condvar;

    use super::*;

    fn wait_gate(gate: &(Mutex<bool>, Condvar), label: &str) {
        let dl = Instant::now() + Duration::from_secs(5);
        let mut g = gate.0.lock().unwrap();
        while !*g {
            let rem = dl.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for gate: {label}");
            let (next, _) = gate.1.wait_timeout(g, rem).unwrap();
            g = next;
        }
    }

    struct GateGuard(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for GateGuard {
        fn drop(&mut self) {
            let mut g = self.0.0.lock().unwrap();
            *g = true;
            self.0.1.notify_all();
        }
    }

    #[test]
    fn overlapped_pipe_drain_and_pending_write_detach_invariants() {
        // Part A: early cancel before `closing` keeps reader draining pre-close
        // and during-close bytes until `close_finished` signals.
        let (r_parent, r_child) =
            create_overlapped_pipe_pair("test-rd", true).unwrap();
        let cancel = CancelEvent::new().unwrap();
        let close_fin = CancelEvent::new().unwrap();
        let closing = AtomicBool::new(false);
        let drained = AtomicUsize::new(0);
        let mb = Mutex::new(Some(WorkerMailbox::new(4)));
        let tracker = LiveWorkTracker::new();
        let reaper = DetachedIoReaper::spawn(None).unwrap();
        let ctx = ReadDrainContext {
            closing: &closing,
            close_finished: &close_fin,
            drained_during_close: &drained,
            mailbox: &mb,
            hooks: None,
            io_reaper: &reaper,
            work_tracker: &tracker,
        };
        cancel.trigger();
        let mut written_n: u32 = 0;
        let pre = b"PRE_CLOSE_DATA";
        assert_ne!(
            unsafe {
                WriteFile(
                    r_child.raw(),
                    pre.as_ptr(),
                    pre.len() as u32,
                    &raw mut written_n,
                    ptr::null_mut(),
                )
            },
            0
        );
        let mut buf = [0u8; 64];
        assert!(matches!(
            read_overlapped_cancellable(&r_parent, &cancel, &mut buf, &ctx),
            PollRead::Data(n) if n == pre.len()
        ));
        assert_eq!(drained.load(Ordering::Acquire), 0);

        closing.store(true, Ordering::Release);
        let mid = b"DURING_CLOSE_DATA";
        assert_ne!(
            unsafe {
                WriteFile(
                    r_child.raw(),
                    mid.as_ptr(),
                    mid.len() as u32,
                    &raw mut written_n,
                    ptr::null_mut(),
                )
            },
            0
        );
        assert!(matches!(
            read_overlapped_cancellable(&r_parent, &cancel, &mut buf, &ctx),
            PollRead::Data(n) if n == mid.len()
        ));
        assert_eq!(drained.load(Ordering::Acquire), mid.len());

        close_fin.trigger();
        assert!(matches!(
            read_overlapped_cancellable(&r_parent, &cancel, &mut buf, &ctx),
            PollRead::Cancelled
        ));
        drop(r_child);

        // Part B: controlled non-draining pipe proves write ERROR_IO_PENDING
        // detaches into DetachedIoReaper and holds LiveWorkTracker until done.
        let (w_parent, w_child) =
            create_overlapped_pipe_pair("test-wr", false).unwrap();
        let w_cancel = CancelEvent::new().unwrap();
        let w_pending = Arc::new((Mutex::new(false), Condvar::new()));
        let c_entered = Arc::new((Mutex::new(false), Condvar::new()));
        let c_release = Arc::new((Mutex::new(false), Condvar::new()));
        let _c_guard = GateGuard(Arc::clone(&c_release));
        let hooks = Arc::new(WindowsFaultHooks {
            delay_cancel_io: AtomicBool::new(true),
            write_io_pending_entered: Some(Arc::clone(&w_pending)),
            cancel_io_entered: Some(Arc::clone(&c_entered)),
            cancel_io_release: Some(Arc::clone(&c_release)),
            ..Default::default()
        });
        let w_tracker = LiveWorkTracker::new();
        let w_reaper =
            DetachedIoReaper::spawn(Some(Arc::clone(&hooks))).unwrap();
        let wp_t = Arc::clone(&w_parent);
        let wc_t = Arc::clone(&w_cancel);
        let wh_t = Arc::clone(&hooks);
        let wt_t = Arc::clone(&w_tracker);
        let wr_t = w_reaper.clone();
        let writer = std::thread::spawn(move || {
            write_overlapped_cancellable(
                &wp_t,
                &wc_t,
                &vec![b'A'; 262_144],
                Duration::from_secs(5),
                Some(&wh_t),
                None,
                &wr_t,
                &wt_t,
            )
        });
        wait_gate(&w_pending, "write_io_pending");
        w_cancel.trigger();
        wait_gate(&c_entered, "cancel_io_entered");
        let w_res = writer.join().expect("writer join");
        assert!(
            matches!(&w_res, Err(err) if err.kind() == io::ErrorKind::Interrupted),
            "controlled write cancel must return Interrupted, got {w_res:?}"
        );
        assert!(!w_tracker.wait_idle_until(Instant::now()));
        drop(_c_guard);
        drop(w_child);
        assert!(
            w_tracker.wait_idle_until(Instant::now() + Duration::from_secs(5))
        );
    }
}
