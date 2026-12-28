//! Win32 RAII handles, private current-user named-pipe DACLs, overlapped
//! local named pipes (`PIPE_REJECT_REMOTE_CLIENTS`), manual-reset cancel
//! events, and bounded `CancelIoEx` with detached kernel-completion ownership.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAceEx,
    GetLengthSid, GetTokenInformation, InitializeAcl,
    InitializeSecurityDescriptor, PSID, SE_DACL_PROTECTED,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ALL_ACCESS, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
    PIPE_ACCESS_OUTBOUND, ReadFile, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
    WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, OVERLAPPED,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject,
};

use super::super::PollRead;
use super::{DoneSignal, WindowsFaultHooks};

/// Bounded wait for kernel `CancelIoEx` completion before transferring
/// `OVERLAPPED`/buffer/handle/slot ownership to a detached completion owner.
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

struct PipeSd {
    _sid_words: Vec<u32>,
    _acl_words: Vec<u32>,
    sd: Box<SECURITY_DESCRIPTOR>,
}

impl PipeSd {
    fn current_user_private() -> io::Result<Self> {
        let mut raw_token: HANDLE = ptr::null_mut();
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY,
                &raw mut raw_token,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let _token = WinHandle::from_raw(raw_token)?;
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(
                raw_token,
                TokenUser,
                ptr::null_mut(),
                0,
                &raw mut needed,
            );
        }
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; needed as usize];
        if unsafe {
            GetTokenInformation(
                raw_token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &raw mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user_sid =
            unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        let sid_len = unsafe { GetLengthSid(user_sid) } as usize;
        if sid_len == 0 {
            return Err(io::Error::other("TokenUser SID length was zero"));
        }
        let mut sid_words = vec![0u32; sid_len.div_ceil(4)];
        unsafe {
            ptr::copy_nonoverlapping(
                user_sid.cast::<u8>(),
                sid_words.as_mut_ptr().cast::<u8>(),
                sid_len,
            );
        }
        let psid = sid_words.as_ptr() as PSID;

        let acl_bytes = std::mem::size_of::<ACL>()
            + std::mem::size_of::<ACCESS_ALLOWED_ACE>()
            - std::mem::size_of::<u32>()
            + sid_len;
        let acl_len = acl_bytes.div_ceil(4) * 4;
        let mut acl_words = vec![0u32; acl_len / 4];
        let acl_ptr = acl_words.as_mut_ptr().cast::<ACL>();
        if unsafe { InitializeAcl(acl_ptr, acl_len as u32, ACL_REVISION) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            AddAccessAllowedAceEx(
                acl_ptr,
                ACL_REVISION,
                0,
                FILE_ALL_ACCESS,
                psid,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }

        let mut sd =
            Box::new(unsafe { std::mem::zeroed::<SECURITY_DESCRIPTOR>() });
        let sd_ptr = (&raw mut *sd).cast::<std::ffi::c_void>();
        if unsafe {
            InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe { SetSecurityDescriptorOwner(sd_ptr, psid, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            SetSecurityDescriptorControl(
                sd_ptr,
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            _sid_words: sid_words,
            _acl_words: acl_words,
            sd,
        })
    }

    fn security_attributes(&mut self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&raw mut *self.sd).cast(),
            bInheritHandle: 0,
        }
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

/// Heap-owned overlapped I/O state whose addresses remain pinned even when
/// transferred to a detached completion thread upon delayed `CancelIoEx`.
struct OverlappedOp {
    overlapped: Box<OVERLAPPED>,
    io_event: WinHandle,
    buf: Vec<u8>,
}

unsafe impl Send for OverlappedOp {}

impl OverlappedOp {
    fn new(buf: Vec<u8>) -> io::Result<Self> {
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

fn spawn_detached_io_reaper(
    pipe: Arc<WinHandle>,
    op: OverlappedOp,
    hooks: Option<Arc<WindowsFaultHooks>>,
    detached_waits: &Mutex<Vec<DoneSignal>>,
) {
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    if let Ok(mut list) = detached_waits.lock() {
        list.push(Arc::clone(&done));
    }
    let payload = Arc::new(Mutex::new(Some((pipe, op))));
    let payload_t = Arc::clone(&payload);
    let hooks_t = hooks.clone();
    let done_t = Arc::clone(&done);
    let spawned = std::thread::Builder::new()
        .name("intuitor-win-io-reap".to_string())
        .spawn(move || {
            if let Some((pipe, mut op)) =
                payload_t.lock().ok().and_then(|mut g| g.take())
            {
                let mut transferred: u32 = 0;
                let _ = unsafe {
                    GetOverlappedResult(
                        pipe.raw(),
                        &raw mut *op.overlapped,
                        &raw mut transferred,
                        1,
                    )
                };
                if let Some(h) = hooks_t {
                    h.wait_cancel_io_release();
                }
                drop(op);
                drop(pipe);
            }
            let (lock, cvar) = &*done_t;
            if let Ok(mut finished) = lock.lock() {
                *finished = true;
                cvar.notify_all();
            }
        });
    if spawned.is_err() {
        // Fallback: finish waiting inline so kernel pointers are never freed
        // while an IRP is still active.
        if let Some((pipe, mut op)) =
            payload.lock().ok().and_then(|mut g| g.take())
        {
            let mut transferred: u32 = 0;
            let _ = unsafe {
                GetOverlappedResult(
                    pipe.raw(),
                    &raw mut *op.overlapped,
                    &raw mut transferred,
                    1,
                )
            };
            if let Some(h) = hooks {
                h.wait_cancel_io_release();
            }
            drop(op);
            drop(pipe);
        }
        let (lock, cvar) = &*done;
        if let Ok(mut finished) = lock.lock() {
            *finished = true;
            cvar.notify_all();
        }
    }
}

/// Cancels an in-flight overlapped operation via `CancelIoEx`, waiting up to
/// `grace` for kernel completion; if kernel completion is delayed (or
/// `WAIT_FAILED` occurs, or fault injection simulates delay), transfers
/// `pipe` + `op` (`OVERLAPPED`, event, heap buffer) to a detached completion
/// owner registered in `detached_waits`.
fn cancel_or_detach_overlapped(
    pipe: &Arc<WinHandle>,
    mut op: OverlappedOp,
    grace: Duration,
    hooks: Option<&Arc<WindowsFaultHooks>>,
    detached_waits: &Mutex<Vec<DoneSignal>>,
) {
    unsafe {
        let _ = CancelIoEx(pipe.raw(), &raw mut *op.overlapped);
    }
    if hooks.is_some_and(|h| h.should_delay_cancel_io()) {
        spawn_detached_io_reaper(
            Arc::clone(pipe),
            op,
            hooks.cloned(),
            detached_waits,
        );
        return;
    }
    let wait_ms = grace.as_millis().min(u128::from(u32::MAX - 1)) as u32;
    let rc = unsafe { WaitForSingleObject(op.io_event.raw(), wait_ms) };
    if rc == WAIT_OBJECT_0 {
        let mut transferred: u32 = 0;
        let _ = unsafe {
            GetOverlappedResult(
                pipe.raw(),
                &raw mut *op.overlapped,
                &raw mut transferred,
                0,
            )
        };
        drop(op);
    } else {
        spawn_detached_io_reaper(
            Arc::clone(pipe),
            op,
            hooks.cloned(),
            detached_waits,
        );
    }
}

/// Performs a cancellable overlapped `ReadFile` on `pipe` into `out_buf`.
pub(super) fn read_overlapped_cancellable(
    pipe: &Arc<WinHandle>,
    cancel: &CancelEvent,
    out_buf: &mut [u8],
    hooks: Option<&Arc<WindowsFaultHooks>>,
    detached_waits: &Mutex<Vec<DoneSignal>>,
) -> PollRead {
    if cancel.is_triggered() {
        return PollRead::Cancelled;
    }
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
        return PollRead::Data(n);
    }

    let err = unsafe { GetLastError() };
    if err != ERROR_IO_PENDING {
        return classify_read_error(err);
    }

    let handles = [op.io_event.raw(), cancel.raw_handle()];
    let wait_rc =
        unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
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
        PollRead::Data(n)
    } else if wait_rc == WAIT_OBJECT_0 + 1 {
        cancel_or_detach_overlapped(
            pipe,
            op,
            CANCEL_IO_GRACE,
            hooks,
            detached_waits,
        );
        PollRead::Cancelled
    } else {
        let wait_err = io::Error::last_os_error();
        cancel_or_detach_overlapped(
            pipe,
            op,
            CANCEL_IO_GRACE,
            hooks,
            detached_waits,
        );
        PollRead::Error(wait_err)
    }
}

fn classify_read_error(err: u32) -> PollRead {
    match err {
        ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED => PollRead::Eof,
        ERROR_OPERATION_ABORTED => PollRead::Cancelled,
        other => PollRead::Error(io::Error::from_raw_os_error(other as i32)),
    }
}

/// Performs a bounded cancellable overlapped `WriteFile` on `pipe`.
pub(super) fn write_overlapped_cancellable(
    pipe: &Arc<WinHandle>,
    cancel: &CancelEvent,
    data: &[u8],
    timeout: Duration,
    hooks: Option<&Arc<WindowsFaultHooks>>,
    detached_waits: &Mutex<Vec<DoneSignal>>,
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

        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(u128::from(u32::MAX - 1)) as u32;
        let handles = [op.io_event.raw(), cancel.raw_handle()];
        let wait_rc = unsafe {
            WaitForMultipleObjects(2, handles.as_ptr(), 0, rem_ms.max(1))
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
                pipe,
                op,
                grace,
                hooks,
                detached_waits,
            );
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "pty write cancelled",
            ));
        } else if wait_rc == WAIT_TIMEOUT {
            cancel_or_detach_overlapped(
                pipe,
                op,
                Duration::from_millis(20),
                hooks,
                detached_waits,
            );
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "pty write timed out",
            ));
        } else {
            debug_assert_eq!(wait_rc, WAIT_FAILED);
            let wait_err = io::Error::last_os_error();
            cancel_or_detach_overlapped(
                pipe,
                op,
                Duration::from_millis(20),
                hooks,
                detached_waits,
            );
            return Err(wait_err);
        }
    }
    Ok(written)
}
