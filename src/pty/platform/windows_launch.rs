//! Qualified direct Win32 ConPTY `CreateProcessW` launch with atomic
//! `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` + `PROC_THREAD_ATTRIBUTE_JOB_LIST`
//! attachment, CRT-escaped command line, sorted UTF-16 environment block,
//! serialized pre-resume cancellation barrier, and confirmed termination
//! cleanup.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use windows_sys::Win32::Foundation::{GetLastError, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::HPCON;
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
    PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::configuration::confinement_win::is_native_pe_executable;

use super::super::{LaunchDelivery, LaunchSpec, PlatformCancel, SpawnOutcome};
use super::io_ops::WinHandle;
use super::supervisor::WindowsProcessSupervisor;
use super::{WindowsFaultHooks, WindowsPtyShared, WindowsPtyWriter};

/// Escapes one argument according to Microsoft CRT / `CommandLineToArgvW`
/// quoting rules.
pub fn escape_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .bytes()
            .any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'"'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds a null-terminated mutable UTF-16 `lpCommandLine` buffer for
/// `CreateProcessW`.
pub fn build_windows_command_line(
    argv0: &str,
    args: &[String],
) -> io::Result<Vec<u16>> {
    if argv0.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "argv0 contains NUL byte",
        ));
    }
    let mut cmd = escape_windows_arg(argv0);
    for arg in args {
        if arg.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "argument contains NUL byte",
            ));
        }
        cmd.push(' ');
        cmd.push_str(&escape_windows_arg(arg));
    }
    Ok(cmd.encode_utf16().chain(std::iter::once(0)).collect())
}

/// Builds a case-insensitively sorted, deduplicated UTF-16
/// `KEY=VALUE\0...\0\0` block for `CREATE_UNICODE_ENVIRONMENT`.
pub fn build_windows_env_block(
    env: &BTreeMap<String, String>,
) -> io::Result<Vec<u16>> {
    let mut pairs: Vec<(&str, &str)> =
        env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    pairs.sort_by(|a, b| {
        a.0.to_ascii_uppercase()
            .cmp(&b.0.to_ascii_uppercase())
            .then_with(|| a.0.cmp(b.0))
    });
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in pairs {
        if k.contains('\0') || k.contains('=') || v.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "environment entry contains NUL or '=' in key",
            ));
        }
        block.extend(k.encode_utf16());
        block.push(u16::from(b'='));
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

fn wide_null_path(path: &Path) -> io::Result<Vec<u16>> {
    let wide: Vec<u16> = OsStr::new(path.as_os_str()).encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains NUL",
        ));
    }
    let mut out = wide;
    out.push(0);
    Ok(out)
}

fn create_owned_job_object() -> io::Result<WinHandle> {
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    let job = WinHandle::from_raw(raw)?;
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
        unsafe { std::mem::zeroed() };
    // Non-breakaway: only JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE is set.
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

struct AttrListGuard {
    _backing: Vec<u64>,
    ptr: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl AttrListGuard {
    fn new(count: u32) -> io::Result<Self> {
        let mut size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(
                ptr::null_mut(),
                count,
                0,
                &raw mut size,
            );
        }
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut backing = vec![0u64; size.div_ceil(8)];
        let ptr = backing.as_mut_ptr().cast::<std::ffi::c_void>();
        let ok = unsafe {
            InitializeProcThreadAttributeList(ptr, count, 0, &raw mut size)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            _backing: backing,
            ptr,
        })
    }

    fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.ptr
    }
}

impl Drop for AttrListGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                DeleteProcThreadAttributeList(self.ptr);
            }
        }
    }
}

/// Confirms termination of an unresumed child on pre-resume cancellation or
/// `ResumeThread` failure. Never closes `h_process` or releases capacity while
/// termination is unconfirmed; if delayed or termination API fails, transfers
/// `(h_process, job)` to a detached cleanup thread and returns its completion
/// signal alongside `HPCON` close waits.
fn terminate_and_confirm_unresumed(
    h_process: WinHandle,
    h_thread: WinHandle,
    job: WinHandle,
    pty: &Arc<WindowsPtyShared>,
    deadline: Instant,
    hooks: Option<&Arc<WindowsFaultHooks>>,
) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
    // Close suspended thread handle immediately; process + job handles remain
    // owned until kernel termination is confirmed.
    drop(h_thread);

    let fail_term = hooks.is_some_and(|h| h.should_fail_or_delay_terminate());
    let term_proc_ok = if fail_term {
        false
    } else {
        unsafe { TerminateProcess(h_process.raw(), 1) != 0 }
    };
    let term_job_ok = if fail_term {
        false
    } else {
        unsafe { TerminateJobObject(job.raw(), 1) != 0 }
    };

    // Initiate guarded single independent ClosePseudoConsole asynchronously.
    pty.begin_closing();

    let confirmed = if term_proc_ok || term_job_ok {
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(u128::from(u32::MAX - 1)) as u32;
        let rc = unsafe { WaitForSingleObject(h_process.raw(), rem_ms) };
        rc == WAIT_OBJECT_0
    } else {
        false
    };

    let mut waits = pty.pending_waits();
    if confirmed {
        drop(h_process);
        drop(job);
        return waits;
    }

    // Termination failed or timed out: retain process + job handles in a
    // detached cleanup owner until kernel termination is positively confirmed.
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    waits.push(Arc::clone(&done));
    let payload = Arc::new(Mutex::new(Some((h_process, job))));
    let payload_t = Arc::clone(&payload);
    let done_t = Arc::clone(&done);
    let hooks_t = hooks.cloned();
    let spawned = std::thread::Builder::new()
        .name("intuitor-win-term-reap".to_string())
        .spawn(move || {
            let Some((h_process, job)) =
                payload_t.lock().ok().and_then(|mut g| g.take())
            else {
                return;
            };
            if let Some(h) = hooks_t {
                h.wait_terminate_release();
            }
            loop {
                unsafe {
                    let _ = TerminateProcess(h_process.raw(), 1);
                    let _ = TerminateJobObject(job.raw(), 1);
                }
                let rc = unsafe { WaitForSingleObject(h_process.raw(), 100) };
                if rc == WAIT_OBJECT_0 {
                    break;
                }
            }
            drop(h_process);
            drop(job);
            let (lock, cvar) = &*done_t;
            if let Ok(mut finished) = lock.lock() {
                *finished = true;
                cvar.notify_all();
            }
        });
    if spawned.is_err() {
        if let Some((h_process, job)) =
            payload.lock().ok().and_then(|mut g| g.take())
        {
            if let Some(h) = hooks {
                h.wait_terminate_release();
            }
            unsafe {
                let _ = TerminateProcess(h_process.raw(), 1);
                let _ = TerminateJobObject(job.raw(), 1);
                let _ = WaitForSingleObject(h_process.raw(), INFINITE);
            }
            drop(h_process);
            drop(job);
        }
        let (lock, cvar) = &*done;
        if let Ok(mut finished) = lock.lock() {
            *finished = true;
            cvar.notify_all();
        }
    }
    waits
}

/// Qualified direct Windows ConPTY + atomic Job Object launch path.
pub(super) fn spawn_direct_windows_with_hooks(
    spec: LaunchSpec<'_>,
    cancel: &PlatformCancel,
    hooks: Option<&Arc<WindowsFaultHooks>>,
) -> io::Result<SpawnOutcome> {
    let pty_shared = spec.child_end.inner.shared;
    let pty_writer: Arc<WindowsPtyWriter> = spec.child_end.inner.writer;

    // Belt-and-suspenders native PE validation before CreateProcessW so
    // `.bat`/`.cmd` scripts can never invoke `cmd.exe` implicitly.
    if !is_native_pe_executable(spec.executable) {
        pty_shared.begin_closing();
        return Ok(SpawnOutcome::ExecFailed {
            phase: "pe_validate",
            os_error: None,
            pending_waits: pty_shared.pending_waits(),
        });
    }

    let wide_exe = wide_null_path(spec.executable)?;
    let mut wide_cmdline =
        build_windows_command_line(spec.requested_command, spec.args)?;
    let wide_cwd = wide_null_path(spec.cwd)?;
    let env_block = build_windows_env_block(spec.env)?;

    let job = create_owned_job_object()?;

    // Acquire HPCON value while open; reject if closing already began.
    let Some(hpc) = pty_shared.open_hpcon_handle() else {
        pty_shared.begin_closing();
        return Ok(SpawnOutcome::Cancelled {
            pending_waits: pty_shared.pending_waits(),
        });
    };

    if hooks.is_some_and(|h| h.should_reject_job_list_create()) {
        pty_shared.begin_closing();
        return Ok(SpawnOutcome::ExecFailed {
            phase: "create_process",
            os_error: Some(50),
            pending_waits: pty_shared.pending_waits(),
        });
    }

    // Two-attribute list: PSEUDOCONSOLE + JOB_LIST (atomic Job Object birth,
    // zero PROC_THREAD_ATTRIBUTE_HANDLE_LIST, bInheritHandles = FALSE).
    let attr_list = AttrListGuard::new(2)?;
    let job_handles: [HANDLE; 1] = [job.raw()];

    let ok_pty = unsafe {
        UpdateProcThreadAttribute(
            attr_list.as_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            hpc as *const std::ffi::c_void,
            std::mem::size_of::<HPCON>(),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if ok_pty == 0 {
        let code = unsafe { GetLastError() } as i32;
        pty_shared.begin_closing();
        return Ok(SpawnOutcome::ExecFailed {
            phase: "create_process",
            os_error: Some(code),
            pending_waits: pty_shared.pending_waits(),
        });
    }

    let ok_job = unsafe {
        UpdateProcThreadAttribute(
            attr_list.as_ptr(),
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            job_handles.as_ptr().cast(),
            std::mem::size_of_val(&job_handles),
            ptr::null_mut(),
            ptr::null(),
        )
    };
    if ok_job == 0 {
        let code = unsafe { GetLastError() } as i32;
        pty_shared.begin_closing();
        return Ok(SpawnOutcome::ExecFailed {
            phase: "create_process",
            os_error: Some(code),
            pending_waits: pty_shared.pending_waits(),
        });
    }

    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    // Set STARTF_USESTDHANDLES with NULL handles so CreateProcessW NEVER
    // propagates the parent's redirected stdio pipes (e.g., MCP JSON-RPC
    // stdout) into the child and instead binds stdio cleanly to ConPTY.
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = ptr::null_mut();
    si.StartupInfo.hStdOutput = ptr::null_mut();
    si.StartupInfo.hStdError = ptr::null_mut();
    si.lpAttributeList = attr_list.as_ptr();
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let create_ok = unsafe {
        CreateProcessW(
            wide_exe.as_ptr(),
            wide_cmdline.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0, // bInheritHandles = FALSE
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT
                | CREATE_SUSPENDED,
            env_block.as_ptr().cast(),
            wide_cwd.as_ptr(),
            &raw const si.StartupInfo,
            &raw mut pi,
        )
    };
    // Drop attribute list now that CreateProcessW returned (`job_handles`
    // outlived the syscall).
    drop(attr_list);

    if create_ok == 0 {
        let code = unsafe { GetLastError() } as i32;
        pty_shared.begin_closing();
        return Ok(SpawnOutcome::ExecFailed {
            phase: "create_process",
            os_error: Some(code),
            pending_waits: pty_shared.pending_waits(),
        });
    }

    let child_pid = pi.dwProcessId;
    let h_process = WinHandle::from_raw(pi.hProcess)?;
    let h_thread = WinHandle::from_raw(pi.hThread)?;

    // Optional deterministic test barrier right before the serialized
    // pre-resume decision (while the child is suspended inside the Job Object).
    if let Some(h) = hooks {
        h.on_pre_resume_barrier(child_pid);
    }

    // Serialized pre-resume decision under `spec.delivery` lock: cancellation
    // resolves strictly BEFORE ResumeThread or strictly AFTER ResumeThread.
    let resume_decision: Result<(), Option<i32>> = {
        let guard = spec
            .delivery
            .lock()
            .map_err(|_| io::Error::other("launch delivery lock poisoned"))?;
        let cancelled = matches!(*guard, LaunchDelivery::CancelledByCaller)
            || spec.shutting_down.load(Ordering::Acquire)
            || cancel.is_triggered();
        if cancelled {
            Err(None)
        } else if hooks.is_some_and(|h| h.should_fail_resume()) {
            Err(Some(5))
        } else {
            let prev_count = unsafe { ResumeThread(h_thread.raw()) };
            if prev_count == u32::MAX {
                Err(Some(unsafe { GetLastError() } as i32))
            } else {
                Ok(())
            }
        }
    };

    match resume_decision {
        Ok(()) => {
            drop(h_thread);
            let supervisor = Arc::new(WindowsProcessSupervisor::new(
                Arc::new(h_process),
                Arc::new(job),
                pty_shared,
                pty_writer,
                hooks.cloned(),
            ));
            Ok(SpawnOutcome::Live {
                pid: child_pid,
                supervisor: Some(supervisor),
            })
        },
        Err(None) => {
            let pending_waits = terminate_and_confirm_unresumed(
                h_process,
                h_thread,
                job,
                &pty_shared,
                spec.cleanup_deadline,
                hooks,
            );
            Ok(SpawnOutcome::Cancelled { pending_waits })
        },
        Err(Some(os_err)) => {
            let pending_waits = terminate_and_confirm_unresumed(
                h_process,
                h_thread,
                job,
                &pty_shared,
                spec.cleanup_deadline,
                hooks,
            );
            Ok(SpawnOutcome::ExecFailed {
                phase: "resume",
                os_error: Some(os_err),
                pending_waits,
            })
        },
    }
}
