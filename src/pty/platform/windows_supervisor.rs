//! Handle-backed Win32 Job Object [`ProcessSupervisor`] with non-blocking
//! exit observation, tri-state `JobObjectBasicProcessIdList` clearance,
//! non-blocking `SIGINT` (`0x03`) and `SIGTERM`/`SIGHUP` (`ClosePseudoConsole`)
//! helpers, and guaranteed single `HPCON` close across all terminal paths.

use std::ptr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_MORE_DATA, GetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::JobObjects::{
    JOBOBJECT_BASIC_PROCESS_ID_LIST, JobObjectBasicProcessIdList,
    QueryInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
};

use super::super::{
    ChildExitStatus, GroupState, ProcessSupervisor, ReapProbe, SignalKind,
    WaitProbe,
};
use super::io_ops::{CancelEvent, WinHandle};
use super::{
    DoneSignal, WindowsFaultHooks, WindowsPtyShared, WindowsPtyWriter,
};

const CTRLC_WRITE_TIMEOUT: Duration = Duration::from_millis(150);

/// Handle-backed Windows [`ProcessSupervisor`] owning the child's
/// `process_handle`, `job_handle`, and synchronized `HPCON` state.
pub struct WindowsProcessSupervisor {
    process: Arc<WinHandle>,
    job: Arc<WinHandle>,
    pty: Arc<WindowsPtyShared>,
    writer: Arc<WindowsPtyWriter>,
    helper_waits: Mutex<Vec<DoneSignal>>,
    _hooks: Option<Arc<WindowsFaultHooks>>,
}

impl WindowsProcessSupervisor {
    /// Constructs a handle-backed supervisor for one Windows session.
    pub(super) fn new(
        process: Arc<WinHandle>,
        job: Arc<WinHandle>,
        pty: Arc<WindowsPtyShared>,
        writer: Arc<WindowsPtyWriter>,
        hooks: Option<Arc<WindowsFaultHooks>>,
    ) -> Self {
        Self {
            process,
            job,
            pty,
            writer,
            helper_waits: Mutex::new(Vec::new()),
            _hooks: hooks,
        }
    }

    fn read_exit_status(&self) -> ChildExitStatus {
        let mut code: u32 = 0;
        let ok =
            unsafe { GetExitCodeProcess(self.process.raw(), &raw mut code) };
        if ok != 0 {
            ChildExitStatus {
                code: Some(code as i32),
                signal: None,
            }
        } else {
            ChildExitStatus {
                code: None,
                signal: None,
            }
        }
    }

    fn spawn_ctrl_c_helper(&self) {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        if let Ok(mut list) = self.helper_waits.lock() {
            list.push(Arc::clone(&done));
        }
        let writer = Arc::clone(&self.writer);
        let done_t = Arc::clone(&done);
        let spawned = std::thread::Builder::new()
            .name("intuitor-win-ctrlc".to_string())
            .spawn(move || {
                if let Ok(cancel) = CancelEvent::new() {
                    let _ = writer.write_cancellable(
                        &cancel,
                        &[0x03],
                        CTRLC_WRITE_TIMEOUT,
                    );
                }
                let (lock, cvar) = &*done_t;
                if let Ok(mut finished) = lock.lock() {
                    *finished = true;
                    cvar.notify_all();
                }
            });
        if spawned.is_err() {
            let (lock, cvar) = &*done;
            if let Ok(mut finished) = lock.lock() {
                *finished = true;
                cvar.notify_all();
            }
        }
    }
}

impl ProcessSupervisor for WindowsProcessSupervisor {
    fn probe_exit_no_reap(&self, _pid: u32) -> WaitProbe {
        let rc = unsafe { WaitForSingleObject(self.process.raw(), 0) };
        if rc == WAIT_OBJECT_0 {
            WaitProbe::Exited(self.read_exit_status())
        } else if rc == WAIT_TIMEOUT {
            WaitProbe::Running
        } else {
            WaitProbe::Error(unsafe { GetLastError() } as i32)
        }
    }

    fn try_reap(&self, _pid: u32) -> ReapProbe {
        let rc = unsafe { WaitForSingleObject(self.process.raw(), 0) };
        if rc == WAIT_OBJECT_0 {
            let status = self.read_exit_status();
            // Guarantee single independent ClosePseudoConsole on natural /
            // SIGINT / direct-exit reap paths before reader join.
            self.pty.begin_closing();
            ReapProbe::Reaped(status)
        } else if rc == WAIT_TIMEOUT {
            ReapProbe::StillRunning
        } else {
            self.pty.begin_closing();
            ReapProbe::OwnershipLost
        }
    }

    fn signal_group(&self, _pgid: u32, signal: SignalKind) -> Result<(), i32> {
        match signal {
            SignalKind::SigInt => {
                // Non-blocking overlapped Ctrl+C (0x03) helper: NEVER stalls
                // the escalation owner past the grace deadline.
                self.spawn_ctrl_c_helper();
                Ok(())
            },
            SignalKind::SigTerm | SignalKind::SigHup => {
                // Sets atomic `closing`, switches reader to saturation-immune
                // drain, and starts independent ClosePseudoConsole helper
                // without ever blocking the lifecycle/deadline owner.
                self.pty.begin_closing();
                Ok(())
            },
            SignalKind::SigKill => {
                // Escalates immediately via TerminateJobObject EVEN WHILE
                // ResizePseudoConsole, ClosePseudoConsole, or Ctrl+C write is
                // pending, and guarantees single independent HPCON close.
                let ok = unsafe { TerminateJobObject(self.job.raw(), 1) };
                self.pty.begin_closing();
                if ok != 0 {
                    Ok(())
                } else {
                    Err(unsafe { GetLastError() } as i32)
                }
            },
        }
    }

    fn signal_child(&self, _pid: u32, signal: SignalKind) -> Result<(), i32> {
        match signal {
            SignalKind::SigKill => {
                let ok = unsafe { TerminateProcess(self.process.raw(), 1) };
                self.pty.begin_closing();
                if ok != 0 {
                    Ok(())
                } else {
                    Err(unsafe { GetLastError() } as i32)
                }
            },
            other => self.signal_group(_pid, other),
        }
    }

    fn inspect_group(
        &self,
        _pgid: u32,
        leader_pid: u32,
        leader_exited: bool,
    ) -> GroupState {
        let mut capacity: usize = 64;
        for _attempt in 0..3 {
            let header_size =
                std::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
            let extra_pids = capacity.saturating_sub(1);
            let buf_bytes =
                header_size + extra_pids * std::mem::size_of::<usize>();
            let mut buf =
                vec![0usize; buf_bytes.div_ceil(std::mem::size_of::<usize>())];
            let ok = unsafe {
                QueryInformationJobObject(
                    self.job.raw(),
                    JobObjectBasicProcessIdList,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * std::mem::size_of::<usize>()) as u32,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_MORE_DATA {
                    capacity = capacity.saturating_mul(4);
                    continue;
                }
                return GroupState::Unknown(format!(
                    "QueryInformationJobObject failed (error {err})"
                ));
            }
            let list = unsafe {
                &*(buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>())
            };
            let assigned = list.NumberOfAssignedProcesses as usize;
            let returned = list.NumberOfProcessIdsInList as usize;
            if returned < assigned {
                capacity = (assigned + 16).max(capacity.saturating_mul(4));
                continue;
            }
            if assigned == 0 || returned == 0 {
                return GroupState::Empty;
            }
            let pids_ptr = list.ProcessIdList.as_ptr();
            let leader_confirmed_dead = leader_exited
                && unsafe { WaitForSingleObject(self.process.raw(), 0) }
                    == WAIT_OBJECT_0;
            for idx in 0..returned {
                let pid = unsafe { *pids_ptr.add(idx) } as u32;
                if leader_confirmed_dead && pid == leader_pid {
                    continue;
                }
                return GroupState::Occupied;
            }
            return GroupState::Empty;
        }
        GroupState::Unknown(
            "QueryInformationJobObject saturated after 3 buffer-growth retries"
                .to_string(),
        )
    }

    fn pending_waits(&self) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
        let mut waits = self
            .helper_waits
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        waits.extend(self.pty.pending_waits());
        waits.extend(self.writer.pending_waits());
        waits
    }
}

/// Fallback stateless [`ProcessSupervisor`] returned by
/// `DefaultPtyRuntime::supervisor()` on Windows (production Windows launches
/// always supply a handle-backed [`WindowsProcessSupervisor`] per session).
#[derive(Debug, Default, Clone, Copy)]
pub struct NullWindowsSupervisor;

impl ProcessSupervisor for NullWindowsSupervisor {
    fn probe_exit_no_reap(&self, _pid: u32) -> WaitProbe {
        WaitProbe::OwnershipLost
    }

    fn try_reap(&self, _pid: u32) -> ReapProbe {
        ReapProbe::OwnershipLost
    }

    fn signal_group(
        &self,
        _pgid: u32,
        _signal: SignalKind,
    ) -> Result<(), i32> {
        Err(6)
    }

    fn inspect_group(
        &self,
        _pgid: u32,
        _leader_pid: u32,
        _leader_exited: bool,
    ) -> GroupState {
        GroupState::Unknown(
            "no handle-backed Windows supervisor attached".to_string(),
        )
    }
}
