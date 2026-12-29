//! Exclusive single-owner direct-child exit observation, positive-PGID
//! process-group cleanup, and `waitpid` reaping.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use super::lifecycle_teardown::{
    execute_bounded_teardown, reclaim_permit_after_signals,
};
pub(super) use super::lifecycle_teardown::{
    execute_bounded_teardown_inline, finish_reap_loop_inline,
    wait_all_done_signals,
};
use super::platform::{
    ChildExitStatus, GroupClearance, ProcessSupervisor, ReapProbe, SignalKind,
    WaitProbe,
};
use super::slots::{SessionSlotPermit, SlotBucket};

const OBSERVE_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Observed child lifecycle state broadcast immediately on exit or ownership
/// loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildLifecycleState {
    /// Whether the direct child is still running.
    pub alive: bool,
    /// Observed direct-child exit status once exited.
    pub exit_status: Option<ChildExitStatus>,
    /// `true` if `waitid`/`waitpid` returned `ECHILD`.
    pub ownership_lost: bool,
}

/// Structured child/group teardown outcome reported by [`LifecycleHandle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleTeardownOutcome {
    /// Observed exit status if ever observed.
    pub exit_status: Option<ChildExitStatus>,
    /// `true` iff `SIGKILL` was actually sent to the owned group.
    pub forced_kill: bool,
    /// `true` iff `waitpid` actually reaped the direct child.
    pub reaped: bool,
    /// `true` iff `ECHILD` or authority loss occurred.
    pub ownership_lost: bool,
    /// Final confirmed or unconfirmed owned-group clearance state.
    pub group_clearance: GroupClearance,
    /// `true` if child reaping did not complete before the deadline.
    pub child_reap_timed_out: bool,
}

struct CloseCommand {
    signal: SignalKind,
    deadline: Instant,
    reply: std::sync::mpsc::Sender<LifecycleTeardownOutcome>,
}

struct CommandChannel {
    pending: Mutex<Option<CloseCommand>>,
    wake: Condvar,
}

struct DoneGuard(Arc<(Mutex<bool>, Condvar)>);

impl Drop for DoneGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.0;
        if let Ok(mut finished) = lock.lock() {
            *finished = true;
            cvar.notify_all();
        }
    }
}

/// Live teardown progress updated monotonically inside the lifecycle owner so
/// a late reply across `join_headroom` still preserves observed `SIGKILL`,
/// `waitpid` reap, exit status, and `ECHILD` ownership-loss facts.
#[derive(Default)]
pub(super) struct TeardownProgress {
    pub(super) forced_kill: AtomicBool,
    pub(super) reaped: AtomicBool,
    pub(super) ownership_lost: AtomicBool,
    exit_status: Mutex<Option<ChildExitStatus>>,
}

impl TeardownProgress {
    pub(super) fn record_exit(&self, status: ChildExitStatus) {
        if let Ok(mut g) = self.exit_status.lock()
            && g.is_none()
        {
            *g = Some(status);
        }
    }

    fn snapshot_fallback(&self) -> LifecycleTeardownOutcome {
        let reaped = self.reaped.load(Ordering::Acquire);
        let ownership_lost = self.ownership_lost.load(Ordering::Acquire);
        LifecycleTeardownOutcome {
            exit_status: self.exit_status.lock().ok().and_then(|g| *g),
            forced_kill: self.forced_kill.load(Ordering::Acquire),
            reaped,
            ownership_lost,
            group_clearance: GroupClearance::Unknown,
            child_reap_timed_out: !reaped && !ownership_lost,
        }
    }
}

/// Handle to the exclusive single lifecycle owner thread for one child.
pub struct LifecycleHandle {
    cmd: Arc<CommandChannel>,
    join: Mutex<Option<JoinHandle<()>>>,
    done: Arc<(Mutex<bool>, Condvar)>,
    progress: Arc<TeardownProgress>,
}

impl LifecycleHandle {
    /// Spawns the exclusive single lifecycle owner thread for `child_pid`
    /// using the default OS thread starter.
    ///
    /// `verified_pgid` MUST be `Some(child_pid)` only when `setsid()` has
    /// established the child's own process group; pass `None` for pre-`setsid`
    /// handoff deaths so no unverified group is ever signaled.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if OS thread creation fails.
    pub fn try_spawn(
        child_pid: u32,
        verified_pgid: Option<u32>,
        initial_exit: Option<ChildExitStatus>,
        supervisor: Arc<dyn ProcessSupervisor>,
        state_tx: watch::Sender<ChildLifecycleState>,
        on_natural_exit: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> std::io::Result<Self> {
        Self::try_spawn_with_starter(
            child_pid,
            verified_pgid,
            initial_exit,
            supervisor,
            state_tx,
            on_natural_exit,
            |name, body| thread::Builder::new().name(name).spawn(body),
        )
    }

    /// Spawns the exclusive single lifecycle owner thread using an explicit
    /// fallible thread starter (e.g., [`super::platform::PtyRuntime::spawn_lifecycle_thread`]).
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if thread creation fails.
    pub fn try_spawn_with_starter<F>(
        child_pid: u32,
        verified_pgid: Option<u32>,
        initial_exit: Option<ChildExitStatus>,
        supervisor: Arc<dyn ProcessSupervisor>,
        state_tx: watch::Sender<ChildLifecycleState>,
        on_natural_exit: Option<Arc<dyn Fn() + Send + Sync>>,
        starter: F,
    ) -> std::io::Result<Self>
    where
        F: FnOnce(
            String,
            Box<dyn FnOnce() + Send>,
        ) -> std::io::Result<JoinHandle<()>>,
    {
        let cmd = Arc::new(CommandChannel {
            pending: Mutex::new(None),
            wake: Condvar::new(),
        });
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let progress = Arc::new(TeardownProgress::default());
        if let Some(st) = initial_exit {
            progress.record_exit(st);
        }
        let cmd_t = Arc::clone(&cmd);
        let done_t = Arc::clone(&done);
        let progress_t = Arc::clone(&progress);
        let join = starter(
            format!("intuitor-life-{child_pid}"),
            Box::new(move || {
                let _guard = DoneGuard(done_t);
                run_lifecycle_owner(
                    child_pid,
                    verified_pgid,
                    initial_exit,
                    supervisor,
                    state_tx,
                    on_natural_exit,
                    cmd_t,
                    progress_t,
                );
            }),
        )?;
        Ok(Self {
            cmd,
            join: Mutex::new(Some(join)),
            done,
            progress,
        })
    }

    /// Sends a teardown command waking the lifecycle owner immediately from
    /// its interruptible wait and returns the reply receiver.
    pub fn request_teardown(
        &self,
        signal: SignalKind,
        deadline: Instant,
    ) -> std::sync::mpsc::Receiver<LifecycleTeardownOutcome> {
        let (tx, rx) = std::sync::mpsc::channel();
        if let Ok(mut guard) = self.cmd.pending.lock() {
            *guard = Some(CloseCommand {
                signal,
                deadline,
                reply: tx,
            });
            self.cmd.wake.notify_all();
        }
        rx
    }

    /// Returns a fallback [`LifecycleTeardownOutcome`] populated from live
    /// observed teardown progress when `reply` was not received by deadline.
    #[must_use]
    pub(super) fn observed_teardown_fallback(
        &self,
    ) -> LifecycleTeardownOutcome {
        self.progress.snapshot_fallback()
    }

    /// Returns the completion signal pair for unified unresolved-teardown
    /// slot reclamation across all outstanding owners and helpers.
    #[must_use]
    pub fn done_signal(&self) -> Arc<(Mutex<bool>, Condvar)> {
        Arc::clone(&self.done)
    }

    /// Externally waits up to `deadline` for the lifecycle owner thread to
    /// exit and joins it. Returns `true` if joined cleanly within `deadline`.
    pub fn join_until(&self, deadline: Instant) -> bool {
        let (lock, cvar) = &*self.done;
        let finished = {
            let Ok(mut guard) = lock.lock() else {
                return false;
            };
            while !*guard {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let Ok((next, _)) = cvar.wait_timeout(guard, deadline - now)
                else {
                    return false;
                };
                guard = next;
            }
            *guard
        };
        if finished
            && let Ok(mut jg) = self.join.lock()
            && let Some(handle) = jg.take()
        {
            let _ = handle.join();
        }
        finished
    }
}

/// Runs bounded cleanup immediately for a launch-handoff failure (such as
/// `indeterminate_signal_at_launch` or truncated error record), preserving
/// owned-group cleanup BEFORE reaping and transferring unresolved ownership
/// past deadline if needed. Falls back to inline teardown on the calling
/// thread if a lifecycle owner thread cannot be spawned.
pub fn run_handoff_failure_cleanup(
    child_pid: u32,
    verified_pgid: Option<u32>,
    initial_exit: Option<ChildExitStatus>,
    supervisor: Arc<dyn ProcessSupervisor>,
    deadline: Instant,
    mut permit: SessionSlotPermit,
) -> LifecycleTeardownOutcome {
    permit.transition(SlotBucket::Closing);
    let (state_tx, _state_rx) = watch::channel(ChildLifecycleState {
        alive: initial_exit.is_none(),
        exit_status: initial_exit,
        ownership_lost: false,
    });
    let Ok(handle) = LifecycleHandle::try_spawn(
        child_pid,
        verified_pgid,
        initial_exit,
        Arc::clone(&supervisor),
        state_tx,
        None,
    ) else {
        // Without a separate lifecycle thread, finish bounded teardown and
        // any remaining reap on this thread so the child is never abandoned
        // and the permit is released truthfully upon completion.
        let mut pgid = verified_pgid;
        let mut exit_status = initial_exit;
        let mut alive = exit_status.is_none();
        let mut ownership_lost = false;
        let outcome = execute_bounded_teardown(
            child_pid,
            &mut pgid,
            &mut alive,
            &mut exit_status,
            &mut ownership_lost,
            &*supervisor,
            SignalKind::SigTerm,
            deadline,
            None,
        );
        if !outcome.reaped && !outcome.ownership_lost {
            permit.transition(SlotBucket::UnresolvedTeardown);
            finish_reap_loop_inline(child_pid, pgid, &*supervisor);
        }
        drop(permit);
        return outcome;
    };
    let rx = handle.request_teardown(SignalKind::SigTerm, deadline);
    let rem = deadline.saturating_duration_since(Instant::now());
    let mut outcome_opt = rx.recv_timeout(rem).ok();
    let joined = handle.join_until(deadline);
    if outcome_opt.is_none() {
        outcome_opt = rx.try_recv().ok();
    }
    let outcome =
        outcome_opt.unwrap_or_else(|| handle.observed_teardown_fallback());
    let waits = if joined {
        Vec::new()
    } else {
        vec![handle.done_signal()]
    };
    reclaim_permit_after_signals(permit, waits);
    outcome
}

#[allow(clippy::too_many_arguments)]
fn run_lifecycle_owner(
    child_pid: u32,
    mut pgid: Option<u32>,
    mut exit_status: Option<ChildExitStatus>,
    supervisor: Arc<dyn ProcessSupervisor>,
    state_tx: watch::Sender<ChildLifecycleState>,
    on_natural_exit: Option<Arc<dyn Fn() + Send + Sync>>,
    cmd_ch: Arc<CommandChannel>,
    progress: Arc<TeardownProgress>,
) {
    let mut alive = exit_status.is_none();
    let mut ownership_lost = false;
    let mut exit_notified = !alive;

    // Phase 1: Observe direct-child exit via non-blocking WEXITED|WNOWAIT|WNOHANG
    // driven by an interruptible teardown-command wait (NEVER blocking in waitid).
    let close_cmd = loop {
        if alive && !ownership_lost {
            match supervisor.probe_exit_no_reap(child_pid) {
                WaitProbe::Running | WaitProbe::Error(_) => {},
                WaitProbe::Exited(status) => {
                    alive = false;
                    exit_status = Some(status);
                    progress.record_exit(status);
                    let _ = state_tx.send(ChildLifecycleState {
                        alive: false,
                        exit_status,
                        ownership_lost: false,
                    });
                    if !exit_notified {
                        exit_notified = true;
                        if let Some(cb) = &on_natural_exit {
                            cb();
                        }
                    }
                },
                WaitProbe::OwnershipLost => {
                    alive = false;
                    ownership_lost = true;
                    pgid = None;
                    progress.ownership_lost.store(true, Ordering::Release);
                    let _ = state_tx.send(ChildLifecycleState {
                        alive: false,
                        exit_status,
                        ownership_lost: true,
                    });
                },
            }
        }

        let Ok(mut guard) = cmd_ch.pending.lock() else {
            return;
        };
        if let Some(cmd) = guard.take() {
            break cmd;
        }
        if alive && !ownership_lost {
            drop(cmd_ch.wake.wait_timeout(guard, OBSERVE_POLL_INTERVAL));
        } else {
            // Child already exited (or ownership lost): sleep indefinitely
            // keeping `pgid` pinned until `close_session` arrives.
            drop(cmd_ch.wake.wait(guard));
        }
    };

    // Phase 2: Bounded owned-group teardown while `pgid` is still pinned.
    let outcome = execute_bounded_teardown(
        child_pid,
        &mut pgid,
        &mut alive,
        &mut exit_status,
        &mut ownership_lost,
        &*supervisor,
        close_cmd.signal,
        close_cmd.deadline,
        Some(&progress),
    );
    let _ = state_tx.send(ChildLifecycleState {
        alive,
        exit_status,
        ownership_lost,
    });
    let unreaped = !outcome.reaped && !outcome.ownership_lost;
    let _ = close_cmd.reply.send(outcome);

    // Phase 3: If child remained unreaped at deadline, retain exclusive
    // reaping ownership until `waitpid` succeeds or `ECHILD` invalidates
    // ownership; `done` stays false so the manager's unified permit reclaimer
    // holds the single slot charged through completion.
    if unreaped && !ownership_lost {
        loop {
            if let Some(active_pgid) = pgid {
                let _ =
                    supervisor.signal_group(active_pgid, SignalKind::SigKill);
            }
            match supervisor.try_reap(child_pid) {
                ReapProbe::StillRunning => {
                    thread::sleep(Duration::from_millis(50));
                },
                ReapProbe::Reaped(_) | ReapProbe::OwnershipLost => {
                    let _ = pgid.take();
                    break;
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::platform::GroupState;

    struct LateReplySupervisor {
        reap_entered: Arc<(Mutex<bool>, Condvar)>,
        reap_release: Arc<(Mutex<bool>, Condvar)>,
    }

    impl ProcessSupervisor for LateReplySupervisor {
        fn probe_exit_no_reap(&self, _pid: u32) -> WaitProbe {
            WaitProbe::Exited(ChildExitStatus {
                code: Some(0),
                signal: None,
            })
        }
        fn try_reap(&self, _pid: u32) -> ReapProbe {
            {
                let mut g = self.reap_entered.0.lock().unwrap();
                *g = true;
                self.reap_entered.1.notify_all();
            }
            let dl = Instant::now() + Duration::from_secs(5);
            let mut g = self.reap_release.0.lock().unwrap();
            while !*g {
                let rem = dl.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for reap_release");
                let (next, _) =
                    self.reap_release.1.wait_timeout(g, rem).unwrap();
                g = next;
            }
            ReapProbe::Reaped(ChildExitStatus {
                code: Some(0),
                signal: None,
            })
        }
        fn signal_group(&self, _pgid: u32, _s: SignalKind) -> Result<(), i32> {
            Ok(())
        }
        fn inspect_group(&self, _: u32, _: u32, _: bool) -> GroupState {
            GroupState::Unknown("simulated unknown group".to_string())
        }
    }

    #[test]
    fn late_lifecycle_reply_preserves_observed_forced_kill_and_reap_progress()
    {
        let entered = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        struct GateGuard(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for GateGuard {
            fn drop(&mut self) {
                let mut g = self.0.0.lock().unwrap();
                *g = true;
                self.0.1.notify_all();
            }
        }
        let _guard = GateGuard(Arc::clone(&release));
        let sup = Arc::new(LateReplySupervisor {
            reap_entered: Arc::clone(&entered),
            reap_release: Arc::clone(&release),
        });
        let (tx, _rx) = watch::channel(ChildLifecycleState {
            alive: false,
            exit_status: Some(ChildExitStatus {
                code: Some(0),
                signal: None,
            }),
            ownership_lost: false,
        });
        let handle = LifecycleHandle::try_spawn(
            999,
            Some(999),
            Some(ChildExitStatus {
                code: Some(0),
                signal: None,
            }),
            sup,
            tx,
            None,
        )
        .expect("spawn lifecycle");

        let reply_rx = handle.request_teardown(
            SignalKind::SigTerm,
            Instant::now() + Duration::from_millis(20),
        );
        let dl = Instant::now() + Duration::from_secs(5);
        let mut g = entered.0.lock().unwrap();
        while !*g {
            let rem = dl.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "lifecycle never reached try_reap");
            let (next, _) = entered.1.wait_timeout(g, rem).unwrap();
            g = next;
        }
        drop(g);
        // Reply is blocked inside `try_reap` past deadline: fallback MUST still
        // preserve `forced_kill == true` and observed `exit_status == Some(0)`.
        assert!(reply_rx.try_recv().is_err());
        let mid = handle.observed_teardown_fallback();
        assert!(mid.forced_kill);
        assert!(!mid.reaped);
        assert!(mid.child_reap_timed_out);
        assert_eq!(
            mid.exit_status.and_then(ChildExitStatus::as_numeric),
            Some(0)
        );

        drop(_guard);
        assert!(handle.join_until(Instant::now() + Duration::from_secs(5)));
        let fin = reply_rx.try_recv().expect("reply after release");
        assert!(fin.forced_kill);
        assert!(fin.reaped);
        assert!(handle.observed_teardown_fallback().reaped);
    }
}
