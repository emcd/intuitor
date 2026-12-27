//! Exclusive single-owner direct-child exit observation, positive-PGID
//! process-group cleanup, and `waitpid` reaping.

use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use super::platform::{
    ChildExitStatus, GroupClearance, GroupState, ProcessSupervisor, ReapProbe,
    SignalKind, WaitProbe,
};
use super::slots::{SessionSlotPermit, SlotBucket};

const OBSERVE_POLL_INTERVAL: Duration = Duration::from_millis(10);
const TEARDOWN_POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_GRACE_DURATION: Duration = Duration::from_millis(200);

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

/// Handle to the exclusive single lifecycle owner thread for one child.
pub struct LifecycleHandle {
    cmd: Arc<CommandChannel>,
    join: Mutex<Option<JoinHandle<()>>>,
    done: Arc<(Mutex<bool>, Condvar)>,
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
        let cmd_t = Arc::clone(&cmd);
        let done_t = Arc::clone(&done);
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
                );
            }),
        )?;
        Ok(Self {
            cmd,
            join: Mutex::new(Some(join)),
            done,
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

/// Retains a single [`SessionSlotPermit`] charged to
/// [`SlotBucket::UnresolvedTeardown`] until EVERY completion signal in `waits`
/// finishes, or drops it immediately when `waits` is empty.
pub(super) fn reclaim_permit_after_signals(
    mut permit: SessionSlotPermit,
    waits: Vec<Arc<(Mutex<bool>, Condvar)>>,
) {
    if waits.is_empty() {
        drop(permit);
        return;
    }
    permit.transition(SlotBucket::UnresolvedTeardown);
    let holder = Arc::new(Mutex::new(Some(permit)));
    let holder_t = Arc::clone(&holder);
    let waits_for_thread = waits.clone();
    let spawned = thread::Builder::new()
        .name("intuitor-reclaim".to_string())
        .spawn(move || {
            let _held = holder_t.lock().ok().and_then(|mut g| g.take());
            wait_all_done_signals(waits_for_thread);
        });
    if spawned.is_err() {
        // Without a separate waiter thread, wait on the calling thread so the
        // permit stays charged through completion and is released truthfully.
        let _held = holder.lock().ok().and_then(|mut g| g.take());
        wait_all_done_signals(waits);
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
    let outcome = outcome_opt.unwrap_or(LifecycleTeardownOutcome {
        exit_status: initial_exit,
        forced_kill: false,
        reaped: false,
        ownership_lost: false,
        group_clearance: GroupClearance::Unknown,
        child_reap_timed_out: true,
    });
    let waits = if joined {
        Vec::new()
    } else {
        vec![handle.done_signal()]
    };
    reclaim_permit_after_signals(permit, waits);
    outcome
}

/// Continues exclusive reaping on the calling thread until `waitpid` reaps
/// `child_pid` or `ECHILD` invalidates ownership.
pub(super) fn finish_reap_loop_inline(
    child_pid: u32,
    mut pgid: Option<u32>,
    supervisor: &dyn ProcessSupervisor,
) {
    loop {
        if let Some(active_pgid) = pgid {
            let _ = supervisor.signal_group(active_pgid, SignalKind::SigKill);
        } else {
            let _ = supervisor.signal_child(child_pid, SignalKind::SigKill);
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

/// Waits for every completion signal in `waits` on the calling thread.
pub(super) fn wait_all_done_signals(waits: Vec<Arc<(Mutex<bool>, Condvar)>>) {
    for sig in waits {
        let (lock, cvar) = &*sig;
        if let Ok(mut done) = lock.lock() {
            while !*done {
                let Ok(next) = cvar.wait(done) else {
                    break;
                };
                done = next;
            }
        }
    }
}

fn run_lifecycle_owner(
    child_pid: u32,
    mut pgid: Option<u32>,
    mut exit_status: Option<ChildExitStatus>,
    supervisor: Arc<dyn ProcessSupervisor>,
    state_tx: watch::Sender<ChildLifecycleState>,
    on_natural_exit: Option<Arc<dyn Fn() + Send + Sync>>,
    cmd_ch: Arc<CommandChannel>,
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

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_bounded_teardown_inline(
    child_pid: u32,
    pgid: &mut Option<u32>,
    alive: &mut bool,
    exit_status: &mut Option<ChildExitStatus>,
    ownership_lost: &mut bool,
    supervisor: &dyn ProcessSupervisor,
    signal: SignalKind,
    deadline: Instant,
) -> LifecycleTeardownOutcome {
    execute_bounded_teardown(
        child_pid,
        pgid,
        alive,
        exit_status,
        ownership_lost,
        supervisor,
        signal,
        deadline,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_bounded_teardown(
    child_pid: u32,
    pgid: &mut Option<u32>,
    alive: &mut bool,
    exit_status: &mut Option<ChildExitStatus>,
    ownership_lost: &mut bool,
    supervisor: &dyn ProcessSupervisor,
    signal: SignalKind,
    deadline: Instant,
) -> LifecycleTeardownOutcome {
    let mut forced_kill = false;
    let mut reaped = false;

    // Refresh direct-child status before deciding whether to signal.
    refresh_exit_no_reap(
        child_pid,
        pgid,
        alive,
        exit_status,
        ownership_lost,
        supervisor,
    );

    let mut group_state = match *pgid {
        Some(g) if !*ownership_lost => {
            supervisor.inspect_group(g, child_pid, !*alive)
        },
        _ => GroupState::Empty,
    };

    // Signal while `pgid` is still pinned if leader is alive OR group is not
    // positively confirmed empty.
    if let Some(active_pgid) = *pgid
        && !*ownership_lost
        && (*alive || !matches!(group_state, GroupState::Empty))
    {
        let now = Instant::now();
        let rem = deadline.saturating_duration_since(now);
        let grace = (rem / 2).min(MAX_GRACE_DURATION);
        let grace_deadline = now + grace;

        let initial_sig_res = supervisor.signal_group(active_pgid, signal);
        if signal == SignalKind::SigKill && initial_sig_res.is_ok() {
            forced_kill = true;
        }

        // Wait within grace for BOTH direct child exit AND GroupState::Empty.
        while Instant::now() < grace_deadline {
            refresh_exit_no_reap(
                child_pid,
                pgid,
                alive,
                exit_status,
                ownership_lost,
                supervisor,
            );
            if *ownership_lost || pgid.is_none() {
                break;
            }
            group_state =
                supervisor.inspect_group(active_pgid, child_pid, !*alive);
            if !*alive && matches!(group_state, GroupState::Empty) {
                break;
            }
            thread::sleep(TEARDOWN_POLL_INTERVAL.min(
                grace_deadline.saturating_duration_since(Instant::now()),
            ));
        }

        // Escalate to SIGKILL if still alive, Occupied, or Unknown.
        if let Some(active_pgid) = *pgid
            && !*ownership_lost
        {
            refresh_exit_no_reap(
                child_pid,
                pgid,
                alive,
                exit_status,
                ownership_lost,
                supervisor,
            );
            if !*ownership_lost {
                group_state =
                    supervisor.inspect_group(active_pgid, child_pid, !*alive);
                if *alive || !matches!(group_state, GroupState::Empty) {
                    if supervisor
                        .signal_group(active_pgid, SignalKind::SigKill)
                        .is_ok()
                    {
                        forced_kill = true;
                    }
                    while Instant::now() < deadline {
                        refresh_exit_no_reap(
                            child_pid,
                            pgid,
                            alive,
                            exit_status,
                            ownership_lost,
                            supervisor,
                        );
                        if *ownership_lost || pgid.is_none() {
                            break;
                        }
                        group_state = supervisor.inspect_group(
                            active_pgid,
                            child_pid,
                            !*alive,
                        );
                        if !*alive && matches!(group_state, GroupState::Empty)
                        {
                            break;
                        }
                        thread::sleep(TEARDOWN_POLL_INTERVAL.min(
                            deadline.saturating_duration_since(Instant::now()),
                        ));
                    }
                }
            }
        }
    }

    // If no verified owned group exists (e.g., cancelled before setsid) but
    // the direct child is still live, terminate ONLY the direct child PID
    // without ever signaling an unverified process group.
    if pgid.is_none()
        && !*ownership_lost
        && *alive
        && supervisor
            .signal_child(child_pid, SignalKind::SigKill)
            .is_ok()
    {
        forced_kill = true;
    }

    // Record final group clearance BEFORE waitpid invalidates `pgid`.
    let group_clearance = if *ownership_lost {
        GroupClearance::Unknown
    } else if let Some(active_pgid) = *pgid {
        let final_state =
            supervisor.inspect_group(active_pgid, child_pid, !*alive);
        match final_state {
            GroupState::Empty => GroupClearance::Cleared,
            GroupState::Occupied => GroupClearance::OccupiedAtDeadline,
            GroupState::Unknown(_) => GroupClearance::Unknown,
        }
    } else {
        // No group was ever established (e.g., pre-setsid death).
        GroupClearance::Cleared
    };

    // Reap direct child via waitpid; immediately invalidate `pgid` on reap or
    // ECHILD so no delayed signal can ever target a recycled PGID.
    if !*ownership_lost {
        loop {
            match supervisor.try_reap(child_pid) {
                ReapProbe::Reaped(status) => {
                    *alive = false;
                    if exit_status.is_none() {
                        *exit_status = Some(status);
                    }
                    reaped = true;
                    *pgid = None;
                    break;
                },
                ReapProbe::OwnershipLost => {
                    *alive = false;
                    *ownership_lost = true;
                    reaped = false;
                    *pgid = None;
                    break;
                },
                ReapProbe::StillRunning => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    thread::sleep(TEARDOWN_POLL_INTERVAL.min(
                        deadline.saturating_duration_since(Instant::now()),
                    ));
                },
            }
        }
    }

    LifecycleTeardownOutcome {
        exit_status: *exit_status,
        forced_kill,
        reaped,
        ownership_lost: *ownership_lost,
        group_clearance,
        child_reap_timed_out: !reaped && !*ownership_lost,
    }
}

fn refresh_exit_no_reap(
    child_pid: u32,
    pgid: &mut Option<u32>,
    alive: &mut bool,
    exit_status: &mut Option<ChildExitStatus>,
    ownership_lost: &mut bool,
    supervisor: &dyn ProcessSupervisor,
) {
    if !*alive || *ownership_lost {
        return;
    }
    match supervisor.probe_exit_no_reap(child_pid) {
        WaitProbe::Running | WaitProbe::Error(_) => {},
        WaitProbe::Exited(status) => {
            *alive = false;
            *exit_status = Some(status);
        },
        WaitProbe::OwnershipLost => {
            *alive = false;
            *ownership_lost = true;
            *pgid = None;
        },
    }
}
