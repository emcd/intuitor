//! Bounded teardown and post-cutoff single-owner deferred cleanup helpers for
//! [`SessionManager`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use uuid::Uuid;

use super::lifecycle::{
    ChildLifecycleState, LifecycleHandle, LifecycleTeardownOutcome,
    execute_bounded_teardown_inline, finish_reap_loop_inline,
    wait_all_done_signals,
};
use super::manager::{SessionEntry, SessionRegistry};
use super::platform::{
    ChildExitStatus, GroupClearance, PlatformCancel, PlatformPtyControl,
    PlatformPtyWriter, ProcessSupervisor, PtyRuntime, SignalKind,
};
use super::slots::{SessionSlotPermit, SlotBucket};
use super::types::CloseOutcome;
use super::worker::{TimedThread, WorkerMailbox};

/// Ensures an already-published session whose `oneshot` result is dropped
/// unread during caller cancellation is immediately removed and torn down,
/// falling back to inline teardown if helper thread creation fails.
pub(super) struct SessionClaim {
    session_id: Uuid,
    registry: Arc<Mutex<SessionRegistry>>,
    shutdown_timeout_ms: u64,
    claimed: AtomicBool,
}

impl SessionClaim {
    pub(super) fn new(
        session_id: Uuid,
        registry: Arc<Mutex<SessionRegistry>>,
        shutdown_timeout_ms: u64,
    ) -> Self {
        Self {
            session_id,
            registry,
            shutdown_timeout_ms,
            claimed: AtomicBool::new(false),
        }
    }

    pub(super) fn mark_claimed(&self) {
        self.claimed.store(true, Ordering::Release);
    }
}

impl Drop for SessionClaim {
    fn drop(&mut self) {
        if self.claimed.load(Ordering::Acquire) {
            return;
        }
        let (removed, shared_deadline) = match self.registry.lock() {
            Ok(mut reg) => {
                (reg.sessions.remove(&self.session_id), reg.shutdown_deadline)
            },
            Err(_) => (None, None),
        };
        if let Some(entry) = removed {
            if let Ok(mut guard) = entry.permit.lock()
                && let Some(p) = guard.as_mut()
            {
                p.transition(SlotBucket::Closing);
            }
            let deadline = shared_deadline.unwrap_or_else(|| {
                Instant::now()
                    + Duration::from_millis(self.shutdown_timeout_ms)
            });
            let entry_for_thread = Arc::clone(&entry);
            let spawned = std::thread::Builder::new()
                .name("intuitor-abort-claim".to_string())
                .spawn(move || {
                    let (_, deferred) = close_session_blocking(
                        entry_for_thread,
                        SignalKind::SigKill,
                        deadline,
                    );
                    if let Some(cleanup) = deferred {
                        cleanup.finish();
                    }
                });
            if spawned.is_err() {
                let (_, deferred) = close_session_blocking(
                    entry,
                    SignalKind::SigKill,
                    deadline,
                );
                if let Some(cleanup) = deferred {
                    cleanup.finish();
                }
            }
        }
    }
}

struct UnreapedChild {
    pid: u32,
    pgid: Option<u32>,
    supervisor: Arc<dyn ProcessSupervisor>,
}

/// Post-cutoff cleanup ownership carried on an already-running blocking worker
/// so one owner retains the [`SessionSlotPermit`] through both eventual child
/// reap/`ECHILD` and every unfinished helper completion without needing another
/// OS thread spawn.
pub(super) struct DeferredCleanup {
    permit: SessionSlotPermit,
    unreaped_child: Option<UnreapedChild>,
    helper_waits: Vec<Arc<(Mutex<bool>, Condvar)>>,
}

impl DeferredCleanup {
    /// Finishes all remaining child reaping and helper waits, then drops the
    /// held [`SessionSlotPermit`] only once every outstanding resource exits.
    pub(super) fn finish(self) {
        let Self {
            permit,
            unreaped_child,
            helper_waits,
        } = self;
        let _held_permit = permit;
        if let Some(child) = unreaped_child {
            finish_reap_loop_inline(child.pid, child.pgid, &*child.supervisor);
        }
        wait_all_done_signals(helper_waits);
    }
}

fn wait_signal_until(
    sig: &Arc<(Mutex<bool>, Condvar)>,
    deadline: Instant,
) -> bool {
    let (lock, cvar) = &**sig;
    let Ok(mut done) = lock.lock() else {
        return false;
    };
    while !*done {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let Ok((next, _)) = cvar.wait_timeout(done, deadline - now) else {
            return false;
        };
        done = next;
    }
    true
}

fn collect_unfinished_waits(
    candidates: Vec<Arc<(Mutex<bool>, Condvar)>>,
    deadline: Instant,
) -> Vec<Arc<(Mutex<bool>, Condvar)>> {
    let mut unfinished = Vec::new();
    for sig in candidates {
        if !wait_signal_until(&sig, deadline) {
            unfinished.push(sig);
        }
    }
    unfinished
}

pub(super) fn reclaim_extra_waits(
    mut permit: SessionSlotPermit,
    extra_waits: Vec<Arc<(Mutex<bool>, Condvar)>>,
    deadline: Instant,
) -> Option<DeferredCleanup> {
    let unfinished = collect_unfinished_waits(extra_waits, deadline);
    if unfinished.is_empty() {
        drop(permit);
        None
    } else {
        permit.transition(SlotBucket::UnresolvedTeardown);
        Some(DeferredCleanup {
            permit,
            unreaped_child: None,
            helper_waits: unfinished,
        })
    }
}

pub(super) fn close_session_blocking(
    entry: Arc<SessionEntry>,
    signal: SignalKind,
    deadline: Instant,
) -> (CloseOutcome, Option<DeferredCleanup>) {
    let total_rem = deadline.saturating_duration_since(Instant::now());
    let join_headroom = (total_rem / 5).min(Duration::from_millis(50));
    let lifecycle_deadline =
        deadline.checked_sub(join_headroom).unwrap_or(deadline);
    let life_rx = entry.lifecycle.request_teardown(signal, lifecycle_deadline);
    let rem = lifecycle_deadline.saturating_duration_since(Instant::now());
    let mut life_outcome_opt = life_rx.recv_timeout(rem).ok();

    // Ensure platform PTY close is initiated (idempotent single async
    // ClosePseudoConsole on Windows; no-op on Unix) BEFORE cancelling and
    // joining the draining reader thread.
    entry.pty.begin_closing();
    entry.mailbox.cancel_pty_input();
    entry.cancel.trigger();
    entry.mailbox.request_shutdown();

    let life_joined = entry.lifecycle.join_until(deadline);
    if life_outcome_opt.is_none() {
        life_outcome_opt = life_rx.try_recv().ok();
    }
    let reader_joined = entry.reader_thread.join_until(deadline);
    let vt_joined = entry.vt_thread.join_until(deadline);

    let mut platform_candidates = entry.pty.pending_waits();
    platform_candidates.extend(entry.writer.pending_waits());
    platform_candidates.extend(entry.supervisor.pending_waits());
    let platform_unfinished =
        collect_unfinished_waits(platform_candidates, deadline);

    let life_outcome = life_outcome_opt.unwrap_or(LifecycleTeardownOutcome {
        exit_status: entry.lifecycle_rx.borrow().exit_status,
        forced_kill: false,
        reaped: false,
        ownership_lost: entry.lifecycle_rx.borrow().ownership_lost,
        group_clearance: GroupClearance::Unknown,
        child_reap_timed_out: true,
    });

    let mut timed_out_components = Vec::new();
    if life_outcome.child_reap_timed_out {
        timed_out_components.push("child_reap".to_string());
    }
    if life_outcome.group_clearance != GroupClearance::Cleared {
        timed_out_components.push("group_clearance".to_string());
    }
    if !life_joined {
        timed_out_components.push("lifecycle_owner".to_string());
    }
    if !reader_joined {
        timed_out_components.push("reader_thread".to_string());
    }
    if !vt_joined {
        timed_out_components.push("vt_worker".to_string());
    }
    if !platform_unfinished.is_empty() {
        timed_out_components.push("platform_helper".to_string());
    }

    let teardown_timed_out = !timed_out_components.is_empty();

    let mut waits = Vec::new();
    if !life_joined {
        waits.push(entry.lifecycle.done_signal());
    }
    if !reader_joined {
        waits.push(entry.reader_thread.done_signal());
    }
    if !vt_joined {
        waits.push(entry.vt_thread.done_signal());
    }
    waits.extend(platform_unfinished);

    let deferred = if let Ok(mut guard) = entry.permit.lock()
        && let Some(mut permit) = guard.take()
    {
        if waits.is_empty() {
            drop(permit);
            None
        } else {
            permit.transition(SlotBucket::UnresolvedTeardown);
            Some(DeferredCleanup {
                permit,
                unreaped_child: None,
                helper_waits: waits,
            })
        }
    } else {
        None
    };

    let outcome = CloseOutcome {
        session_id: entry.session_id,
        exit_status: life_outcome
            .exit_status
            .and_then(ChildExitStatus::as_numeric),
        forced_kill: life_outcome.forced_kill,
        reaped: life_outcome.reaped,
        ownership_lost: life_outcome.ownership_lost,
        group_clearance: life_outcome.group_clearance,
        teardown_timed_out,
        timed_out_components,
    };
    (outcome, deferred)
}

pub(super) fn teardown_unpublished_entry(
    entry: Arc<SessionEntry>,
    deadline: Instant,
) -> Option<DeferredCleanup> {
    if let Ok(mut guard) = entry.permit.lock()
        && let Some(p) = guard.as_mut()
    {
        p.transition(SlotBucket::Closing);
    }
    let (_, deferred) =
        close_session_blocking(entry, SignalKind::SigKill, deadline);
    deferred
}

#[allow(clippy::too_many_arguments)]
pub(super) fn abort_vt_and_reclaim(
    pty: &PlatformPtyControl,
    writer: &PlatformPtyWriter,
    cancel: &PlatformCancel,
    mailbox: &WorkerMailbox,
    reader_thread: Option<&TimedThread>,
    vt_thread: &TimedThread,
    mut extra_waits: Vec<Arc<(Mutex<bool>, Condvar)>>,
    mut permit: SessionSlotPermit,
    deadline: Instant,
) -> Option<DeferredCleanup> {
    pty.begin_closing();
    mailbox.cancel_pty_input();
    cancel.trigger();
    mailbox.request_shutdown();
    let reader_joined = reader_thread.is_none_or(|rt| rt.join_until(deadline));
    let vt_joined = vt_thread.join_until(deadline);
    extra_waits.extend(pty.pending_waits());
    extra_waits.extend(writer.pending_waits());
    let mut waits = Vec::new();
    if !reader_joined && let Some(rt) = reader_thread {
        waits.push(rt.done_signal());
    }
    if !vt_joined {
        waits.push(vt_thread.done_signal());
    }
    waits.extend(collect_unfinished_waits(extra_waits, deadline));
    if waits.is_empty() {
        drop(permit);
        None
    } else {
        permit.transition(SlotBucket::UnresolvedTeardown);
        Some(DeferredCleanup {
            permit,
            unreaped_child: None,
            helper_waits: waits,
        })
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn cleanup_child_and_helpers(
    child_pid: u32,
    verified_pgid: Option<u32>,
    initial_exit: Option<ChildExitStatus>,
    pty: PlatformPtyControl,
    writer: &PlatformPtyWriter,
    cancel: &PlatformCancel,
    mailbox: &WorkerMailbox,
    reader_thread: Option<&TimedThread>,
    vt_thread: &TimedThread,
    supervisor: Arc<dyn ProcessSupervisor>,
    runtime: &dyn PtyRuntime,
    deadline: Instant,
    mut permit: SessionSlotPermit,
) -> Option<DeferredCleanup> {
    pty.begin_closing();
    mailbox.cancel_pty_input();
    cancel.trigger();
    mailbox.request_shutdown();
    permit.transition(SlotBucket::Closing);

    let total_rem = deadline.saturating_duration_since(Instant::now());
    let join_headroom = (total_rem / 5).min(Duration::from_millis(50));
    let teardown_deadline =
        deadline.checked_sub(join_headroom).unwrap_or(deadline);

    let (state_tx, _state_rx) = watch::channel(ChildLifecycleState {
        alive: initial_exit.is_none(),
        exit_status: initial_exit,
        ownership_lost: false,
    });
    match LifecycleHandle::try_spawn_with_starter(
        child_pid,
        verified_pgid,
        initial_exit,
        Arc::clone(&supervisor),
        state_tx,
        None,
        |name, body| runtime.spawn_lifecycle_thread(name, body),
    ) {
        Ok(handle) => {
            let rx = handle
                .request_teardown(SignalKind::SigTerm, teardown_deadline);
            let rem =
                teardown_deadline.saturating_duration_since(Instant::now());
            let _ = rx.recv_timeout(rem);
            let life_joined = handle.join_until(deadline);
            let reader_joined =
                reader_thread.is_none_or(|rt| rt.join_until(deadline));
            let vt_joined = vt_thread.join_until(deadline);
            let mut extra = pty.pending_waits();
            extra.extend(writer.pending_waits());
            extra.extend(supervisor.pending_waits());
            let mut waits = Vec::new();
            if !life_joined {
                waits.push(handle.done_signal());
            }
            if !reader_joined && let Some(rt) = reader_thread {
                waits.push(rt.done_signal());
            }
            if !vt_joined {
                waits.push(vt_thread.done_signal());
            }
            waits.extend(collect_unfinished_waits(extra, deadline));
            drop(pty);
            if waits.is_empty() {
                drop(permit);
                None
            } else {
                permit.transition(SlotBucket::UnresolvedTeardown);
                Some(DeferredCleanup {
                    permit,
                    unreaped_child: None,
                    helper_waits: waits,
                })
            }
        },
        Err(_) => finalize_inline_child_and_helpers(
            child_pid,
            verified_pgid,
            initial_exit,
            pty,
            writer,
            reader_thread,
            vt_thread,
            supervisor,
            teardown_deadline,
            deadline,
            permit,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn cleanup_child_and_helpers_inline(
    child_pid: u32,
    verified_pgid: Option<u32>,
    initial_exit: Option<ChildExitStatus>,
    pty: PlatformPtyControl,
    writer: &PlatformPtyWriter,
    cancel: &PlatformCancel,
    mailbox: &WorkerMailbox,
    reader_thread: &TimedThread,
    vt_thread: &TimedThread,
    supervisor: Arc<dyn ProcessSupervisor>,
    deadline: Instant,
    mut permit: SessionSlotPermit,
) -> Option<DeferredCleanup> {
    pty.begin_closing();
    mailbox.cancel_pty_input();
    cancel.trigger();
    mailbox.request_shutdown();
    permit.transition(SlotBucket::Closing);
    let total_rem = deadline.saturating_duration_since(Instant::now());
    let join_headroom = (total_rem / 5).min(Duration::from_millis(50));
    let teardown_deadline =
        deadline.checked_sub(join_headroom).unwrap_or(deadline);
    finalize_inline_child_and_helpers(
        child_pid,
        verified_pgid,
        initial_exit,
        pty,
        writer,
        Some(reader_thread),
        vt_thread,
        supervisor,
        teardown_deadline,
        deadline,
        permit,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_inline_child_and_helpers(
    child_pid: u32,
    verified_pgid: Option<u32>,
    initial_exit: Option<ChildExitStatus>,
    pty: PlatformPtyControl,
    writer: &PlatformPtyWriter,
    reader_thread: Option<&TimedThread>,
    vt_thread: &TimedThread,
    supervisor: Arc<dyn ProcessSupervisor>,
    teardown_deadline: Instant,
    join_deadline: Instant,
    mut permit: SessionSlotPermit,
) -> Option<DeferredCleanup> {
    let mut pgid = verified_pgid;
    let mut exit_status = initial_exit;
    let mut alive = exit_status.is_none();
    let mut ownership_lost = false;
    let out = execute_bounded_teardown_inline(
        child_pid,
        &mut pgid,
        &mut alive,
        &mut exit_status,
        &mut ownership_lost,
        &*supervisor,
        SignalKind::SigTerm,
        teardown_deadline,
    );
    let reader_joined =
        reader_thread.is_none_or(|rt| rt.join_until(join_deadline));
    let vt_joined = vt_thread.join_until(join_deadline);
    let mut extra = pty.pending_waits();
    extra.extend(writer.pending_waits());
    extra.extend(supervisor.pending_waits());
    let mut waits = Vec::new();
    if !reader_joined && let Some(rt) = reader_thread {
        waits.push(rt.done_signal());
    }
    if !vt_joined {
        waits.push(vt_thread.done_signal());
    }
    waits.extend(collect_unfinished_waits(extra, join_deadline));
    drop(pty);
    let unreaped_child = if !out.reaped && !out.ownership_lost {
        Some(UnreapedChild {
            pid: child_pid,
            pgid,
            supervisor,
        })
    } else {
        None
    };
    if unreaped_child.is_none() && waits.is_empty() {
        drop(permit);
        None
    } else {
        permit.transition(SlotBucket::UnresolvedTeardown);
        Some(DeferredCleanup {
            permit,
            unreaped_child,
            helper_waits: waits,
        })
    }
}
