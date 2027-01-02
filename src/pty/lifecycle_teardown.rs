//! Bounded owned-group teardown loop and detached reap/reclaim helpers for
//! [`super::lifecycle`].

use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::lifecycle::{LifecycleTeardownOutcome, TeardownProgress};
use super::platform::{
    ChildExitStatus, GroupClearance, GroupState, ProcessSupervisor, ReapProbe,
    SignalKind, WaitProbe,
};
use super::slots::{SessionSlotPermit, SlotBucket};

const TEARDOWN_POLL_INTERVAL: Duration = Duration::from_millis(10);
const MAX_GRACE_DURATION: Duration = Duration::from_millis(200);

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
        let _held = holder.lock().ok().and_then(|mut g| g.take());
        wait_all_done_signals(waits);
    }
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
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_bounded_teardown(
    child_pid: u32,
    pgid: &mut Option<u32>,
    alive: &mut bool,
    exit_status: &mut Option<ChildExitStatus>,
    ownership_lost: &mut bool,
    supervisor: &dyn ProcessSupervisor,
    signal: SignalKind,
    deadline: Instant,
    progress: Option<&TeardownProgress>,
) -> LifecycleTeardownOutcome {
    let mut forced_kill = false;
    let mut reaped = false;

    refresh_exit_no_reap(
        child_pid,
        pgid,
        alive,
        exit_status,
        ownership_lost,
        supervisor,
        progress,
    );

    let mut group_state = match *pgid {
        Some(g) if !*ownership_lost => {
            supervisor.inspect_group(g, child_pid, !*alive)
        },
        _ => GroupState::Empty,
    };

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
            if let Some(p) = progress {
                p.forced_kill.store(true, Ordering::Release);
            }
        }

        while Instant::now() < grace_deadline {
            refresh_exit_no_reap(
                child_pid,
                pgid,
                alive,
                exit_status,
                ownership_lost,
                supervisor,
                progress,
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
                progress,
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
                        if let Some(p) = progress {
                            p.forced_kill.store(true, Ordering::Release);
                        }
                    }
                    while Instant::now() < deadline {
                        refresh_exit_no_reap(
                            child_pid,
                            pgid,
                            alive,
                            exit_status,
                            ownership_lost,
                            supervisor,
                            progress,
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

    if pgid.is_none()
        && !*ownership_lost
        && *alive
        && supervisor
            .signal_child(child_pid, SignalKind::SigKill)
            .is_ok()
    {
        forced_kill = true;
        if let Some(p) = progress {
            p.forced_kill.store(true, Ordering::Release);
        }
    }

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
        GroupClearance::Cleared
    };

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
                    if let Some(p) = progress {
                        p.record_exit(status);
                        p.reaped.store(true, Ordering::Release);
                    }
                    break;
                },
                ReapProbe::OwnershipLost => {
                    *alive = false;
                    *ownership_lost = true;
                    reaped = false;
                    *pgid = None;
                    if let Some(p) = progress {
                        p.ownership_lost.store(true, Ordering::Release);
                    }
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
    progress: Option<&TeardownProgress>,
) {
    if *ownership_lost || (!*alive && pgid.is_none()) {
        return;
    }
    match supervisor.probe_exit_no_reap(child_pid) {
        WaitProbe::Running | WaitProbe::Error(_) => {},
        WaitProbe::Exited(status) => {
            *alive = false;
            if exit_status.is_none() {
                *exit_status = Some(status);
            }
            if let Some(p) = progress {
                p.record_exit(status);
            }
        },
        WaitProbe::OwnershipLost => {
            *alive = false;
            *ownership_lost = true;
            *pgid = None;
            if let Some(p) = progress {
                p.ownership_lost.store(true, Ordering::Release);
            }
        },
    }
}
