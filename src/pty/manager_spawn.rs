//! Separately owned cancellable launch, atomic shutdown admission gating, and
//! result-transfer orchestration for [`SessionManager::spawn_session`].

use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use tokio::sync::{oneshot, watch};
use uuid::Uuid;

use crate::capture::{ColorScheme, FontSet};
use crate::configuration::AuthorizedSpawn;
use crate::vt::VtCapabilities;

use super::PtyError;
use super::lifecycle::{ChildLifecycleState, LifecycleHandle};
use super::manager::{
    PendingLaunch, PendingLaunchGuard, SessionEntry, SessionManager,
    SessionRegistry, SpawnDropGuard,
};
use super::manager_teardown::{
    DeferredCleanup, SessionClaim, abort_vt_and_reclaim,
    cleanup_child_and_helpers, cleanup_child_and_helpers_inline,
    teardown_unpublished_entry,
};
use super::platform::{
    ChildExitStatus, LaunchDelivery, LaunchSpec, PlatformCancel, PtyRuntime,
    PtySize, SpawnOutcome,
};
use super::slots::{SessionSlotPermit, SlotBucket};
use super::types::{
    DEFAULT_COLS, DEFAULT_ROWS, SessionSummary, SpawnRequest,
    validate_dimensions,
};
use super::wait::{drain_accepted_output_until, query_worker_metadata_until};
use super::worker::{
    PTY_CHUNK_QUEUE_CAPACITY, VtActivityState, VtWorkerConfig, WorkerMailbox,
};

struct BlockingSpawnContext {
    session_id: Uuid,
    authorized: AuthorizedSpawn,
    cols: u16,
    rows: u16,
    capabilities: VtCapabilities,
    permit: SessionSlotPermit,
    cancel: Arc<PlatformCancel>,
    delivery: Arc<Mutex<LaunchDelivery>>,
    pending_done: Arc<(Mutex<bool>, Condvar)>,
    fonts: Arc<FontSet>,
    scheme: ColorScheme,
    shutdown_timeout_ms: u64,
    runtime: Arc<dyn PtyRuntime>,
    registry: Arc<Mutex<SessionRegistry>>,
    shutting_down_flag: Arc<AtomicBool>,
    rt_handle: tokio::runtime::Handle,
}

impl SessionManager {
    /// Validates confinement, checks shutdown admission atomically, reserves a
    /// `--sessions-max` slot BEFORE allocating PTY handles/threads/child,
    /// initializes the hardened VT worker BEFORE child launch, and spawns the
    /// child via a separately owned cancellable launch operation with bounded
    /// cleanup through result transfer.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError`] on validation, confinement, shutdown, capacity, or
    /// launch failure without leaking slots or processes.
    pub async fn spawn_session(
        &self,
        req: SpawnRequest,
    ) -> Result<SessionSummary, PtyError> {
        let cols = req.cols.unwrap_or(DEFAULT_COLS);
        let rows = req.rows.unwrap_or(DEFAULT_ROWS);
        validate_dimensions(cols, rows)?;

        let capabilities = VtCapabilities {
            color_depth: req.color_depth.unwrap_or(self.default_color_depth),
            kitty_graphics: req
                .kitty_graphics
                .unwrap_or(self.default_kitty_graphics),
            kitty_keyboard: req
                .kitty_keyboard
                .unwrap_or(self.default_kitty_keyboard),
        };

        let authorized = self
            .confinement
            .authorize(&crate::configuration::SpawnAuthorizationRequest {
                command: &req.command,
                args: req.args.as_deref(),
                cwd: req.cwd.as_deref(),
                env: req.env.as_ref(),
                color_depth: capabilities.color_depth,
                term: req.term.as_deref(),
            })
            .map_err(PtyError::from)?;

        let cancel =
            PlatformCancel::new().map_err(|e| PtyError::SpawnFailed {
                reason: format!("cancel handle failed: {e}"),
                phase: Some("cancel".to_string()),
                errno: e.raw_os_error(),
                signal: None,
            })?;
        let session_id = Uuid::new_v4();
        let delivery = Arc::new(Mutex::new(LaunchDelivery::InProgress));
        let pending_done = Arc::new((Mutex::new(false), Condvar::new()));

        let permit = {
            let mut reg = self.registry.lock().expect("registry lock");
            if reg.shutting_down {
                return Err(PtyError::SessionClosed(
                    "session manager is shutting down".to_string(),
                ));
            }
            let permit = self
                .slots
                .try_reserve_spawn()
                .map_err(PtyError::SessionLimitReached)?;
            reg.pending_launches.insert(
                session_id,
                Arc::new(PendingLaunch {
                    cancel: Arc::clone(&cancel),
                    delivery: Arc::clone(&delivery),
                    done: Arc::clone(&pending_done),
                }),
            );
            permit
        };

        let mut drop_guard = SpawnDropGuard {
            cancel: Arc::clone(&cancel),
            delivery: Arc::clone(&delivery),
            disarmed: false,
        };

        let ctx = BlockingSpawnContext {
            session_id,
            authorized,
            cols,
            rows,
            capabilities,
            permit,
            cancel,
            delivery,
            pending_done,
            fonts: Arc::clone(&self.fonts),
            scheme: self.scheme.clone(),
            shutdown_timeout_ms: self.shutdown_timeout_ms,
            runtime: Arc::clone(&self.runtime),
            registry: Arc::clone(&self.registry),
            shutting_down_flag: Arc::clone(&self.shutting_down_flag),
            rt_handle: tokio::runtime::Handle::current(),
        };

        let (tx, rx) = oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let (res, deferred) = run_blocking_spawn(ctx);
            let _ = tx.send(res);
            if let Some(cleanup) = deferred {
                cleanup.finish();
            }
        });

        let (summary, claim) = rx.await.map_err(|_| {
            PtyError::Internal(
                "spawn launch worker exited unexpectedly".into(),
            )
        })??;
        claim.mark_claimed();
        drop_guard.disarm();
        Ok(summary)
    }
}

fn is_cancelled(
    delivery: &Mutex<LaunchDelivery>,
    registry: &Mutex<SessionRegistry>,
) -> bool {
    let caller_cancelled = delivery
        .lock()
        .is_ok_and(|g| matches!(*g, LaunchDelivery::CancelledByCaller));
    let manager_closing = registry.lock().is_ok_and(|r| r.shutting_down);
    caller_cancelled || manager_closing
}

fn effective_cleanup_deadline(
    registry: &Mutex<SessionRegistry>,
    shutdown_timeout_ms: u64,
) -> Instant {
    registry
        .lock()
        .ok()
        .and_then(|r| r.shutdown_deadline)
        .unwrap_or_else(|| {
            Instant::now() + Duration::from_millis(shutdown_timeout_ms)
        })
}

fn run_blocking_spawn(
    ctx: BlockingSpawnContext,
) -> (
    Result<(SessionSummary, SessionClaim), PtyError>,
    Option<DeferredCleanup>,
) {
    let BlockingSpawnContext {
        session_id,
        authorized,
        cols,
        rows,
        capabilities,
        mut permit,
        cancel,
        delivery,
        pending_done,
        fonts,
        scheme,
        shutdown_timeout_ms,
        runtime,
        registry,
        shutting_down_flag,
        rt_handle,
    } = ctx;

    let _pending_guard = PendingLaunchGuard {
        session_id,
        registry: Arc::clone(&registry),
        done: pending_done,
    };

    if is_cancelled(&delivery, &registry) {
        return (Err(cancelled_error()), None);
    }

    let short_label = session_id.simple().to_string()[..8].to_string();
    let metrics = fonts.metrics();
    let pty_size = PtySize {
        cols,
        rows,
        pixel_width: (u32::from(cols) * metrics.cell_width)
            .min(u32::from(u16::MAX)) as u16,
        pixel_height: (u32::from(rows) * metrics.cell_height)
            .min(u32::from(u16::MAX)) as u16,
    };

    let owned_pty = match runtime.open_pty(pty_size) {
        Ok(pty) => pty,
        Err(e) => {
            return (
                Err(PtyError::SpawnFailed {
                    reason: format!("open PTY failed: {e}"),
                    phase: Some("open_pty".to_string()),
                    errno: e.raw_os_error(),
                    signal: None,
                }),
                None,
            );
        },
    };
    let pty_control = owned_pty.control;
    let pty_writer = owned_pty.writer;
    let mailbox = WorkerMailbox::new(PTY_CHUNK_QUEUE_CAPACITY);
    pty_control.attach_mailbox(Arc::clone(&mailbox));
    let (activity_tx, activity_rx) = watch::channel(VtActivityState {
        generation: 0,
        last_mutation: Instant::now(),
        output_eof: false,
    });

    let vt_thread = match runtime.spawn_vt_worker(VtWorkerConfig {
        session_label: short_label.clone(),
        cols,
        rows,
        cell_metrics: metrics,
        scheme,
        capabilities,
        writer: Arc::clone(&pty_writer),
        cancel: Arc::clone(&cancel),
        mailbox: Arc::clone(&mailbox),
        activity_tx,
    }) {
        Ok(t) => t,
        Err(e) => {
            drop(owned_pty.child_end);
            pty_control.begin_closing();
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let extra = pty_control.pending_waits();
            let def = super::manager_teardown::reclaim_extra_waits(
                permit, extra, dl,
            );
            return (Err(e), def);
        },
    };

    if is_cancelled(&delivery, &registry) {
        drop(owned_pty.child_end);
        let dl = effective_cleanup_deadline(&registry, shutdown_timeout_ms);
        let def = abort_vt_and_reclaim(
            &pty_control,
            &pty_writer,
            &cancel,
            &mailbox,
            None,
            &vt_thread,
            Vec::new(),
            permit,
            dl,
        );
        return (Err(cancelled_error()), def);
    }

    // Start the PTY reader thread BEFORE spawning the child so reads are
    // actively draining before a fast-exiting child closes the slave/console.
    let reader_thread = match runtime.spawn_reader_thread(
        &short_label,
        owned_pty.reader,
        Arc::clone(&cancel),
        Arc::clone(&mailbox),
    ) {
        Ok(t) => t,
        Err(err) => {
            drop(owned_pty.child_end);
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = abort_vt_and_reclaim(
                &pty_control,
                &pty_writer,
                &cancel,
                &mailbox,
                None,
                &vt_thread,
                Vec::new(),
                permit,
                dl,
            );
            return (
                Err(PtyError::SpawnFailed {
                    reason: format!("spawn reader thread failed: {err}"),
                    phase: Some("reader_thread".to_string()),
                    errno: err.raw_os_error(),
                    signal: None,
                }),
                def,
            );
        },
    };

    if is_cancelled(&delivery, &registry) {
        drop(owned_pty.child_end);
        let dl = effective_cleanup_deadline(&registry, shutdown_timeout_ms);
        let def = abort_vt_and_reclaim(
            &pty_control,
            &pty_writer,
            &cancel,
            &mailbox,
            Some(&reader_thread),
            &vt_thread,
            Vec::new(),
            permit,
            dl,
        );
        return (Err(cancelled_error()), def);
    }

    let cleanup_dl =
        effective_cleanup_deadline(&registry, shutdown_timeout_ms);
    let spawn_res = runtime.spawn_child(
        LaunchSpec {
            executable: &authorized.executable,
            requested_command: &authorized.requested_command,
            args: &authorized.args,
            cwd: &authorized.cwd,
            env: &authorized.env,
            child_end: owned_pty.child_end,
            delivery: &delivery,
            shutting_down: &shutting_down_flag,
            cleanup_deadline: cleanup_dl,
        },
        &cancel,
    );

    let default_supervisor = runtime.supervisor();
    let (child_pid, initial_exit, verified_pgid, supervisor) = match spawn_res
    {
        Ok(SpawnOutcome::Live { pid, supervisor }) => (
            pid,
            None,
            Some(pid),
            supervisor.unwrap_or(default_supervisor),
        ),
        Ok(SpawnOutcome::ExitedFast {
            pid,
            exit_status,
            verified_group,
            supervisor,
        }) => (
            pid,
            Some(exit_status),
            verified_group.then_some(pid),
            supervisor.unwrap_or(default_supervisor),
        ),
        Ok(SpawnOutcome::ExecFailed {
            phase,
            os_error,
            pending_waits,
        }) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = abort_vt_and_reclaim(
                &pty_control,
                &pty_writer,
                &cancel,
                &mailbox,
                Some(&reader_thread),
                &vt_thread,
                pending_waits,
                permit,
                dl,
            );
            return (
                Err(PtyError::SpawnFailed {
                    reason: match os_error {
                        Some(code) => {
                            format!("{phase} failed with error {code}")
                        },
                        None => format!("{phase} failed"),
                    },
                    phase: Some(phase.to_string()),
                    errno: os_error,
                    signal: None,
                }),
                def,
            );
        },
        Ok(SpawnOutcome::Cancelled { pending_waits }) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = abort_vt_and_reclaim(
                &pty_control,
                &pty_writer,
                &cancel,
                &mailbox,
                Some(&reader_thread),
                &vt_thread,
                pending_waits,
                permit,
                dl,
            );
            return (Err(cancelled_error()), def);
        },
        Ok(SpawnOutcome::OwnershipLostAtHandoff { reason, os_error }) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = abort_vt_and_reclaim(
                &pty_control,
                &pty_writer,
                &cancel,
                &mailbox,
                Some(&reader_thread),
                &vt_thread,
                Vec::new(),
                permit,
                dl,
            );
            return (
                Err(PtyError::SpawnFailed {
                    reason,
                    phase: Some("handoff".to_string()),
                    errno: os_error,
                    signal: None,
                }),
                def,
            );
        },
        Ok(SpawnOutcome::IndeterminateSignal {
            pid,
            signal,
            verified_group,
            supervisor,
        }) => {
            let sup = supervisor.unwrap_or(default_supervisor);
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = cleanup_child_and_helpers(
                pid,
                verified_group.then_some(pid),
                Some(ChildExitStatus {
                    code: None,
                    signal: Some(signal),
                }),
                pty_control,
                &pty_writer,
                &cancel,
                &mailbox,
                Some(&reader_thread),
                &vt_thread,
                sup,
                &*runtime,
                dl,
                permit,
            );
            return (
                Err(PtyError::SpawnFailed {
                    reason: "indeterminate_signal_at_launch".to_string(),
                    phase: Some("handoff".to_string()),
                    errno: None,
                    signal: Some(signal),
                }),
                def,
            );
        },
        Ok(SpawnOutcome::IndeterminateCleanupRequired {
            pid,
            verified_group,
            reason,
            supervisor,
        }) => {
            let sup = supervisor.unwrap_or(default_supervisor);
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = cleanup_child_and_helpers(
                pid,
                verified_group.then_some(pid),
                None,
                pty_control,
                &pty_writer,
                &cancel,
                &mailbox,
                Some(&reader_thread),
                &vt_thread,
                sup,
                &*runtime,
                dl,
                permit,
            );
            return (
                Err(PtyError::SpawnFailed {
                    reason,
                    phase: Some("handoff".to_string()),
                    errno: None,
                    signal: None,
                }),
                def,
            );
        },
        Err(io_err) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = abort_vt_and_reclaim(
                &pty_control,
                &pty_writer,
                &cancel,
                &mailbox,
                Some(&reader_thread),
                &vt_thread,
                Vec::new(),
                permit,
                dl,
            );
            return (
                Err(PtyError::SpawnFailed {
                    reason: format!("launch failed: {io_err}"),
                    phase: Some("spawn".to_string()),
                    errno: io_err.raw_os_error(),
                    signal: None,
                }),
                def,
            );
        },
    };

    if is_cancelled(&delivery, &registry) {
        let dl = effective_cleanup_deadline(&registry, shutdown_timeout_ms);
        let def = cleanup_child_and_helpers(
            child_pid,
            verified_pgid,
            initial_exit,
            pty_control,
            &pty_writer,
            &cancel,
            &mailbox,
            Some(&reader_thread),
            &vt_thread,
            supervisor,
            &*runtime,
            dl,
            permit,
        );
        return (Err(cancelled_error()), def);
    }

    if initial_exit.is_some() {
        permit.transition(SlotBucket::ExitedRetained);
    } else {
        permit.transition(SlotBucket::Live);
    }
    let permit_arc = Arc::new(Mutex::new(Some(permit)));
    let permit_for_exit = Arc::clone(&permit_arc);
    let (life_tx, life_rx) = watch::channel(ChildLifecycleState {
        alive: initial_exit.is_none(),
        exit_status: initial_exit,
        ownership_lost: false,
    });
    let lifecycle = match LifecycleHandle::try_spawn_with_starter(
        child_pid,
        verified_pgid,
        initial_exit,
        Arc::clone(&supervisor),
        life_tx,
        Some(Arc::new(move || {
            if let Ok(mut g) = permit_for_exit.lock()
                && let Some(p) = g.as_mut()
                && p.bucket() == SlotBucket::Live
            {
                p.transition(SlotBucket::ExitedRetained);
            }
        })),
        |name, body| runtime.spawn_lifecycle_thread(name, body),
    ) {
        Ok(handle) => handle,
        Err(err) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let permit_back = permit_arc
                .lock()
                .ok()
                .and_then(|mut g| g.take())
                .expect("permit still owned before publish");
            let def = cleanup_child_and_helpers_inline(
                child_pid,
                verified_pgid,
                initial_exit,
                pty_control,
                &pty_writer,
                &cancel,
                &mailbox,
                &reader_thread,
                &vt_thread,
                supervisor,
                dl,
                permit_back,
            );
            return (
                Err(PtyError::SpawnFailed {
                    reason: format!("spawn lifecycle thread failed: {err}"),
                    phase: Some("lifecycle_thread".to_string()),
                    errno: err.raw_os_error(),
                    signal: None,
                }),
                def,
            );
        },
    };

    let created_at = Timestamp::now().to_string();
    let entry = Arc::new(SessionEntry {
        session_id,
        command: authorized.requested_command.clone(),
        args: authorized.args.clone(),
        pid: child_pid,
        created_at: created_at.clone(),
        pty: pty_control,
        writer: pty_writer,
        supervisor,
        cancel,
        mailbox,
        activity_rx,
        lifecycle_rx: life_rx,
        lifecycle,
        reader_thread,
        vt_thread,
        permit: permit_arc,
        capture_seq: AtomicU64::new(0),
    });

    let init_deadline = Instant::now() + Duration::from_secs(2);
    if initial_exit.is_some() {
        flush_fast_exit_output(&rt_handle, &entry, init_deadline);
    }
    let meta = match rt_handle
        .block_on(query_worker_metadata_until(&entry.mailbox, init_deadline))
    {
        Ok(Some(meta)) => meta,
        Ok(None) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = teardown_unpublished_entry(entry, dl);
            return (
                Err(PtyError::SpawnFailed {
                    reason: "initial VT metadata query timed out".to_string(),
                    phase: Some("vt_init".to_string()),
                    errno: None,
                    signal: None,
                }),
                def,
            );
        },
        Err(err) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = teardown_unpublished_entry(entry, dl);
            return (Err(err), def);
        },
    };

    let life = *entry.lifecycle_rx.borrow();
    let act = *entry.activity_rx.borrow();
    let summary = SessionSummary {
        session_id,
        command: entry.command.clone(),
        args: entry.args.clone(),
        pid: entry.pid,
        cols: meta.cols,
        rows: meta.rows,
        created_at,
        alive: life.alive,
        exit_status: life.exit_status.and_then(ChildExitStatus::as_numeric),
        output_eof: act.output_eof,
        active_buffer: meta.active_buffer,
        title: meta.title,
    };

    let mut reg_guard = registry.lock().expect("registry lock");
    let mut deliv_guard = delivery.lock().expect("delivery lock");
    if reg_guard.shutting_down
        || matches!(*deliv_guard, LaunchDelivery::CancelledByCaller)
    {
        let dl = reg_guard.shutdown_deadline.unwrap_or_else(|| {
            Instant::now() + Duration::from_millis(shutdown_timeout_ms)
        });
        drop(deliv_guard);
        drop(reg_guard);
        let def = teardown_unpublished_entry(entry, dl);
        return (Err(cancelled_error()), def);
    }
    reg_guard.pending_launches.remove(&session_id);
    reg_guard.sessions.insert(session_id, entry);
    *deliv_guard = LaunchDelivery::Delivered;
    drop(deliv_guard);
    drop(reg_guard);

    let claim = SessionClaim::new(session_id, registry, shutdown_timeout_ms);
    (Ok((summary, claim)), None)
}

fn flush_fast_exit_output(
    rt_handle: &tokio::runtime::Handle,
    entry: &SessionEntry,
    init_deadline: Instant,
) {
    let flush_deadline =
        init_deadline.min(Instant::now() + Duration::from_millis(200));
    let mut flush_rx = entry.activity_rx.clone();
    rt_handle.block_on(async {
        while !flush_rx.borrow().output_eof && Instant::now() < flush_deadline
        {
            let Ok(Ok(())) = tokio::time::timeout_at(
                tokio::time::Instant::from_std(flush_deadline),
                flush_rx.changed(),
            )
            .await
            else {
                break;
            };
        }
    });
    let _ = rt_handle
        .block_on(drain_accepted_output_until(&entry.mailbox, init_deadline));
}

fn cancelled_error() -> PtyError {
    PtyError::SpawnFailed {
        reason: "spawn cancelled by caller".to_string(),
        phase: Some("handoff".to_string()),
        errno: None,
        signal: None,
    }
}
