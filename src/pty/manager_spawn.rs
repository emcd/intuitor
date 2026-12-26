//! Separately owned cancellable launch, atomic shutdown admission gating, and
//! result-transfer orchestration for [`SessionManager::spawn_session`].

use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    LaunchDelivery, PendingLaunch, SessionEntry, SessionManager,
    SessionRegistry,
};
use super::manager_teardown::{
    DeferredCleanup, abort_vt_and_reclaim, cleanup_child_and_helpers,
    cleanup_child_and_helpers_inline, close_session_blocking,
    teardown_unpublished_entry,
};
use super::platform::unix::{
    CancelPipe, UnixLaunchSpec, UnixSpawnOutcome, open_owned_pty,
};
use super::platform::{ChildExitStatus, PtyRuntime, PtySize, SignalKind};
use super::slots::{SessionSlotPermit, SlotBucket};
use super::types::{
    DEFAULT_COLS, DEFAULT_ROWS, SessionSummary, SpawnRequest,
    validate_dimensions,
};
use super::wait::{drain_accepted_output_until, query_worker_metadata_until};
use super::worker::{
    PTY_CHUNK_QUEUE_CAPACITY, VtActivityState, VtWorkerConfig, WorkerMailbox,
};

struct SpawnDropGuard {
    cancel: Arc<CancelPipe>,
    delivery: Arc<Mutex<LaunchDelivery>>,
    disarmed: bool,
}

impl SpawnDropGuard {
    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for SpawnDropGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if let Ok(mut g) = self.delivery.lock()
            && matches!(*g, LaunchDelivery::InProgress)
        {
            *g = LaunchDelivery::CancelledByCaller;
            self.cancel.trigger();
        }
    }
}

struct PendingLaunchGuard {
    session_id: Uuid,
    registry: Arc<Mutex<SessionRegistry>>,
    done: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for PendingLaunchGuard {
    fn drop(&mut self) {
        if let Ok(mut reg) = self.registry.lock() {
            reg.pending_launches.remove(&self.session_id);
        }
        let (lock, cvar) = &*self.done;
        if let Ok(mut finished) = lock.lock() {
            *finished = true;
            cvar.notify_all();
        }
    }
}

/// Ensures an already-published session whose `oneshot` result is dropped
/// unread during caller cancellation is immediately removed and torn down,
/// falling back to inline teardown if helper thread creation fails.
struct SessionClaim {
    session_id: Uuid,
    registry: Arc<Mutex<SessionRegistry>>,
    shutdown_timeout_ms: u64,
    claimed: AtomicBool,
}

impl SessionClaim {
    fn mark_claimed(&self) {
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
                // Fall back to inline teardown so child and permit are
                // never stranded when thread creation fails.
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

struct BlockingSpawnContext {
    session_id: Uuid,
    authorized: AuthorizedSpawn,
    cols: u16,
    rows: u16,
    capabilities: VtCapabilities,
    permit: SessionSlotPermit,
    cancel: Arc<CancelPipe>,
    delivery: Arc<Mutex<LaunchDelivery>>,
    pending_done: Arc<(Mutex<bool>, Condvar)>,
    fonts: Arc<FontSet>,
    scheme: ColorScheme,
    shutdown_timeout_ms: u64,
    runtime: Arc<dyn PtyRuntime>,
    registry: Arc<Mutex<SessionRegistry>>,
    rt_handle: tokio::runtime::Handle,
}

impl SessionManager {
    /// Validates confinement, checks shutdown admission atomically, reserves a
    /// `--sessions-max` slot BEFORE allocating PTY fds/threads/fork,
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

        let cancel = CancelPipe::new().map_err(|e| PtyError::SpawnFailed {
            reason: format!("cancel pipe failed: {e}"),
            phase: Some("pipe".to_string()),
            errno: e.raw_os_error(),
            signal: None,
        })?;
        let session_id = Uuid::new_v4();
        let delivery = Arc::new(Mutex::new(LaunchDelivery::InProgress));
        let pending_done = Arc::new((Mutex::new(false), Condvar::new()));

        // Close admission atomically with shutdown_all and register the
        // pending launch BEFORE reserving/spawning so shutdown_all cancels and
        // accounts for every in-flight launch under the same shared deadline.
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

    let owned_pty = match open_owned_pty(pty_size) {
        Ok(pty) => pty,
        Err(e) => {
            return (
                Err(PtyError::SpawnFailed {
                    reason: format!("openpty failed: {e}"),
                    phase: Some("openpty".to_string()),
                    errno: e.raw_os_error(),
                    signal: None,
                }),
                None,
            );
        },
    };
    let mailbox = WorkerMailbox::new(PTY_CHUNK_QUEUE_CAPACITY);
    let (activity_tx, activity_rx) = watch::channel(VtActivityState {
        generation: 0,
        last_mutation: Instant::now(),
        output_eof: false,
    });

    let writer_fd = Arc::new(owned_pty.writer_fd);
    let vt_thread = match runtime.spawn_vt_worker(VtWorkerConfig {
        session_label: short_label.clone(),
        cols,
        rows,
        cell_metrics: metrics,
        scheme,
        capabilities,
        writer_fd,
        cancel: Arc::clone(&cancel),
        mailbox: Arc::clone(&mailbox),
        activity_tx,
    }) {
        Ok(t) => t,
        Err(e) => return (Err(e), None),
    };

    if is_cancelled(&delivery, &registry) {
        let dl = effective_cleanup_deadline(&registry, shutdown_timeout_ms);
        let def =
            abort_vt_and_reclaim(&cancel, &mailbox, &vt_thread, permit, dl);
        return (Err(cancelled_error()), def);
    }

    let master_raw = owned_pty.master_fd.as_raw_fd();
    let spawn_res = runtime.spawn_child(
        UnixLaunchSpec {
            executable: &authorized.executable,
            requested_command: &authorized.requested_command,
            args: &authorized.args,
            cwd: &authorized.cwd,
            env: &authorized.env,
            slave_fd: owned_pty.slave_fd,
            master_fd_raw: master_raw,
        },
        &cancel,
    );

    let supervisor = runtime.supervisor();
    let (child_pid, initial_exit, verified_pgid) = match spawn_res {
        Ok(UnixSpawnOutcome::Live { pid }) => (pid, None, Some(pid)),
        Ok(UnixSpawnOutcome::ExitedFast {
            pid,
            exit_status,
            verified_group,
        }) => (pid, Some(exit_status), verified_group.then_some(pid)),
        Ok(UnixSpawnOutcome::ExecFailed { phase, errno }) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = abort_vt_and_reclaim(
                &cancel, &mailbox, &vt_thread, permit, dl,
            );
            return (
                Err(PtyError::SpawnFailed {
                    reason: format!("{phase} failed with errno {errno}"),
                    phase: Some(phase.to_string()),
                    errno: Some(errno),
                    signal: None,
                }),
                def,
            );
        },
        Ok(UnixSpawnOutcome::OwnershipLostAtHandoff { reason }) => {
            // Terminal numeric authority loss: NEVER issue any further
            // waitid/waitpid/kill/killpg on this PID/PGID.
            drop(owned_pty.reader_fd);
            drop(owned_pty.master_fd);
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = abort_vt_and_reclaim(
                &cancel, &mailbox, &vt_thread, permit, dl,
            );
            return (
                Err(PtyError::SpawnFailed {
                    reason,
                    phase: Some("handoff".to_string()),
                    errno: Some(libc::ECHILD),
                    signal: None,
                }),
                def,
            );
        },
        Ok(UnixSpawnOutcome::IndeterminateSignal {
            pid,
            signal,
            verified_group,
        }) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = cleanup_child_and_helpers(
                pid,
                verified_group.then_some(pid),
                Some(ChildExitStatus {
                    code: None,
                    signal: Some(signal),
                }),
                Some(owned_pty.reader_fd),
                owned_pty.master_fd,
                &cancel,
                &mailbox,
                None,
                &vt_thread,
                supervisor,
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
        Ok(UnixSpawnOutcome::IndeterminateCleanupRequired {
            pid,
            verified_group,
            reason,
        }) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = cleanup_child_and_helpers(
                pid,
                verified_group.then_some(pid),
                None,
                Some(owned_pty.reader_fd),
                owned_pty.master_fd,
                &cancel,
                &mailbox,
                None,
                &vt_thread,
                supervisor,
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
                &cancel, &mailbox, &vt_thread, permit, dl,
            );
            return (
                Err(PtyError::SpawnFailed {
                    reason: format!("fork/launch failed: {io_err}"),
                    phase: Some("fork".to_string()),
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
            Some(owned_pty.reader_fd),
            owned_pty.master_fd,
            &cancel,
            &mailbox,
            None,
            &vt_thread,
            supervisor,
            &*runtime,
            dl,
            permit,
        );
        return (Err(cancelled_error()), def);
    }

    let reader_thread = match runtime.spawn_reader_thread(
        &short_label,
        owned_pty.reader_fd,
        Arc::clone(&cancel),
        Arc::clone(&mailbox),
    ) {
        Ok(t) => t,
        Err(err) => {
            let dl =
                effective_cleanup_deadline(&registry, shutdown_timeout_ms);
            let def = cleanup_child_and_helpers(
                child_pid,
                verified_pgid,
                initial_exit,
                None,
                owned_pty.master_fd,
                &cancel,
                &mailbox,
                None,
                &vt_thread,
                supervisor,
                &*runtime,
                dl,
                permit,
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
                owned_pty.master_fd,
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
        master_fd: owned_pty.master_fd,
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
        let flush_deadline =
            init_deadline.min(Instant::now() + Duration::from_millis(200));
        let mut flush_rx = entry.activity_rx.clone();
        rt_handle.block_on(async {
            while !flush_rx.borrow().output_eof {
                if Instant::now() >= flush_deadline {
                    break;
                }
                match tokio::time::timeout_at(
                    tokio::time::Instant::from_std(flush_deadline),
                    flush_rx.changed(),
                )
                .await
                {
                    Ok(Ok(())) => {},
                    _ => break,
                }
            }
        });
        let _ = rt_handle.block_on(drain_accepted_output_until(
            &entry.mailbox,
            init_deadline,
        ));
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

    // Atomic commit gate: publish ONLY if neither caller cancellation nor
    // manager shutdown has begun.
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

    let claim = SessionClaim {
        session_id,
        registry,
        shutdown_timeout_ms,
        claimed: AtomicBool::new(false),
    };
    (Ok((summary, claim)), None)
}

fn cancelled_error() -> PtyError {
    PtyError::SpawnFailed {
        reason: "spawn cancelled by caller".to_string(),
        phase: Some("handoff".to_string()),
        errno: None,
        signal: None,
    }
}
