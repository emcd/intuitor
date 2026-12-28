//! Bounded PTY session manager orchestrating atomic slot accounting,
//! confinement enforcement, direct Unix launch, event-driven waiting,
//! pre-extraction capture admission, and single-deadline external teardown.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use tokio::sync::{oneshot, watch};
use uuid::Uuid;

use crate::capture::{
    ArtifactCache, CaptureAdmission, ColorDepth, ColorScheme, FontSet,
};
use crate::configuration::{Configuration, ConfinementPolicy};
use crate::vt::{
    FocusDirection, MouseActionKind, MouseButtonKind, parse_key_spec,
};

use super::PtyError;
use super::lifecycle::{ChildLifecycleState, LifecycleHandle};
use super::platform::{
    ChildExitStatus, DefaultPtyRuntime, LaunchDelivery, PlatformCancel,
    PlatformPtyControl, PlatformPtyWriter, ProcessSupervisor, PtyRuntime,
    PtySize,
};
use super::slots::{SessionSlotAccounting, SessionSlotPermit, SlotCounts};
use super::types::{SessionSummary, validate_dimensions};
use super::wait::query_worker_metadata;
use super::worker::{
    TimedThread, VtActivityState, WorkerCommand, WorkerMailbox,
};

pub(super) struct PendingLaunch {
    pub(super) cancel: Arc<PlatformCancel>,
    pub(super) delivery: Arc<Mutex<LaunchDelivery>>,
    pub(super) done: Arc<(Mutex<bool>, Condvar)>,
}

pub(super) struct SpawnDropGuard {
    pub(super) cancel: Arc<PlatformCancel>,
    pub(super) delivery: Arc<Mutex<LaunchDelivery>>,
    pub(super) disarmed: bool,
}

impl SpawnDropGuard {
    pub(super) fn disarm(&mut self) {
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

pub(super) struct PendingLaunchGuard {
    pub(super) session_id: Uuid,
    pub(super) registry: Arc<Mutex<SessionRegistry>>,
    pub(super) done: Arc<(Mutex<bool>, Condvar)>,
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

#[derive(Default)]
pub(super) struct SessionRegistry {
    pub(super) shutting_down: bool,
    pub(super) shutdown_deadline: Option<Instant>,
    pub(super) sessions: HashMap<Uuid, Arc<SessionEntry>>,
    pub(super) pending_launches: HashMap<Uuid, Arc<PendingLaunch>>,
}

pub(super) struct SessionEntry {
    pub(super) session_id: Uuid,
    pub(super) command: String,
    pub(super) args: Vec<String>,
    pub(super) pid: u32,
    pub(super) created_at: String,
    pub(super) pty: PlatformPtyControl,
    pub(super) writer: Arc<PlatformPtyWriter>,
    pub(super) supervisor: Arc<dyn ProcessSupervisor>,
    pub(super) cancel: Arc<PlatformCancel>,
    pub(super) mailbox: Arc<WorkerMailbox>,
    pub(super) activity_rx: watch::Receiver<VtActivityState>,
    pub(super) lifecycle_rx: watch::Receiver<ChildLifecycleState>,
    pub(super) lifecycle: LifecycleHandle,
    pub(super) reader_thread: TimedThread,
    pub(super) vt_thread: TimedThread,
    pub(super) permit: Arc<Mutex<Option<SessionSlotPermit>>>,
    pub(super) capture_seq: AtomicU64,
}

/// Top-level bounded PTY session coordinator.
pub struct SessionManager {
    pub(super) confinement: ConfinementPolicy,
    pub(super) slots: Arc<SessionSlotAccounting>,
    pub(super) fonts: Arc<FontSet>,
    pub(super) scheme: ColorScheme,
    pub(super) default_color_depth: ColorDepth,
    pub(super) default_kitty_graphics: bool,
    pub(super) default_kitty_keyboard: bool,
    pub(super) inline_bytes_max: usize,
    pub(super) capture_bytes_max: usize,
    pub(super) shutdown_timeout_ms: u64,
    pub(super) admission: CaptureAdmission,
    pub(super) cache: Arc<ArtifactCache>,
    pub(super) runtime: Arc<dyn PtyRuntime>,
    pub(super) registry: Arc<Mutex<SessionRegistry>>,
    pub(super) shutting_down_flag: Arc<AtomicBool>,
}

impl SessionManager {
    /// Constructs a [`SessionManager`] from validated server [`Configuration`].
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::Capture`] if the configured font or color scheme
    /// cannot be loaded.
    pub fn from_configuration(cfg: &Configuration) -> Result<Self, PtyError> {
        Self::with_runtime(cfg, Arc::new(DefaultPtyRuntime::default()))
    }

    /// Constructs a [`SessionManager`] with an explicit [`ProcessSupervisor`]
    /// implementation (enabling deterministic supervision tests).
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::Capture`] if the configured font or color scheme
    /// cannot be loaded.
    pub fn with_supervisor(
        cfg: &Configuration,
        supervisor: Arc<dyn ProcessSupervisor>,
    ) -> Result<Self, PtyError> {
        Self::with_runtime(
            cfg,
            Arc::new(DefaultPtyRuntime::with_supervisor(supervisor)),
        )
    }

    /// Constructs a [`SessionManager`] backed by an explicit [`PtyRuntime`].
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::Capture`] if the configured font or color scheme
    /// cannot be loaded.
    pub fn with_runtime(
        cfg: &Configuration,
        runtime: Arc<dyn PtyRuntime>,
    ) -> Result<Self, PtyError> {
        let fonts = Arc::new(
            FontSet::load(cfg.font_path.as_deref(), cfg.font_size)
                .map_err(PtyError::Capture)?,
        );
        let scheme =
            ColorScheme::load(&cfg.color_scheme).map_err(PtyError::Capture)?;
        let cache = Arc::new(ArtifactCache::new(
            cfg.cache_directory.clone(),
            cfg.cache_files_max,
        ));
        Ok(Self {
            confinement: cfg.confinement.clone(),
            slots: SessionSlotAccounting::new(cfg.sessions_max),
            fonts,
            scheme,
            default_color_depth: cfg.color_depth,
            default_kitty_graphics: cfg.kitty_graphics_enabled,
            default_kitty_keyboard: cfg.kitty_keyboard_enabled,
            inline_bytes_max: cfg.inline_bytes_max,
            capture_bytes_max: cfg.capture_bytes_max,
            shutdown_timeout_ms: cfg.shutdown_timeout_ms,
            admission: CaptureAdmission::default(),
            cache,
            runtime,
            registry: Arc::new(Mutex::new(SessionRegistry::default())),
            shutting_down_flag: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns a consistent snapshot of all `--sessions-max` slot buckets.
    #[must_use]
    pub fn slot_counts(&self) -> SlotCounts {
        self.slots.counts()
    }

    /// Returns a reference to the pre-extraction [`CaptureAdmission`] limiter.
    #[must_use]
    pub fn capture_admission(&self) -> &CaptureAdmission {
        &self.admission
    }

    /// Returns the current [`SessionSummary`] for a single tracked session.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::SessionNotFound`] if `session_id` is unknown or
    /// [`PtyError::Io`] if the VT worker has shut down.
    pub async fn session_summary(
        &self,
        session_id: Uuid,
    ) -> Result<SessionSummary, PtyError> {
        let entry = {
            let guard = self.registry.lock().expect("registry lock");
            guard
                .sessions
                .get(&session_id)
                .cloned()
                .ok_or(PtyError::SessionNotFound(session_id))?
        };
        let meta = query_worker_metadata(&entry.mailbox).await?;
        let life = *entry.lifecycle_rx.borrow();
        let act = *entry.activity_rx.borrow();
        Ok(SessionSummary {
            session_id: entry.session_id,
            command: entry.command.clone(),
            args: entry.args.clone(),
            pid: entry.pid,
            cols: meta.cols,
            rows: meta.rows,
            created_at: entry.created_at.clone(),
            alive: life.alive,
            exit_status: life
                .exit_status
                .and_then(ChildExitStatus::as_numeric),
            output_eof: act.output_eof,
            active_buffer: meta.active_buffer,
            title: meta.title,
        })
    }

    /// Enumerates all tracked sessions (live and retained exited).
    pub async fn list_sessions(&self) -> Vec<SessionSummary> {
        let entries: Vec<Arc<SessionEntry>> = {
            let guard = self.registry.lock().expect("registry lock");
            guard.sessions.values().cloned().collect()
        };
        let mut summaries = Vec::with_capacity(entries.len());
        for entry in entries {
            let life = *entry.lifecycle_rx.borrow();
            let act = *entry.activity_rx.borrow();
            if let Ok(meta) = query_worker_metadata(&entry.mailbox).await {
                summaries.push(SessionSummary {
                    session_id: entry.session_id,
                    command: entry.command.clone(),
                    args: entry.args.clone(),
                    pid: entry.pid,
                    cols: meta.cols,
                    rows: meta.rows,
                    created_at: entry.created_at.clone(),
                    alive: life.alive,
                    exit_status: life
                        .exit_status
                        .and_then(ChildExitStatus::as_numeric),
                    output_eof: act.output_eof,
                    active_buffer: meta.active_buffer,
                    title: meta.title,
                });
            }
        }
        summaries.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        summaries
    }

    /// Sends literal UTF-8 text (or bracketed paste) to a live session.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError`] on missing/exited session or I/O error.
    pub async fn send_text(
        &self,
        session_id: Uuid,
        text: String,
        paste: bool,
    ) -> Result<usize, PtyError> {
        let entry = self.get_live_session(session_id)?;
        let (tx, rx) = oneshot::channel();
        entry.mailbox.send_command(WorkerCommand::SendText {
            text,
            paste,
            reply: tx,
        })?;
        rx.await.map_err(|_| {
            PtyError::SessionClosed("worker dropped reply".into())
        })?
    }

    /// Parses and sends one or more structured key strokes to a live session.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::Vt`] on invalid key syntax before writing any
    /// bytes, or session/I/O errors.
    pub async fn send_keys(
        &self,
        session_id: Uuid,
        specs: &[String],
    ) -> Result<usize, PtyError> {
        if specs.is_empty() {
            return Err(PtyError::InvalidParams(
                "keys array must not be empty".to_string(),
            ));
        }
        let mut parsed = Vec::with_capacity(specs.len());
        for spec in specs {
            parsed.push(parse_key_spec(spec).map_err(PtyError::Vt)?);
        }
        let entry = self.get_live_session(session_id)?;
        let (tx, rx) = oneshot::channel();
        entry.mailbox.send_command(WorkerCommand::SendKeys {
            keys: parsed,
            reply: tx,
        })?;
        rx.await.map_err(|_| {
            PtyError::SessionClosed("worker dropped reply".into())
        })?
    }

    /// Writes raw bytes directly to a live session PTY.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError`] on missing/exited session or I/O error.
    pub async fn send_raw_bytes(
        &self,
        session_id: Uuid,
        bytes: Vec<u8>,
    ) -> Result<usize, PtyError> {
        let entry = self.get_live_session(session_id)?;
        let (tx, rx) = oneshot::channel();
        entry
            .mailbox
            .send_command(WorkerCommand::SendRawBytes { bytes, reply: tx })?;
        rx.await.map_err(|_| {
            PtyError::SessionClosed("worker dropped reply".into())
        })?
    }

    /// Encodes and sends a DEC 1004 focus event (`0` bytes when inactive).
    ///
    /// # Errors
    ///
    /// Returns [`PtyError`] on missing/exited session or I/O error.
    pub async fn send_focus(
        &self,
        session_id: Uuid,
        direction: FocusDirection,
    ) -> Result<usize, PtyError> {
        let entry = self.get_live_session(session_id)?;
        let (tx, rx) = oneshot::channel();
        entry.mailbox.send_command(WorkerCommand::SendFocus {
            direction,
            reply: tx,
        })?;
        rx.await.map_err(|_| {
            PtyError::SessionClosed("worker dropped reply".into())
        })?
    }

    /// Encodes and sends a mouse event at 0-based `(col, row)`.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError`] on out-of-bounds cell, invalid modifier, or I/O
    /// error.
    pub async fn send_mouse(
        &self,
        session_id: Uuid,
        action: MouseActionKind,
        button: MouseButtonKind,
        modifiers: Vec<String>,
        col: u16,
        row: u16,
    ) -> Result<usize, PtyError> {
        let entry = self.get_live_session(session_id)?;
        let (tx, rx) = oneshot::channel();
        entry.mailbox.send_command(WorkerCommand::SendMouse {
            action,
            button,
            modifiers,
            col,
            row,
            reply: tx,
        })?;
        rx.await.map_err(|_| {
            PtyError::SessionClosed("worker dropped reply".into())
        })?
    }

    /// Resizes both the OS PTY (`TIOCSWINSZ`) and `libghostty-vt` state.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::InvalidParams`] if dimensions are out of bounds.
    pub async fn resize_terminal(
        &self,
        session_id: Uuid,
        cols: u16,
        rows: u16,
    ) -> Result<(), PtyError> {
        validate_dimensions(cols, rows)?;
        let entry = self.get_session(session_id)?;
        let metrics = self.fonts.metrics();
        let size = PtySize {
            cols,
            rows,
            pixel_width: (u32::from(cols) * metrics.cell_width)
                .min(u32::from(u16::MAX)) as u16,
            pixel_height: (u32::from(rows) * metrics.cell_height)
                .min(u32::from(u16::MAX)) as u16,
        };
        let entry_for_resize = Arc::clone(&entry);
        tokio::task::spawn_blocking(move || entry_for_resize.pty.resize(size))
            .await
            .map_err(|e| PtyError::Io(format!("PTY resize task failed: {e}")))?
            .map_err(|e| PtyError::Io(format!("PTY resize failed: {e}")))?;
        let (tx, rx) = oneshot::channel();
        entry.mailbox.send_command(WorkerCommand::Resize {
            cols,
            rows,
            reply: tx,
        })?;
        rx.await.map_err(|_| {
            PtyError::SessionClosed("worker dropped reply".into())
        })?
    }

    pub(super) fn get_session(
        &self,
        id: Uuid,
    ) -> Result<Arc<SessionEntry>, PtyError> {
        self.registry
            .lock()
            .expect("registry lock")
            .sessions
            .get(&id)
            .cloned()
            .ok_or(PtyError::SessionNotFound(id))
    }

    fn get_live_session(
        &self,
        id: Uuid,
    ) -> Result<Arc<SessionEntry>, PtyError> {
        let entry = self.get_session(id)?;
        let life = *entry.lifecycle_rx.borrow();
        if !life.alive {
            return Err(PtyError::SessionExited {
                session_id: id,
                exit_status: life
                    .exit_status
                    .and_then(ChildExitStatus::as_numeric),
            });
        }
        Ok(entry)
    }
}
