//! Per-session cancellable PTY reader thread and dedicated `!Send` VT worker
//! thread sharing a zero-poll cancellable mailbox.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, oneshot, watch};

use crate::capture::{
    ActiveBuffer, CellMetrics, ColorScheme, CropRect, CropSpec, DiffResult,
    TerminalFrame, compute_fingerprint, full_viewport_rect,
};
use crate::vt::{
    FocusDirection, MouseActionKind, MouseButtonKind, ParsedKey,
    VtCapabilities, VtEngine, VtError,
};

use super::PtyError;
use super::platform::{
    PlatformCancel, PlatformPtyReader, PlatformPtyWriter, PollRead,
};

/// Bounded PTY output chunk queue depth before reader backpressure applies.
pub const PTY_CHUNK_QUEUE_CAPACITY: usize = 64;

/// Bounded write deadline for terminal query replies (`on_pty_write`).
const PTY_REPLY_WRITE_TIMEOUT: Duration = Duration::from_millis(250);

/// Bounded write deadline for caller `send_input` / `send_mouse` writes.
const PTY_CALLER_WRITE_TIMEOUT: Duration = Duration::from_millis(2_000);

/// Monotonic VT activity state broadcast to event-driven `wait_for` callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtActivityState {
    /// Monotonic counter incremented on every non-empty VT write or resize.
    pub generation: u64,
    /// Timestamp of the latest VT write or resize.
    pub last_mutation: Instant,
    /// `true` once the PTY reader observed EOF/EIO.
    pub output_eof: bool,
}

/// Extracted terminal snapshot returned by the VT worker.
#[derive(Debug)]
pub struct WorkerSnapshot {
    /// Pure-Rust terminal frame (with Kitty images only when requested).
    pub frame: TerminalFrame,
    /// Applied normalized crop rectangle.
    pub crop: CropRect,
    /// Canonical diff result evaluated against the session's 16-entry ring.
    pub diff: DiffResult,
    /// Optional scrollback plain-text lines.
    pub scrollback: Option<Vec<String>>,
    /// Active screen buffer.
    pub active_buffer: ActiveBuffer,
    /// Current terminal title.
    pub title: String,
    /// Current VT mutation generation.
    pub generation: u64,
    /// Optional pre-extraction capture admission permit transferred through
    /// VT extraction back to the caller's rasterization stage.
    pub permit: Option<OwnedSemaphorePermit>,
}

/// Lightweight session metadata returned by the VT worker for `list_sessions`.
#[derive(Debug, Clone)]
pub struct WorkerMetadata {
    /// Current viewport columns.
    pub cols: u16,
    /// Current viewport rows.
    pub rows: u16,
    /// Active buffer.
    pub active_buffer: ActiveBuffer,
    /// Current window title.
    pub title: String,
}

/// Control request dispatched from async callers to the `!Send` VT worker.
pub enum WorkerCommand {
    /// Extract a frame snapshot, evaluate diff against `since_frame_hash`,
    /// optionally include Kitty image payloads and scrollback.
    Snapshot {
        /// Optional crop specification.
        crop: Option<CropSpec>,
        /// Optional caller baseline frame hash.
        since_frame_hash: Option<String>,
        /// Whether to extract decoded Kitty image buffers.
        include_kitty_images: bool,
        /// Optional max scrollback lines to include.
        scrollback_lines: Option<usize>,
        /// Optional pre-extraction capture admission permit held across queue
        /// residency and extraction until work completes or is skipped.
        permit: Option<OwnedSemaphorePermit>,
        /// Oneshot reply channel.
        reply: oneshot::Sender<Result<WorkerSnapshot, PtyError>>,
    },
    /// Return lightweight plain text + full-viewport frame hash for `wait_for`.
    InspectTextAndHash {
        /// Oneshot reply `(plain_text, full_frame_hash)`.
        reply: oneshot::Sender<Result<(String, String), PtyError>>,
    },
    /// Return lightweight dimensions, buffer, and title metadata.
    Metadata {
        /// Oneshot reply.
        reply: oneshot::Sender<WorkerMetadata>,
    },
    /// Encode and write literal UTF-8 text or bracketed paste.
    SendText {
        /// UTF-8 payload.
        text: String,
        /// Whether to wrap in bracketed paste when mode 2004 is active.
        paste: bool,
        /// Oneshot reply returning bytes written.
        reply: oneshot::Sender<Result<usize, PtyError>>,
    },
    /// Encode and write an ordered sequence of parsed structured keys.
    SendKeys {
        /// Parsed key strokes.
        keys: Vec<ParsedKey>,
        /// Oneshot reply returning bytes written.
        reply: oneshot::Sender<Result<usize, PtyError>>,
    },
    /// Write raw pre-decoded bytes directly to the PTY writer fd.
    SendRawBytes {
        /// Raw bytes.
        bytes: Vec<u8>,
        /// Oneshot reply returning bytes written.
        reply: oneshot::Sender<Result<usize, PtyError>>,
    },
    /// Encode and write a DEC 1004 focus event (0 bytes when mode inactive).
    SendFocus {
        /// Focus direction.
        direction: FocusDirection,
        /// Oneshot reply returning bytes written.
        reply: oneshot::Sender<Result<usize, PtyError>>,
    },
    /// Encode and write a mouse event.
    SendMouse {
        /// Mouse action.
        action: MouseActionKind,
        /// Mouse button.
        button: MouseButtonKind,
        /// Modifier names.
        modifiers: Vec<String>,
        /// 0-based column.
        col: u16,
        /// 0-based row.
        row: u16,
        /// Oneshot reply returning bytes written.
        reply: oneshot::Sender<Result<usize, PtyError>>,
    },
    /// Resize the VT terminal state (after OS PTY `TIOCSWINSZ`).
    Resize {
        /// New columns.
        cols: u16,
        /// New rows.
        rows: u16,
        /// Oneshot reply.
        reply: oneshot::Sender<Result<(), PtyError>>,
    },
    /// Drain any already-accepted PTY output chunks without blocking on EOF.
    DrainAccepted {
        /// Oneshot reply returning current generation after drain.
        reply: oneshot::Sender<u64>,
    },
    /// Stop the VT worker thread after draining already-accepted output.
    Shutdown,
}

struct MailboxInner {
    pty_chunks: VecDeque<Vec<u8>>,
    pty_eof: bool,
    pty_cancelled: bool,
    commands: VecDeque<WorkerCommand>,
    shutdown: bool,
    #[cfg(test)]
    before_not_full_wait: Option<Arc<dyn Fn() + Send + Sync>>,
}

/// Shared zero-poll mailbox coordinating the cancellable PTY reader and
/// dedicated VT worker thread.
pub struct WorkerMailbox {
    capacity: usize,
    inner: Mutex<MailboxInner>,
    not_full: Condvar,
    worker_wake: Condvar,
    cancelled_flag: AtomicBool,
}

impl WorkerMailbox {
    /// Creates a bounded mailbox with `capacity` PTY chunk slots.
    #[must_use]
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity: capacity.max(1),
            inner: Mutex::new(MailboxInner {
                pty_chunks: VecDeque::with_capacity(capacity.max(1)),
                pty_eof: false,
                pty_cancelled: false,
                commands: VecDeque::new(),
                shutdown: false,
                #[cfg(test)]
                before_not_full_wait: None,
            }),
            not_full: Condvar::new(),
            worker_wake: Condvar::new(),
            cancelled_flag: AtomicBool::new(false),
        })
    }

    /// Cancels any reader blocked on a full PTY chunk queue immediately.
    pub fn cancel_pty_input(&self) {
        self.cancelled_flag.store(true, Ordering::Release);
        if let Ok(mut g) = self.inner.lock() {
            g.pty_cancelled = true;
            self.not_full.notify_all();
            self.worker_wake.notify_all();
        }
    }

    /// Returns the number of PTY output chunks currently buffered awaiting
    /// VT worker processing.
    #[must_use]
    pub fn queued_chunk_count(&self) -> usize {
        self.inner.lock().map(|g| g.pty_chunks.len()).unwrap_or(0)
    }

    /// Sends one PTY output chunk from the reader thread, waking immediately if
    /// cancelled during teardown.
    pub fn send_pty_chunk(&self, chunk: Vec<u8>) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        while g.pty_chunks.len() >= self.capacity && !g.pty_cancelled {
            #[cfg(test)]
            if let Some(hook) = g.before_not_full_wait.as_ref() {
                hook();
            }
            let Ok(next) = self.not_full.wait(g) else {
                return false;
            };
            g = next;
        }
        if g.pty_cancelled {
            return false;
        }
        g.pty_chunks.push_back(chunk);
        self.worker_wake.notify_one();
        true
    }

    /// Marks PTY reader EOF without discarding already-accepted chunks.
    pub fn mark_pty_eof(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.pty_eof = true;
            self.worker_wake.notify_one();
        }
    }

    /// Enqueues a control command for the VT worker thread.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::SessionClosed`] if the worker has shut down.
    pub fn send_command(&self, cmd: WorkerCommand) -> Result<(), PtyError> {
        let mut g = self.inner.lock().map_err(|_| {
            PtyError::SessionClosed("worker mailbox poisoned".into())
        })?;
        if g.shutdown {
            return Err(PtyError::SessionClosed("VT worker shut down".into()));
        }
        if matches!(cmd, WorkerCommand::Shutdown) {
            g.shutdown = true;
        }
        g.commands.push_back(cmd);
        self.worker_wake.notify_one();
        Ok(())
    }

    /// Requests immediate VT worker shutdown.
    pub fn request_shutdown(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.shutdown = true;
            g.commands.push_back(WorkerCommand::Shutdown);
            self.worker_wake.notify_all();
        }
    }
}

/// Joinable thread handle supporting external deadline-bounded waiting.
pub struct TimedThread {
    join: Mutex<Option<JoinHandle<()>>>,
    done: Arc<(Mutex<bool>, Condvar)>,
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

impl TimedThread {
    /// Spawns a named OS thread wrapped in [`TimedThread`].
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if OS thread creation fails.
    pub fn spawn<F>(name: String, body: F) -> std::io::Result<Self>
    where
        F: FnOnce() + Send + 'static,
    {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let done_t = Arc::clone(&done);
        let handle = thread::Builder::new().name(name).spawn(move || {
            let _guard = DoneGuard(done_t);
            body();
        })?;
        Ok(Self {
            join: Mutex::new(Some(handle)),
            done,
        })
    }

    /// Externally waits up to `deadline` for the thread to finish and joins
    /// it. Returns `true` if joined cleanly within `deadline`.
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
            && let Some(h) = jg.take()
        {
            let _ = h.join();
        }
        finished
    }

    /// Returns a clone of the completion condvar pair for detached unresolved
    /// slot retention when a helper exceeds the teardown deadline.
    #[must_use]
    pub fn done_signal(&self) -> Arc<(Mutex<bool>, Condvar)> {
        Arc::clone(&self.done)
    }
}

/// Spawns the cancellable PTY reader thread owning `reader` exclusively.
///
/// # Errors
///
/// Returns an `io::Error` if OS thread creation fails.
pub fn spawn_pty_reader_thread(
    session_label: &str,
    mut reader: PlatformPtyReader,
    cancel: Arc<PlatformCancel>,
    mailbox: Arc<WorkerMailbox>,
) -> std::io::Result<TimedThread> {
    TimedThread::spawn(format!("intuitor-rd-{session_label}"), move || {
        let mut buf = [0u8; 8192];
        let mut discarding = false;
        loop {
            match reader.read_cancellable(&cancel, &mut buf) {
                PollRead::Data(n) => {
                    if !discarding
                        && !mailbox.send_pty_chunk(buf[..n].to_vec())
                    {
                        if reader.should_drain_on_mailbox_cancel() {
                            discarding = true;
                        } else {
                            break;
                        }
                    }
                },
                PollRead::Eof | PollRead::Error(_) => {
                    mailbox.mark_pty_eof();
                    break;
                },
                PollRead::Cancelled => {
                    break;
                },
            }
        }
    })
}

/// Initialization arguments for the dedicated `!Send` VT worker thread.
pub struct VtWorkerConfig {
    /// Short session label for thread naming.
    pub session_label: String,
    /// Initial terminal columns.
    pub cols: u16,
    /// Initial terminal rows.
    pub rows: u16,
    /// Active font cell pixel metrics.
    pub cell_metrics: CellMetrics,
    /// Active terminal color scheme.
    pub scheme: ColorScheme,
    /// Per-session runtime capability toggles.
    pub capabilities: VtCapabilities,
    /// Owned pollable writer handle shared with `on_pty_write` and caller
    /// writes.
    pub writer: Arc<PlatformPtyWriter>,
    /// Shared session cancel signal unblocking stalled writes on teardown.
    pub cancel: Arc<PlatformCancel>,
    /// Shared reader/command mailbox.
    pub mailbox: Arc<WorkerMailbox>,
    /// Broadcast channel for monotonic VT activity mutations.
    pub activity_tx: watch::Sender<VtActivityState>,
}

/// Spawns the dedicated `!Send` VT worker thread and waits for synchronous
/// `VtEngine` initialization (so pre-output hardening is guaranteed active
/// BEFORE child launch or output consumption).
///
/// # Errors
///
/// Returns [`PtyError::Vt`] if `VtEngine::new` or OS thread spawn fails.
pub fn spawn_vt_worker_thread(
    config: VtWorkerConfig,
) -> Result<TimedThread, PtyError> {
    let (init_tx, init_rx) =
        std::sync::mpsc::sync_channel::<Result<(), VtError>>(1);
    let name = format!("intuitor-vt-{}", config.session_label);
    let thread = TimedThread::spawn(name, move || {
        let writer_cb = Arc::clone(&config.writer);
        let cancel_cb = Arc::clone(&config.cancel);
        let engine = match VtEngine::new(
            config.cols,
            config.rows,
            config.cell_metrics,
            config.scheme,
            config.capabilities,
            move |data| {
                let _ = writer_cb.write_cancellable(
                    &cancel_cb,
                    data,
                    PTY_REPLY_WRITE_TIMEOUT,
                );
            },
        ) {
            Ok(e) => {
                let _ = init_tx.send(Ok(()));
                e
            },
            Err(err) => {
                let _ = init_tx.send(Err(err));
                return;
            },
        };
        run_vt_worker_loop(
            engine,
            config.writer,
            config.cancel,
            config.mailbox,
            config.activity_tx,
        );
    })
    .map_err(|e| PtyError::Internal(format!("spawn VT worker failed: {e}")))?;

    match init_rx.recv() {
        Ok(Ok(())) => Ok(thread),
        Ok(Err(vt_err)) => Err(PtyError::Vt(vt_err)),
        Err(_) => Err(PtyError::Internal(
            "VT worker exited before initialization".to_string(),
        )),
    }
}

fn run_vt_worker_loop(
    mut engine: VtEngine,
    writer: Arc<PlatformPtyWriter>,
    cancel: Arc<PlatformCancel>,
    mailbox: Arc<WorkerMailbox>,
    activity_tx: watch::Sender<VtActivityState>,
) {
    let mut generation: u64 = 0;
    let mut last_mutation = Instant::now();
    let mut output_eof = false;

    loop {
        let (chunks, eof_now, cmd) = {
            let Ok(mut g) = mailbox.inner.lock() else {
                break;
            };
            while g.pty_chunks.is_empty()
                && g.commands.is_empty()
                && !(g.pty_eof && !output_eof)
                && !g.shutdown
            {
                let Ok(next) = mailbox.worker_wake.wait(g) else {
                    return;
                };
                g = next;
            }
            let drained: Vec<Vec<u8>> = g.pty_chunks.drain(..).collect();
            if !drained.is_empty() {
                mailbox.not_full.notify_all();
            }
            let eof_flag = g.pty_eof;
            let next_cmd = g.commands.pop_front();
            let shutting_down = g.shutdown && next_cmd.is_none();
            if shutting_down && drained.is_empty() {
                break;
            }
            (drained, eof_flag, next_cmd)
        };

        let mut activity_changed = false;
        for chunk in chunks {
            if !chunk.is_empty() {
                engine.write_pty_bytes(&chunk);
                generation = generation.saturating_add(1);
                last_mutation = Instant::now();
                activity_changed = true;
            }
        }
        if eof_now && !output_eof {
            output_eof = true;
            activity_changed = true;
        }
        if activity_changed {
            let _ = activity_tx.send(VtActivityState {
                generation,
                last_mutation,
                output_eof,
            });
        }

        let Some(command) = cmd else {
            continue;
        };
        match command {
            WorkerCommand::Snapshot {
                crop,
                since_frame_hash,
                include_kitty_images,
                scrollback_lines,
                permit,
                reply,
            } => {
                if reply.is_closed() {
                    drop(permit);
                    continue;
                }
                let res = handle_snapshot(
                    &mut engine,
                    crop,
                    since_frame_hash.as_deref(),
                    include_kitty_images,
                    scrollback_lines,
                    generation,
                    permit,
                );
                let _ = reply.send(res);
            },
            WorkerCommand::InspectTextAndHash { reply } => {
                if reply.is_closed() {
                    continue;
                }
                let res = engine
                    .extract_frame(false)
                    .map_err(PtyError::Vt)
                    .map(|frame| {
                        let crop = full_viewport_rect(&frame);
                        let fp = compute_fingerprint(&frame, crop);
                        (frame.plain_text(), fp.frame_hash)
                    });
                let _ = reply.send(res);
            },
            WorkerCommand::Metadata { reply } => {
                let (cols, rows) = engine.dimensions();
                let _ = reply.send(WorkerMetadata {
                    cols,
                    rows,
                    active_buffer: engine.active_buffer(),
                    title: engine.title(),
                });
            },
            WorkerCommand::SendText { text, paste, reply } => {
                let encoded = engine.encode_text(&text, paste);
                let res = write_to_pty(&writer, &cancel, &encoded);
                let _ = reply.send(res);
            },
            WorkerCommand::SendKeys { keys, reply } => {
                let mut total = 0usize;
                let mut err = None;
                for key in keys {
                    match engine.encode_key(key) {
                        Ok(bytes) => {
                            match write_to_pty(&writer, &cancel, &bytes) {
                                Ok(n) => total += n,
                                Err(e) => {
                                    err = Some(e);
                                    break;
                                },
                            }
                        },
                        Err(e) => {
                            err = Some(PtyError::Vt(e));
                            break;
                        },
                    }
                }
                let _ = reply.send(match err {
                    Some(e) => Err(e),
                    None => Ok(total),
                });
            },
            WorkerCommand::SendRawBytes { bytes, reply } => {
                let _ = reply.send(write_to_pty(&writer, &cancel, &bytes));
            },
            WorkerCommand::SendFocus { direction, reply } => {
                let res = match engine.encode_focus(direction) {
                    Ok(bytes) if bytes.is_empty() => Ok(0),
                    Ok(bytes) => write_to_pty(&writer, &cancel, &bytes),
                    Err(e) => Err(PtyError::Vt(e)),
                };
                let _ = reply.send(res);
            },
            WorkerCommand::SendMouse {
                action,
                button,
                modifiers,
                col,
                row,
                reply,
            } => {
                let res = match engine
                    .encode_mouse(action, button, &modifiers, col, row)
                {
                    Ok(bytes) if bytes.is_empty() => Ok(0),
                    Ok(bytes) => write_to_pty(&writer, &cancel, &bytes),
                    Err(e) => Err(PtyError::Vt(e)),
                };
                let _ = reply.send(res);
            },
            WorkerCommand::Resize { cols, rows, reply } => {
                let res = engine.resize(cols, rows).map_err(PtyError::Vt);
                if res.is_ok() {
                    generation = generation.saturating_add(1);
                    last_mutation = Instant::now();
                    let _ = activity_tx.send(VtActivityState {
                        generation,
                        last_mutation,
                        output_eof,
                    });
                }
                let _ = reply.send(res);
            },
            WorkerCommand::DrainAccepted { reply } => {
                let _ = reply.send(generation);
            },
            WorkerCommand::Shutdown => {
                break;
            },
        }
    }
}

fn handle_snapshot(
    engine: &mut VtEngine,
    crop_spec: Option<CropSpec>,
    since_frame_hash: Option<&str>,
    include_kitty_images: bool,
    scrollback_lines: Option<usize>,
    generation: u64,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<WorkerSnapshot, PtyError> {
    let frame = engine
        .extract_frame(include_kitty_images)
        .map_err(PtyError::Vt)?;
    let crop = match crop_spec {
        Some(spec) => spec.resolve(&frame).map_err(PtyError::Capture)?,
        None => full_viewport_rect(&frame),
    };
    let fp = compute_fingerprint(&frame, crop);
    let diff = engine
        .baseline_ring_mut()
        .evaluate_and_record(fp, since_frame_hash);
    let scrollback = scrollback_lines.map(|n| engine.extract_scrollback(n));
    let active_buffer = frame.active_buffer;
    let title = frame.title.clone();
    Ok(WorkerSnapshot {
        frame,
        crop,
        diff,
        scrollback,
        active_buffer,
        title,
        generation,
        permit,
    })
}

fn write_to_pty(
    writer: &PlatformPtyWriter,
    cancel: &PlatformCancel,
    bytes: &[u8],
) -> Result<usize, PtyError> {
    if bytes.is_empty() {
        return Ok(0);
    }
    writer
        .write_cancellable(cancel, bytes, PTY_CALLER_WRITE_TIMEOUT)
        .map_err(|e| PtyError::Io(format!("PTY write failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_blocked_sender_wakes_immediately_on_cancel_without_lost_notify()
    {
        let mailbox = WorkerMailbox::new(4);
        for i in 0..4u8 {
            assert!(mailbox.send_pty_chunk(vec![i]));
        }
        assert_eq!(mailbox.queued_chunk_count(), 4);

        let waiting = Arc::new((Mutex::new(false), Condvar::new()));
        let waiting_hook = Arc::clone(&waiting);
        mailbox.inner.lock().unwrap().before_not_full_wait =
            Some(Arc::new(move || {
                let (lock, cvar) = &*waiting_hook;
                if let Ok(mut g) = lock.lock() {
                    *g = true;
                    cvar.notify_all();
                }
            }));

        let mb_sender = Arc::clone(&mailbox);
        let sender = thread::spawn(move || mb_sender.send_pty_chunk(vec![99]));

        let (lock, cvar) = &*waiting;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut g = lock.lock().unwrap();
        while !*g {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "sender never entered not_full.wait");
            let (next, _) = cvar.wait_timeout(g, rem).unwrap();
            g = next;
        }
        drop(g);

        // Acquires the same `inner` mutex before signaling `not_full`, so the
        // notification cannot be lost between the hook and `not_full.wait`.
        mailbox.cancel_pty_input();

        let accepted = sender.join().expect("sender thread must exit cleanly");
        assert!(
            !accepted,
            "cancelled blocked send_pty_chunk must return false"
        );
    }
}
