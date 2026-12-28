//! Capture and single-deadline teardown operations on [`SessionManager`].

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use regex::RegexBuilder;
use uuid::Uuid;

use crate::capture::{CaptureAdmission, encode_image, rasterize_frame};

use super::PtyError;
use super::manager::{PendingLaunch, SessionEntry, SessionManager};
use super::manager_teardown::close_session_blocking;
use super::platform::{ChildExitStatus, LaunchDelivery, SignalKind};
use super::slots::SlotBucket;
use super::types::{
    CaptureRequest, CapturedSnapshot, CloseOutcome, ImageDelivery,
    MAX_WAIT_TIMEOUT_MS, RenderedImageMeta, WaitCondition, WaitOutcome,
    extract_styled_cells,
};
use super::wait::{
    apply_optional_settle, drain_accepted_output, drain_accepted_output_until,
    request_worker_snapshot, wait_for_exit_loop, wait_for_predicate_loop,
    wait_for_quiescence_loop,
};

/// Maximum compiled regex size for `wait_for(condition = "regex")`.
const WAIT_REGEX_SIZE_LIMIT: usize = 1_048_576;

impl SessionManager {
    /// Event-driven wait for `quiet`, `text`, `regex`, `change`, or `exit`
    /// with optional trailing `settle_ms` quiescence and bounded `timeout_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::InvalidParams`] on out-of-range `timeout_ms` or
    /// invalid regex syntax, or [`PtyError::SessionNotFound`].
    pub async fn wait_for(
        &self,
        session_id: Uuid,
        condition: WaitCondition,
        timeout_ms: u64,
        settle_ms: Option<u64>,
    ) -> Result<WaitOutcome, PtyError> {
        if timeout_ms > MAX_WAIT_TIMEOUT_MS {
            return Err(PtyError::InvalidParams(format!(
                "timeout_ms {timeout_ms} exceeds maximum {MAX_WAIT_TIMEOUT_MS}"
            )));
        }
        let compiled_regex = match &condition {
            WaitCondition::Regex { pattern } => Some(
                RegexBuilder::new(pattern)
                    .size_limit(WAIT_REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|e| {
                        PtyError::InvalidParams(format!(
                            "invalid wait_for regex: {e}"
                        ))
                    })?,
            ),
            _ => None,
        };

        let entry = self.get_session(session_id)?;
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let mut act_rx = entry.activity_rx.clone();
        let mut life_rx = entry.lifecycle_rx.clone();

        let (matched, quiesced) = match &condition {
            WaitCondition::Quiet { quiet_ms } => {
                let q = wait_for_quiescence_loop(
                    &entry.mailbox,
                    &mut act_rx,
                    &mut life_rx,
                    Duration::from_millis(*quiet_ms),
                    deadline,
                )
                .await;
                (q, q)
            },
            WaitCondition::Exit => {
                let exited = wait_for_exit_loop(&mut life_rx, deadline).await;
                let drained = if exited {
                    drain_accepted_output_until(&entry.mailbox, deadline)
                        .await
                        .ok()
                        .flatten()
                        .is_some()
                } else {
                    false
                };
                (exited, drained)
            },
            WaitCondition::Text { needle } => {
                let found = wait_for_predicate_loop(
                    &entry.mailbox,
                    &mut act_rx,
                    &mut life_rx,
                    deadline,
                    |text, _| text.contains(needle.as_str()),
                )
                .await?;
                let q = if found {
                    apply_optional_settle(
                        &entry.mailbox,
                        &mut act_rx,
                        &mut life_rx,
                        settle_ms,
                        deadline,
                    )
                    .await
                } else {
                    false
                };
                (found, q)
            },
            WaitCondition::Regex { .. } => {
                let re = compiled_regex.as_ref().expect("compiled regex");
                let found = wait_for_predicate_loop(
                    &entry.mailbox,
                    &mut act_rx,
                    &mut life_rx,
                    deadline,
                    |text, _| re.is_match(text),
                )
                .await?;
                let q = if found {
                    apply_optional_settle(
                        &entry.mailbox,
                        &mut act_rx,
                        &mut life_rx,
                        settle_ms,
                        deadline,
                    )
                    .await
                } else {
                    false
                };
                (found, q)
            },
            WaitCondition::Change { since_frame_hash } => {
                let found = wait_for_predicate_loop(
                    &entry.mailbox,
                    &mut act_rx,
                    &mut life_rx,
                    deadline,
                    |_, hash| hash != since_frame_hash.as_str(),
                )
                .await?;
                let q = if found {
                    apply_optional_settle(
                        &entry.mailbox,
                        &mut act_rx,
                        &mut life_rx,
                        settle_ms,
                        deadline,
                    )
                    .await
                } else {
                    false
                };
                (found, q)
            },
        };

        let life = *life_rx.borrow();
        Ok(WaitOutcome {
            matched,
            quiesced,
            alive: life.alive,
            exit_status: life
                .exit_status
                .and_then(ChildExitStatus::as_numeric),
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Captures a grounded snapshot and optionally rasterizes/encodes/caches a
    /// screenshot under pre-extraction admission control.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError`] on missing session, invalid crop, resource budget
    /// refusal, inline limit overflow, or cache safety failure.
    pub async fn capture_session(
        &self,
        session_id: Uuid,
        req: CaptureRequest,
    ) -> Result<CapturedSnapshot, PtyError> {
        let entry = self.get_session(session_id)?;
        let wants_image = req.delivery != ImageDelivery::None;
        let permit = if wants_image {
            Some(
                self.admission
                    .acquire_permit()
                    .await
                    .map_err(PtyError::Capture)?,
            )
        } else {
            None
        };

        let life = *entry.lifecycle_rx.borrow();
        if !life.alive {
            let _ = drain_accepted_output(&entry.mailbox).await;
        }
        let act = *entry.activity_rx.borrow();
        let mut snap = request_worker_snapshot(
            &entry.mailbox,
            req.crop,
            req.since_frame_hash.clone(),
            wants_image,
            req.include_scrollback,
            permit,
        )
        .await?;

        let crop_rect = snap.crop;
        let pixel_width = u32::from(crop_rect.width) * snap.frame.cell_width;
        let pixel_height =
            u32::from(crop_rect.height) * snap.frame.cell_height;
        let text = snap.frame.plain_text_in_rect(
            crop_rect.col,
            crop_rect.row,
            crop_rect.width,
            crop_rect.height,
        );
        let styles = req
            .include_styles
            .then(|| extract_styled_cells(&snap.frame, crop_rect));

        let should_render =
            wants_image && !(req.skip_if_unchanged && !snap.diff.changed);
        let mut cached_artifact = None;
        let mut inline_image = None;
        let mut inline_omitted_reason = None;
        let mut rendered_meta = None;

        if should_render {
            let held_permit = snap
                .permit
                .take()
                .expect("permit transferred through snapshot");
            let fonts = Arc::clone(&self.fonts);
            let frame_for_worker = snap.frame.clone();
            let capture_bytes_max = self.capture_bytes_max;
            let format = req.format;
            let encoded = CaptureAdmission::run_blocking_with_permit(
                held_permit,
                move || {
                    let img = rasterize_frame(
                        &frame_for_worker,
                        crop_rect,
                        &fonts,
                        capture_bytes_max,
                    )?;
                    encode_image(&img, format)
                },
            )
            .await
            .map_err(PtyError::Capture)?;

            rendered_meta = Some(RenderedImageMeta {
                format: encoded.format,
                mime_type: encoded.format.mime_type(),
                byte_length: encoded.bytes.len(),
                sha256: encoded.sha256.clone(),
            });

            match req.delivery {
                ImageDelivery::None => {},
                ImageDelivery::File => {
                    let seq =
                        entry.capture_seq.fetch_add(1, Ordering::AcqRel) + 1;
                    let art = self
                        .cache
                        .store(
                            session_id,
                            seq,
                            encoded.format,
                            &encoded.sha256,
                            &encoded.bytes,
                        )
                        .map_err(PtyError::Capture)?;
                    cached_artifact = Some(art);
                },
                ImageDelivery::Inline => {
                    if encoded.bytes.len() > self.inline_bytes_max {
                        return Err(PtyError::InlineLimitExceeded {
                            byte_length: encoded.bytes.len(),
                            inline_bytes_max: self.inline_bytes_max,
                        });
                    }
                    inline_image = Some(encoded);
                },
                ImageDelivery::Both => {
                    let seq =
                        entry.capture_seq.fetch_add(1, Ordering::AcqRel) + 1;
                    let art = self
                        .cache
                        .store(
                            session_id,
                            seq,
                            encoded.format,
                            &encoded.sha256,
                            &encoded.bytes,
                        )
                        .map_err(PtyError::Capture)?;
                    cached_artifact = Some(art);
                    if encoded.bytes.len() <= self.inline_bytes_max {
                        inline_image = Some(encoded);
                    } else {
                        inline_omitted_reason =
                            Some("inline_limit_exceeded".to_string());
                    }
                },
            }
        }

        Ok(CapturedSnapshot {
            session_id,
            alive: life.alive,
            exit_status: life
                .exit_status
                .and_then(ChildExitStatus::as_numeric),
            output_eof: act.output_eof,
            active_buffer: snap.active_buffer,
            title: snap.title,
            quiesced: req.quiesced,
            cols: snap.frame.cols,
            rows: snap.frame.rows,
            cell_width: snap.frame.cell_width,
            cell_height: snap.frame.cell_height,
            pixel_width,
            pixel_height,
            cursor: snap.frame.cursor,
            selection: snap.frame.selections,
            crop: req.crop.map(|_| crop_rect),
            frame_hash: snap.diff.frame_hash,
            changed: snap.diff.changed,
            baseline_known: snap.diff.baseline_known,
            dirty_rows: snap.diff.dirty_rows,
            text,
            scrollback: snap.scrollback,
            styles,
            cached_artifact,
            inline_image,
            inline_omitted_reason,
            rendered_meta,
        })
    }

    /// Terminates a session (or reaps a retained exited session) under one
    /// shared overall deadline, enforcing external thread joining and
    /// preserving orthogonal outcomes.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::SessionNotFound`] if `session_id` is unknown.
    pub async fn close_session(
        &self,
        session_id: Uuid,
        signal: SignalKind,
        timeout_override_ms: Option<u64>,
    ) -> Result<CloseOutcome, PtyError> {
        let entry = self
            .registry
            .lock()
            .expect("registry lock")
            .sessions
            .remove(&session_id)
            .ok_or(PtyError::SessionNotFound(session_id))?;

        let budget_ms = timeout_override_ms
            .map(|ms| ms.min(self.shutdown_timeout_ms))
            .unwrap_or(self.shutdown_timeout_ms);
        let deadline = Instant::now() + Duration::from_millis(budget_ms);

        if let Ok(mut guard) = entry.permit.lock()
            && let Some(p) = guard.as_mut()
        {
            p.transition(SlotBucket::Closing);
        }

        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let (outcome, deferred) =
                close_session_blocking(entry, signal, deadline);
            let _ = tx.send(outcome);
            if let Some(cleanup) = deferred {
                cleanup.finish();
            }
        });
        rx.await.map_err(|_| {
            PtyError::Internal("close_session task exited unexpectedly".into())
        })
    }

    /// Atomically closes spawn admission, cancels all in-flight pending
    /// launches, and tears down all published sessions concurrently against
    /// ONE shared absolute shutdown deadline.
    pub async fn shutdown_all(&self) {
        let deadline =
            Instant::now() + Duration::from_millis(self.shutdown_timeout_ms);
        let (entries, pending): (
            Vec<Arc<SessionEntry>>,
            Vec<Arc<PendingLaunch>>,
        ) = {
            let mut reg = self.registry.lock().expect("registry lock");
            reg.shutting_down = true;
            self.shutting_down_flag.store(true, Ordering::Release);
            reg.shutdown_deadline = Some(deadline);
            let entries = reg.sessions.drain().map(|(_, e)| e).collect();
            let pending: Vec<Arc<PendingLaunch>> =
                reg.pending_launches.values().cloned().collect();
            for p in &pending {
                if let Ok(mut d) = p.delivery.lock()
                    && matches!(*d, LaunchDelivery::InProgress)
                {
                    *d = LaunchDelivery::CancelledByCaller;
                    p.cancel.trigger();
                }
            }
            (entries, pending)
        };

        let mut waiters = Vec::with_capacity(entries.len() + pending.len());
        for entry in entries {
            if let Ok(mut guard) = entry.permit.lock()
                && let Some(p) = guard.as_mut()
            {
                p.transition(SlotBucket::Closing);
            }
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let (_, deferred) = close_session_blocking(
                    entry,
                    SignalKind::SigTerm,
                    deadline,
                );
                let _ = tx.send(());
                if let Some(cleanup) = deferred {
                    cleanup.finish();
                }
            });
            waiters.push(rx);
        }
        for launch in pending {
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let (lock, cvar) = &*launch.done;
                if let Ok(mut finished) = lock.lock() {
                    while !*finished {
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        let Ok((next, _)) =
                            cvar.wait_timeout(finished, deadline - now)
                        else {
                            break;
                        };
                        finished = next;
                    }
                }
                let _ = tx.send(());
            });
            waiters.push(rx);
        }
        for rx in waiters {
            let _ = rx.await;
        }
    }
}
