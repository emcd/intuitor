//! Event-driven quiescence and condition waiting helpers over VT activity and
//! independent child-lifecycle watch channels.

use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, oneshot, watch};

use crate::capture::CropSpec;

use super::PtyError;
use super::lifecycle::ChildLifecycleState;
use super::worker::{
    VtActivityState, WorkerCommand, WorkerMailbox, WorkerMetadata,
    WorkerSnapshot,
};

const POST_EXIT_EOF_WINDOW: Duration = Duration::from_millis(200);

async fn await_bounded_eof_opportunity(
    act_rx: &mut watch::Receiver<VtActivityState>,
    flush_deadline: Instant,
) {
    while !act_rx.borrow().output_eof {
        if Instant::now() >= flush_deadline {
            break;
        }
        match tokio::time::timeout_at(
            tokio::time::Instant::from_std(flush_deadline),
            act_rx.changed(),
        )
        .await
        {
            Ok(Ok(())) => {},
            Ok(Err(_)) | Err(_) => break,
        }
    }
}

pub(super) async fn wait_for_quiescence_loop(
    mailbox: &WorkerMailbox,
    act_rx: &mut watch::Receiver<VtActivityState>,
    life_rx: &mut watch::Receiver<ChildLifecycleState>,
    quiet_window: Duration,
    deadline: Instant,
) -> bool {
    loop {
        if !life_rx.borrow().alive {
            let eof_deadline = deadline
                .min(Instant::now() + quiet_window.min(POST_EXIT_EOF_WINDOW));
            await_bounded_eof_opportunity(act_rx, eof_deadline).await;
            return drain_accepted_output_until(mailbox, deadline)
                .await
                .ok()
                .flatten()
                .is_some();
        }
        let last_mut = act_rx.borrow().last_mutation;
        let quiet_target = last_mut + quiet_window;
        let now = Instant::now();
        if now >= quiet_target {
            return true;
        }
        if now >= deadline {
            return false;
        }
        let sleep_until = quiet_target.min(deadline);
        tokio::select! {
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(sleep_until)) => {
                if Instant::now() >= act_rx.borrow().last_mutation + quiet_window {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
            }
            res = act_rx.changed() => {
                if res.is_err() {
                    return true;
                }
            }
            res = life_rx.changed() => {
                if res.is_err() {
                    return true;
                }
                if !life_rx.borrow().alive {
                    let eof_deadline = deadline.min(
                        Instant::now() + quiet_window.min(POST_EXIT_EOF_WINDOW),
                    );
                    await_bounded_eof_opportunity(act_rx, eof_deadline).await;
                    return drain_accepted_output_until(mailbox, deadline)
                        .await
                        .ok()
                        .flatten()
                        .is_some();
                }
            }
        }
    }
}

pub(super) async fn wait_for_exit_loop(
    life_rx: &mut watch::Receiver<ChildLifecycleState>,
    deadline: Instant,
) -> bool {
    loop {
        if !life_rx.borrow().alive {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                return !life_rx.borrow().alive;
            }
            res = life_rx.changed() => {
                if res.is_err() || !life_rx.borrow().alive {
                    return true;
                }
            }
        }
    }
}

pub(super) async fn wait_for_predicate_loop<F>(
    mailbox: &WorkerMailbox,
    act_rx: &mut watch::Receiver<VtActivityState>,
    life_rx: &mut watch::Receiver<ChildLifecycleState>,
    deadline: Instant,
    predicate: F,
) -> Result<bool, PtyError>
where
    F: Fn(&str, &str) -> bool,
{
    loop {
        let Some((text, hash)) =
            inspect_text_and_hash_until(mailbox, deadline).await?
        else {
            return Ok(false);
        };
        if predicate(&text, &hash) {
            return Ok(true);
        }
        if !life_rx.borrow().alive {
            let eof_deadline =
                deadline.min(Instant::now() + POST_EXIT_EOF_WINDOW);
            await_bounded_eof_opportunity(act_rx, eof_deadline).await;
            let _ = drain_accepted_output_until(mailbox, deadline).await;
            let Some((final_text, final_hash)) =
                inspect_text_and_hash_until(mailbox, deadline).await?
            else {
                return Ok(false);
            };
            return Ok(predicate(&final_text, &final_hash));
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        tokio::select! {
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                return Ok(false);
            }
            res = act_rx.changed() => {
                if res.is_err() {
                    return Ok(false);
                }
            }
            res = life_rx.changed() => {
                if res.is_err() {
                    return Ok(false);
                }
            }
        }
    }
}

pub(super) async fn apply_optional_settle(
    mailbox: &WorkerMailbox,
    act_rx: &mut watch::Receiver<VtActivityState>,
    life_rx: &mut watch::Receiver<ChildLifecycleState>,
    settle_ms: Option<u64>,
    deadline: Instant,
) -> bool {
    match settle_ms {
        Some(ms) if ms > 0 => {
            wait_for_quiescence_loop(
                mailbox,
                act_rx,
                life_rx,
                Duration::from_millis(ms),
                deadline,
            )
            .await
        },
        _ => true,
    }
}

pub(super) async fn drain_accepted_output(
    mailbox: &WorkerMailbox,
) -> Result<u64, PtyError> {
    let (tx, rx) = oneshot::channel();
    mailbox.send_command(WorkerCommand::DrainAccepted { reply: tx })?;
    rx.await.map_err(|_| {
        PtyError::SessionClosed("worker dropped drain reply".into())
    })
}

pub(super) async fn drain_accepted_output_until(
    mailbox: &WorkerMailbox,
    deadline: Instant,
) -> Result<Option<u64>, PtyError> {
    if Instant::now() >= deadline {
        return Ok(None);
    }
    let (tx, rx) = oneshot::channel();
    mailbox.send_command(WorkerCommand::DrainAccepted { reply: tx })?;
    match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), rx)
        .await
    {
        Ok(Ok(generation)) => Ok(Some(generation)),
        Ok(Err(_)) => {
            Err(PtyError::SessionClosed("worker dropped drain reply".into()))
        },
        Err(_) => Ok(None),
    }
}

pub(super) async fn query_worker_metadata(
    mailbox: &WorkerMailbox,
) -> Result<WorkerMetadata, PtyError> {
    let (tx, rx) = oneshot::channel();
    mailbox.send_command(WorkerCommand::Metadata { reply: tx })?;
    rx.await.map_err(|_| {
        PtyError::SessionClosed("worker dropped meta reply".into())
    })
}

pub(super) async fn query_worker_metadata_until(
    mailbox: &WorkerMailbox,
    deadline: Instant,
) -> Result<Option<WorkerMetadata>, PtyError> {
    if Instant::now() >= deadline {
        return Ok(None);
    }
    let (tx, rx) = oneshot::channel();
    mailbox.send_command(WorkerCommand::Metadata { reply: tx })?;
    match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), rx)
        .await
    {
        Ok(Ok(meta)) => Ok(Some(meta)),
        Ok(Err(_)) => {
            Err(PtyError::SessionClosed("worker dropped meta reply".into()))
        },
        Err(_) => Ok(None),
    }
}

pub(super) async fn inspect_text_and_hash_until(
    mailbox: &WorkerMailbox,
    deadline: Instant,
) -> Result<Option<(String, String)>, PtyError> {
    if Instant::now() >= deadline {
        return Ok(None);
    }
    let (tx, rx) = oneshot::channel();
    mailbox.send_command(WorkerCommand::InspectTextAndHash { reply: tx })?;
    match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), rx)
        .await
    {
        Ok(Ok(res)) => res.map(Some),
        Ok(Err(_)) => Err(PtyError::SessionClosed(
            "worker dropped inspect reply".into(),
        )),
        Err(_) => Ok(None),
    }
}

pub(super) async fn request_worker_snapshot(
    mailbox: &WorkerMailbox,
    crop: Option<CropSpec>,
    since_frame_hash: Option<String>,
    include_kitty_images: bool,
    scrollback_lines: Option<usize>,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<WorkerSnapshot, PtyError> {
    let (tx, rx) = oneshot::channel();
    mailbox.send_command(WorkerCommand::Snapshot {
        crop,
        since_frame_hash,
        include_kitty_images,
        scrollback_lines,
        permit,
        reply: tx,
    })?;
    rx.await.map_err(|_| {
        PtyError::SessionClosed("worker dropped snap reply".into())
    })?
}
