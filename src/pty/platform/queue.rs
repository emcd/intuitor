//! Bounded MPSC-style queue whose blocked `send` wakes immediately upon
//! `cancel()`, preventing a full reader-to-VT channel from stalling teardown.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Error returned when sending to a [`CancellableQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueSendError {
    /// Queue was cancelled during teardown or shutdown.
    Cancelled,
}

/// Error returned when receiving from a [`CancellableQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueRecvError {
    /// Timed out before an item arrived.
    Timeout,
    /// Queue was closed/cancelled and is completely drained.
    Closed,
}

#[derive(Debug)]
struct QueueInner<T> {
    buf: VecDeque<T>,
    cancelled: bool,
    eof: bool,
}

/// Bounded MPSC-style queue whose blocked `send` wakes IMMEDIATELY upon
/// `cancel()`, preventing a full reader-to-VT channel from stalling teardown.
#[derive(Debug)]
pub struct CancellableQueue<T> {
    capacity: usize,
    inner: Mutex<QueueInner<T>>,
    not_full: Condvar,
    not_empty: Condvar,
    cancelled_flag: AtomicBool,
}

impl<T> CancellableQueue<T> {
    /// Creates a bounded cancellable queue holding up to `capacity` items.
    #[must_use]
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity: capacity.max(1),
            inner: Mutex::new(QueueInner {
                buf: VecDeque::with_capacity(capacity.max(1)),
                cancelled: false,
                eof: false,
            }),
            not_full: Condvar::new(),
            not_empty: Condvar::new(),
            cancelled_flag: AtomicBool::new(false),
        })
    }

    /// Cancels all blocked senders immediately and signals closure once
    /// drained.
    pub fn cancel(&self) {
        self.cancelled_flag.store(true, Ordering::Release);
        if let Ok(mut guard) = self.inner.lock() {
            guard.cancelled = true;
            self.not_full.notify_all();
            self.not_empty.notify_all();
        }
    }

    /// Marks the producer side finished (EOF) without discarding already
    /// accepted queued items.
    pub fn close_sender(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.eof = true;
            self.not_empty.notify_all();
        }
    }

    /// Reports whether cancellation has been triggered.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled_flag.load(Ordering::Acquire)
    }

    /// Sends `item`, blocking while full unless `cancel()` is triggered.
    ///
    /// # Errors
    ///
    /// Returns [`QueueSendError::Cancelled`] immediately when cancelled.
    pub fn send_cancellable(&self, item: T) -> Result<(), QueueSendError> {
        let mut guard =
            self.inner.lock().map_err(|_| QueueSendError::Cancelled)?;
        while guard.buf.len() >= self.capacity && !guard.cancelled {
            guard = self
                .not_full
                .wait(guard)
                .map_err(|_| QueueSendError::Cancelled)?;
        }
        if guard.cancelled {
            return Err(QueueSendError::Cancelled);
        }
        guard.buf.push_back(item);
        self.not_empty.notify_one();
        Ok(())
    }

    /// Non-blocking pop of one already-accepted queued item.
    pub fn try_recv(&self) -> Option<T> {
        let mut guard = self.inner.lock().ok()?;
        let item = guard.buf.pop_front();
        if item.is_some() {
            self.not_full.notify_one();
        }
        item
    }

    /// Receives one item waiting up to `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`QueueRecvError::Timeout`] or [`QueueRecvError::Closed`].
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<T, QueueRecvError> {
        let deadline = Instant::now() + timeout;
        let mut guard =
            self.inner.lock().map_err(|_| QueueRecvError::Closed)?;
        loop {
            if let Some(item) = guard.buf.pop_front() {
                self.not_full.notify_one();
                return Ok(item);
            }
            if guard.eof || guard.cancelled {
                return Err(QueueRecvError::Closed);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(QueueRecvError::Timeout);
            }
            let (next, _) = self
                .not_empty
                .wait_timeout(guard, deadline - now)
                .map_err(|_| QueueRecvError::Closed)?;
            guard = next;
        }
    }

    /// Drains all currently accepted items without blocking.
    pub fn drain_ready(&self) -> Vec<T> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let items: Vec<T> = guard.buf.drain(..).collect();
        if !items.is_empty() {
            self.not_full.notify_all();
        }
        items
    }
}

/// Reference-counted live-work tracker with transitive lifetime ownership.
///
/// Every asynchronous platform helper (resize, independent
/// `ClosePseudoConsole`, `Ctrl+C` write helper, detached `CancelIoEx`
/// overlapped I/O reaper, detached `TerminateProcess` confirmation reaper)
/// holds a [`LiveWorkGuard`]. Transferring a guard from a producer to a
/// spawned child helper BEFORE releasing the parent's guard guarantees the
/// active count never transiently drops to zero while any transitive
/// descendant helper remains active, and dropping completed guards avoids
/// unbounded memory growth over long-lived sessions.
#[derive(Default)]
pub struct LiveWorkTracker {
    active: Mutex<usize>,
    idle: Condvar,
    #[cfg(test)]
    on_wait_idle_entry: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl std::fmt::Debug for LiveWorkTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveWorkTracker")
            .field("active", &self.active_count())
            .finish()
    }
}

/// RAII token decrementing [`LiveWorkTracker`] upon completion and waking
/// teardown waiters once all transitive work reaches zero.
#[derive(Debug)]
pub struct LiveWorkGuard {
    tracker: Arc<LiveWorkTracker>,
}

impl LiveWorkTracker {
    /// Creates a new idle live-work tracker (`active == 0`).
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[cfg(test)]
    pub(crate) fn set_wait_idle_hook(
        &self,
        hook: Arc<dyn Fn() + Send + Sync>,
    ) {
        if let Ok(mut g) = self.on_wait_idle_entry.lock() {
            *g = Some(hook);
        }
    }

    /// Registers one unit of live work and returns its RAII [`LiveWorkGuard`].
    #[must_use]
    pub fn track(self: &Arc<Self>) -> LiveWorkGuard {
        if let Ok(mut n) = self.active.lock() {
            *n += 1;
        }
        LiveWorkGuard {
            tracker: Arc::clone(self),
        }
    }

    /// Reports the current number of active live work units.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.lock().map(|g| *g).unwrap_or(0)
    }

    /// Waits up to `deadline` for all tracked live work (including transitive
    /// helpers registered while waiting) to finish. Returns `true` iff
    /// `active == 0`.
    pub fn wait_idle_until(&self, deadline: Instant) -> bool {
        let Ok(mut n) = self.active.lock() else {
            return false;
        };
        while *n > 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let Ok((next, _)) = self.idle.wait_timeout(n, deadline - now)
            else {
                return false;
            };
            n = next;
        }
        true
    }

    /// Waits until all tracked live work completes (`active == 0`).
    pub fn wait_idle(&self) {
        if let Ok(mut n) = self.active.lock() {
            while *n > 0 {
                #[cfg(test)]
                if let Some(hook) =
                    self.on_wait_idle_entry.lock().ok().and_then(|g| g.clone())
                {
                    hook();
                }
                match self.idle.wait(n) {
                    Ok(next) => n = next,
                    Err(_) => break,
                }
            }
        }
    }
}

impl Drop for LiveWorkGuard {
    fn drop(&mut self) {
        if let Ok(mut n) = self.tracker.active.lock() {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.tracker.idle.notify_all();
            }
        }
    }
}
