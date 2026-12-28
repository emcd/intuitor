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
