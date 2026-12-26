//! Atomic pre-allocation `--sessions-max` slot accounting and RAII permit.

use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// Snapshot of current session capacity buckets.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
pub struct SlotCounts {
    /// Active running sessions.
    pub live_count: usize,
    /// Spawns currently reserved before/during launch handoff.
    pub in_flight_spawn_count: usize,
    /// Retained exited sessions awaiting `close_session`.
    pub exited_retained_count: usize,
    /// Sessions currently executing bounded teardown.
    pub closing_count: usize,
    /// Detached unresolved cleanup owners/helpers retaining capacity past
    /// deadline.
    pub unresolved_teardown_count: usize,
    /// Configured `--sessions-max` ceiling.
    pub sessions_max: usize,
}

impl SlotCounts {
    /// Total occupied slots across all lifecycle buckets.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.live_count
            + self.in_flight_spawn_count
            + self.exited_retained_count
            + self.closing_count
            + self.unresolved_teardown_count
    }
}

/// Lifecycle bucket currently charged for one [`SessionSlotPermit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotBucket {
    /// Reserved prior to PTY/thread/fork allocation.
    InFlightSpawn,
    /// Active live session.
    Live,
    /// Exited session retained until `close_session`.
    ExitedRetained,
    /// Teardown in progress.
    Closing,
    /// Detached unreaped child or unjoined helper past teardown deadline.
    UnresolvedTeardown,
}

/// Shared atomic capacity ledger enforcing `--sessions-max` strictly.
#[derive(Debug)]
pub struct SessionSlotAccounting {
    inner: Mutex<SlotCounts>,
}

impl SessionSlotAccounting {
    /// Constructs a new ledger with maximum capacity `sessions_max`.
    #[must_use]
    pub fn new(sessions_max: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(SlotCounts {
                sessions_max: sessions_max.max(1),
                ..SlotCounts::default()
            }),
        })
    }

    /// Returns a consistent snapshot of all slot buckets.
    #[must_use]
    pub fn counts(&self) -> SlotCounts {
        self.inner.lock().map(|g| *g).unwrap_or_default()
    }

    /// Atomically reserves one `InFlightSpawn` slot BEFORE allocating PTY fds,
    /// spawning threads, or calling `fork()`.
    ///
    /// # Errors
    ///
    /// Returns the current [`SlotCounts`] snapshot if total occupied slots
    /// already equal `sessions_max`.
    pub fn try_reserve_spawn(
        self: &Arc<Self>,
    ) -> Result<SessionSlotPermit, SlotCounts> {
        let mut guard = self.inner.lock().expect("slot accounting mutex");
        if guard.total() >= guard.sessions_max {
            return Err(*guard);
        }
        guard.in_flight_spawn_count += 1;
        Ok(SessionSlotPermit {
            accounting: Arc::clone(self),
            bucket: SlotBucket::InFlightSpawn,
        })
    }

    fn move_bucket(&self, from: SlotBucket, to: SlotBucket) {
        if from == to {
            return;
        }
        if let Ok(mut guard) = self.inner.lock() {
            decrement_bucket(&mut guard, from);
            increment_bucket(&mut guard, to);
        }
    }

    fn release_bucket(&self, bucket: SlotBucket) {
        if let Ok(mut guard) = self.inner.lock() {
            decrement_bucket(&mut guard, bucket);
        }
    }
}

/// RAII capacity permit owned exclusively by one session or detached cleanup
/// owner. Dropping the permit releases its charged bucket automatically.
#[derive(Debug)]
pub struct SessionSlotPermit {
    accounting: Arc<SessionSlotAccounting>,
    bucket: SlotBucket,
}

impl SessionSlotPermit {
    /// Returns the bucket currently charged by this permit.
    #[must_use]
    pub const fn bucket(&self) -> SlotBucket {
        self.bucket
    }

    /// Atomically moves this permit to `next_bucket`.
    pub fn transition(&mut self, next_bucket: SlotBucket) {
        self.accounting.move_bucket(self.bucket, next_bucket);
        self.bucket = next_bucket;
    }
}

impl Drop for SessionSlotPermit {
    fn drop(&mut self) {
        self.accounting.release_bucket(self.bucket);
    }
}

fn increment_bucket(counts: &mut SlotCounts, bucket: SlotBucket) {
    match bucket {
        SlotBucket::InFlightSpawn => counts.in_flight_spawn_count += 1,
        SlotBucket::Live => counts.live_count += 1,
        SlotBucket::ExitedRetained => counts.exited_retained_count += 1,
        SlotBucket::Closing => counts.closing_count += 1,
        SlotBucket::UnresolvedTeardown => {
            counts.unresolved_teardown_count += 1
        },
    }
}

fn decrement_bucket(counts: &mut SlotCounts, bucket: SlotBucket) {
    match bucket {
        SlotBucket::InFlightSpawn => {
            counts.in_flight_spawn_count =
                counts.in_flight_spawn_count.saturating_sub(1);
        },
        SlotBucket::Live => {
            counts.live_count = counts.live_count.saturating_sub(1);
        },
        SlotBucket::ExitedRetained => {
            counts.exited_retained_count =
                counts.exited_retained_count.saturating_sub(1);
        },
        SlotBucket::Closing => {
            counts.closing_count = counts.closing_count.saturating_sub(1);
        },
        SlotBucket::UnresolvedTeardown => {
            counts.unresolved_teardown_count =
                counts.unresolved_teardown_count.saturating_sub(1);
        },
    }
}
