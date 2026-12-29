//! PTY session lifecycle, qualified direct Unix launch, pollable owned FDs,
//! exclusive single-owner process supervision, and input/wait coordination.

pub mod lifecycle;
mod lifecycle_teardown;
pub mod manager;
mod manager_ops;
mod manager_spawn;
mod manager_teardown;
pub mod platform;
pub mod slots;
pub mod types;
mod wait;
pub mod worker;

use thiserror::Error;
use uuid::Uuid;

use crate::capture::CaptureError;
use crate::configuration::ConfinementError;
use crate::vt::VtError;

pub use lifecycle::{
    ChildLifecycleState, LifecycleHandle, LifecycleTeardownOutcome,
    run_handoff_failure_cleanup,
};
pub use manager::SessionManager;
#[cfg(unix)]
pub use platform::UnixPtyRuntime;
pub use platform::{
    CancellableQueue, ChildExitStatus, DefaultPtyRuntime, GroupClearance,
    GroupState, LaunchDelivery, LaunchSpec, PlatformCancel, PlatformPty,
    PlatformPtyChildEnd, PlatformPtyControl, PlatformPtyReader,
    PlatformPtyWriter, PollRead, ProcessSupervisor, PtyRuntime, PtySize,
    ReapProbe, SignalKind, SpawnOutcome, WaitProbe,
};
pub use slots::{
    SessionSlotAccounting, SessionSlotPermit, SlotBucket, SlotCounts,
};
pub use types::{
    CaptureRequest, CapturedSnapshot, CloseOutcome, DEFAULT_COLS,
    DEFAULT_ROWS, ImageDelivery, MAX_COLS, MAX_ROWS, MAX_WAIT_TIMEOUT_MS,
    MIN_COLS, MIN_ROWS, RenderedImageMeta, SessionSummary, SpawnRequest,
    StyledCellRecord, WaitCondition, WaitOutcome,
};

/// Errors returned by the PTY session management subsystem.
#[derive(Debug, Error)]
pub enum PtyError {
    /// Invalid caller parameter values.
    #[error("invalid parameter: {0}")]
    InvalidParams(String),
    /// Request refused by execution confinement policy.
    #[error("confinement denied: {0}")]
    ConfinementDenied(String),
    /// Target `session_id` does not exist.
    #[error("session not found: {0}")]
    SessionNotFound(Uuid),
    /// Atomic `--sessions-max` capacity ceiling reached.
    #[error("session limit reached ({}/{})", .0.total(), .0.sessions_max)]
    SessionLimitReached(SlotCounts),
    /// Attempted live-only operation on an already-exited retained session.
    #[error("session {session_id} has already exited")]
    SessionExited {
        /// Session UUID.
        session_id: Uuid,
        /// Observed exit status.
        exit_status: Option<i32>,
    },
    /// Session worker or channel closed during teardown.
    #[error("session closed: {0}")]
    SessionClosed(String),
    /// Direct Unix launch or handoff failed.
    #[error("pty spawn failed: {reason}")]
    SpawnFailed {
        /// Human-readable or machine-tagged failure reason.
        reason: String,
        /// Failing launch phase, if known.
        phase: Option<String>,
        /// OS `errno`, if known.
        errno: Option<i32>,
        /// Observed terminating signal at handoff, if any.
        signal: Option<i32>,
    },
    /// PTY read/write or `ioctl` error.
    #[error("pty I/O failed: {0}")]
    Io(String),
    /// Encoded inline image exceeded `--inline-bytes-max`.
    #[error(
        "inline image size {byte_length} bytes exceeds limit \
         {inline_bytes_max} bytes"
    )]
    InlineLimitExceeded {
        /// Actual encoded byte length.
        byte_length: usize,
        /// Configured `--inline-bytes-max`.
        inline_bytes_max: usize,
    },
    /// VT emulation or encoding error.
    #[error(transparent)]
    Vt(#[from] VtError),
    /// Capture rasterization, admission, or cache error.
    #[error(transparent)]
    Capture(#[from] CaptureError),
    /// Unexpected internal error.
    #[error("internal failure: {0}")]
    Internal(String),
}

impl From<ConfinementError> for PtyError {
    fn from(value: ConfinementError) -> Self {
        match value {
            ConfinementError::Denied(msg) => Self::ConfinementDenied(msg),
            ConfinementError::InvalidParameter(msg) => {
                Self::InvalidParams(msg)
            },
        }
    }
}
