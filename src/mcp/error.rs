//! Structured `snake_case` MCP tool error payloads mapped into standard MCP
//! `CallToolResult` envelopes (`isError: true`, JSON in `content[0].text`).

use rmcp::model::{CallToolResult, ContentBlock};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Canonical `snake_case` Intuitor application error codes.
pub mod codes {
    /// Invalid or unknown tool parameters.
    pub const VALIDATION_INVALID_PARAMS: &str = "validation_invalid_params";
    /// Spawn request violated execution confinement policy.
    pub const CONFINEMENT_DENIED: &str = "confinement_denied";
    /// Referenced `session_id` does not exist.
    pub const SESSION_NOT_FOUND: &str = "session_not_found";
    /// Atomic `--sessions-max` limit reached.
    pub const SESSION_LIMIT_REACHED: &str = "session_limit_reached";
    /// Live-only action attempted on an exited session.
    pub const SESSION_EXITED: &str = "session_exited";
    /// Qualified launch or handoff failed.
    pub const PTY_SPAWN_FAILED: &str = "pty_spawn_failed";
    /// PTY I/O or resize failure.
    pub const PTY_IO_FAILED: &str = "pty_io_failed";
    /// Explicit `wait_for` deadline elapsed before condition matched.
    pub const WAIT_TIMEOUT: &str = "wait_timeout";
    /// Inline image exceeded `--inline-bytes-max`.
    pub const CAPTURE_INLINE_LIMIT_EXCEEDED: &str =
        "capture_inline_limit_exceeded";
    /// Pre-allocation pixel/byte budget or bounded queue/concurrency limit hit.
    pub const CAPTURE_RESOURCE_LIMIT_EXCEEDED: &str =
        "capture_resource_limit_exceeded";
    /// Rasterization, encoding, or managed cache failure.
    pub const CAPTURE_FAILED: &str = "capture_failed";
    /// Unexpected internal error.
    pub const INTERNAL_UNEXPECTED_FAILURE: &str =
        "internal_unexpected_failure";
}

/// Structured `snake_case` error object serialized into `content[0].text` when
/// `CallToolResult.is_error == Some(true)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolErrorPayload {
    /// Machine-readable `snake_case` error code.
    pub code: String,
    /// Concise human-readable error summary.
    pub message: String,
    /// Structured `snake_case` diagnostic details.
    pub details: Value,
}

impl ToolErrorPayload {
    /// Constructs a new [`ToolErrorPayload`].
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details,
        }
    }

    /// Constructs a `validation_invalid_params` error payload.
    #[must_use]
    pub fn invalid_params(message: impl Into<String>, details: Value) -> Self {
        Self::new(codes::VALIDATION_INVALID_PARAMS, message, details)
    }

    /// Converts this structured error payload into an MCP [`CallToolResult`]
    /// with `isError = true` and JSON-serialized `content[0].text`.
    #[must_use]
    pub fn into_call_tool_result(self) -> CallToolResult {
        let text = serde_json::to_string(&self).unwrap_or_else(|_| {
            json!({
                "code": codes::INTERNAL_UNEXPECTED_FAILURE,
                "message": "failed to serialize error payload",
                "details": {}
            })
            .to_string()
        });
        CallToolResult::error(vec![ContentBlock::text(text)])
    }
}

#[cfg(feature = "runtime")]
impl From<crate::pty::PtyError> for ToolErrorPayload {
    fn from(err: crate::pty::PtyError) -> Self {
        use crate::capture::CaptureError;
        use crate::pty::PtyError;
        match err {
            PtyError::InvalidParams(msg) => {
                Self::invalid_params(msg, json!({}))
            },
            PtyError::ConfinementDenied(msg) => {
                Self::new(codes::CONFINEMENT_DENIED, msg, json!({}))
            },
            PtyError::SessionNotFound(id) => Self::new(
                codes::SESSION_NOT_FOUND,
                "session not found",
                json!({ "session_id": id.to_string() }),
            ),
            PtyError::SessionLimitReached(counts) => Self::new(
                codes::SESSION_LIMIT_REACHED,
                format!(
                    "session limit reached ({}/{})",
                    counts.total(),
                    counts.sessions_max
                ),
                serde_json::to_value(counts).unwrap_or_else(|_| json!({})),
            ),
            PtyError::SessionExited {
                session_id,
                exit_status,
            } => Self::new(
                codes::SESSION_EXITED,
                "session has already exited",
                json!({
                    "session_id": session_id.to_string(),
                    "exit_status": exit_status,
                }),
            ),
            PtyError::SessionClosed(msg) => {
                Self::new(codes::PTY_IO_FAILED, msg, json!({}))
            },
            PtyError::SpawnFailed {
                reason,
                phase,
                errno,
                signal,
            } => Self::new(
                codes::PTY_SPAWN_FAILED,
                format!("pty spawn failed: {reason}"),
                json!({
                    "reason": reason,
                    "phase": phase,
                    "errno": errno,
                    "signal": signal,
                }),
            ),
            PtyError::Io(msg) => {
                Self::new(codes::PTY_IO_FAILED, msg, json!({}))
            },
            PtyError::InlineLimitExceeded {
                byte_length,
                inline_bytes_max,
            } => Self::new(
                codes::CAPTURE_INLINE_LIMIT_EXCEEDED,
                format!(
                    "encoded image ({byte_length} bytes) exceeds inline limit \
                     ({inline_bytes_max} bytes); use image_delivery='file', \
                     format='webp', or a focused crop"
                ),
                json!({
                    "byte_length": byte_length,
                    "inline_bytes_max": inline_bytes_max,
                }),
            ),
            PtyError::Vt(crate::vt::VtError::InvalidInput(msg)) => {
                Self::invalid_params(msg, json!({}))
            },
            PtyError::Vt(vt_err) => {
                Self::new(codes::PTY_IO_FAILED, vt_err.to_string(), json!({}))
            },
            PtyError::Capture(CaptureError::InvalidCrop(msg)) => {
                Self::invalid_params(msg, json!({}))
            },
            PtyError::Capture(CaptureError::ResourceLimitExceeded {
                pixel_width,
                pixel_height,
                required_bytes,
                limit_bytes,
                reason,
            }) => Self::new(
                codes::CAPTURE_RESOURCE_LIMIT_EXCEEDED,
                reason,
                json!({
                    "pixel_width": pixel_width,
                    "pixel_height": pixel_height,
                    "required_bytes": required_bytes,
                    "limit_bytes": limit_bytes,
                }),
            ),
            PtyError::Capture(cap_err) => Self::new(
                codes::CAPTURE_FAILED,
                cap_err.to_string(),
                json!({}),
            ),
            PtyError::Internal(msg) => {
                Self::new(codes::INTERNAL_UNEXPECTED_FAILURE, msg, json!({}))
            },
        }
    }
}
