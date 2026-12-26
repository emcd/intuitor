//! Public request, response, and outcome data types for [`super::SessionManager`].

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::capture::{
    ActiveBuffer, CachedArtifact, ColorDepth, CropRect, CropSpec, CursorState,
    EncodedImage, ImageFormat, SelectionSpan,
};

use super::PtyError;
use super::platform::GroupClearance;

/// Default terminal width in columns.
pub const DEFAULT_COLS: u16 = 80;
/// Default terminal height in rows.
pub const DEFAULT_ROWS: u16 = 24;
/// Minimum valid terminal columns.
pub const MIN_COLS: u16 = 10;
/// Maximum valid terminal columns.
pub const MAX_COLS: u16 = 500;
/// Minimum valid terminal rows.
pub const MIN_ROWS: u16 = 5;
/// Maximum valid terminal rows.
pub const MAX_ROWS: u16 = 200;
/// Maximum `wait_for` timeout in milliseconds.
pub const MAX_WAIT_TIMEOUT_MS: u64 = 60_000;

/// Input request for [`super::SessionManager::spawn_session`].
#[derive(Debug, Clone)]
pub struct SpawnRequest {
    /// Command name (bare or path-bearing).
    pub command: String,
    /// Optional runtime arguments.
    pub args: Option<Vec<String>>,
    /// Optional runtime working directory.
    pub cwd: Option<PathBuf>,
    /// Optional runtime environment overrides (`Some` sets, `None` unsets).
    pub env: Option<BTreeMap<String, Option<String>>>,
    /// Initial terminal columns (`[10, 500]`, default `80`).
    pub cols: Option<u16>,
    /// Initial terminal rows (`[5, 200]`, default `24`).
    pub rows: Option<u16>,
    /// Optional typed `TERM` override (does not require an `env` grant).
    pub term: Option<String>,
    /// Optional per-session color depth override.
    pub color_depth: Option<ColorDepth>,
    /// Optional per-session Kitty graphics toggle.
    pub kitty_graphics: Option<bool>,
    /// Optional per-session Kitty keyboard protocol toggle.
    pub kitty_keyboard: Option<bool>,
}

/// Public session inventory record returned by `list_sessions` and
/// `spawn_session`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Unique session UUID.
    pub session_id: Uuid,
    /// Requested command string.
    pub command: String,
    /// Runtime arguments.
    pub args: Vec<String>,
    /// Direct child process ID.
    pub pid: u32,
    /// Viewport columns.
    pub cols: u16,
    /// Viewport rows.
    pub rows: u16,
    /// ISO-8601 UTC creation timestamp.
    pub created_at: String,
    /// Whether the direct child is still running.
    pub alive: bool,
    /// Direct-child numeric exit status once exited (`code` or `128 + sig`).
    pub exit_status: Option<i32>,
    /// Whether the PTY reader observed EOF.
    pub output_eof: bool,
    /// Active screen buffer.
    pub active_buffer: ActiveBuffer,
    /// Current terminal title.
    pub title: String,
}

/// Condition evaluated by [`super::SessionManager::wait_for`].
#[derive(Debug, Clone)]
pub enum WaitCondition {
    /// Wait until no VT mutation occurs for `quiet_ms` (or child exits).
    Quiet {
        /// Quiescence window in milliseconds.
        quiet_ms: u64,
    },
    /// Wait until viewport plain text contains `needle`.
    Text {
        /// Literal substring to match.
        needle: String,
    },
    /// Wait until viewport plain text matches regular expression `pattern`.
    Regex {
        /// Regex pattern string.
        pattern: String,
    },
    /// Wait until full-viewport `frame_hash` differs from `since_frame_hash`.
    Change {
        /// Prior full-viewport `frame_hash`.
        since_frame_hash: String,
    },
    /// Wait until the direct child process exits (independent of reader EOF).
    Exit,
}

/// Outcome returned by [`super::SessionManager::wait_for`].
#[derive(Debug, Clone)]
pub struct WaitOutcome {
    /// Whether the condition succeeded before `timeout_ms`.
    pub matched: bool,
    /// Whether the terminal was quiescent when returning.
    pub quiesced: bool,
    /// Whether the direct child is still running.
    pub alive: bool,
    /// Direct-child exit status once exited.
    pub exit_status: Option<i32>,
    /// Elapsed milliseconds.
    pub elapsed_ms: u64,
}

/// Image delivery mode for snapshots and screenshots.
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
#[serde(rename_all = "snake_case")]
pub enum ImageDelivery {
    /// Return text and structured metadata only (no rasterization).
    #[default]
    None,
    /// Render and cache to disk under `<cache_dir>/captures/`.
    File,
    /// Render and return inline MCP `ContentBlock::image` (bounded by
    /// `--inline-bytes-max`).
    Inline,
    /// Render to disk cache AND include inline image when within
    /// `--inline-bytes-max`.
    Both,
}

/// Options for [`super::SessionManager::capture_session`].
#[derive(Debug, Clone)]
pub struct CaptureRequest {
    /// Image delivery mode.
    pub delivery: ImageDelivery,
    /// Encoded image format (`png` or `webp`).
    pub format: ImageFormat,
    /// Optional focused crop.
    pub crop: Option<CropSpec>,
    /// Optional caller baseline frame hash for diffing.
    pub since_frame_hash: Option<String>,
    /// Skip rasterization/encoding when `changed == false`.
    pub skip_if_unchanged: bool,
    /// Optional max scrollback lines to include.
    pub include_scrollback: Option<usize>,
    /// Whether to include styled cell details in metadata.
    pub include_styles: bool,
    /// Whether the caller achieved quiescence prior to capture.
    pub quiesced: bool,
}

/// Complete grounded snapshot + optional rendered image output.
#[derive(Debug, Clone)]
pub struct CapturedSnapshot {
    /// Session UUID.
    pub session_id: Uuid,
    /// Whether the direct child is alive.
    pub alive: bool,
    /// Direct-child exit status if exited.
    pub exit_status: Option<i32>,
    /// Whether the PTY reader observed EOF.
    pub output_eof: bool,
    /// Active screen buffer.
    pub active_buffer: ActiveBuffer,
    /// Current terminal title.
    pub title: String,
    /// Whether quiescence was reached before capture.
    pub quiesced: bool,
    /// Full viewport columns.
    pub cols: u16,
    /// Full viewport rows.
    pub rows: u16,
    /// Cell pixel width.
    pub cell_width: u32,
    /// Cell pixel height.
    pub cell_height: u32,
    /// Rendered region pixel width.
    pub pixel_width: u32,
    /// Rendered region pixel height.
    pub pixel_height: u32,
    /// Viewport cursor state.
    pub cursor: CursorState,
    /// Active selection spans.
    pub selection: Vec<SelectionSpan>,
    /// Applied normalized crop rectangle (present when cropped).
    pub crop: Option<CropRect>,
    /// Canonical SHA-256 frame hash.
    pub frame_hash: String,
    /// Whether frame state changed relative to `since_frame_hash`.
    pub changed: bool,
    /// Whether `since_frame_hash` matched a retained baseline with matching
    /// geometry.
    pub baseline_known: bool,
    /// Dirty viewport row indices.
    pub dirty_rows: Vec<u16>,
    /// Grounded plain-text viewport (or crop) grid.
    pub text: String,
    /// Optional scrollback lines.
    pub scrollback: Option<Vec<String>>,
    /// Optional compact per-cell style records (non-default cells only).
    pub styles: Option<Vec<StyledCellRecord>>,
    /// Optional disk-cached artifact metadata.
    pub cached_artifact: Option<CachedArtifact>,
    /// Optional encoded image for inline delivery.
    pub inline_image: Option<EncodedImage>,
    /// Set to `"inline_limit_exceeded"` when `delivery == Both` and the image
    /// exceeded `--inline-bytes-max`.
    pub inline_omitted_reason: Option<String>,
    /// Raw encoded image metadata when rendered without disk caching.
    pub rendered_meta: Option<RenderedImageMeta>,
}

/// Compact non-default cell styling summary when `include_styles = true`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StyledCellRecord {
    /// 0-based column.
    pub col: u16,
    /// 0-based row.
    pub row: u16,
    /// Optional foreground `#rrggbb`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fg: Option<String>,
    /// Optional background `#rrggbb`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bg: Option<String>,
    /// Bold flag.
    pub bold: bool,
    /// Italic flag.
    pub italic: bool,
    /// Inverse flag.
    pub inverse: bool,
    /// Underline flag.
    pub underline: bool,
}

/// Encoded image summary independent of delivery channel.
#[derive(Debug, Clone)]
pub struct RenderedImageMeta {
    /// Format.
    pub format: ImageFormat,
    /// MIME media type.
    pub mime_type: &'static str,
    /// Encoded byte length.
    pub byte_length: usize,
    /// Lowercase 64-char SHA-256 digest.
    pub sha256: String,
}

/// Orthogonal teardown outcome returned by
/// [`super::SessionManager::close_session`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseOutcome {
    /// Closed session UUID.
    pub session_id: Uuid,
    /// Direct-child numeric exit status if ever observed (`null` otherwise).
    pub exit_status: Option<i32>,
    /// `true` iff `SIGKILL` was actually sent.
    pub forced_kill: bool,
    /// `true` iff `waitpid` actually reaped the direct child.
    pub reaped: bool,
    /// `true` iff `ECHILD` or child authority loss occurred.
    pub ownership_lost: bool,
    /// Final owned process-group clearance state.
    pub group_clearance: GroupClearance,
    /// `true` iff any teardown phase timed out or clearance stayed
    /// unconfirmed.
    pub teardown_timed_out: bool,
    /// Names of any unfinished or unconfirmed teardown components.
    pub timed_out_components: Vec<String>,
}

/// Validates requested terminal `(cols, rows)` bounds.
///
/// # Errors
///
/// Returns [`PtyError::InvalidParams`] if out of `[10, 500] x [5, 200]`.
pub(super) fn validate_dimensions(
    cols: u16,
    rows: u16,
) -> Result<(), PtyError> {
    if !(MIN_COLS..=MAX_COLS).contains(&cols) {
        return Err(PtyError::InvalidParams(format!(
            "cols {cols} outside allowed range [{MIN_COLS}, {MAX_COLS}]"
        )));
    }
    if !(MIN_ROWS..=MAX_ROWS).contains(&rows) {
        return Err(PtyError::InvalidParams(format!(
            "rows {rows} outside allowed range [{MIN_ROWS}, {MAX_ROWS}]"
        )));
    }
    Ok(())
}

/// Extracts compact non-default styled cell summaries inside `crop`.
pub(super) fn extract_styled_cells(
    frame: &crate::capture::TerminalFrame,
    crop: CropRect,
) -> Vec<StyledCellRecord> {
    let mut out = Vec::new();
    for r in crop.row..crop.row.saturating_add(crop.height) {
        for c in crop.col..crop.col.saturating_add(crop.width) {
            let Some(cell) = frame.cell(c, r) else {
                continue;
            };
            let has_ul =
                cell.style.underline != crate::capture::UnderlineStyle::None;
            if cell.fg.is_some()
                || cell.bg.is_some()
                || cell.style.bold
                || cell.style.italic
                || cell.style.inverse
                || has_ul
            {
                out.push(StyledCellRecord {
                    col: c,
                    row: r,
                    fg: cell.fg.map(crate::capture::Rgb::to_hex),
                    bg: cell.bg.map(crate::capture::Rgb::to_hex),
                    bold: cell.style.bold,
                    italic: cell.style.italic,
                    inverse: cell.style.inverse,
                    underline: has_ul,
                });
            }
        }
    }
    out
}
