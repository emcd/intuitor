//! Isolated deterministic terminal screenshot capture engine.
//!
//! This module has zero dependency on `libghostty-vt`, `portable-pty`, `pty`,
//! or `mcp` so it can compile and test under `--no-default-features` and be
//! extracted into a standalone library crate if a second consumer appears.

pub mod cache;
pub mod diff;
pub mod encode;
pub mod font;
pub mod frame;
pub mod geometric;
mod geometric_box;
pub mod raster;
pub mod scheme;

use thiserror::Error;

pub use cache::{
    ArtifactCache, CAPTURES_SUBDIR, CachedArtifact,
    is_managed_capture_filename,
};
pub use diff::{
    BASELINE_RING_CAPACITY, BaselineRing, CropRect, CropSpec, DiffResult,
    FrameFingerprint, compute_fingerprint, full_viewport_rect, hex_encode,
};
pub use encode::{
    CAPTURE_CONCURRENCY_MAX, CAPTURE_QUEUE_MAX, CaptureAdmission,
    EncodedImage, ImageFormat, encode_image,
};
pub use font::{CellMetrics, FontSet};
pub use frame::{
    ActiveBuffer, CellStyle, ColorDepth, CursorState, CursorStyle,
    KittyImageData, KittyLayer, KittyPixelFormat, KittyPlacement, Rgb,
    SelectionSpan, TerminalCell, TerminalColors, TerminalFrame,
    UnderlineStyle,
};
pub use raster::{
    MAX_CAPTURE_DIMENSION, RasterizedImage, check_raster_budget,
    rasterize_frame,
};
pub use scheme::{BUILTIN_SCHEME_NAMES, ColorScheme, OscColorOverrides};

/// Maximum number of active Kitty graphics placements extracted per frame.
pub const MAX_PLACEMENTS_PER_FRAME: usize = 256;

/// Errors returned by the capture subsystem.
#[derive(Debug, Error)]
pub enum CaptureError {
    /// Invalid or out-of-bounds crop geometry.
    #[error("invalid crop: {0}")]
    InvalidCrop(String),
    /// Color scheme loading or validation failure.
    #[error("invalid color scheme: {0}")]
    ColorScheme(String),
    /// Font loading or metric computation failure.
    #[error("font error: {0}")]
    Font(String),
    /// Pre-allocation pixel/byte budget or bounded queue/concurrency limit
    /// exceeded.
    #[error("capture resource limit exceeded: {reason}")]
    ResourceLimitExceeded {
        /// Requested width in pixels (`0` if queue overflow).
        pixel_width: u32,
        /// Requested height in pixels (`0` if queue overflow).
        pixel_height: u32,
        /// Required RGBA bytes (`0` if queue overflow).
        required_bytes: usize,
        /// Active RGBA byte limit (`0` if queue overflow).
        limit_bytes: usize,
        /// Human-readable reason.
        reason: String,
    },
    /// PNG or WebP encoding failure.
    #[error("image encode failed: {0}")]
    Encode(String),
    /// Managed disk artifact cache safety or I/O failure.
    #[error("capture cache failed: {0}")]
    CacheFailed(String),
}
