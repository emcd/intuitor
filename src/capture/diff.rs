//! Focused crop geometry, canonical SHA-256 frame/row fingerprinting, and
//! bounded retained-baseline diff evaluation.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::CaptureError;
use super::frame::{
    ActiveBuffer, ColorDepth, CursorState, KittyPlacement, Rgb, SelectionSpan,
    TerminalCell, TerminalColors, TerminalFrame, UnderlineStyle,
};

/// Maximum number of retained capture baselines per session.
pub const BASELINE_RING_CAPACITY: usize = 16;

/// Normalized 0-based crop rectangle in viewport cell coordinates.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct CropRect {
    /// 0-based left column.
    pub col: u16,
    /// 0-based top row.
    pub row: u16,
    /// Width in columns (`>= 1`).
    pub width: u16,
    /// Height in rows (`>= 1`).
    pub height: u16,
}

/// Caller-requested focused crop specification.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub enum CropSpec {
    /// Explicit cell rectangle.
    Rect {
        /// 0-based start column.
        col: u16,
        /// 0-based start row.
        row: u16,
        /// Width in columns.
        width: u16,
        /// Height in rows.
        height: u16,
    },
    /// Full-width row slice (`start..=end` inclusive, 0-based).
    Rows {
        /// 0-based inclusive first row.
        start: u16,
        /// 0-based inclusive last row.
        end: u16,
    },
    /// Neighborhood centered on the active viewport cursor.
    CursorNeighborhood {
        /// Columns on each side of the cursor.
        cols_radius: u16,
        /// Rows above and below the cursor.
        rows_radius: u16,
    },
}

impl CropSpec {
    /// Resolves and validates this crop against `frame` bounds.
    ///
    /// # Errors
    ///
    /// Returns [`CaptureError::InvalidCrop`] if dimensions are zero or out of
    /// bounds.
    pub fn resolve(
        self,
        frame: &TerminalFrame,
    ) -> Result<CropRect, CaptureError> {
        if frame.cols == 0 || frame.rows == 0 {
            return Err(CaptureError::InvalidCrop(
                "viewport has zero dimensions".to_string(),
            ));
        }
        match self {
            Self::Rect {
                col,
                row,
                width,
                height,
            } => {
                if width == 0 || height == 0 {
                    return Err(CaptureError::InvalidCrop(
                        "crop width and height must be >= 1".to_string(),
                    ));
                }
                if col >= frame.cols || row >= frame.rows {
                    return Err(CaptureError::InvalidCrop(format!(
                        "crop origin ({col}, {row}) is outside {}x{} viewport",
                        frame.cols, frame.rows
                    )));
                }
                let end_col = col.checked_add(width).ok_or_else(|| {
                    CaptureError::InvalidCrop(
                        "crop width overflow".to_string(),
                    )
                })?;
                let end_row = row.checked_add(height).ok_or_else(|| {
                    CaptureError::InvalidCrop(
                        "crop height overflow".to_string(),
                    )
                })?;
                if end_col > frame.cols || end_row > frame.rows {
                    return Err(CaptureError::InvalidCrop(format!(
                        "crop rect ({col}, {row}, {width}x{height}) exceeds \
                         {}x{} viewport",
                        frame.cols, frame.rows
                    )));
                }
                Ok(CropRect {
                    col,
                    row,
                    width,
                    height,
                })
            },
            Self::Rows { start, end } => {
                if start > end || end >= frame.rows {
                    return Err(CaptureError::InvalidCrop(format!(
                        "crop rows {start}..={end} invalid for {} rows",
                        frame.rows
                    )));
                }
                Ok(CropRect {
                    col: 0,
                    row: start,
                    width: frame.cols,
                    height: end - start + 1,
                })
            },
            Self::CursorNeighborhood {
                cols_radius,
                rows_radius,
            } => {
                let cx = frame.cursor.col.min(frame.cols - 1);
                let cy = frame.cursor.row.min(frame.rows - 1);
                let start_col = cx.saturating_sub(cols_radius);
                let end_col =
                    cx.saturating_add(cols_radius).min(frame.cols - 1);
                let start_row = cy.saturating_sub(rows_radius);
                let end_row =
                    cy.saturating_add(rows_radius).min(frame.rows - 1);
                Ok(CropRect {
                    col: start_col,
                    row: start_row,
                    width: end_col - start_col + 1,
                    height: end_row - start_row + 1,
                })
            },
        }
    }
}

/// Returns the normalized full-viewport [`CropRect`] for `frame`.
#[must_use]
pub const fn full_viewport_rect(frame: &TerminalFrame) -> CropRect {
    CropRect {
        col: 0,
        row: 0,
        width: frame.cols,
        height: frame.rows,
    }
}

/// Canonical SHA-256 fingerprint of a terminal frame and its active crop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameFingerprint {
    /// Hex-encoded 64-char SHA-256 frame hash.
    pub frame_hash: String,
    /// Normalized crop rectangle covered by this fingerprint.
    pub crop: CropRect,
    /// Full viewport column count.
    pub cols: u16,
    /// Full viewport row count.
    pub rows: u16,
    /// Per-row canonical SHA-256 digests indexed relative to `crop.row`.
    pub row_hashes: Vec<[u8; 32]>,
}

/// Outcome of comparing a current frame against an optional caller baseline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffResult {
    /// Canonical SHA-256 frame hash for the current frame and crop.
    pub frame_hash: String,
    /// `false` iff `since_frame_hash == Some(frame_hash)`.
    pub changed: bool,
    /// `true` iff `since_frame_hash` matched either the current frame or a
    /// retained baseline with identical viewport dimensions and crop rect.
    pub baseline_known: bool,
    /// Viewport row indices (`crop.row .. crop.row + crop.height`) whose
    /// canonical row state changed (or all rows on unknown/stale baseline).
    pub dirty_rows: Vec<u16>,
}

/// Computes canonical SHA-256 `frame_hash` and per-row `row_hashes` for
/// `frame` within `crop`.
#[must_use]
pub fn compute_fingerprint(
    frame: &TerminalFrame,
    crop: CropRect,
) -> FrameFingerprint {
    let mut row_hashes = Vec::with_capacity(usize::from(crop.height));
    let mut frame_hasher = Sha256::new();
    frame_hasher.update(b"intuitor-frame-v1");
    frame_hasher.update(frame.cols.to_le_bytes());
    frame_hasher.update(frame.rows.to_le_bytes());
    frame_hasher.update(frame.cell_width.to_le_bytes());
    frame_hasher.update(frame.cell_height.to_le_bytes());
    frame_hasher.update(crop.col.to_le_bytes());
    frame_hasher.update(crop.row.to_le_bytes());
    frame_hasher.update(crop.width.to_le_bytes());
    frame_hasher.update(crop.height.to_le_bytes());
    frame_hasher.update([match frame.active_buffer {
        ActiveBuffer::Normal => 0u8,
        ActiveBuffer::Alternate => 1u8,
    }]);
    frame_hasher.update([match frame.color_depth {
        ColorDepth::Truecolor => 0u8,
        ColorDepth::Color256 => 1u8,
        ColorDepth::Color16 => 2u8,
    }]);
    hash_colors(&mut frame_hasher, &frame.colors);

    let crop_x0_px = u32::from(crop.col).saturating_mul(frame.cell_width);
    let crop_x1_px = u32::from(crop.col.saturating_add(crop.width))
        .saturating_mul(frame.cell_width);

    for offset in 0..crop.height {
        let row_idx = crop.row + offset;
        let row_y0_px = u32::from(row_idx).saturating_mul(frame.cell_height);
        let row_y1_px = u32::from(row_idx.saturating_add(1))
            .saturating_mul(frame.cell_height);
        let mut rh = Sha256::new();
        rh.update(b"intuitor-row-v1");
        rh.update(row_idx.to_le_bytes());
        rh.update(crop.col.to_le_bytes());
        rh.update(crop.width.to_le_bytes());
        hash_colors(&mut rh, &frame.colors);
        rh.update([match frame.color_depth {
            ColorDepth::Truecolor => 0u8,
            ColorDepth::Color256 => 1u8,
            ColorDepth::Color16 => 2u8,
        }]);
        for c in crop.col..crop.col.saturating_add(crop.width) {
            if let Some(cell) = frame.cell(c, row_idx) {
                hash_cell(&mut rh, cell);
            }
        }
        hash_cursor_for_row(&mut rh, frame.cursor, row_idx, crop);
        for span in &frame.selections {
            if span.row == row_idx {
                hash_selection(&mut rh, *span);
            }
        }
        for placement in &frame.placements {
            let (px0, py0, px1, py1) =
                placement.dest_pixel_rect(frame.cell_width, frame.cell_height);
            if px1 > crop_x0_px
                && px0 < crop_x1_px
                && py1 > row_y0_px
                && py0 < row_y1_px
            {
                hash_placement(&mut rh, placement);
            }
        }
        let digest: [u8; 32] = rh.finalize().into();
        frame_hasher.update(digest);
        row_hashes.push(digest);
    }

    let frame_digest: [u8; 32] = frame_hasher.finalize().into();
    FrameFingerprint {
        frame_hash: hex_encode(&frame_digest),
        crop,
        cols: frame.cols,
        rows: frame.rows,
        row_hashes,
    }
}

/// Bounded per-session ring buffer of recent capture baselines (`16` entries).
#[derive(Debug, Clone, Default)]
pub struct BaselineRing {
    entries: VecDeque<FrameFingerprint>,
}

impl BaselineRing {
    /// Creates an empty baseline ring.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(BASELINE_RING_CAPACITY),
        }
    }

    /// Evaluates `current` against an optional `since_frame_hash` and records
    /// `current` into the bounded baseline ring.
    pub fn evaluate_and_record(
        &mut self,
        current: FrameFingerprint,
        since_frame_hash: Option<&str>,
    ) -> DiffResult {
        let all_rows = || -> Vec<u16> {
            (current.crop.row..current.crop.row + current.crop.height)
                .collect()
        };
        let result = match since_frame_hash {
            None => DiffResult {
                frame_hash: current.frame_hash.clone(),
                changed: true,
                baseline_known: false,
                dirty_rows: all_rows(),
            },
            Some(prior_hash) if prior_hash == current.frame_hash => {
                DiffResult {
                    frame_hash: current.frame_hash.clone(),
                    changed: false,
                    baseline_known: true,
                    dirty_rows: Vec::new(),
                }
            },
            Some(prior_hash) => {
                if let Some(baseline) = self
                    .entries
                    .iter()
                    .rev()
                    .find(|entry| entry.frame_hash == prior_hash)
                    && baseline.cols == current.cols
                    && baseline.rows == current.rows
                    && baseline.crop == current.crop
                    && baseline.row_hashes.len() == current.row_hashes.len()
                {
                    let mut dirty = Vec::new();
                    for (idx, (old_h, new_h)) in baseline
                        .row_hashes
                        .iter()
                        .zip(current.row_hashes.iter())
                        .enumerate()
                    {
                        if old_h != new_h {
                            dirty.push(current.crop.row + idx as u16);
                        }
                    }
                    DiffResult {
                        frame_hash: current.frame_hash.clone(),
                        changed: true,
                        baseline_known: true,
                        dirty_rows: dirty,
                    }
                } else {
                    DiffResult {
                        frame_hash: current.frame_hash.clone(),
                        changed: true,
                        baseline_known: false,
                        dirty_rows: all_rows(),
                    }
                }
            },
        };
        self.record(current);
        result
    }

    /// Inserts `fingerprint` into the ring, deduplicating existing identical
    /// `frame_hash` entries so repeated unchanged captures do not evict older
    /// baselines.
    pub fn record(&mut self, fingerprint: FrameFingerprint) {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|entry| entry.frame_hash == fingerprint.frame_hash)
        {
            self.entries.remove(pos);
        }
        if self.entries.len() >= BASELINE_RING_CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back(fingerprint);
    }

    /// Returns the number of currently retained baselines.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Reports whether the baseline ring is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn hash_colors(h: &mut Sha256, colors: &TerminalColors) {
    hash_rgb(h, colors.foreground);
    hash_rgb(h, colors.background);
    hash_rgb(h, colors.cursor);
    hash_opt_rgb(h, colors.selection_foreground);
    hash_opt_rgb(h, colors.selection_background);
    for c in colors.palette {
        hash_rgb(h, c);
    }
}

fn hash_rgb(h: &mut Sha256, rgb: Rgb) {
    h.update([rgb.r, rgb.g, rgb.b]);
}

fn hash_opt_rgb(h: &mut Sha256, rgb: Option<Rgb>) {
    match rgb {
        Some(c) => {
            h.update([1]);
            hash_rgb(h, c);
        },
        None => h.update([0]),
    }
}

fn hash_cell(h: &mut Sha256, cell: &TerminalCell) {
    h.update((cell.grapheme.len() as u32).to_le_bytes());
    h.update(cell.grapheme.as_bytes());
    h.update([cell.width]);
    hash_opt_rgb(h, cell.fg);
    hash_opt_rgb(h, cell.bg);
    hash_opt_rgb(h, cell.underline_color);
    let flags = u8::from(cell.style.bold)
        | (u8::from(cell.style.italic) << 1)
        | (u8::from(cell.style.faint) << 2)
        | (u8::from(cell.style.blink) << 3)
        | (u8::from(cell.style.inverse) << 4)
        | (u8::from(cell.style.invisible) << 5)
        | (u8::from(cell.style.strikethrough) << 6)
        | (u8::from(cell.style.overline) << 7);
    let ul = match cell.style.underline {
        UnderlineStyle::None => 0u8,
        UnderlineStyle::Single => 1u8,
        UnderlineStyle::Double => 2u8,
        UnderlineStyle::Curly => 3u8,
        UnderlineStyle::Dotted => 4u8,
        UnderlineStyle::Dashed => 5u8,
    };
    h.update([flags, ul]);
}

fn hash_cursor_for_row(
    h: &mut Sha256,
    cursor: CursorState,
    row_idx: u16,
    crop: CropRect,
) {
    let in_row = cursor.visible
        && cursor.row == row_idx
        && cursor.col >= crop.col
        && cursor.col < crop.col.saturating_add(crop.width);
    if in_row {
        h.update([1u8]);
        h.update(cursor.col.to_le_bytes());
        h.update([cursor.style as u8]);
    } else {
        h.update([0u8]);
    }
}

fn hash_selection(h: &mut Sha256, span: SelectionSpan) {
    h.update(span.row.to_le_bytes());
    h.update(span.start_col.to_le_bytes());
    h.update(span.end_col_exclusive.to_le_bytes());
}

fn hash_placement(h: &mut Sha256, p: &KittyPlacement) {
    h.update(p.image.image_id.to_le_bytes());
    h.update(p.image.sha256);
    h.update(p.col.to_le_bytes());
    h.update(p.row.to_le_bytes());
    h.update(p.x_offset_px.to_le_bytes());
    h.update(p.y_offset_px.to_le_bytes());
    h.update(p.src_x.to_le_bytes());
    h.update(p.src_y.to_le_bytes());
    h.update(p.src_w.to_le_bytes());
    h.update(p.src_h.to_le_bytes());
    h.update(p.dest_w_px.to_le_bytes());
    h.update(p.dest_h_px.to_le_bytes());
    h.update(p.z_index.to_le_bytes());
}

/// Lowercase hexadecimal encoding for SHA-256 digests.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
