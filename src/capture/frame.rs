//! Pure-Rust terminal frame intermediate representation (`TerminalFrame`).

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Emulated terminal color depth controlling default `TERM`/`COLORTERM` and
/// raster color quantization.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ColorDepth {
    /// Full 24-bit RGB truecolor.
    #[default]
    Truecolor,
    /// 256-color indexed palette.
    Color256,
    /// 16-color ANSI palette.
    Color16,
}

/// 8-bit sRGB color triplet.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
pub struct Rgb {
    /// Red channel (`0..=255`).
    pub r: u8,
    /// Green channel (`0..=255`).
    pub g: u8,
    /// Blue channel (`0..=255`).
    pub b: u8,
}

impl Rgb {
    /// Constructs an RGB color triplet.
    #[must_use]
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Formats the color as lowercase `#rrggbb` hex.
    #[must_use]
    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
    }

    /// Quantizes this color to the requested emulated [`ColorDepth`] using
    /// the active 16-color ANSI palette.
    #[must_use]
    pub fn quantize(self, depth: ColorDepth, palette16: &[Self; 16]) -> Self {
        match depth {
            ColorDepth::Truecolor => self,
            ColorDepth::Color16 => nearest_color(self, palette16),
            ColorDepth::Color256 => quantize_256(self, palette16),
        }
    }
}

fn nearest_color(target: Rgb, candidates: &[Rgb]) -> Rgb {
    let mut best = candidates[0];
    let mut best_dist = u32::MAX;
    for &c in candidates {
        let dist = color_dist_sq(target, c);
        if dist < best_dist {
            best_dist = dist;
            best = c;
        }
    }
    best
}

fn quantize_256(target: Rgb, palette16: &[Rgb; 16]) -> Rgb {
    let mut best = nearest_color(target, palette16);
    let mut best_dist = color_dist_sq(target, best);
    const CUBE: [u8; 6] = [0x00, 0x5f, 0x87, 0xaf, 0xd7, 0xff];
    let r = nearest_level(target.r, &CUBE);
    let g = nearest_level(target.g, &CUBE);
    let b = nearest_level(target.b, &CUBE);
    let cube_color = Rgb::new(r, g, b);
    let cube_dist = color_dist_sq(target, cube_color);
    if cube_dist < best_dist {
        best_dist = cube_dist;
        best = cube_color;
    }
    for step in 0u8..24 {
        let gray = 8 + step * 10;
        let cand = Rgb::new(gray, gray, gray);
        let dist = color_dist_sq(target, cand);
        if dist < best_dist {
            best_dist = dist;
            best = cand;
        }
    }
    best
}

fn nearest_level(val: u8, levels: &[u8; 6]) -> u8 {
    let mut best = levels[0];
    let mut best_diff = u8::MAX;
    for &lvl in levels {
        let diff = val.abs_diff(lvl);
        if diff < best_diff {
            best_diff = diff;
            best = lvl;
        }
    }
    best
}

fn color_dist_sq(a: Rgb, b: Rgb) -> u32 {
    let dr = i32::from(a.r) - i32::from(b.r);
    let dg = i32::from(a.g) - i32::from(b.g);
    let db = i32::from(a.b) - i32::from(b.b);
    (dr * dr + dg * dg + db * db) as u32
}

/// Active terminal screen buffer.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ActiveBuffer {
    /// Primary scrollback-backed screen buffer.
    #[default]
    Normal,
    /// Alternate screen buffer used by full-screen TUI applications.
    Alternate,
}

/// Visual terminal cursor shape.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CursorStyle {
    /// Filled cell block cursor.
    #[default]
    Block,
    /// Vertical bar cursor on the leading edge of the cell.
    Bar,
    /// Horizontal underline bar at the bottom of the cell.
    Underline,
    /// Unfilled 1px outline around the cell.
    HollowBlock,
}

/// Viewport cursor state.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
pub struct CursorState {
    /// 0-based column index.
    pub col: u16,
    /// 0-based row index.
    pub row: u16,
    /// Whether the cursor is visible.
    pub visible: bool,
    /// Visual cursor shape.
    pub style: CursorStyle,
}

/// Cell underline decoration variant.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum UnderlineStyle {
    /// No underline.
    #[default]
    None,
    /// Single solid underline.
    Single,
    /// Double solid underline.
    Double,
    /// Curly / wavy underline.
    Curly,
    /// Dotted underline.
    Dotted,
    /// Dashed underline.
    Dashed,
}

/// Visual style attributes on a terminal cell.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize,
)]
pub struct CellStyle {
    /// Bold weight.
    pub bold: bool,
    /// Italic / oblique slant.
    pub italic: bool,
    /// Faint / dim intensity.
    pub faint: bool,
    /// Blink attribute.
    pub blink: bool,
    /// Inverse video (swaps foreground and background).
    pub inverse: bool,
    /// Concealed / invisible text.
    pub invisible: bool,
    /// Horizontal strikethrough decoration.
    pub strikethrough: bool,
    /// Horizontal overline decoration.
    pub overline: bool,
    /// Underline decoration style.
    pub underline: UnderlineStyle,
}

/// Single terminal grid cell in row-major order.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TerminalCell {
    /// UTF-8 grapheme cluster (empty string for blank or wide continuation).
    pub grapheme: String,
    /// Display column width (`0` for wide continuation, `1` normal, `2` wide).
    pub width: u8,
    /// Explicit cell foreground color (`None` uses terminal default fg).
    pub fg: Option<Rgb>,
    /// Explicit cell background color (`None` uses terminal default bg).
    pub bg: Option<Rgb>,
    /// Explicit underline color (`None` uses effective foreground).
    pub underline_color: Option<Rgb>,
    /// Text style flags.
    pub style: CellStyle,
}

impl Default for TerminalCell {
    fn default() -> Self {
        Self {
            grapheme: String::new(),
            width: 1,
            fg: None,
            bg: None,
            underline_color: None,
            style: CellStyle::default(),
        }
    }
}

impl TerminalCell {
    /// Constructs a plain 1-column cell containing `ch`.
    #[must_use]
    pub fn from_char(ch: char) -> Self {
        Self {
            grapheme: ch.to_string(),
            width: 1,
            ..Self::default()
        }
    }

    /// Constructs a wide continuation placeholder cell (`width = 0`).
    #[must_use]
    pub fn wide_continuation() -> Self {
        Self {
            grapheme: String::new(),
            width: 0,
            ..Self::default()
        }
    }
}

/// Inclusive-start, exclusive-end selection highlight span on one row.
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
pub struct SelectionSpan {
    /// 0-based row index.
    pub row: u16,
    /// 0-based start column (inclusive).
    pub start_col: u16,
    /// 0-based end column (exclusive).
    pub end_col_exclusive: u16,
}

/// Kitty graphics placement compositing layer matching
/// `libghostty-vt::kitty::graphics::Layer`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum KittyLayer {
    /// `z < i32::MIN / 2`: above default background, beneath explicit cell bg.
    BelowBg,
    /// `i32::MIN / 2 <= z < 0`: above cell backgrounds, beneath text glyphs.
    BelowText,
    /// `z >= 0`: alpha-blended over text glyphs.
    AboveText,
}

impl KittyLayer {
    /// Classifies a Kitty graphics z-index into its exact compositing layer.
    #[must_use]
    pub const fn from_z(z: i32) -> Self {
        if z < i32::MIN / 2 {
            Self::BelowBg
        } else if z < 0 {
            Self::BelowText
        } else {
            Self::AboveText
        }
    }
}

/// Pixel layout of a decoded Kitty graphics image buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KittyPixelFormat {
    /// 3 bytes per pixel (`R, G, B`, opaque).
    Rgb,
    /// 4 bytes per pixel (`R, G, B, A`, straight alpha).
    Rgba,
}

impl KittyPixelFormat {
    /// Returns bytes per pixel for this format.
    #[must_use]
    pub const fn bytes_per_pixel(self) -> usize {
        match self {
            Self::Rgb => 3,
            Self::Rgba => 4,
        }
    }
}

/// Shared decoded Kitty image buffer deduplicated once per `image_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KittyImageData {
    /// Unique Kitty image identifier.
    pub image_id: u32,
    /// Decoded pixel width.
    pub width: u32,
    /// Decoded pixel height.
    pub height: u32,
    /// Pixel channel layout.
    pub format: KittyPixelFormat,
    /// Raw pixel bytes (`width * height * bpp`).
    pub pixels: Vec<u8>,
    /// Precomputed SHA-256 content digest over image dimensions, format, and
    /// pixel bytes.
    pub sha256: [u8; 32],
}

impl KittyImageData {
    /// Constructs shared Kitty image data and computes its canonical SHA-256
    /// content digest.
    #[must_use]
    pub fn new(
        image_id: u32,
        width: u32,
        height: u32,
        format: KittyPixelFormat,
        pixels: Vec<u8>,
    ) -> Arc<Self> {
        let digest =
            compute_kitty_image_sha256(width, height, format, &pixels);
        Arc::new(Self {
            image_id,
            width,
            height,
            format,
            pixels,
            sha256: digest,
        })
    }

    /// Constructs digest-only Kitty image metadata without allocating or
    /// copying pixel bytes, producing the exact same canonical SHA-256 digest
    /// as [`Self::new`] for delivery-independent frame fingerprinting.
    #[must_use]
    pub fn digest_only(
        image_id: u32,
        width: u32,
        height: u32,
        format: KittyPixelFormat,
        pixel_bytes: &[u8],
    ) -> Arc<Self> {
        let digest =
            compute_kitty_image_sha256(width, height, format, pixel_bytes);
        Arc::new(Self {
            image_id,
            width,
            height,
            format,
            pixels: Vec::new(),
            sha256: digest,
        })
    }
}

fn compute_kitty_image_sha256(
    width: u32,
    height: u32,
    format: KittyPixelFormat,
    pixel_bytes: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(width.to_le_bytes());
    hasher.update(height.to_le_bytes());
    hasher.update([format.bytes_per_pixel() as u8]);
    hasher.update(pixel_bytes);
    hasher.finalize().into()
}

/// Positioned Kitty graphics placement in viewport coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KittyPlacement {
    /// Shared decoded image pixels (deduplicated per `image_id`).
    pub image: Arc<KittyImageData>,
    /// 0-based destination cell column.
    pub col: u16,
    /// 0-based destination cell row.
    pub row: u16,
    /// Sub-cell destination horizontal pixel offset.
    pub x_offset_px: u32,
    /// Sub-cell destination vertical pixel offset.
    pub y_offset_px: u32,
    /// Source crop X offset in image pixels.
    pub src_x: u32,
    /// Source crop Y offset in image pixels.
    pub src_y: u32,
    /// Source crop width in image pixels (`0` means remaining width).
    pub src_w: u32,
    /// Source crop height in image pixels (`0` means remaining height).
    pub src_h: u32,
    /// Destination width in viewport pixels.
    pub dest_w_px: u32,
    /// Destination height in viewport pixels.
    pub dest_h_px: u32,
    /// Raw Kitty placement z-index.
    pub z_index: i32,
    /// Pre-classified Kitty compositing layer.
    pub layer: KittyLayer,
}

impl KittyPlacement {
    /// Returns the destination rectangle in full-viewport pixel coordinates
    /// `(x0, y0, x1, y1)`.
    #[must_use]
    pub fn dest_pixel_rect(
        &self,
        cell_width: u32,
        cell_height: u32,
    ) -> (u32, u32, u32, u32) {
        let x0 = u32::from(self.col)
            .saturating_mul(cell_width)
            .saturating_add(self.x_offset_px);
        let y0 = u32::from(self.row)
            .saturating_mul(cell_height)
            .saturating_add(self.y_offset_px);
        let x1 = x0.saturating_add(self.dest_w_px);
        let y1 = y0.saturating_add(self.dest_h_px);
        (x0, y0, x1, y1)
    }
}

/// Effective resolved viewport colors (scheme defaults merged with OSC
/// overrides).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TerminalColors {
    /// Default foreground RGB.
    pub foreground: Rgb,
    /// Default background RGB.
    pub background: Rgb,
    /// Default cursor RGB.
    pub cursor: Rgb,
    /// Selection foreground RGB (`None` uses default background).
    pub selection_foreground: Option<Rgb>,
    /// Selection background RGB (`None` uses default foreground).
    pub selection_background: Option<Rgb>,
    /// Resolved 16-color ANSI palette.
    pub palette: [Rgb; 16],
}

impl Default for TerminalColors {
    fn default() -> Self {
        Self {
            foreground: Rgb::new(0xd8, 0xde, 0xe9),
            background: Rgb::new(0x18, 0x1a, 0x1f),
            cursor: Rgb::new(0xec, 0xef, 0xf4),
            selection_foreground: Some(Rgb::new(0x18, 0x1a, 0x1f)),
            selection_background: Some(Rgb::new(0x88, 0xc0, 0xd0)),
            palette: [
                Rgb::new(0x2e, 0x34, 0x40),
                Rgb::new(0xbf, 0x61, 0x6a),
                Rgb::new(0xa3, 0xbe, 0x8c),
                Rgb::new(0xeb, 0xcb, 0x8b),
                Rgb::new(0x81, 0xa1, 0xc1),
                Rgb::new(0xb4, 0x8e, 0xad),
                Rgb::new(0x88, 0xc0, 0xd0),
                Rgb::new(0xe5, 0xe9, 0xf0),
                Rgb::new(0x4c, 0x56, 0x6a),
                Rgb::new(0xd0, 0x6f, 0x79),
                Rgb::new(0xb1, 0xd1, 0x96),
                Rgb::new(0xf0, 0xd3, 0x99),
                Rgb::new(0x88, 0xc0, 0xd0),
                Rgb::new(0xc8, 0x95, 0xbf),
                Rgb::new(0x93, 0xcc, 0xdc),
                Rgb::new(0xec, 0xef, 0xf4),
            ],
        }
    }
}

/// Complete, pure-Rust terminal viewport snapshot ready for hashing, diffing,
/// and deterministic CPU rasterization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalFrame {
    /// Viewport column count.
    pub cols: u16,
    /// Viewport row count.
    pub rows: u16,
    /// Cell width in pixels.
    pub cell_width: u32,
    /// Cell height in pixels.
    pub cell_height: u32,
    /// Emulated terminal color depth.
    pub color_depth: ColorDepth,
    /// Effective resolved viewport colors.
    pub colors: TerminalColors,
    /// Row-major cell grid of length `rows * cols`.
    pub cells: Vec<TerminalCell>,
    /// Viewport cursor state.
    pub cursor: CursorState,
    /// Active selection spans.
    pub selections: Vec<SelectionSpan>,
    /// Active screen buffer.
    pub active_buffer: ActiveBuffer,
    /// Terminal window title.
    pub title: String,
    /// Active Kitty graphics placements (capped to `MAX_PLACEMENTS_PER_FRAME`).
    pub placements: Vec<KittyPlacement>,
}

impl TerminalFrame {
    /// Creates a blank `cols x rows` terminal frame with default cells.
    #[must_use]
    pub fn blank(
        cols: u16,
        rows: u16,
        cell_width: u32,
        cell_height: u32,
    ) -> Self {
        let len = usize::from(cols) * usize::from(rows);
        Self {
            cols,
            rows,
            cell_width,
            cell_height,
            color_depth: ColorDepth::Truecolor,
            colors: TerminalColors::default(),
            cells: vec![TerminalCell::default(); len],
            cursor: CursorState {
                col: 0,
                row: 0,
                visible: true,
                style: CursorStyle::Block,
            },
            selections: Vec::new(),
            active_buffer: ActiveBuffer::Normal,
            title: String::new(),
            placements: Vec::new(),
        }
    }

    /// Returns a reference to the cell at `(col, row)`, if in bounds.
    #[must_use]
    pub fn cell(&self, col: u16, row: u16) -> Option<&TerminalCell> {
        if col >= self.cols || row >= self.rows {
            return None;
        }
        let idx = usize::from(row) * usize::from(self.cols) + usize::from(col);
        self.cells.get(idx)
    }

    /// Returns a mutable reference to the cell at `(col, row)`, if in bounds.
    pub fn cell_mut(
        &mut self,
        col: u16,
        row: u16,
    ) -> Option<&mut TerminalCell> {
        if col >= self.cols || row >= self.rows {
            return None;
        }
        let idx = usize::from(row) * usize::from(self.cols) + usize::from(col);
        self.cells.get_mut(idx)
    }

    /// Extracts grounded plain text for the given crop rectangle, trimming
    /// trailing spaces per row and joining rows with `\n`.
    #[must_use]
    pub fn plain_text_in_rect(
        &self,
        col: u16,
        row: u16,
        width: u16,
        height: u16,
    ) -> String {
        let mut lines = Vec::with_capacity(usize::from(height));
        for r in row..row.saturating_add(height).min(self.rows) {
            let mut line = String::new();
            for c in col..col.saturating_add(width).min(self.cols) {
                if let Some(cell) = self.cell(c, r) {
                    if cell.width == 0 {
                        continue;
                    }
                    if cell.grapheme.is_empty() {
                        line.push(' ');
                    } else {
                        line.push_str(&cell.grapheme);
                    }
                }
            }
            let trimmed = line.trim_end_matches(' ');
            lines.push(trimmed.to_string());
        }
        lines.join("\n")
    }

    /// Extracts grounded plain text for the entire viewport.
    #[must_use]
    pub fn plain_text(&self) -> String {
        self.plain_text_in_rect(0, 0, self.cols, self.rows)
    }
}
