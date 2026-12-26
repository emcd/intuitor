//! Dedicated `!Send` `libghostty-vt` terminal engine extracting pure-Rust
//! [`TerminalFrame`] snapshots with pre-output hardening and capability
//! toggles.

use std::collections::HashMap;
use std::sync::Arc;

use libghostty_vt::key::Encoder as KeyEncoder;
use libghostty_vt::kitty::graphics::{
    ImageFormat as KittyVtFormat, PlacementIterator,
};
use libghostty_vt::mouse::Encoder as MouseEncoder;
use libghostty_vt::render::{CellIterator, CursorVisualStyle, RowIterator};
use libghostty_vt::screen::{CellWide, Screen};
use libghostty_vt::style::{Palette, RgbColor, StyleColor, Underline};
use libghostty_vt::terminal::{Point, PointCoordinate};
use libghostty_vt::{RenderState, Terminal, TerminalOptions};

use crate::capture::{
    ActiveBuffer, BaselineRing, CellMetrics, CellStyle, ColorDepth,
    ColorScheme, CursorState, CursorStyle, KittyImageData, KittyLayer,
    KittyPixelFormat, KittyPlacement, MAX_PLACEMENTS_PER_FRAME, Rgb,
    SelectionSpan, TerminalCell, TerminalColors, TerminalFrame,
    UnderlineStyle,
};

use super::VtError;
use super::ingress::{KittyIngressFilter, MAX_KITTY_APC_BYTES};
use super::input::{
    FocusDirection, MouseActionKind, MouseButtonKind, ParsedKey, encode_focus,
    encode_key, encode_mouse, encode_text_or_paste, parse_mouse_mods,
};
use super::png_decoder::ensure_png_decoder_installed;

/// Default Kitty image storage memory limit inside `libghostty-vt` (64 MiB).
pub const KITTY_IMAGE_STORAGE_LIMIT_DEFAULT: u64 = 64 * 1024 * 1024;

/// Default scrollback line limit per terminal session.
pub const DEFAULT_MAX_SCROLLBACK: usize = 2_000;

/// Effective per-session runtime terminal capability toggles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtCapabilities {
    /// Emulated terminal color depth (`truecolor`, `color256`, `color16`).
    pub color_depth: ColorDepth,
    /// Whether Kitty graphics storage and rendering are enabled.
    pub kitty_graphics: bool,
    /// Whether Kitty keyboard protocol queries and encoding are enabled.
    pub kitty_keyboard: bool,
}

impl Default for VtCapabilities {
    fn default() -> Self {
        Self {
            color_depth: ColorDepth::Truecolor,
            kitty_graphics: true,
            kitty_keyboard: true,
        }
    }
}

/// Per-session `!Send` VT state machine and encoder suite.
pub struct VtEngine {
    terminal: Terminal<'static, 'static>,
    render_state: RenderState<'static>,
    row_iter: RowIterator<'static>,
    cell_iter: CellIterator<'static>,
    placement_iter: PlacementIterator<'static>,
    key_encoder: KeyEncoder<'static>,
    mouse_encoder: MouseEncoder<'static>,
    ingress: KittyIngressFilter,
    scheme: ColorScheme,
    cell_metrics: CellMetrics,
    capabilities: VtCapabilities,
    baseline_ring: BaselineRing,
}

impl VtEngine {
    /// Constructs a hardened `libghostty-vt` terminal BEFORE spawning the
    /// child process or feeding any child output.
    ///
    /// # Errors
    ///
    /// Returns [`VtError::Init`] if any `libghostty-vt` handle or hardening
    /// setter fails.
    pub fn new<F>(
        cols: u16,
        rows: u16,
        cell_metrics: CellMetrics,
        scheme: ColorScheme,
        capabilities: VtCapabilities,
        on_pty_write: F,
    ) -> Result<Self, VtError>
    where
        F: Fn(&[u8]) + 'static,
    {
        ensure_png_decoder_installed();
        let mut terminal = Terminal::new(TerminalOptions {
            cols,
            rows,
            max_scrollback: DEFAULT_MAX_SCROLLBACK,
        })
        .map_err(|e| VtError::Init(format!("Terminal::new failed: {e}")))?;

        terminal
            .resize(
                cols,
                rows,
                cell_metrics.cell_width,
                cell_metrics.cell_height,
            )
            .map_err(|e| {
                VtError::Init(format!("Terminal::resize failed: {e}"))
            })?;

        // Pre-output Kitty hardening BEFORE any child bytes are consumed.
        terminal
            .set_apc_max_bytes_kitty(Some(MAX_KITTY_APC_BYTES))
            .map_err(|e| {
                VtError::Init(format!("set_apc_max_bytes_kitty failed: {e}"))
            })?;
        terminal
            .set_kitty_image_from_file_allowed(false)
            .map_err(|e| {
                VtError::Init(format!(
                    "set_kitty_image_from_file_allowed failed: {e}"
                ))
            })?;
        terminal
            .set_kitty_image_from_temp_file_allowed(false)
            .map_err(|e| {
                VtError::Init(format!(
                    "set_kitty_image_from_temp_file_allowed failed: {e}"
                ))
            })?;
        terminal
            .set_kitty_image_from_shared_mem_allowed(false)
            .map_err(|e| {
                VtError::Init(format!(
                    "set_kitty_image_from_shared_mem_allowed failed: {e}"
                ))
            })?;
        let storage_limit = if capabilities.kitty_graphics {
            KITTY_IMAGE_STORAGE_LIMIT_DEFAULT
        } else {
            0
        };
        terminal
            .set_kitty_image_storage_limit(storage_limit)
            .map_err(|e| {
                VtError::Init(format!(
                    "set_kitty_image_storage_limit failed: {e}"
                ))
            })?;

        apply_scheme_defaults(&mut terminal, &scheme)?;

        let kitty_kb = capabilities.kitty_keyboard;
        terminal
            .on_pty_write(move |_term, data| {
                if !kitty_kb && is_kitty_keyboard_query_reply(data) {
                    return;
                }
                on_pty_write(data);
            })
            .map_err(|e| VtError::Init(format!("on_pty_write failed: {e}")))?;

        let render_state = RenderState::new()
            .map_err(|e| VtError::Init(format!("RenderState::new: {e}")))?;
        let row_iter = RowIterator::new()
            .map_err(|e| VtError::Init(format!("RowIterator::new: {e}")))?;
        let cell_iter = CellIterator::new()
            .map_err(|e| VtError::Init(format!("CellIterator::new: {e}")))?;
        let placement_iter = PlacementIterator::new().map_err(|e| {
            VtError::Init(format!("PlacementIterator::new: {e}"))
        })?;
        let key_encoder = KeyEncoder::new()
            .map_err(|e| VtError::Init(format!("KeyEncoder::new: {e}")))?;
        let mouse_encoder = MouseEncoder::new()
            .map_err(|e| VtError::Init(format!("MouseEncoder::new: {e}")))?;

        Ok(Self {
            terminal,
            render_state,
            row_iter,
            cell_iter,
            placement_iter,
            key_encoder,
            mouse_encoder,
            ingress: KittyIngressFilter::new(),
            scheme,
            cell_metrics,
            capabilities,
            baseline_ring: BaselineRing::new(),
        })
    }

    /// Feeds raw PTY output bytes through the bounded Kitty ingress guard and
    /// into `libghostty-vt`.
    pub fn write_pty_bytes(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let filtered = self.ingress.filter(data);
        if !filtered.is_empty() {
            self.terminal.vt_write(&filtered);
        }
    }

    /// Resizes the VT terminal with active cell pixel metrics.
    ///
    /// # Errors
    ///
    /// Returns [`VtError::State`] if `libghostty-vt` rejects the resize.
    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<(), VtError> {
        self.terminal
            .resize(
                cols,
                rows,
                self.cell_metrics.cell_width,
                self.cell_metrics.cell_height,
            )
            .map_err(|e| VtError::State(format!("resize failed: {e}")))
    }

    /// Returns current viewport `(cols, rows)`.
    #[must_use]
    pub fn dimensions(&self) -> (u16, u16) {
        (
            self.terminal.cols().unwrap_or(80),
            self.terminal.rows().unwrap_or(24),
        )
    }

    /// Returns the active cell pixel metrics.
    #[must_use]
    pub const fn cell_metrics(&self) -> CellMetrics {
        self.cell_metrics
    }

    /// Returns the active screen buffer (`normal` or `alternate`).
    #[must_use]
    pub fn active_buffer(&self) -> ActiveBuffer {
        match self.terminal.active_screen() {
            Ok(Screen::Alternate) => ActiveBuffer::Alternate,
            _ => ActiveBuffer::Normal,
        }
    }

    /// Returns the current terminal title string.
    #[must_use]
    pub fn title(&self) -> String {
        self.terminal.title().unwrap_or("").to_string()
    }

    /// Returns the number of Kitty APC sequences dropped by the ingress guard.
    #[must_use]
    pub const fn dropped_kitty_ingress_count(&self) -> u64 {
        self.ingress.dropped_count()
    }

    /// Returns mutable access to the per-session 16-entry diff baseline ring.
    pub fn baseline_ring_mut(&mut self) -> &mut BaselineRing {
        &mut self.baseline_ring
    }

    /// Encodes a parsed structured keystroke under live terminal modes.
    ///
    /// # Errors
    ///
    /// Returns [`VtError::Encode`] on encoding failure.
    pub fn encode_key(
        &mut self,
        parsed: ParsedKey,
    ) -> Result<Vec<u8>, VtError> {
        encode_key(
            &self.terminal,
            &mut self.key_encoder,
            parsed,
            self.capabilities.kitty_keyboard,
        )
    }

    /// Encodes literal UTF-8 text or bracketed paste.
    #[must_use]
    pub fn encode_text(&self, text: &str, paste: bool) -> Vec<u8> {
        encode_text_or_paste(&self.terminal, text, paste)
    }

    /// Encodes a DEC 1004 focus event (no-op empty bytes when mode inactive).
    ///
    /// # Errors
    ///
    /// Returns [`VtError::Encode`] on failure.
    pub fn encode_focus(
        &self,
        direction: FocusDirection,
    ) -> Result<Vec<u8>, VtError> {
        encode_focus(&self.terminal, direction)
    }

    /// Encodes a mouse event at 0-based cell `(col, row)`.
    ///
    /// # Errors
    ///
    /// Returns [`VtError::InvalidInput`] or [`VtError::Encode`].
    pub fn encode_mouse(
        &mut self,
        action: MouseActionKind,
        button: MouseButtonKind,
        modifiers: &[String],
        col: u16,
        row: u16,
    ) -> Result<Vec<u8>, VtError> {
        let mods = parse_mouse_mods(modifiers)?;
        let (cols, rows) = self.dimensions();
        encode_mouse(
            &self.terminal,
            &mut self.mouse_encoder,
            cols,
            rows,
            self.cell_metrics.cell_width,
            self.cell_metrics.cell_height,
            action,
            button,
            mods,
            col,
            row,
        )
    }

    /// Extracts a pure-Rust [`TerminalFrame`] snapshot from the current VT
    /// render state, deduplicating Kitty images via `Arc<KittyImageData>` and
    /// capping extracted placements at [`MAX_PLACEMENTS_PER_FRAME`].
    ///
    /// # Errors
    ///
    /// Returns [`VtError::State`] if `libghostty-vt` render-state update fails.
    pub fn extract_frame(
        &mut self,
        include_kitty_images: bool,
    ) -> Result<TerminalFrame, VtError> {
        let snapshot =
            self.render_state.update(&self.terminal).map_err(|e| {
                VtError::State(format!("RenderState::update: {e}"))
            })?;
        let cols = snapshot.cols().unwrap_or(80);
        let rows = snapshot.rows().unwrap_or(24);
        let vt_colors = snapshot
            .colors()
            .map_err(|e| VtError::State(format!("colors: {e}")))?;

        let mut palette16 = self.scheme.colors.palette;
        for (idx, slot) in palette16.iter_mut().enumerate() {
            let c = vt_colors.palette[idx];
            *slot = Rgb::new(c.r, c.g, c.b);
        }
        let colors = TerminalColors {
            foreground: Rgb::new(
                vt_colors.foreground.r,
                vt_colors.foreground.g,
                vt_colors.foreground.b,
            ),
            background: Rgb::new(
                vt_colors.background.r,
                vt_colors.background.g,
                vt_colors.background.b,
            ),
            cursor: vt_colors.cursor.map_or(self.scheme.colors.cursor, |c| {
                Rgb::new(c.r, c.g, c.b)
            }),
            selection_foreground: self.scheme.colors.selection_foreground,
            selection_background: self.scheme.colors.selection_background,
            palette: palette16,
        };

        let mut cells =
            Vec::with_capacity(usize::from(cols) * usize::from(rows));
        let mut selections = Vec::new();
        let mut row_iter = self.row_iter.update(&snapshot).map_err(|e| {
            VtError::State(format!("RowIterator::update: {e}"))
        })?;
        let mut row_idx = 0u16;
        while let Some(row) = row_iter.next() {
            if let Ok(Some(sel)) = row.selection() {
                selections.push(SelectionSpan {
                    row: row_idx,
                    start_col: sel.start_x,
                    end_col_exclusive: sel.end_x.saturating_add(1),
                });
            }
            let mut cell_iter = self.cell_iter.update(row).map_err(|e| {
                VtError::State(format!("CellIterator::update: {e}"))
            })?;
            let mut col_idx = 0u16;
            while let Some(cell) = cell_iter.next() {
                let raw_cell = cell.raw_cell().ok();
                let wide = raw_cell
                    .and_then(|c| c.wide().ok())
                    .unwrap_or(CellWide::Narrow);
                let width = match wide {
                    CellWide::Wide => 2,
                    CellWide::SpacerTail | CellWide::SpacerHead => 0,
                    CellWide::Narrow => 1,
                };
                let style = cell.style().unwrap_or_default();
                let fg = cell.fg_color().ok().flatten().map(rgb_from_vt);
                let bg = cell.bg_color().ok().flatten().map(rgb_from_vt);
                let underline_color = resolve_style_color(
                    style.underline_color,
                    &vt_colors.palette,
                );
                let mut grapheme = String::new();
                if width > 0 {
                    let _ = cell.graphemes_utf8(&mut grapheme);
                }
                cells.push(TerminalCell {
                    grapheme,
                    width,
                    fg,
                    bg,
                    underline_color,
                    style: CellStyle {
                        bold: style.bold,
                        italic: style.italic,
                        faint: style.faint,
                        blink: style.blink,
                        inverse: style.inverse,
                        invisible: style.invisible,
                        strikethrough: style.strikethrough,
                        overline: style.overline,
                        underline: map_underline(style.underline),
                    },
                });
                col_idx += 1;
            }
            while col_idx < cols {
                cells.push(TerminalCell::default());
                col_idx += 1;
            }
            row_idx += 1;
        }
        while cells.len() < usize::from(cols) * usize::from(rows) {
            cells.push(TerminalCell::default());
        }

        let cursor_visible = snapshot.cursor_visible().unwrap_or(false);
        let (cursor_col, cursor_row) = snapshot
            .cursor_viewport()
            .ok()
            .flatten()
            .map_or((0, 0), |cv| (cv.x, cv.y));
        let cursor_style = match snapshot
            .cursor_visual_style()
            .unwrap_or(CursorVisualStyle::Block)
        {
            CursorVisualStyle::Bar => CursorStyle::Bar,
            CursorVisualStyle::Underline => CursorStyle::Underline,
            CursorVisualStyle::BlockHollow => CursorStyle::HollowBlock,
            CursorVisualStyle::Block | _ => CursorStyle::Block,
        };

        let placements = if self.capabilities.kitty_graphics {
            self.extract_kitty_placements(include_kitty_images)
        } else {
            Vec::new()
        };

        Ok(TerminalFrame {
            cols,
            rows,
            cell_width: self.cell_metrics.cell_width,
            cell_height: self.cell_metrics.cell_height,
            color_depth: self.capabilities.color_depth,
            colors,
            cells,
            cursor: CursorState {
                col: cursor_col,
                row: cursor_row,
                visible: cursor_visible,
                style: cursor_style,
            },
            selections,
            active_buffer: self.active_buffer(),
            title: self.title(),
            placements,
        })
    }

    /// Extracts up to `max_lines` most recent plain-text scrollback history
    /// lines above the active viewport.
    #[must_use]
    pub fn extract_scrollback(&self, max_lines: usize) -> Vec<String> {
        let total = self.terminal.scrollback_rows().unwrap_or(0);
        if total == 0 || max_lines == 0 {
            return Vec::new();
        }
        let cols = self.terminal.cols().unwrap_or(80);
        let start = total.saturating_sub(max_lines);
        let mut lines = Vec::with_capacity(total - start);
        let mut char_buf = [0 as char; 16];
        for y in start..total {
            let mut line = String::new();
            for x in 0..cols {
                let point = Point::History(PointCoordinate { x, y: y as u32 });
                if let Ok(gref) = self.terminal.grid_ref(point) {
                    if let Ok(cell) = gref.cell()
                        && matches!(
                            cell.wide().ok(),
                            Some(CellWide::SpacerTail | CellWide::SpacerHead)
                        )
                    {
                        continue;
                    }
                    if let Ok(n) = gref.graphemes(&mut char_buf)
                        && n > 0
                    {
                        for &ch in &char_buf[..n.min(char_buf.len())] {
                            line.push(ch);
                        }
                        continue;
                    }
                }
                line.push(' ');
            }
            lines.push(line.trim_end_matches(' ').to_string());
        }
        lines
    }

    fn extract_kitty_placements(
        &mut self,
        include_pixels: bool,
    ) -> Vec<KittyPlacement> {
        let Ok(gfx) = self.terminal.kitty_graphics() else {
            return Vec::new();
        };
        let Ok(mut iter) = self.placement_iter.update(&gfx) else {
            return Vec::new();
        };
        let mut shared_images: HashMap<u32, Arc<KittyImageData>> =
            HashMap::new();
        let mut out = Vec::new();
        while let Some(p) = iter.next() {
            if out.len() >= MAX_PLACEMENTS_PER_FRAME {
                break;
            }
            if p.is_virtual().unwrap_or(false) {
                continue;
            }
            let Ok(image_id) = p.image_id() else {
                continue;
            };
            let Some(image) = gfx.image(image_id) else {
                continue;
            };
            let Ok(Some(vpos)) = p.viewport_pos(&image, &self.terminal) else {
                continue;
            };
            if vpos.col < 0 || vpos.row < 0 {
                continue;
            }
            let Ok(psize) = p.pixel_size(&image, &self.terminal) else {
                continue;
            };
            let img_arc = if let Some(existing) = shared_images.get(&image_id)
            {
                Arc::clone(existing)
            } else {
                let fmt = match image.format() {
                    Ok(KittyVtFormat::Rgba) => KittyPixelFormat::Rgba,
                    Ok(KittyVtFormat::Rgb) => KittyPixelFormat::Rgb,
                    _ => continue,
                };
                let (Ok(w), Ok(h), Ok(data)) =
                    (image.width(), image.height(), image.data())
                else {
                    continue;
                };
                let arc = if include_pixels {
                    KittyImageData::new(image_id, w, h, fmt, data.to_vec())
                } else {
                    KittyImageData::digest_only(image_id, w, h, fmt, data)
                };
                shared_images.insert(image_id, Arc::clone(&arc));
                arc
            };
            let z = p.z().unwrap_or(0);
            out.push(KittyPlacement {
                image: img_arc,
                col: vpos.col as u16,
                row: vpos.row as u16,
                x_offset_px: p.x_offset().unwrap_or(0),
                y_offset_px: p.y_offset().unwrap_or(0),
                src_x: p.source_x().unwrap_or(0),
                src_y: p.source_y().unwrap_or(0),
                src_w: p.source_width().unwrap_or(0),
                src_h: p.source_height().unwrap_or(0),
                dest_w_px: psize.width,
                dest_h_px: psize.height,
                z_index: z,
                layer: KittyLayer::from_z(z),
            });
        }
        out.sort_by_key(|p| {
            (
                (
                    p.layer,
                    p.z_index,
                    p.row,
                    p.col,
                    p.y_offset_px,
                    p.x_offset_px,
                ),
                (
                    p.image.image_id,
                    p.src_y,
                    p.src_x,
                    p.src_h,
                    p.src_w,
                    p.dest_h_px,
                    p.dest_w_px,
                ),
            )
        });
        out
    }
}

fn apply_scheme_defaults(
    terminal: &mut Terminal<'static, 'static>,
    scheme: &ColorScheme,
) -> Result<(), VtError> {
    let fg = scheme.colors.foreground;
    let bg = scheme.colors.background;
    let cursor = scheme.colors.cursor;
    terminal
        .set_default_fg_color(Some(RgbColor {
            r: fg.r,
            g: fg.g,
            b: fg.b,
        }))
        .map_err(|e| VtError::Init(format!("set_default_fg_color: {e}")))?;
    terminal
        .set_default_bg_color(Some(RgbColor {
            r: bg.r,
            g: bg.g,
            b: bg.b,
        }))
        .map_err(|e| VtError::Init(format!("set_default_bg_color: {e}")))?;
    terminal
        .set_default_cursor_color(Some(RgbColor {
            r: cursor.r,
            g: cursor.g,
            b: cursor.b,
        }))
        .map_err(|e| {
            VtError::Init(format!("set_default_cursor_color: {e}"))
        })?;

    let mut pal = [RgbColor { r: 0, g: 0, b: 0 }; 256];
    for (idx, c) in scheme.colors.palette.iter().enumerate() {
        pal[idx] = RgbColor {
            r: c.r,
            g: c.g,
            b: c.b,
        };
    }
    const CUBE: [u8; 6] = [0x00, 0x5f, 0x87, 0xaf, 0xd7, 0xff];
    for i in 0..216usize {
        let r = CUBE[i / 36];
        let g = CUBE[(i / 6) % 6];
        let b = CUBE[i % 6];
        pal[16 + i] = RgbColor { r, g, b };
    }
    for i in 0..24usize {
        let v = (8 + i * 10) as u8;
        pal[232 + i] = RgbColor { r: v, g: v, b: v };
    }
    terminal
        .set_default_color_palette(Some(Palette(pal)))
        .map_err(|e| {
            VtError::Init(format!("set_default_color_palette: {e}"))
        })?;
    Ok(())
}

/// Detects Kitty keyboard protocol query replies (`ESC [ ? <digits> u`).
fn is_kitty_keyboard_query_reply(data: &[u8]) -> bool {
    if data.len() < 4 || !data.starts_with(b"\x1b[?") || !data.ends_with(b"u")
    {
        return false;
    }
    data[3..data.len() - 1]
        .iter()
        .all(|b| b.is_ascii_digit() || *b == b';')
}

fn rgb_from_vt(c: RgbColor) -> Rgb {
    Rgb::new(c.r, c.g, c.b)
}

fn resolve_style_color(
    color: StyleColor,
    palette: &[RgbColor; 256],
) -> Option<Rgb> {
    match color {
        StyleColor::None => None,
        StyleColor::Rgb(c) => Some(rgb_from_vt(c)),
        StyleColor::Palette(idx) => {
            palette.get(usize::from(idx.0)).copied().map(rgb_from_vt)
        },
    }
}

fn map_underline(u: Underline) -> UnderlineStyle {
    match u {
        Underline::None => UnderlineStyle::None,
        Underline::Single => UnderlineStyle::Single,
        Underline::Double => UnderlineStyle::Double,
        Underline::Curly => UnderlineStyle::Curly,
        Underline::Dotted => UnderlineStyle::Dotted,
        Underline::Dashed => UnderlineStyle::Dashed,
        _ => UnderlineStyle::None,
    }
}
