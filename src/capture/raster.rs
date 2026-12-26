//! Deterministic CPU cell-grid rasterizer with checked pre-allocation pixel/
//! byte budgets and 3-layer Kitty graphics compositing.

use super::CaptureError;
use super::diff::CropRect;
use super::font::FontSet;
use super::frame::{
    CursorStyle, KittyLayer, KittyPixelFormat, KittyPlacement, Rgb,
    TerminalFrame, UnderlineStyle,
};
use super::geometric::{Canvas, CellBox, blend_pixel, draw_geometric};

/// Hard maximum pixel dimension on either axis before refusing allocation.
pub const MAX_CAPTURE_DIMENSION: u32 = 16_384;

/// Rasterized 8-bit RGBA framebuffer output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RasterizedImage {
    /// Output image width in pixels.
    pub width: u32,
    /// Output image height in pixels.
    pub height: u32,
    /// Row-major RGBA8 pixel buffer (`width * height * 4`).
    pub rgba: Vec<u8>,
}

/// Validates pixel dimensions and byte budget via checked arithmetic BEFORE
/// allocating any framebuffer memory.
///
/// # Errors
///
/// Returns [`CaptureError::ResourceLimitExceeded`] if dimensions or bytes
/// exceed `MAX_CAPTURE_DIMENSION` or `capture_bytes_max`.
pub fn check_raster_budget(
    crop: CropRect,
    cell_width: u32,
    cell_height: u32,
    capture_bytes_max: usize,
) -> Result<(u32, u32, usize), CaptureError> {
    let pixel_width = u32::from(crop.width).checked_mul(cell_width).ok_or(
        CaptureError::ResourceLimitExceeded {
            pixel_width: u32::MAX,
            pixel_height: 0,
            required_bytes: usize::MAX,
            limit_bytes: capture_bytes_max,
            reason: "pixel width overflow".to_string(),
        },
    )?;
    let pixel_height = u32::from(crop.height).checked_mul(cell_height).ok_or(
        CaptureError::ResourceLimitExceeded {
            pixel_width,
            pixel_height: u32::MAX,
            required_bytes: usize::MAX,
            limit_bytes: capture_bytes_max,
            reason: "pixel height overflow".to_string(),
        },
    )?;
    let required_bytes = (pixel_width as usize)
        .checked_mul(pixel_height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or(CaptureError::ResourceLimitExceeded {
            pixel_width,
            pixel_height,
            required_bytes: usize::MAX,
            limit_bytes: capture_bytes_max,
            reason: "RGBA byte count overflow".to_string(),
        })?;
    if pixel_width == 0 || pixel_height == 0 {
        return Err(CaptureError::InvalidCrop(
            "crop produces zero pixel dimensions".to_string(),
        ));
    }
    if pixel_width > MAX_CAPTURE_DIMENSION
        || pixel_height > MAX_CAPTURE_DIMENSION
    {
        return Err(CaptureError::ResourceLimitExceeded {
            pixel_width,
            pixel_height,
            required_bytes,
            limit_bytes: capture_bytes_max,
            reason: format!(
                "canvas dimension {pixel_width}x{pixel_height} exceeds \
                 maximum {MAX_CAPTURE_DIMENSION} px"
            ),
        });
    }
    if required_bytes > capture_bytes_max {
        return Err(CaptureError::ResourceLimitExceeded {
            pixel_width,
            pixel_height,
            required_bytes,
            limit_bytes: capture_bytes_max,
            reason: format!(
                "RGBA framebuffer requires {required_bytes} bytes, exceeding \
                 limit {capture_bytes_max} bytes"
            ),
        });
    }
    Ok((pixel_width, pixel_height, required_bytes))
}

/// Deterministically rasterizes `frame` within `crop` using `fonts` and
/// enforcing `capture_bytes_max` before allocation.
///
/// # Errors
///
/// Returns [`CaptureError::ResourceLimitExceeded`] or
/// [`CaptureError::InvalidCrop`] without allocating on budget violation.
pub fn rasterize_frame(
    frame: &TerminalFrame,
    crop: CropRect,
    fonts: &FontSet,
    capture_bytes_max: usize,
) -> Result<RasterizedImage, CaptureError> {
    let cell_w = frame.cell_width.max(1);
    let cell_h = frame.cell_height.max(1);
    let (width, height, byte_len) =
        check_raster_budget(crop, cell_w, cell_h, capture_bytes_max)?;
    let palette = &frame.colors.palette;
    let depth = frame.color_depth;
    let default_bg = frame.colors.background.quantize(depth, palette);
    let default_fg = frame.colors.foreground.quantize(depth, palette);
    let cursor_rgb = frame.colors.cursor.quantize(depth, palette);
    let sel_fg = frame
        .colors
        .selection_foreground
        .unwrap_or(frame.colors.background)
        .quantize(depth, palette);
    let sel_bg = frame
        .colors
        .selection_background
        .unwrap_or(frame.colors.foreground)
        .quantize(depth, palette);

    // Layer 1: fill terminal default background.
    let mut rgba = vec![0u8; byte_len];
    for px in rgba.as_chunks_mut::<4>().0 {
        px[0] = default_bg.r;
        px[1] = default_bg.g;
        px[2] = default_bg.b;
        px[3] = 255;
    }

    let crop_px_x0 = u32::from(crop.col) * cell_w;
    let crop_px_y0 = u32::from(crop.row) * cell_h;

    let mut placements: Vec<&KittyPlacement> =
        frame.placements.iter().collect();
    placements.sort_by_key(|p| (p.layer, p.z_index, p.image.image_id));

    let mut canvas = Canvas {
        pixels: &mut rgba,
        width,
        height,
    };

    // Layer 2: BelowBg Kitty graphics placements.
    composite_kitty_layer(
        &mut canvas,
        &placements,
        KittyLayer::BelowBg,
        crop_px_x0,
        crop_px_y0,
        cell_w,
        cell_h,
    );

    // Layer 3: explicit non-default cell backgrounds (incl. inverse/selection).
    for row_off in 0..crop.height {
        let r = crop.row + row_off;
        let py = (u32::from(row_off) * cell_h) as i32;
        for col_off in 0..crop.width {
            let c = crop.col + col_off;
            let Some(cell) = frame.cell(c, r) else {
                continue;
            };
            if cell.width == 0 {
                continue;
            }
            let selected = is_selected(frame, c, r);
            let explicit_bg = if selected {
                Some(sel_bg)
            } else if cell.style.inverse {
                Some(cell.fg.unwrap_or(default_fg).quantize(depth, palette))
            } else {
                cell.bg.map(|bg| bg.quantize(depth, palette))
            };
            if let Some(bg) = explicit_bg {
                let px = (u32::from(col_off) * cell_w) as i32;
                let span_w = (cell_w * u32::from(cell.width.max(1))) as i32;
                canvas.fill_rect(
                    px,
                    py,
                    px + span_w,
                    py + cell_h as i32,
                    bg,
                    255,
                );
            }
        }
    }

    // Layer 4: BelowText Kitty graphics placements.
    composite_kitty_layer(
        &mut canvas,
        &placements,
        KittyLayer::BelowText,
        crop_px_x0,
        crop_px_y0,
        cell_w,
        cell_h,
    );

    // Layer 5: text glyphs, decorations, and cursor.
    let baseline = fonts.metrics().baseline;
    for row_off in 0..crop.height {
        let r = crop.row + row_off;
        let py = (u32::from(row_off) * cell_h) as i32;
        for col_off in 0..crop.width {
            let c = crop.col + col_off;
            let Some(cell) = frame.cell(c, r) else {
                continue;
            };
            if cell.width == 0 {
                continue;
            }
            let selected = is_selected(frame, c, r);
            let fg = if selected {
                sel_fg
            } else if cell.style.inverse {
                cell.bg.unwrap_or(default_bg).quantize(depth, palette)
            } else {
                cell.fg.unwrap_or(default_fg).quantize(depth, palette)
            };
            let px = (u32::from(col_off) * cell_w) as i32;
            let span_w = (cell_w * u32::from(cell.width.max(1))) as i32;
            let alpha = if cell.style.faint { 140 } else { 255 };

            if !cell.style.invisible && !cell.grapheme.is_empty() {
                draw_cell_grapheme(
                    &mut canvas,
                    fonts,
                    &cell.grapheme,
                    px,
                    py,
                    span_w,
                    cell_h as i32,
                    baseline,
                    fg,
                    alpha,
                    cell.style.bold,
                    cell.style.italic,
                );
            }
            let ul_color = cell
                .underline_color
                .map_or(fg, |u| u.quantize(depth, palette));
            draw_decorations(
                &mut canvas,
                px,
                py,
                span_w,
                cell_h as i32,
                baseline,
                fg,
                ul_color,
                alpha,
                cell.style.underline,
                cell.style.strikethrough,
                cell.style.overline,
            );
        }
    }

    draw_cursor(
        &mut canvas,
        frame,
        crop,
        cell_w,
        cell_h,
        cursor_rgb,
        default_bg,
    );

    // Layer 6: AboveText Kitty graphics placements.
    composite_kitty_layer(
        &mut canvas,
        &placements,
        KittyLayer::AboveText,
        crop_px_x0,
        crop_px_y0,
        cell_w,
        cell_h,
    );

    Ok(RasterizedImage {
        width,
        height,
        rgba,
    })
}

fn is_selected(frame: &TerminalFrame, col: u16, row: u16) -> bool {
    frame.selections.iter().any(|s| {
        s.row == row && col >= s.start_col && col < s.end_col_exclusive
    })
}

#[allow(clippy::too_many_arguments)]
fn draw_cell_grapheme(
    canvas: &mut Canvas<'_>,
    fonts: &FontSet,
    grapheme: &str,
    cell_x: i32,
    cell_y: i32,
    cell_w: i32,
    cell_h: i32,
    baseline: i32,
    color: Rgb,
    alpha: u8,
    bold: bool,
    italic: bool,
) {
    let mut chars = grapheme.chars();
    let Some(first) = chars.next() else {
        return;
    };
    if first == ' ' {
        return;
    }
    if chars.next().is_none()
        && draw_geometric(
            canvas,
            first,
            CellBox {
                x: cell_x,
                y: cell_y,
                w: cell_w,
                h: cell_h,
            },
            color,
            alpha,
        )
    {
        return;
    }
    for ch in grapheme.chars() {
        let (metrics, bitmap) = fonts.rasterize(ch, bold, italic);
        if metrics.width == 0 || metrics.height == 0 {
            continue;
        }
        let gx = cell_x + metrics.xmin;
        let gy = cell_y + baseline - metrics.ymin - metrics.height as i32;
        for row in 0..metrics.height {
            let dy = gy + row as i32;
            if dy < 0 || dy >= canvas.height as i32 {
                continue;
            }
            let dst_row = (dy as u32 * canvas.width) as usize;
            let src_row = row * metrics.width;
            for col in 0..metrics.width {
                let dx = gx + col as i32;
                if dx < 0 || dx >= canvas.width as i32 {
                    continue;
                }
                let cov = bitmap[src_row + col];
                if cov == 0 {
                    continue;
                }
                let eff_alpha =
                    ((u32::from(cov) * u32::from(alpha) + 127) / 255) as u8;
                let idx = (dst_row + dx as usize) * 4;
                blend_pixel(
                    &mut canvas.pixels[idx..idx + 4],
                    color,
                    eff_alpha,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_decorations(
    canvas: &mut Canvas<'_>,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    baseline: i32,
    fg: Rgb,
    ul_color: Rgb,
    alpha: u8,
    underline: UnderlineStyle,
    strikethrough: bool,
    overline: bool,
) {
    let thickness = (h / 16).max(1);
    let ul_y = (y + baseline + thickness).min(y + h - thickness);
    match underline {
        UnderlineStyle::None => {},
        UnderlineStyle::Single => {
            canvas.fill_rect(
                x,
                ul_y,
                x + w,
                ul_y + thickness,
                ul_color,
                alpha,
            );
        },
        UnderlineStyle::Double => {
            let top = (ul_y - thickness).max(y);
            let bot = (ul_y + thickness).min(y + h - thickness);
            canvas.fill_rect(x, top, x + w, top + thickness, ul_color, alpha);
            canvas.fill_rect(x, bot, x + w, bot + thickness, ul_color, alpha);
        },
        UnderlineStyle::Curly => {
            for dx in 0..w {
                let wave = if ((dx / 2) % 2) == 0 { 0 } else { 1 };
                canvas.fill_rect(
                    x + dx,
                    (ul_y + wave).min(y + h - 1),
                    x + dx + 1,
                    (ul_y + wave + thickness).min(y + h),
                    ul_color,
                    alpha,
                );
            }
        },
        UnderlineStyle::Dotted => {
            for dx in (0..w).step_by(2) {
                canvas.fill_rect(
                    x + dx,
                    ul_y,
                    x + dx + 1,
                    ul_y + thickness,
                    ul_color,
                    alpha,
                );
            }
        },
        UnderlineStyle::Dashed => {
            for dx in (0..w).step_by(4) {
                canvas.fill_rect(
                    x + dx,
                    ul_y,
                    (x + dx + 2).min(x + w),
                    ul_y + thickness,
                    ul_color,
                    alpha,
                );
            }
        },
    }
    if strikethrough {
        let mid_y = y + h / 2;
        canvas.fill_rect(x, mid_y, x + w, mid_y + thickness, fg, alpha);
    }
    if overline {
        canvas.fill_rect(x, y, x + w, y + thickness, fg, alpha);
    }
}

fn draw_cursor(
    canvas: &mut Canvas<'_>,
    frame: &TerminalFrame,
    crop: CropRect,
    cell_w: u32,
    cell_h: u32,
    cursor_rgb: Rgb,
    _default_bg: Rgb,
) {
    let cur = frame.cursor;
    if !cur.visible
        || cur.col < crop.col
        || cur.col >= crop.col.saturating_add(crop.width)
        || cur.row < crop.row
        || cur.row >= crop.row.saturating_add(crop.height)
    {
        return;
    }
    let x = (u32::from(cur.col - crop.col) * cell_w) as i32;
    let y = (u32::from(cur.row - crop.row) * cell_h) as i32;
    let w = cell_w as i32;
    let h = cell_h as i32;
    let bar_t = (w / 6).max(2).min(w);
    let ul_t = (h / 8).max(2).min(h);
    match cur.style {
        CursorStyle::Block => {
            canvas.fill_rect(x, y, x + w, y + h, cursor_rgb, 180);
        },
        CursorStyle::Bar => {
            canvas.fill_rect(x, y, x + bar_t, y + h, cursor_rgb, 255);
        },
        CursorStyle::Underline => {
            canvas.fill_rect(x, y + h - ul_t, x + w, y + h, cursor_rgb, 255);
        },
        CursorStyle::HollowBlock => {
            canvas.fill_rect(x, y, x + w, y + 1, cursor_rgb, 255);
            canvas.fill_rect(x, y + h - 1, x + w, y + h, cursor_rgb, 255);
            canvas.fill_rect(x, y, x + 1, y + h, cursor_rgb, 255);
            canvas.fill_rect(x + w - 1, y, x + w, y + h, cursor_rgb, 255);
        },
    }
}

/// Composites Kitty placements in `layer` directly into clipped destination
/// canvas pixels using nearest-neighbor sampling with zero intermediate
/// full-scale buffer allocation.
fn composite_kitty_layer(
    canvas: &mut Canvas<'_>,
    placements: &[&KittyPlacement],
    layer: KittyLayer,
    crop_px_x0: u32,
    crop_px_y0: u32,
    cell_w: u32,
    cell_h: u32,
) {
    let crop_px_x1 = crop_px_x0.saturating_add(canvas.width);
    let crop_px_y1 = crop_px_y0.saturating_add(canvas.height);

    for placement in placements {
        if placement.layer != layer {
            continue;
        }
        let img = &placement.image;
        if img.width == 0
            || img.height == 0
            || placement.dest_w_px == 0
            || placement.dest_h_px == 0
        {
            continue;
        }
        let (dx0, dy0, dx1, dy1) = placement.dest_pixel_rect(cell_w, cell_h);
        // Clip destination rectangle to active crop BEFORE any work.
        let vis_x0 = dx0.max(crop_px_x0);
        let vis_y0 = dy0.max(crop_px_y0);
        let vis_x1 = dx1.min(crop_px_x1);
        let vis_y1 = dy1.min(crop_px_y1);
        if vis_x0 >= vis_x1 || vis_y0 >= vis_y1 {
            continue;
        }
        let sx0 = placement.src_x.min(img.width);
        let sy0 = placement.src_y.min(img.height);
        let avail_w = img.width.saturating_sub(sx0);
        let avail_h = img.height.saturating_sub(sy0);
        let sw = if placement.src_w == 0 {
            avail_w
        } else {
            placement.src_w.min(avail_w)
        };
        let sh = if placement.src_h == 0 {
            avail_h
        } else {
            placement.src_h.min(avail_h)
        };
        if sw == 0 || sh == 0 {
            continue;
        }
        let bpp = img.format.bytes_per_pixel();
        let expected_len = (img.width as usize)
            .saturating_mul(img.height as usize)
            .saturating_mul(bpp);
        if img.pixels.len() < expected_len {
            continue;
        }

        let dest_w = u64::from(placement.dest_w_px);
        let dest_h = u64::from(placement.dest_h_px);
        let src_w = u64::from(sw);
        let src_h = u64::from(sh);

        for vy in vis_y0..vis_y1 {
            let rel_y = u64::from(vy - dy0);
            let sy = sy0 + ((rel_y * src_h) / dest_h) as u32;
            let dst_y = vy - crop_px_y0;
            let dst_row = (dst_y * canvas.width) as usize;
            let src_row = (sy as usize) * (img.width as usize);
            for vx in vis_x0..vis_x1 {
                let rel_x = u64::from(vx - dx0);
                let sx = sx0 + ((rel_x * src_w) / dest_w) as u32;
                let s_idx = (src_row + sx as usize) * bpp;
                let color = Rgb::new(
                    img.pixels[s_idx],
                    img.pixels[s_idx + 1],
                    img.pixels[s_idx + 2],
                );
                let alpha = match img.format {
                    KittyPixelFormat::Rgb => 255,
                    KittyPixelFormat::Rgba => img.pixels[s_idx + 3],
                };
                if alpha == 0 {
                    continue;
                }
                let dst_x = vx - crop_px_x0;
                let d_idx = (dst_row + dst_x as usize) * 4;
                blend_pixel(
                    &mut canvas.pixels[d_idx..d_idx + 4],
                    color,
                    alpha,
                );
            }
        }
    }
}
