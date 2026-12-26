//! Pixel-exact geometric rendering for Unicode Box Drawing (`U+2500..=U+257F`),
//! Block Elements (`U+2580..=U+259F`), and Braille Patterns
//! (`U+2800..=U+28FF`).

use super::frame::Rgb;
use super::geometric_box::draw_box_drawing;

/// Pixel canvas slice passed to geometric primitives.
pub struct Canvas<'a> {
    /// RGBA8 framebuffer bytes.
    pub pixels: &'a mut [u8],
    /// Canvas width in pixels.
    pub width: u32,
    /// Canvas height in pixels.
    pub height: u32,
}

impl Canvas<'_> {
    /// Fills a pixel rectangle clipped to canvas bounds with straight alpha.
    pub fn fill_rect(
        &mut self,
        x0: i32,
        y0: i32,
        x1: i32,
        y1: i32,
        color: Rgb,
        alpha: u8,
    ) {
        if alpha == 0 {
            return;
        }
        let min_x = x0.max(0).min(self.width as i32) as u32;
        let max_x = x1.max(0).min(self.width as i32) as u32;
        let min_y = y0.max(0).min(self.height as i32) as u32;
        let max_y = y1.max(0).min(self.height as i32) as u32;
        if min_x >= max_x || min_y >= max_y {
            return;
        }
        for y in min_y..max_y {
            let row_off = (y * self.width) as usize;
            for x in min_x..max_x {
                let idx = (row_off + x as usize) * 4;
                blend_pixel(&mut self.pixels[idx..idx + 4], color, alpha);
            }
        }
    }
}

/// Blends an RGB pixel with straight alpha `0..=255` onto an opaque RGBA8
/// destination pixel.
#[inline]
pub fn blend_pixel(dst: &mut [u8], color: Rgb, alpha: u8) {
    if alpha == 255 {
        dst[0] = color.r;
        dst[1] = color.g;
        dst[2] = color.b;
        dst[3] = 255;
        return;
    }
    if alpha == 0 {
        return;
    }
    let a = u32::from(alpha);
    let inv = 255 - a;
    dst[0] =
        ((u32::from(color.r) * a + u32::from(dst[0]) * inv + 127) / 255) as u8;
    dst[1] =
        ((u32::from(color.g) * a + u32::from(dst[1]) * inv + 127) / 255) as u8;
    dst[2] =
        ((u32::from(color.b) * a + u32::from(dst[2]) * inv + 127) / 255) as u8;
    dst[3] = 255;
}

/// Cell bounding box in pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellBox {
    /// Left pixel X coordinate.
    pub x: i32,
    /// Top pixel Y coordinate.
    pub y: i32,
    /// Cell width in pixels.
    pub w: i32,
    /// Cell height in pixels.
    pub h: i32,
}

/// Attempts to render `ch` geometrically within `bounds`. Returns `true` if
/// handled.
pub fn draw_geometric(
    canvas: &mut Canvas<'_>,
    ch: char,
    bounds: CellBox,
    color: Rgb,
    alpha: u8,
) -> bool {
    let cp = ch as u32;
    if (0x2500..=0x257F).contains(&cp) {
        return draw_box_drawing(
            canvas, ch, bounds.x, bounds.y, bounds.w, bounds.h, color, alpha,
        );
    }
    if (0x2580..=0x259F).contains(&cp) {
        return draw_block_element(
            canvas, ch, bounds.x, bounds.y, bounds.w, bounds.h, color, alpha,
        );
    }
    if (0x2800..=0x28FF).contains(&cp) {
        draw_braille(
            canvas,
            (cp - 0x2800) as u8,
            bounds.x,
            bounds.y,
            bounds.w,
            bounds.h,
            color,
            alpha,
        );
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn draw_block_element(
    canvas: &mut Canvas<'_>,
    ch: char,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    color: Rgb,
    alpha: u8,
) -> bool {
    let frac_h = |num: i32| (h * num + 4) / 8;
    let frac_w = |num: i32| (w * num + 4) / 8;
    let mid_x = x + w / 2;
    let mid_y = y + h / 2;
    let shade = |pct: u32| ((u32::from(alpha) * pct + 50) / 100) as u8;
    match ch {
        '▀' => canvas.fill_rect(x, y, x + w, mid_y, color, alpha),
        '▁' => {
            canvas.fill_rect(x, y + h - frac_h(1), x + w, y + h, color, alpha)
        },
        '▂' => {
            canvas.fill_rect(x, y + h - frac_h(2), x + w, y + h, color, alpha)
        },
        '▃' => {
            canvas.fill_rect(x, y + h - frac_h(3), x + w, y + h, color, alpha)
        },
        '▄' => canvas.fill_rect(x, mid_y, x + w, y + h, color, alpha),
        '▅' => {
            canvas.fill_rect(x, y + h - frac_h(5), x + w, y + h, color, alpha)
        },
        '▆' => {
            canvas.fill_rect(x, y + h - frac_h(6), x + w, y + h, color, alpha)
        },
        '▇' => {
            canvas.fill_rect(x, y + h - frac_h(7), x + w, y + h, color, alpha)
        },
        '█' => canvas.fill_rect(x, y, x + w, y + h, color, alpha),
        '▉' => canvas.fill_rect(x, y, x + frac_w(7), y + h, color, alpha),
        '▊' => canvas.fill_rect(x, y, x + frac_w(6), y + h, color, alpha),
        '▋' => canvas.fill_rect(x, y, x + frac_w(5), y + h, color, alpha),
        '▌' => canvas.fill_rect(x, y, mid_x, y + h, color, alpha),
        '▍' => canvas.fill_rect(x, y, x + frac_w(3), y + h, color, alpha),
        '▎' => canvas.fill_rect(x, y, x + frac_w(2), y + h, color, alpha),
        '▏' => canvas.fill_rect(x, y, x + frac_w(1), y + h, color, alpha),
        '▐' => canvas.fill_rect(mid_x, y, x + w, y + h, color, alpha),
        '░' => canvas.fill_rect(x, y, x + w, y + h, color, shade(25)),
        '▒' => canvas.fill_rect(x, y, x + w, y + h, color, shade(50)),
        '▓' => canvas.fill_rect(x, y, x + w, y + h, color, shade(75)),
        '▔' => canvas.fill_rect(x, y, x + w, y + frac_h(1), color, alpha),
        '▕' => {
            canvas.fill_rect(x + w - frac_w(1), y, x + w, y + h, color, alpha)
        },
        '▖' => canvas.fill_rect(x, mid_y, mid_x, y + h, color, alpha),
        '▗' => canvas.fill_rect(mid_x, mid_y, x + w, y + h, color, alpha),
        '▘' => canvas.fill_rect(x, y, mid_x, mid_y, color, alpha),
        '▙' => {
            canvas.fill_rect(x, y, mid_x, y + h, color, alpha);
            canvas.fill_rect(mid_x, mid_y, x + w, y + h, color, alpha);
        },
        '▚' => {
            canvas.fill_rect(x, y, mid_x, mid_y, color, alpha);
            canvas.fill_rect(mid_x, mid_y, x + w, y + h, color, alpha);
        },
        '▛' => {
            canvas.fill_rect(x, y, x + w, mid_y, color, alpha);
            canvas.fill_rect(x, mid_y, mid_x, y + h, color, alpha);
        },
        '▜' => {
            canvas.fill_rect(x, y, x + w, mid_y, color, alpha);
            canvas.fill_rect(mid_x, mid_y, x + w, y + h, color, alpha);
        },
        '▝' => canvas.fill_rect(mid_x, y, x + w, mid_y, color, alpha),
        '▞' => {
            canvas.fill_rect(mid_x, y, x + w, mid_y, color, alpha);
            canvas.fill_rect(x, mid_y, mid_x, y + h, color, alpha);
        },
        '▟' => {
            canvas.fill_rect(x, mid_y, x + w, y + h, color, alpha);
            canvas.fill_rect(x, y, x + w, mid_y, color, alpha);
        },
        _ => return false,
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn draw_braille(
    canvas: &mut Canvas<'_>,
    bits: u8,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    color: Rgb,
    alpha: u8,
) {
    if bits == 0 {
        return;
    }
    // Standard Unicode Braille dot layout (2 cols x 4 rows):
    // bit 0: (0,0), bit 1: (0,1), bit 2: (0,2), bit 6: (0,3)
    // bit 3: (1,0), bit 4: (1,1), bit 5: (1,2), bit 7: (1,3)
    const DOTS: [(u8, i32, i32); 8] = [
        (0, 0, 0),
        (1, 0, 1),
        (2, 0, 2),
        (6, 0, 3),
        (3, 1, 0),
        (4, 1, 1),
        (5, 1, 2),
        (7, 1, 3),
    ];
    let dot_w = (w / 3).max(1);
    let dot_h = (h / 5).max(1);
    for (bit, col, row) in DOTS {
        if (bits & (1 << bit)) == 0 {
            continue;
        }
        let cx = x + ((col * 2 + 1) * w) / 4;
        let cy = y + ((row * 2 + 1) * h) / 8;
        let x0 = cx - dot_w / 2;
        let y0 = cy - dot_h / 2;
        canvas.fill_rect(x0, y0, x0 + dot_w, y0 + dot_h, color, alpha);
    }
}
