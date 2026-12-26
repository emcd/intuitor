//! Complete `U+2500..=U+257F` Unicode Box Drawing geometry: light/heavy/double
//! arms, mixed weights, 2/3/4-dash lines, rounded arcs, and diagonals.

use super::frame::Rgb;
use super::geometric::Canvas;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stroke {
    None,
    Light,
    Heavy,
    Double,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DashAxis {
    Horizontal,
    Vertical,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArcCorner {
    DownRight,
    DownLeft,
    UpLeft,
    UpRight,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_box_drawing(
    canvas: &mut Canvas<'_>,
    ch: char,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    color: Rgb,
    alpha: u8,
) -> bool {
    let light_t = (w.min(h) / 10).max(1);
    let heavy_t = (light_t * 2).max(2);

    if let Some((axis, dashes, heavy)) = box_dash(ch) {
        let thickness = if heavy { heavy_t } else { light_t };
        draw_dashed_line(
            canvas, axis, dashes, thickness, x, y, w, h, color, alpha,
        );
        return true;
    }
    if let Some(corner) = box_arc(ch) {
        draw_arc_corner(canvas, corner, light_t, x, y, w, h, color, alpha);
        return true;
    }
    if matches!(ch, '╱' | '╲' | '╳') {
        if matches!(ch, '╱' | '╳') {
            draw_diagonal(
                canvas,
                x + w - 1,
                y,
                x,
                y + h - 1,
                light_t,
                color,
                alpha,
            );
        }
        if matches!(ch, '╲' | '╳') {
            draw_diagonal(
                canvas,
                x,
                y,
                x + w - 1,
                y + h - 1,
                light_t,
                color,
                alpha,
            );
        }
        return true;
    }

    let Some((left, right, up, down)) = box_arms(ch) else {
        return false;
    };
    draw_box_arms(
        canvas, left, right, up, down, light_t, heavy_t, x, y, w, h, color,
        alpha,
    );
    true
}

#[allow(clippy::too_many_arguments)]
fn draw_box_arms(
    canvas: &mut Canvas<'_>,
    left: Stroke,
    right: Stroke,
    up: Stroke,
    down: Stroke,
    light_t: i32,
    heavy_t: i32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    color: Rgb,
    alpha: u8,
) {
    let cx = x + w / 2;
    let cy = y + h / 2;
    let gap = (light_t + 1).max(2);
    let (lt0, lt1) = (light_t / 2, light_t - light_t / 2);
    let (ht0, ht1) = (heavy_t / 2, heavy_t - heavy_t / 2);
    let (h_top, h_bot) = (cy - gap - lt0, cy + gap - lt0);
    let (v_left, v_right) = (cx - gap - lt0, cx + gap - lt0);

    let ext = |a: Stroke, b: Stroke, neg: bool| -> i32 {
        let (l, h) = if neg { (lt0, ht0) } else { (lt1, ht1) };
        match (a, b) {
            (Stroke::Double, _) | (_, Stroke::Double) => gap + l,
            (Stroke::Heavy, _) | (_, Stroke::Heavy) => h,
            (Stroke::Light, _) | (_, Stroke::Light) => l,
            (Stroke::None, Stroke::None) => 0,
        }
    };
    let (vl_ext, vr_ext) = (ext(up, down, true), ext(up, down, false));
    let (ht_ext, hb_ext) = (ext(left, right, true), ext(left, right, false));

    let draw_single_h =
        |c: &mut Canvas<'_>, x0: i32, x1: i32, t0: i32, t1: i32| {
            c.fill_rect(x0, cy - t0, x1, cy + t1, color, alpha);
        };
    let draw_single_v =
        |c: &mut Canvas<'_>, y0: i32, y1: i32, t0: i32, t1: i32| {
            c.fill_rect(cx - t0, y0, cx + t1, y1, color, alpha);
        };
    let draw_double_h = |c: &mut Canvas<'_>,
                         x0_top: i32,
                         x1_top: i32,
                         x0_bot: i32,
                         x1_bot: i32| {
        c.fill_rect(x0_top, h_top, x1_top, h_top + light_t, color, alpha);
        c.fill_rect(x0_bot, h_bot, x1_bot, h_bot + light_t, color, alpha);
    };
    let draw_double_v = |c: &mut Canvas<'_>,
                         y0_left: i32,
                         y1_left: i32,
                         y0_right: i32,
                         y1_right: i32| {
        c.fill_rect(v_left, y0_left, v_left + light_t, y1_left, color, alpha);
        c.fill_rect(
            v_right,
            y0_right,
            v_right + light_t,
            y1_right,
            color,
            alpha,
        );
    };

    match left {
        Stroke::None => {},
        Stroke::Light => {
            let x1 = if right != Stroke::None {
                cx
            } else {
                (cx + vr_ext.max(lt1)).min(x + w)
            };
            draw_single_h(canvas, x, x1, lt0, lt1);
        },
        Stroke::Heavy => {
            let x1 = if right != Stroke::None {
                cx
            } else {
                (cx + vr_ext.max(ht1)).min(x + w)
            };
            draw_single_h(canvas, x, x1, ht0, ht1);
        },
        Stroke::Double => {
            let (x1_top, x1_bot) = double_end_coords(
                up,
                down,
                right,
                v_left + light_t,
                v_right + light_t,
                (cx + vr_ext).min(x + w),
                cx,
            );
            draw_double_h(canvas, x, x1_top, x, x1_bot);
        },
    }
    match right {
        Stroke::None => {},
        Stroke::Light => {
            let x0 = if left != Stroke::None {
                cx
            } else {
                (cx - vl_ext.max(lt0)).max(x)
            };
            draw_single_h(canvas, x0, x + w, lt0, lt1);
        },
        Stroke::Heavy => {
            let x0 = if left != Stroke::None {
                cx
            } else {
                (cx - vl_ext.max(ht0)).max(x)
            };
            draw_single_h(canvas, x0, x + w, ht0, ht1);
        },
        Stroke::Double => {
            let (x0_top, x0_bot) = double_start_coords(
                up,
                down,
                left,
                v_left,
                v_right,
                (cx - vl_ext).max(x),
                cx,
            );
            draw_double_h(canvas, x0_top, x + w, x0_bot, x + w);
        },
    }
    match up {
        Stroke::None => {},
        Stroke::Light => {
            let y1 = if down != Stroke::None {
                cy
            } else {
                (cy + hb_ext.max(lt1)).min(y + h)
            };
            draw_single_v(canvas, y, y1, lt0, lt1);
        },
        Stroke::Heavy => {
            let y1 = if down != Stroke::None {
                cy
            } else {
                (cy + hb_ext.max(ht1)).min(y + h)
            };
            draw_single_v(canvas, y, y1, ht0, ht1);
        },
        Stroke::Double => {
            let (y1_l, y1_r) = double_end_coords(
                left,
                right,
                down,
                h_top + light_t,
                h_bot + light_t,
                (cy + hb_ext).min(y + h),
                cy,
            );
            draw_double_v(canvas, y, y1_l, y, y1_r);
        },
    }
    match down {
        Stroke::None => {},
        Stroke::Light => {
            let y0 = if up != Stroke::None {
                cy
            } else {
                (cy - ht_ext.max(lt0)).max(y)
            };
            draw_single_v(canvas, y0, y + h, lt0, lt1);
        },
        Stroke::Heavy => {
            let y0 = if up != Stroke::None {
                cy
            } else {
                (cy - ht_ext.max(ht0)).max(y)
            };
            draw_single_v(canvas, y0, y + h, ht0, ht1);
        },
        Stroke::Double => {
            let (y0_l, y0_r) = double_start_coords(
                left,
                right,
                up,
                h_top,
                h_bot,
                (cy - ht_ext).max(y),
                cy,
            );
            draw_double_v(canvas, y0_l, y + h, y0_r, y + h);
        },
    }
}

const fn double_end_coords(
    neg_perp: Stroke,
    pos_perp: Stroke,
    opposite: Stroke,
    near_end: i32,
    far_end: i32,
    fallback_end: i32,
    mid: i32,
) -> (i32, i32) {
    if !matches!(opposite, Stroke::None) {
        return (mid, mid);
    }
    match (neg_perp, pos_perp) {
        (Stroke::Double, Stroke::None) => (near_end, far_end),
        (Stroke::None, Stroke::Double) => (far_end, near_end),
        (Stroke::Double, Stroke::Double) => (near_end, near_end),
        _ => (fallback_end, fallback_end),
    }
}

const fn double_start_coords(
    neg_perp: Stroke,
    pos_perp: Stroke,
    opposite: Stroke,
    near_start: i32,
    far_start: i32,
    fallback_start: i32,
    mid: i32,
) -> (i32, i32) {
    if !matches!(opposite, Stroke::None) {
        return (mid, mid);
    }
    match (neg_perp, pos_perp) {
        (Stroke::Double, Stroke::None) => (far_start, near_start),
        (Stroke::None, Stroke::Double) => (near_start, far_start),
        (Stroke::Double, Stroke::Double) => (far_start, far_start),
        _ => (fallback_start, fallback_start),
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_dashed_line(
    canvas: &mut Canvas<'_>,
    axis: DashAxis,
    dashes: i32,
    thickness: i32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    color: Rgb,
    alpha: u8,
) {
    let t0 = thickness / 2;
    let t1 = thickness - t0;
    match axis {
        DashAxis::Horizontal => {
            let cy = y + h / 2;
            for i in 0..dashes {
                let seg_start = (i * w) / dashes;
                let seg_end = ((i + 1) * w) / dashes;
                let seg_len = seg_end - seg_start;
                let dash_len = if seg_len >= 2 {
                    ((seg_len * 2) / 3).max(1).min(seg_len - 1)
                } else {
                    1
                };
                canvas.fill_rect(
                    x + seg_start,
                    cy - t0,
                    x + seg_start + dash_len,
                    cy + t1,
                    color,
                    alpha,
                );
            }
        },
        DashAxis::Vertical => {
            let cx = x + w / 2;
            for i in 0..dashes {
                let seg_start = (i * h) / dashes;
                let seg_end = ((i + 1) * h) / dashes;
                let seg_len = seg_end - seg_start;
                let dash_len = if seg_len >= 2 {
                    ((seg_len * 2) / 3).max(1).min(seg_len - 1)
                } else {
                    1
                };
                canvas.fill_rect(
                    cx - t0,
                    y + seg_start,
                    cx + t1,
                    y + seg_start + dash_len,
                    color,
                    alpha,
                );
            }
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_arc_corner(
    canvas: &mut Canvas<'_>,
    corner: ArcCorner,
    thickness: i32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    color: Rgb,
    alpha: u8,
) {
    let cx = x + w / 2;
    let cy = y + h / 2;
    let t0 = thickness / 2;
    let t1 = thickness - t0;
    let r = (w.min(h) / 3).max(2).min(w / 2).min(h / 2);

    let (arc_cx, arc_cy, a0, a1) = match corner {
        ArcCorner::DownRight => {
            canvas.fill_rect(cx + r, cy - t0, x + w, cy + t1, color, alpha);
            canvas.fill_rect(cx - t0, cy + r, cx + t1, y + h, color, alpha);
            (
                cx + r,
                cy + r,
                std::f32::consts::PI,
                1.5 * std::f32::consts::PI,
            )
        },
        ArcCorner::DownLeft => {
            canvas.fill_rect(x, cy - t0, cx - r + 1, cy + t1, color, alpha);
            canvas.fill_rect(cx - t0, cy + r, cx + t1, y + h, color, alpha);
            (
                cx - r,
                cy + r,
                1.5 * std::f32::consts::PI,
                std::f32::consts::TAU,
            )
        },
        ArcCorner::UpLeft => {
            canvas.fill_rect(x, cy - t0, cx - r + 1, cy + t1, color, alpha);
            canvas.fill_rect(cx - t0, y, cx + t1, cy - r + 1, color, alpha);
            (cx - r, cy - r, 0.0, std::f32::consts::FRAC_PI_2)
        },
        ArcCorner::UpRight => {
            canvas.fill_rect(cx + r, cy - t0, x + w, cy + t1, color, alpha);
            canvas.fill_rect(cx - t0, y, cx + t1, cy - r + 1, color, alpha);
            (
                cx + r,
                cy - r,
                std::f32::consts::FRAC_PI_2,
                std::f32::consts::PI,
            )
        },
    };
    let steps = (r * 4).max(12);
    let rf = r as f32;
    for s in 0..=steps {
        let theta = a0 + (a1 - a0) * (s as f32 / steps as f32);
        let px = (arc_cx as f32 + rf * theta.cos()).round() as i32;
        let py = (arc_cy as f32 + rf * theta.sin()).round() as i32;
        canvas.fill_rect(px - t0, py - t0, px + t1, py + t1, color, alpha);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_diagonal(
    canvas: &mut Canvas<'_>,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    thickness: i32,
    color: Rgb,
    alpha: u8,
) {
    let t0 = thickness / 2;
    let t1 = thickness - t0;
    let dx = x1 - x0;
    let dy = y1 - y0;
    let steps = dx.abs().max(dy.abs()).max(1);
    for s in 0..=steps {
        let num_x = dx * s;
        let num_y = dy * s;
        let px = x0
            + if num_x >= 0 {
                (num_x + steps / 2) / steps
            } else {
                (num_x - steps / 2) / steps
            };
        let py = y0
            + if num_y >= 0 {
                (num_y + steps / 2) / steps
            } else {
                (num_y - steps / 2) / steps
            };
        canvas.fill_rect(px - t0, py - t0, px + t1, py + t1, color, alpha);
    }
}

const fn box_dash(ch: char) -> Option<(DashAxis, i32, bool)> {
    match ch {
        '┄' => Some((DashAxis::Horizontal, 3, false)),
        '┅' => Some((DashAxis::Horizontal, 3, true)),
        '┆' => Some((DashAxis::Vertical, 3, false)),
        '┇' => Some((DashAxis::Vertical, 3, true)),
        '┈' => Some((DashAxis::Horizontal, 4, false)),
        '┉' => Some((DashAxis::Horizontal, 4, true)),
        '┊' => Some((DashAxis::Vertical, 4, false)),
        '┋' => Some((DashAxis::Vertical, 4, true)),
        '╌' => Some((DashAxis::Horizontal, 2, false)),
        '╍' => Some((DashAxis::Horizontal, 2, true)),
        '╎' => Some((DashAxis::Vertical, 2, false)),
        '╏' => Some((DashAxis::Vertical, 2, true)),
        _ => None,
    }
}

const fn box_arc(ch: char) -> Option<ArcCorner> {
    match ch {
        '╭' => Some(ArcCorner::DownRight),
        '╮' => Some(ArcCorner::DownLeft),
        '╯' => Some(ArcCorner::UpLeft),
        '╰' => Some(ArcCorner::UpRight),
        _ => None,
    }
}

const fn box_arms(ch: char) -> Option<(Stroke, Stroke, Stroke, Stroke)> {
    use Stroke::{Double as D, Heavy as H, Light as L, None as N};
    let arms = match ch {
        '─' => (L, L, N, N),
        '━' => (H, H, N, N),
        '│' => (N, N, L, L),
        '┃' => (N, N, H, H),
        '┌' => (N, L, N, L),
        '┍' => (N, H, N, L),
        '┎' => (N, L, N, H),
        '┏' => (N, H, N, H),
        '┐' => (L, N, N, L),
        '┑' => (H, N, N, L),
        '┒' => (L, N, N, H),
        '┓' => (H, N, N, H),
        '└' => (N, L, L, N),
        '┕' => (N, H, L, N),
        '┖' => (N, L, H, N),
        '┗' => (N, H, H, N),
        '┘' => (L, N, L, N),
        '┙' => (H, N, L, N),
        '┚' => (L, N, H, N),
        '┛' => (H, N, H, N),
        '├' => (N, L, L, L),
        '┝' => (N, H, L, L),
        '┞' => (N, L, H, L),
        '┟' => (N, L, L, H),
        '┠' => (N, L, H, H),
        '┡' => (N, H, H, L),
        '┢' => (N, H, L, H),
        '┣' => (N, H, H, H),
        '┤' => (L, N, L, L),
        '┥' => (H, N, L, L),
        '┦' => (L, N, H, L),
        '┧' => (L, N, L, H),
        '┨' => (L, N, H, H),
        '┩' => (H, N, H, L),
        '┪' => (H, N, L, H),
        '┫' => (H, N, H, H),
        '┬' => (L, L, N, L),
        '┭' => (H, L, N, L),
        '┮' => (L, H, N, L),
        '┯' => (H, H, N, L),
        '┰' => (L, L, N, H),
        '┱' => (H, L, N, H),
        '┲' => (L, H, N, H),
        '┳' => (H, H, N, H),
        '┴' => (L, L, L, N),
        '┵' => (H, L, L, N),
        '┶' => (L, H, L, N),
        '┷' => (H, H, L, N),
        '┸' => (L, L, H, N),
        '┹' => (H, L, H, N),
        '┺' => (L, H, H, N),
        '┻' => (H, H, H, N),
        '┼' => (L, L, L, L),
        '┽' => (H, L, L, L),
        '┾' => (L, H, L, L),
        '┿' => (H, H, L, L),
        '╀' => (L, L, H, L),
        '╁' => (L, L, L, H),
        '╂' => (L, L, H, H),
        '╃' => (H, L, H, L),
        '╄' => (L, H, H, L),
        '╅' => (H, L, L, H),
        '╆' => (L, H, L, H),
        '╇' => (H, H, H, L),
        '╈' => (H, H, L, H),
        '╉' => (H, L, H, H),
        '╊' => (L, H, H, H),
        '╋' => (H, H, H, H),
        '═' => (D, D, N, N),
        '║' => (N, N, D, D),
        '╒' => (N, D, N, L),
        '╓' => (N, L, N, D),
        '╔' => (N, D, N, D),
        '╕' => (D, N, N, L),
        '╖' => (L, N, N, D),
        '╗' => (D, N, N, D),
        '╘' => (N, D, L, N),
        '╙' => (N, L, D, N),
        '╚' => (N, D, D, N),
        '╛' => (D, N, L, N),
        '╜' => (L, N, D, N),
        '╝' => (D, N, D, N),
        '╞' => (N, D, L, L),
        '╟' => (N, L, D, D),
        '╠' => (N, D, D, D),
        '╡' => (D, N, L, L),
        '╢' => (L, N, D, D),
        '╣' => (D, N, D, D),
        '╤' => (D, D, N, L),
        '╥' => (L, L, N, D),
        '╦' => (D, D, N, D),
        '╧' => (D, D, L, N),
        '╨' => (L, L, D, N),
        '╩' => (D, D, D, N),
        '╪' => (D, D, L, L),
        '╫' => (L, L, D, D),
        '╬' => (D, D, D, D),
        '╴' => (L, N, N, N),
        '╵' => (N, N, L, N),
        '╶' => (N, L, N, N),
        '╷' => (N, N, N, L),
        '╸' => (H, N, N, N),
        '╹' => (N, N, H, N),
        '╺' => (N, H, N, N),
        '╻' => (N, N, N, H),
        '╼' => (L, H, N, N),
        '╽' => (N, N, L, H),
        '╾' => (H, L, N, N),
        '╿' => (N, N, H, L),
        _ => return None,
    };
    Some(arms)
}
