//! Hermetic Zig-free unit tests for the isolated `capture` engine.

use std::fs;
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use intuitor::capture::CAPTURES_SUBDIR;
use intuitor::capture::{
    ArtifactCache, BUILTIN_SCHEME_NAMES, BaselineRing, CaptureAdmission,
    CaptureError, ColorScheme, CropRect, CropSpec, FontSet, ImageFormat,
    KittyImageData, KittyLayer, KittyPixelFormat, KittyPlacement,
    OscColorOverrides, Rgb, TerminalCell, TerminalFrame, check_raster_budget,
    compute_fingerprint, encode_image, full_viewport_rect,
    is_managed_capture_filename, rasterize_frame,
};
use tempfile::TempDir;
use uuid::Uuid;

fn write_text(frame: &mut TerminalFrame, col: u16, row: u16, text: &str) {
    for (idx, ch) in text.chars().enumerate() {
        let c = col + idx as u16;
        if let Some(cell) = frame.cell_mut(c, row) {
            *cell = TerminalCell::from_char(ch);
        }
    }
}

fn pixel_at(rgba: &[u8], width: u32, x: u32, y: u32) -> (u8, u8, u8, u8) {
    let idx = ((y * width + x) * 4) as usize;
    (rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3])
}

#[test]
fn repeated_rasterization_and_encoding_are_byte_identical() {
    let fonts = FontSet::bundled(16.0).expect("load bundled font");
    let m = fonts.metrics();
    let mut frame = TerminalFrame::blank(20, 6, m.cell_width, m.cell_height);
    write_text(&mut frame, 1, 1, "Hello, Intuitor!");
    let crop = full_viewport_rect(&frame);

    let img1 = rasterize_frame(&frame, crop, &fonts, 64 * 1024 * 1024)
        .expect("rasterize 1");
    let img2 = rasterize_frame(&frame, crop, &fonts, 64 * 1024 * 1024)
        .expect("rasterize 2");
    assert_eq!(img1.rgba, img2.rgba);

    let png1 = encode_image(&img1, ImageFormat::Png).expect("png 1");
    let png2 = encode_image(&img2, ImageFormat::Png).expect("png 2");
    assert_eq!(png1.bytes, png2.bytes);
    assert_eq!(png1.sha256, png2.sha256);

    let webp1 = encode_image(&img1, ImageFormat::Webp).expect("webp 1");
    let webp2 = encode_image(&img2, ImageFormat::Webp).expect("webp 2");
    assert_eq!(webp1.bytes, webp2.bytes);
    assert_eq!(webp1.sha256, webp2.sha256);
}

#[test]
fn box_drawing_border_is_continuous_across_cell_boundaries() {
    let fonts = FontSet::bundled(16.0).expect("load bundled font");
    let m = fonts.metrics();
    let mut frame = TerminalFrame::blank(6, 4, m.cell_width, m.cell_height);
    frame.cursor.visible = false;
    frame.colors.background = Rgb::new(0, 0, 0);
    frame.colors.foreground = Rgb::new(255, 255, 255);
    write_text(&mut frame, 1, 1, "┌──┐");
    write_text(&mut frame, 1, 2, "│  │");
    write_text(&mut frame, 1, 3, "└──┘");

    let crop = full_viewport_rect(&frame);
    let img = rasterize_frame(&frame, crop, &fonts, 64 * 1024 * 1024)
        .expect("rasterize");

    // Top horizontal stroke runs continuously across columns 1..=4 at row 1.
    let top_y = m.cell_height + m.cell_height / 2;
    let start_x = m.cell_width + m.cell_width / 2;
    let end_x = 4 * m.cell_width + m.cell_width / 2;
    for x in start_x..=end_x {
        let px = pixel_at(&img.rgba, img.width, x, top_y);
        assert_eq!(
            px,
            (255, 255, 255, 255),
            "gap in top horizontal border at x={x}, y={top_y}"
        );
    }

    // Left vertical stroke runs continuously across rows 1..=3 at col 1.
    let left_x = m.cell_width + m.cell_width / 2;
    let start_y = m.cell_height + m.cell_height / 2;
    let end_y = 3 * m.cell_height + m.cell_height / 2;
    for y in start_y..=end_y {
        let px = pixel_at(&img.rgba, img.width, left_x, y);
        assert_eq!(
            px,
            (255, 255, 255, 255),
            "gap in left vertical border at x={left_x}, y={y}"
        );
    }
}

#[test]
fn builtin_color_schemes_load_and_invalid_toml_fails_closed() {
    for &name in BUILTIN_SCHEME_NAMES {
        let scheme =
            ColorScheme::load(name).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(scheme.name, name);
    }

    // Missing palette slot fails closed.
    let incomplete = r##"
name = "broken"
foreground = "#ffffff"
background = "#000000"
cursor = "#ffffff"
[palette]
black = "#000000"
"##;
    assert!(ColorScheme::from_toml_str(incomplete).is_err());

    // Uppercase hex fails closed.
    let uppercase = include_str!("../../data/color-schemes/default.toml")
        .replace("#d8dee9", "#D8DEE9");
    assert!(ColorScheme::from_toml_str(&uppercase).is_err());

    // OSC background override applies on top of base scheme.
    let base = ColorScheme::load("default").expect("default scheme");
    let osc = OscColorOverrides {
        background: Some(Rgb::new(0x10, 0x20, 0x30)),
        ..OscColorOverrides::default()
    };
    let effective = base.apply_osc_overrides(&osc);
    assert_eq!(effective.background, Rgb::new(0x10, 0x20, 0x30));
    assert_eq!(effective.foreground, base.colors.foreground);
    assert_eq!(effective.palette, base.colors.palette);
}

#[test]
fn cursor_neighborhood_crop_and_changed_crop_non_suppression() {
    let mut frame = TerminalFrame::blank(80, 24, 10, 19);
    frame.cursor.col = 40;
    frame.cursor.row = 12;

    let rect = CropSpec::CursorNeighborhood {
        cols_radius: 10,
        rows_radius: 3,
    }
    .resolve(&frame)
    .expect("resolve cursor neighborhood");
    assert_eq!(
        rect,
        CropRect {
            col: 30,
            row: 9,
            width: 21,
            height: 7,
        }
    );
    let (pw, ph, _) = check_raster_budget(rect, 10, 19, 64 * 1024 * 1024)
        .expect("budget ok");
    assert_eq!((pw, ph), (210, 133));

    // Changing crop on the same unchanged terminal MUST yield a distinct hash.
    let mut ring = BaselineRing::new();
    let crop_a = CropRect {
        col: 0,
        row: 0,
        width: 10,
        height: 4,
    };
    let crop_b = CropRect {
        col: 10,
        row: 0,
        width: 10,
        height: 4,
    };
    let fp_a = compute_fingerprint(&frame, crop_a);
    let res_a = ring.evaluate_and_record(fp_a, None);
    let fp_b = compute_fingerprint(&frame, crop_b);
    let res_b = ring.evaluate_and_record(fp_b, Some(&res_a.frame_hash));
    assert_ne!(res_a.frame_hash, res_b.frame_hash);
    assert!(res_b.changed);
    assert!(!res_b.baseline_known);
}

#[test]
fn retained_baseline_diff_handles_multistep_and_stale_fallback() {
    let mut ring = BaselineRing::new();
    let mut frame = TerminalFrame::blank(10, 8, 8, 16);
    let crop = full_viewport_rect(&frame);

    // State A.
    let fp_a = compute_fingerprint(&frame, crop);
    let hash_a = ring.evaluate_and_record(fp_a, None).frame_hash;

    // State B: mutate row 2.
    write_text(&mut frame, 0, 2, "row2");
    let fp_b = compute_fingerprint(&frame, crop);
    let diff_b = ring.evaluate_and_record(fp_b, Some(&hash_a));
    assert!(diff_b.changed);
    assert!(diff_b.baseline_known);
    assert_eq!(diff_b.dirty_rows, vec![2]);

    // State C: mutate row 5; query against retained hash_a -> [2, 5].
    write_text(&mut frame, 0, 5, "row5");
    let fp_c = compute_fingerprint(&frame, crop);
    let diff_c = ring.evaluate_and_record(fp_c.clone(), Some(&hash_a));
    assert!(diff_c.changed);
    assert!(diff_c.baseline_known);
    assert_eq!(diff_c.dirty_rows, vec![2, 5]);

    // Same hash short-circuits with changed = false.
    let unchanged = ring.evaluate_and_record(fp_c, Some(&diff_c.frame_hash));
    assert!(!unchanged.changed);
    assert!(unchanged.baseline_known);
    assert!(unchanged.dirty_rows.is_empty());

    // Evict hash_a by pushing 17 distinct frames.
    for i in 0..17u32 {
        write_text(&mut frame, 0, 0, &format!("v{i:02}"));
        let fp = compute_fingerprint(&frame, crop);
        ring.record(fp);
    }
    let fp_now = compute_fingerprint(&frame, crop);
    let stale = ring.evaluate_and_record(fp_now, Some(&hash_a));
    assert!(stale.changed);
    assert!(!stale.baseline_known);
    assert_eq!(stale.dirty_rows, (0..8).collect::<Vec<u16>>());
}

#[test]
fn same_placement_changed_kitty_pixels_invalidates_hash_and_dirty_rows() {
    let mut ring = BaselineRing::new();
    let mut frame = TerminalFrame::blank(10, 8, 10, 10);
    let crop = full_viewport_rect(&frame);

    let img_v1 = KittyImageData::new(
        42,
        1,
        1,
        KittyPixelFormat::Rgba,
        vec![255, 0, 0, 255],
    );
    frame.placements.push(KittyPlacement {
        image: img_v1,
        col: 2,
        row: 3,
        x_offset_px: 0,
        y_offset_px: 0,
        src_x: 0,
        src_y: 0,
        src_w: 1,
        src_h: 1,
        dest_w_px: 20,
        dest_h_px: 30, // covers rows 3..=5
        z_index: 1,
        layer: KittyLayer::AboveText,
    });
    let h1 = ring
        .evaluate_and_record(compute_fingerprint(&frame, crop), None)
        .frame_hash;

    // Replace pixels of the same image_id at the exact same placement.
    let img_v2 = KittyImageData::new(
        42,
        1,
        1,
        KittyPixelFormat::Rgba,
        vec![0, 255, 0, 255],
    );
    frame.placements[0].image = img_v2;
    let diff =
        ring.evaluate_and_record(compute_fingerprint(&frame, crop), Some(&h1));
    assert!(diff.changed);
    assert!(diff.baseline_known);
    assert_eq!(diff.dirty_rows, vec![3, 4, 5]);
}

#[test]
fn kitty_z_layers_and_shared_arc_off_crop_clipping() {
    let fonts = FontSet::bundled(16.0).expect("load bundled font");
    let m = fonts.metrics();
    let mut frame = TerminalFrame::blank(10, 6, m.cell_width, m.cell_height);
    frame.cursor.visible = false;
    frame.colors.background = Rgb::new(0, 0, 0);
    frame.colors.foreground = Rgb::new(255, 255, 255);

    // Cell (1,1): explicit blue bg, should cover BelowBg red image.
    frame.cell_mut(1, 1).unwrap().bg = Some(Rgb::new(0, 0, 255));
    // Cell (2,1): full block glyph '█' in white over BelowText green image.
    *frame.cell_mut(2, 1).unwrap() = TerminalCell::from_char('█');
    // Cell (3,1): full block glyph '█' in white under 50% AboveText red image.
    *frame.cell_mut(3, 1).unwrap() = TerminalCell::from_char('█');

    let red = KittyImageData::new(
        1,
        1,
        1,
        KittyPixelFormat::Rgba,
        vec![255, 0, 0, 255],
    );
    let green = KittyImageData::new(
        2,
        1,
        1,
        KittyPixelFormat::Rgba,
        vec![0, 255, 0, 255],
    );
    let semi_red = KittyImageData::new(
        3,
        1,
        1,
        KittyPixelFormat::Rgba,
        vec![255, 0, 0, 128],
    );

    let make_p = |img: Arc<KittyImageData>, col: u16, z: i32| KittyPlacement {
        image: img,
        col,
        row: 1,
        x_offset_px: 0,
        y_offset_px: 0,
        src_x: 0,
        src_y: 0,
        src_w: 1,
        src_h: 1,
        dest_w_px: m.cell_width,
        dest_h_px: m.cell_height,
        z_index: z,
        layer: KittyLayer::from_z(z),
    };
    frame
        .placements
        .push(make_p(Arc::clone(&red), 1, -2_000_000_000));
    frame.placements.push(make_p(Arc::clone(&green), 2, -1));
    frame.placements.push(make_p(Arc::clone(&semi_red), 3, 1));
    // Add 50 shared off-crop placements referencing `red`.
    for _ in 0..50 {
        frame.placements.push(make_p(Arc::clone(&red), 8, 1));
    }
    assert!(Arc::ptr_eq(
        &frame.placements[0].image,
        &frame.placements[3].image
    ));

    // Crop only cols 0..4 so the 50 off-crop placements clip cleanly to empty.
    let crop = CropRect {
        col: 0,
        row: 0,
        width: 5,
        height: 3,
    };
    let img = rasterize_frame(&frame, crop, &fonts, 64 * 1024 * 1024)
        .expect("rasterize");

    let cy = m.cell_height + m.cell_height / 2;
    // (1,1): explicit blue bg covers BelowBg red image.
    assert_eq!(
        pixel_at(&img.rgba, img.width, m.cell_width + m.cell_width / 2, cy),
        (0, 0, 255, 255)
    );
    // (2,1): white block glyph covers BelowText green image.
    assert_eq!(
        pixel_at(
            &img.rgba,
            img.width,
            2 * m.cell_width + m.cell_width / 2,
            cy
        ),
        (255, 255, 255, 255)
    );
    // (3,1): 50% red AboveText blends over white block -> (~255, ~127, ~127).
    let (r, g, b, a) = pixel_at(
        &img.rgba,
        img.width,
        3 * m.cell_width + m.cell_width / 2,
        cy,
    );
    assert_eq!(r, 255);
    assert!((126..=128).contains(&g), "unexpected blended green {g}");
    assert!((126..=128).contains(&b), "unexpected blended blue {b}");
    assert_eq!(a, 255);
}

#[test]
fn oversized_raster_budget_refused_before_allocation() {
    let fonts = FontSet::bundled(32.0).expect("load large font");
    let m = fonts.metrics();
    let frame = TerminalFrame::blank(500, 200, m.cell_width, m.cell_height);
    let full = full_viewport_rect(&frame);
    let err = rasterize_frame(&frame, full, &fonts, 64 * 1024 * 1024)
        .expect_err("oversized 500x200 at 32px must fail before allocation");
    assert!(matches!(err, CaptureError::ResourceLimitExceeded { .. }));

    // Focused crop on the same frame succeeds.
    let small = CropRect {
        col: 0,
        row: 0,
        width: 20,
        height: 5,
    };
    assert!(rasterize_frame(&frame, small, &fonts, 64 * 1024 * 1024).is_ok());
}

#[tokio::test]
async fn cancelled_capture_keeps_permit_until_blocking_worker_finishes() {
    use std::sync::{Condvar, Mutex};

    struct GateGuard(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for GateGuard {
        fn drop(&mut self) {
            let mut g = self.0.0.lock().unwrap();
            *g = true;
            self.0.1.notify_all();
        }
    }

    let admission = CaptureAdmission::new(1, 1);
    let permit = admission.acquire_permit().await.expect("acquire permit");
    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let _release_guard = GateGuard(Arc::clone(&release));
    let entered_w = Arc::clone(&entered);
    let release_w = Arc::clone(&release);

    let handle = tokio::spawn(async move {
        CaptureAdmission::run_blocking_with_permit(permit, move || {
            {
                let mut g = entered_w.0.lock().unwrap();
                *g = true;
                entered_w.1.notify_all();
            }
            let mut g = release_w.0.lock().unwrap();
            while !*g {
                g = release_w.1.wait(g).unwrap();
            }
            Ok(())
        })
        .await
    });

    // Wait causally until the blocking worker actually holds the permit.
    tokio::task::spawn_blocking(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut g = entered.0.lock().unwrap();
        while !*g {
            let rem =
                deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!rem.is_zero(), "blocking worker never entered closure");
            let (next, _) = entered.1.wait_timeout(g, rem).unwrap();
            g = next;
        }
    })
    .await
    .expect("join entered wait");

    // Cancel the async caller while the blocking worker is still held at
    // `release`; verified cancelled join is sufficient with zero sleep.
    handle.abort();
    let join_err = handle
        .await
        .expect_err("aborted task must return JoinError");
    assert!(join_err.is_cancelled());

    // Permit MUST still be held by the blocking worker.
    assert_eq!(admission.available_permits(), 0);

    // Fill the single queue slot, then verify the next caller hits overflow.
    let adm_q = admission.clone();
    let waiter = tokio::spawn(async move { adm_q.acquire_permit().await });
    let q_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while admission.queued_count() != 1
        && std::time::Instant::now() < q_deadline
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(admission.queued_count(), 1);
    let overflow = admission
        .acquire_permit()
        .await
        .expect_err("queue overflow must reject");
    assert!(matches!(
        overflow,
        CaptureError::ResourceLimitExceeded { .. }
    ));

    // Release the blocking worker; permit transfers cleanly to the queued waiter.
    {
        let mut g = release.0.lock().unwrap();
        *g = true;
        release.1.notify_all();
    }
    let waiter_permit =
        waiter.await.expect("join").expect("acquire after release");
    drop(waiter_permit);
    assert_eq!(admission.available_permits(), 1);
}

#[test]
fn cache_eviction_keeps_foreign_files_and_enforces_private_modes() {
    let tmp = TempDir::new().expect("tempdir");
    let cache = ArtifactCache::new(tmp.path().to_path_buf(), 3);
    let session = Uuid::new_v4();

    // First write creates private 0700 captures directory.
    let a1 = cache
        .store(session, 1, ImageFormat::Png, &"a".repeat(64), b"one")
        .expect("store 1");
    let captures_dir = cache.captures_dir();
    let foreign = captures_dir.join("notes.txt");
    fs::write(&foreign, b"keep me").expect("write foreign file");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&captures_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&a1.path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[cfg(windows)]
    {
        intuitor::capture::cache::windows_acl::verify_windows_private_acl(
            &captures_dir,
        )
        .expect("captures dir must carry TokenUser owner + protected DACL");
        intuitor::capture::cache::windows_acl::verify_windows_private_acl(
            &a1.path,
        )
        .expect(
            "published capture must carry TokenUser owner + protected DACL",
        );
    }

    // Store 3 more distinct captures -> oldest managed file evicted, foreign untouched.
    let _a2 = cache
        .store(session, 2, ImageFormat::Png, &"b".repeat(64), b"two")
        .expect("store 2");
    let _a3 = cache
        .store(session, 3, ImageFormat::Png, &"c".repeat(64), b"three")
        .expect("store 3");
    let _a4 = cache
        .store(session, 4, ImageFormat::Png, &"d".repeat(64), b"four")
        .expect("store 4");

    assert!(foreign.exists(), "foreign file must never be evicted");
    let managed_count = fs::read_dir(&captures_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(is_managed_capture_filename)
        })
        .count();
    assert_eq!(managed_count, 3);
}

#[test]
fn cache_refuses_occupied_final_target_without_clobbering() {
    let tmp = TempDir::new().expect("tempdir");
    let cache = ArtifactCache::new(tmp.path().to_path_buf(), 8);
    let session = Uuid::new_v4();
    let hash = "1".repeat(64);
    let first = cache
        .store(session, 7, ImageFormat::Png, &hash, b"original")
        .expect("first store");

    // Second store targeting the exact same managed filename MUST fail closed.
    let err = cache
        .store(session, 7, ImageFormat::Png, &hash, b"overwrite")
        .expect_err("occupied target must not be clobbered");
    assert!(matches!(err, CaptureError::CacheFailed(_)));
    assert_eq!(fs::read(&first.path).unwrap(), b"original");

    // Verify no orphan `.intuitor-tmp-*` files remain.
    let leftover_tmps = fs::read_dir(cache.captures_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(".intuitor-tmp-"))
        })
        .count();
    assert_eq!(leftover_tmps, 0);
}

#[cfg(unix)]
#[test]
fn cache_refuses_symlink_or_unsafe_mode_captures_directory() {
    use std::os::unix::fs::PermissionsExt;

    // Case 1: captures is a symlink pointing elsewhere.
    let tmp1 = TempDir::new().expect("tempdir");
    let elsewhere = tmp1.path().join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o700))
        .unwrap();
    let link = tmp1.path().join(CAPTURES_SUBDIR);
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    let cache1 = ArtifactCache::new(tmp1.path().to_path_buf(), 8);
    assert!(
        cache1
            .store(Uuid::new_v4(), 1, ImageFormat::Png, &"e".repeat(64), b"x")
            .is_err()
    );
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);

    // Case 2: pre-existing captures directory with unsafe 0777 mode.
    let tmp2 = TempDir::new().expect("tempdir");
    let unsafe_dir = tmp2.path().join(CAPTURES_SUBDIR);
    fs::create_dir_all(&unsafe_dir).unwrap();
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777))
        .unwrap();
    let cache2 = ArtifactCache::new(tmp2.path().to_path_buf(), 8);
    assert!(
        cache2
            .store(Uuid::new_v4(), 1, ImageFormat::Png, &"f".repeat(64), b"x")
            .is_err()
    );
}

#[test]
fn geometric_coverage_handles_entire_box_block_and_braille_ranges_distinctly()
{
    use intuitor::capture::geometric::{Canvas, CellBox, draw_geometric};

    let cell_w = 12u32;
    let cell_h = 24u32;
    let render_cell = |ch: char| -> (bool, Vec<u8>) {
        let mut pixels = vec![0u8; (cell_w * cell_h * 4) as usize];
        let mut canvas = Canvas {
            pixels: &mut pixels,
            width: cell_w,
            height: cell_h,
        };
        let handled = draw_geometric(
            &mut canvas,
            ch,
            CellBox {
                x: 0,
                y: 0,
                w: cell_w as i32,
                h: cell_h as i32,
            },
            Rgb::new(255, 255, 255),
            255,
        );
        (handled, pixels)
    };

    // Every code point in U+2500..=U+257F, U+2580..=U+259F, U+2800..=U+28FF
    // MUST be handled geometrically (zero fallback to font glyphs).
    for cp in (0x2500..=0x257F)
        .chain(0x2580..=0x259F)
        .chain(0x2800..=0x28FF)
    {
        let ch = char::from_u32(cp).expect("valid char");
        let (handled, pixels) = render_cell(ch);
        assert!(handled, "U+{cp:04X} ('{ch}') was not handled geometrically");
        if cp != 0x2800 {
            assert!(
                pixels.iter().any(|&b| b != 0),
                "U+{cp:04X} ('{ch}') produced blank pixels"
            );
        }
    }

    // Visually distinct horizontal strokes: solid, heavy, double, 2/3/4 dashes.
    let (_, solid_h) = render_cell('─');
    let (_, heavy_h) = render_cell('━');
    let (_, double_h) = render_cell('═');
    let (_, dash2_h) = render_cell('╌');
    let (_, dash3_h) = render_cell('┄');
    let (_, dash4_h) = render_cell('┈');
    let h_variants = [
        ("─", &solid_h),
        ("━", &heavy_h),
        ("═", &double_h),
        ("╌", &dash2_h),
        ("┄", &dash3_h),
        ("┈", &dash4_h),
    ];
    for i in 0..h_variants.len() {
        for j in (i + 1)..h_variants.len() {
            assert_ne!(
                h_variants[i].1, h_variants[j].1,
                "{} and {} must render distinctly",
                h_variants[i].0, h_variants[j].0
            );
        }
    }

    // Verify dashed horizontal lines have distinct lit runs separated by gaps.
    let count_h_runs = |buf: &[u8]| -> usize {
        let cy = cell_h / 2;
        let mut runs = 0usize;
        let mut in_run = false;
        for x in 0..cell_w {
            let lit = pixel_at(buf, cell_w, x, cy).0 > 0;
            if lit && !in_run {
                runs += 1;
            }
            in_run = lit;
        }
        runs
    };
    assert_eq!(count_h_runs(&solid_h), 1);
    assert_eq!(count_h_runs(&dash2_h), 2);
    assert_eq!(count_h_runs(&dash3_h), 3);
    assert_eq!(count_h_runs(&dash4_h), 4);

    // Mixed-weight tees/transitions, rounded arcs, and diagonals are distinct.
    let (_, sharp_tl) = render_cell('┌');
    let (_, arc_tl) = render_cell('╭');
    let (_, heavy_tl) = render_cell('┏');
    let (_, double_tl) = render_cell('╔');
    assert_ne!(sharp_tl, arc_tl);
    assert_ne!(sharp_tl, heavy_tl);
    assert_ne!(sharp_tl, double_tl);

    let (_, tee_light) = render_cell('├');
    let (_, tee_up_heavy) = render_cell('┞');
    let (_, tee_down_heavy) = render_cell('┟');
    let (_, horiz_lr) = render_cell('╼');
    let (_, horiz_rl) = render_cell('╾');
    assert_ne!(tee_light, tee_up_heavy);
    assert_ne!(tee_up_heavy, tee_down_heavy);
    assert_ne!(horiz_lr, horiz_rl);
    assert_ne!(horiz_lr, solid_h);

    let (_, diag_up) = render_cell('╱');
    let (_, diag_down) = render_cell('╲');
    let (_, diag_cross) = render_cell('╳');
    assert_ne!(diag_up, diag_down);
    assert_ne!(diag_up, diag_cross);
    assert_ne!(diag_down, diag_cross);
    // ╱ lights upper-right and lower-left corners, leaving upper-left blank.
    assert!(pixel_at(&diag_up, cell_w, cell_w - 1, 0).0 > 0);
    assert!(pixel_at(&diag_up, cell_w, 0, cell_h - 1).0 > 0);
    assert_eq!(pixel_at(&diag_up, cell_w, 0, 0).0, 0);
}

#[test]
fn digest_only_kitty_image_matches_full_pixel_frame_hash() {
    let pixels = vec![240, 40, 120, 255];
    let full_img =
        KittyImageData::new(7, 1, 1, KittyPixelFormat::Rgba, pixels.clone());
    let digest_img =
        KittyImageData::digest_only(7, 1, 1, KittyPixelFormat::Rgba, &pixels);
    assert!(digest_img.pixels.is_empty());
    assert_eq!(full_img.sha256, digest_img.sha256);

    let make_frame = |img: Arc<KittyImageData>| {
        let mut f = TerminalFrame::blank(20, 6, 10, 20);
        f.placements.push(KittyPlacement {
            image: img,
            col: 2,
            row: 1,
            x_offset_px: 0,
            y_offset_px: 0,
            src_x: 0,
            src_y: 0,
            src_w: 1,
            src_h: 1,
            dest_w_px: 40,
            dest_h_px: 40,
            z_index: 0,
            layer: KittyLayer::AboveText,
        });
        f
    };

    let f_full = make_frame(full_img);
    let f_digest = make_frame(digest_img);
    let crop = full_viewport_rect(&f_full);
    let fp_full = compute_fingerprint(&f_full, crop);
    let fp_digest = compute_fingerprint(&f_digest, crop);
    assert_eq!(fp_full.frame_hash, fp_digest.frame_hash);
    assert_eq!(fp_full.row_hashes, fp_digest.row_hashes);
}
