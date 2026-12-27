//! Integration tests for live VT input encoding (DECCKM, Kitty Keyboard
//! Protocol, bracketed paste, DEC 1004 focus, SGR mouse), capability toggles,
//! Kitty graphics rasterization, oversized Kitty PNG/non-PNG rejection, and
//! raster budget refusal without losing the session.

use std::collections::BTreeMap;

use base64::Engine;
use clap::Parser;
use intuitor::capture::{CropSpec, ImageFormat};
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, Configuration,
};
use intuitor::pty::{
    CaptureRequest, ImageDelivery, PtyError, SessionManager, SignalKind,
    SpawnRequest, WaitCondition,
};
use intuitor::vt::{
    FocusDirection, KittyIngressFilter, LocalPngDecoder, MouseActionKind,
    MouseButtonKind,
};
use tempfile::TempDir;

fn build_manager(tmp: &TempDir, extra_args: &[&str]) -> SessionManager {
    let mut argv = vec![
        "intuitor",
        "--allow-command",
        "--allow-arguments",
        "--allow-cd",
        "--allow-envvar-assignment",
    ];
    argv.extend_from_slice(extra_args);
    let opts = Cli::try_parse_from(&argv)
        .expect("parse cli")
        .into_serve_options();
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    env.insert(
        CACHE_DIRECTORY_ENVVAR.to_string(),
        tmp.path().join("cache").display().to_string(),
    );
    env.insert(
        CONFIGURATION_DIRECTORY_ENVVAR.to_string(),
        tmp.path().join("cfg").display().to_string(),
    );
    let cfg = Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect("load config");
    SessionManager::from_configuration(&cfg).expect("manager")
}

fn tiny_png_base64() -> String {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, 4, 4);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().expect("hdr");
        let mut rgba = vec![0u8; 4 * 4 * 4];
        for px in rgba.as_chunks_mut::<4>().0 {
            *px = [240, 40, 120, 255];
        }
        w.write_image_data(&rgba).expect("data");
    }
    base64::engine::general_purpose::STANDARD.encode(out)
}

#[tokio::test]
async fn live_pty_kitty_keys_decckm_paste_focus_and_mouse_roundtrip() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = build_manager(&tmp, &[]);
    let py = r#"
import os, sys, tty, termios, select
fd = sys.stdin.fileno()
old = termios.tcgetattr(fd)
tty.setraw(fd)
def read_seq(timeout=4.0):
    r, _, _ = select.select([fd], [], [], timeout)
    if not r: return b""
    buf = os.read(fd, 256)
    while select.select([fd], [], [], 0.04)[0]:
        buf += os.read(fd, 256)
    return buf
try:
    os.write(1, b"\x1b[?1h\x1b[?2004h\x1b[?1004h\x1b[?1000h\x1b[?1006h")
    os.write(1, b"READY_DECCKM\r\n")
    seq = read_seq()
    os.write(1, f"ARROW={seq!r}\r\n".encode())
    os.write(1, b"\x1b[>1uREADY_KITTY\r\n")
    for label in ["CTRL_ENTER", "SHIFT_ENTER", "PASTE", "FOCUS", "MOUSE"]:
        seq = read_seq()
        os.write(1, f"{label}={seq!r}\r\n".encode())
    os.write(1, b"ALL_DONE\r\n")
finally:
    termios.tcsetattr(fd, termios.TCSADRAIN, old)
"#;
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "python3".to_string(),
            args: Some(vec![
                "-u".to_string(),
                "-c".to_string(),
                py.to_string(),
            ]),
            cwd: None,
            env: None,
            cols: Some(80),
            rows: Some(24),
            term: None,
            color_depth: None,
            kitty_graphics: None,
            kitty_keyboard: Some(true),
        })
        .await
        .expect("spawn python3");

    let w = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "READY_DECCKM".to_string(),
            },
            4_000,
            Some(50),
        )
        .await
        .expect("wait ready decckm");
    assert!(w.matched);

    mgr.send_keys(s.session_id, &["up".to_string()])
        .await
        .expect("up");
    let wk = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "READY_KITTY".to_string(),
            },
            4_000,
            Some(50),
        )
        .await
        .expect("wait ready kitty");
    assert!(wk.matched);
    mgr.send_keys(s.session_id, &["ctrl+enter".to_string()])
        .await
        .expect("ctrl+enter");
    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "CTRL_ENTER=".to_string(),
            },
            4_000,
            None,
        )
        .await
        .expect("wait ctrl_enter")
        .matched
    );
    mgr.send_keys(s.session_id, &["shift+enter".to_string()])
        .await
        .expect("shift+enter");
    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "SHIFT_ENTER=".to_string(),
            },
            4_000,
            None,
        )
        .await
        .expect("wait shift_enter")
        .matched
    );
    mgr.send_text(s.session_id, "hi".to_string(), true)
        .await
        .expect("paste");
    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "PASTE=".to_string(),
            },
            4_000,
            None,
        )
        .await
        .expect("wait paste")
        .matched
    );
    let focus_bytes = mgr
        .send_focus(s.session_id, FocusDirection::Gained)
        .await
        .expect("focus");
    assert_eq!(focus_bytes, 3);
    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "FOCUS=".to_string(),
            },
            4_000,
            None,
        )
        .await
        .expect("wait focus")
        .matched
    );
    mgr.send_mouse(
        s.session_id,
        MouseActionKind::Press,
        MouseButtonKind::Left,
        vec![],
        10,
        5,
    )
    .await
    .expect("mouse");

    let done = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "ALL_DONE".to_string(),
            },
            4_000,
            None,
        )
        .await
        .expect("wait done");
    assert!(done.matched);

    let snap = mgr
        .capture_session(
            s.session_id,
            CaptureRequest {
                delivery: ImageDelivery::None,
                format: ImageFormat::Png,
                crop: None,
                since_frame_hash: None,
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect("snap");
    assert!(
        snap.text.contains("ARROW=b'\\x1bOA'"),
        "got:\n{}",
        snap.text
    );
    assert!(
        snap.text.contains("CTRL_ENTER=b'\\x1b[13;5u'"),
        "got:\n{}",
        snap.text
    );
    assert!(
        snap.text.contains("SHIFT_ENTER=b'\\x1b[13;2u'"),
        "got:\n{}",
        snap.text
    );
    assert!(
        snap.text.contains("PASTE=b'\\x1b[200~hi\\x1b[201~'"),
        "got:\n{}",
        snap.text
    );
    assert!(
        snap.text.contains("FOCUS=b'\\x1b[I'"),
        "got:\n{}",
        snap.text
    );
    assert!(
        snap.text.contains("MOUSE=b'\\x1b[<0;11;6M'"),
        "got:\n{}",
        snap.text
    );
    let _ = mgr
        .close_session(s.session_id, SignalKind::SigTerm, None)
        .await;
}

#[tokio::test]
async fn kitty_png_capture_and_hostile_oversized_kitty_inputs_survive_session()
{
    let tmp = TempDir::new().expect("tempdir");
    let mgr = build_manager(&tmp, &[]);
    let good_b64 = tiny_png_base64();
    // Craft:
    // 1. Oversized raw RGBA (s=20000, v=20000)
    // 2. Zlib-compressed Kitty payload (o=z)
    // 3. Valid inline Kitty PNG (4x4)
    // 4. Normal marker text proving session survived cleanly
    let script = format!(
        "printf '\\033_Ga=T,f=32,s=20000,v=20000,q=2;AAAA\\033\\\\'; \
         printf '\\033_Ga=T,f=32,s=10,v=10,o=z,q=2;eJw=\\033\\\\'; \
         printf '\\033[2;4H\\033_Ga=T,f=100,i=7,c=4,r=2,q=2;{good_b64}\\033\\\\'; \
         printf '\\033[1;1HSESSION_SURVIVED\\r\\n'; sleep 5"
    );
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "/bin/sh".to_string(),
            args: Some(vec!["-c".to_string(), script]),
            cwd: None,
            env: None,
            cols: Some(40),
            rows: Some(10),
            term: None,
            color_depth: None,
            kitty_graphics: Some(true),
            kitty_keyboard: None,
        })
        .await
        .expect("spawn");
    let w = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "SESSION_SURVIVED".to_string(),
            },
            3_000,
            Some(50),
        )
        .await
        .expect("wait");
    assert!(w.matched);

    let snap = mgr
        .capture_session(
            s.session_id,
            CaptureRequest {
                delivery: ImageDelivery::File,
                format: ImageFormat::Png,
                crop: None,
                since_frame_hash: None,
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect("capture png");
    let art = snap.cached_artifact.expect("cached png");
    assert!(art.path.exists());
    assert!(art.byte_length > 100);

    // Decode the actual PNG pixels and verify the placed 4x2 magenta image at
    // 0-based (col=3, row=1) rendered expected pixels inside its bounds and
    // not in an unrelated cell (col=0, row=5).
    let png_bytes = std::fs::read(&art.path).expect("read cached png");
    let decoder = png::Decoder::new(std::io::Cursor::new(&png_bytes));
    let mut reader = decoder.read_info().expect("decode png header");
    let mut rgba = vec![0u8; reader.output_buffer_size().expect("buf size")];
    let info = reader.next_frame(&mut rgba).expect("decode png frame");
    assert_eq!(info.width, snap.pixel_width);
    assert_eq!(info.height, snap.pixel_height);
    let sample = |col: u32, row: u32| -> [u8; 4] {
        let px = col * snap.cell_width + snap.cell_width / 2;
        let py = row * snap.cell_height + snap.cell_height / 2;
        let idx = ((py * info.width + px) * 4) as usize;
        [rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3]]
    };
    assert_eq!(
        sample(3, 1),
        [240, 40, 120, 255],
        "expected magenta Kitty PNG pixel inside placement"
    );
    assert_ne!(
        sample(0, 5),
        [240, 40, 120, 255],
        "unrelated cell must not contain magenta Kitty PNG pixels"
    );

    // Verify LocalPngDecoder rejects CRC-valid, decodable oversized PNGs
    // specifically on its dimension (4097x1 > 4096) and RGBA byte
    // (2049x2049x4 > 16 MiB) budgets (NOT because of invalid CRC/structure).
    let encode_valid_png = |w: u32, h: u32| -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut out, w, h);
            enc.set_color(png::ColorType::Grayscale);
            enc.set_depth(png::BitDepth::One);
            enc.set_compression(png::Compression::Fast);
            let mut writer = enc.write_header().expect("valid png header");
            let row_bytes = (w as usize).div_ceil(8);
            let row = vec![0u8; row_bytes];
            let mut stream = writer.stream_writer().expect("stream writer");
            for _ in 0..h {
                use std::io::Write;
                stream.write_all(&row).expect("write scanline");
            }
            stream.finish().expect("finish png");
        }
        out
    };

    let valid_wide_png = encode_valid_png(4_097, 1);
    let wide_hdr = png::Decoder::new(std::io::Cursor::new(&valid_wide_png))
        .read_info()
        .expect("4097x1 PNG must be valid and decodable by png crate");
    assert_eq!((wide_hdr.info().width, wide_hdr.info().height), (4_097, 1));
    assert!(
        LocalPngDecoder::decode_bounded(&valid_wide_png).is_none(),
        "valid 4097x1 PNG must be refused by MAX_KITTY_PNG_DIMENSION budget"
    );

    let valid_byte_over_png = encode_valid_png(2_049, 2_049);
    let over_hdr =
        png::Decoder::new(std::io::Cursor::new(&valid_byte_over_png))
            .read_info()
            .expect("2049x2049 PNG must be valid and decodable by png crate");
    assert_eq!(
        (over_hdr.info().width, over_hdr.info().height),
        (2_049, 2_049)
    );
    assert!(
        LocalPngDecoder::decode_bounded(&valid_byte_over_png).is_none(),
        "valid 2049x2049 PNG must be refused by MAX_KITTY_PNG_BYTES budget"
    );

    let mut filter = KittyIngressFilter::new();
    let filtered = filter.filter(b"\x1b_Ga=T,f=32,s=5000,v=5000;AAAA\x1b\\OK");
    assert_eq!(filtered, b"OK");
    assert_eq!(filter.dropped_count(), 1);

    let _ = mgr
        .close_session(s.session_id, SignalKind::SigKill, None)
        .await;
}

#[tokio::test]
async fn raster_budget_refusal_keeps_session_alive_for_focused_crop() {
    let tmp = TempDir::new().expect("tempdir");
    // Configure tight 1 MiB raster budget so 500x200 fails before allocation.
    let mgr = build_manager(&tmp, &["--capture-bytes-max", "1048576"]);
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "/bin/sh".to_string(),
            args: Some(vec![
                "-c".to_string(),
                "echo BUDGET_OK; sleep 5".to_string(),
            ]),
            cwd: None,
            env: None,
            cols: Some(500),
            rows: Some(200),
            term: None,
            color_depth: None,
            kitty_graphics: None,
            kitty_keyboard: None,
        })
        .await
        .expect("spawn 500x200");
    mgr.wait_for(
        s.session_id,
        WaitCondition::Text {
            needle: "BUDGET_OK".to_string(),
        },
        3_000,
        None,
    )
    .await
    .expect("wait");

    let err = mgr
        .capture_session(
            s.session_id,
            CaptureRequest {
                delivery: ImageDelivery::File,
                format: ImageFormat::Png,
                crop: None,
                since_frame_hash: None,
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect_err("uncropped 500x200 must exceed 1 MiB budget");
    assert!(matches!(
        err,
        PtyError::Capture(
            intuitor::capture::CaptureError::ResourceLimitExceeded { .. }
        )
    ));

    // Session stays alive and focused crop succeeds.
    let ok = mgr
        .capture_session(
            s.session_id,
            CaptureRequest {
                delivery: ImageDelivery::File,
                format: ImageFormat::Png,
                crop: Some(CropSpec::Rect {
                    col: 0,
                    row: 0,
                    width: 20,
                    height: 3,
                }),
                since_frame_hash: None,
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect("focused crop must succeed");
    assert!(ok.alive);
    assert!(ok.text.contains("BUDGET_OK"));
    assert!(ok.cached_artifact.expect("crop file").path.exists());
    let _ = mgr
        .close_session(s.session_id, SignalKind::SigKill, None)
        .await;
}

#[tokio::test]
async fn disabling_kitty_keyboard_suppresses_query_replies() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = build_manager(&tmp, &[]);
    let py = r#"
import os, sys, tty, termios, select
fd = sys.stdin.fileno()
old = termios.tcgetattr(fd)
tty.setraw(fd)
try:
    os.write(1, b"\x1b[>1u\x1b[?u")
    r, _, _ = select.select([fd], [], [], 0.25)
    reply = os.read(fd, 64) if r else b""
    os.write(1, f"REPLY={reply!r}\r\n".encode())
finally:
    termios.tcsetattr(fd, termios.TCSADRAIN, old)
"#;
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "python3".to_string(),
            args: Some(vec![
                "-u".to_string(),
                "-c".to_string(),
                py.to_string(),
            ]),
            cwd: None,
            env: None,
            cols: None,
            rows: None,
            term: None,
            color_depth: None,
            kitty_graphics: Some(false),
            kitty_keyboard: Some(false),
        })
        .await
        .expect("spawn");
    let w = mgr
        .wait_for(s.session_id, WaitCondition::Exit, 3_000, None)
        .await
        .expect("wait exit");
    assert!(w.matched);
    let snap = mgr
        .capture_session(
            s.session_id,
            CaptureRequest {
                delivery: ImageDelivery::None,
                format: ImageFormat::Png,
                crop: None,
                since_frame_hash: None,
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect("snap");
    assert!(
        snap.text.contains("REPLY=b''"),
        "expected suppressed Kitty query reply, got:\n{}",
        snap.text
    );
    let _ = mgr
        .close_session(s.session_id, SignalKind::SigTerm, None)
        .await;
}

#[tokio::test]
async fn kitty_frame_identity_matches_across_delivery_modes_and_tracks_image_only_mutation()
 {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = build_manager(&tmp, &[]);
    let red_b64 =
        base64::engine::general_purpose::STANDARD.encode([255u8, 0, 0, 255]);
    let green_b64 =
        base64::engine::general_purpose::STANDARD.encode([0u8, 255, 0, 255]);
    // Place 1x1 RGBA red image (i=9) at 1-based row 3, col 2 (0-based row=2,
    // col=1) spanning 4 cols x 2 rows (rows 2..=3), print READY on row 1,
    // then wait for a line on stdin before mutating ONLY the image pixels of
    // i=9 to green with zero text change.
    let py = format!(
        "import sys, termios, time\n\
         fd = sys.stdin.fileno()\n\
         attrs = termios.tcgetattr(fd)\n\
         attrs[3] &= ~termios.ECHO\n\
         termios.tcsetattr(fd, termios.TCSANOW, attrs)\n\
         sys.stdout.write('\\x1b[?25l\\x1b[3;2H\\x1b_Ga=T,f=32,s=1,v=1,i=9,c=4,r=2,q=2,C=1;{red_b64}\\x1b\\\\')\n\
         sys.stdout.write('\\x1b[1;1HREADY')\n\
         sys.stdout.flush()\n\
         sys.stdin.readline()\n\
         sys.stdout.write('\\x1b[3;2H\\x1b_Ga=T,f=32,s=1,v=1,i=9,c=4,r=2,q=2,C=1;{green_b64}\\x1b\\\\')\n\
         sys.stdout.flush()\n\
         time.sleep(5)\n"
    );
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "python3".to_string(),
            args: Some(vec!["-u".to_string(), "-c".to_string(), py]),
            cwd: None,
            env: None,
            cols: Some(20),
            rows: Some(8),
            term: None,
            color_depth: None,
            kitty_graphics: Some(true),
            kitty_keyboard: None,
        })
        .await
        .expect("spawn");

    let ready = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "READY".to_string(),
            },
            3_000,
            Some(60),
        )
        .await
        .expect("wait ready");
    assert!(ready.matched);

    // 1. Capture screenshot (File), then text-only snapshot (None), then
    //    screenshot again: ALL MUST yield the exact same canonical frame_hash.
    let shot1 = mgr
        .capture_session(
            s.session_id,
            CaptureRequest {
                delivery: ImageDelivery::File,
                format: ImageFormat::Png,
                crop: None,
                since_frame_hash: None,
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect("shot1");
    let snap1 = mgr
        .capture_session(
            s.session_id,
            CaptureRequest {
                delivery: ImageDelivery::None,
                format: ImageFormat::Png,
                crop: None,
                since_frame_hash: Some(shot1.frame_hash.clone()),
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect("snap1");
    assert_eq!(snap1.frame_hash, shot1.frame_hash);
    assert!(!snap1.changed);
    assert!(snap1.baseline_known);
    assert!(snap1.dirty_rows.is_empty());

    // 2. wait_for(Change) with shot1.frame_hash MUST NOT spuriously match.
    let no_change = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Change {
                since_frame_hash: shot1.frame_hash.clone(),
            },
            120,
            None,
        )
        .await
        .expect("wait no change");
    assert!(!no_change.matched);

    // 3. Mutate ONLY Kitty image pixels (no text change) -> wait_for(Change)
    //    matches, text-only snapshot reports dirty_rows == [2, 3], and
    //    subsequent screenshot yields the exact same updated frame_hash.
    mgr.send_text(s.session_id, "\n".to_string(), false)
        .await
        .expect("trigger image mutation");
    let changed = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Change {
                since_frame_hash: shot1.frame_hash.clone(),
            },
            3_000,
            Some(50),
        )
        .await
        .expect("wait image change");
    assert!(changed.matched);

    let snap2 = mgr
        .capture_session(
            s.session_id,
            CaptureRequest {
                delivery: ImageDelivery::None,
                format: ImageFormat::Png,
                crop: None,
                since_frame_hash: Some(shot1.frame_hash.clone()),
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect("snap2");
    assert!(snap2.changed);
    assert!(snap2.baseline_known);
    assert_ne!(snap2.frame_hash, shot1.frame_hash);
    assert_eq!(snap2.dirty_rows, vec![2, 3]);

    let shot2 = mgr
        .capture_session(
            s.session_id,
            CaptureRequest {
                delivery: ImageDelivery::File,
                format: ImageFormat::Png,
                crop: None,
                since_frame_hash: Some(snap2.frame_hash.clone()),
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect("shot2");
    assert_eq!(shot2.frame_hash, snap2.frame_hash);
    assert!(!shot2.changed);
    assert!(shot2.dirty_rows.is_empty());

    let _ = mgr
        .close_session(s.session_id, SignalKind::SigKill, None)
        .await;
}
