//! B3 security qualification tests covering capture admission permit transfer
//! behind a busy VT barrier and multi-APC chunked Kitty ingress rejection with
//! clean resynchronization.

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use base64::Engine;
use clap::Parser;
use intuitor::capture::ImageFormat;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, Configuration,
};
use intuitor::pty::{
    CaptureRequest, ImageDelivery, PtyError, SessionManager, SignalKind,
    SpawnRequest, WaitCondition,
};
use intuitor::vt::KittyIngressFilter;
use tempfile::TempDir;

fn build_config(tmp: &TempDir) -> Configuration {
    let opts = Cli::try_parse_from([
        "intuitor",
        "--allow-command",
        "--allow-arguments",
        "--allow-cd",
        "--allow-envvar-assignment",
    ])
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
    Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect("load config")
}

fn tiny_magenta_png_base64() -> String {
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
async fn cancelled_image_capture_queued_behind_busy_vt_retains_permit_until_skipped()
 {
    let tmp = TempDir::new().expect("tempdir");
    let marker = tmp.path().join("write_entered.marker");
    let mgr = Arc::new(
        SessionManager::from_configuration(&build_config(&tmp))
            .expect("manager"),
    );

    // Child enters raw mode, prints BUSY_VT_READY, reads exactly 1 byte of
    // our 512 KiB write, writes a side-channel marker file proving the VT
    // worker is actively inside `write_to_pty`, and stops reading stdin so
    // the remaining ~512 KiB blocks in the kernel PTY buffer.
    let py = format!(
        concat!(
            "import os, sys, tty, time\n",
            "tty.setraw(sys.stdin.fileno())\n",
            "os.write(1, b'BUSY_VT_READY\\r\\n')\n",
            "b = os.read(0, 1)\n",
            "assert b == b'B'\n",
            "open({:?}, 'wb').close()\n",
            "time.sleep(10)\n",
        ),
        marker.display().to_string()
    );
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "python3".to_string(),
            args: Some(vec!["-u".to_string(), "-c".to_string(), py]),
            cwd: None,
            env: None,
            cols: None,
            rows: None,
            term: None,
            color_depth: None,
            kitty_graphics: None,
            kitty_keyboard: None,
        })
        .await
        .expect("spawn");
    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "BUSY_VT_READY".to_string(),
            },
            3_000,
            None,
        )
        .await
        .expect("wait ready")
        .matched
    );

    let initial_permits = mgr.capture_admission().available_permits();
    let sid = s.session_id;
    let m_hold = Arc::clone(&mgr);
    let hold_task = tokio::spawn(async move {
        m_hold.send_raw_bytes(sid, vec![b'B'; 524_288]).await
    });

    // Wait causally for the child's side-channel marker proving the VT worker
    // started streaming `send_raw_bytes` and is now blocked on the full PTY.
    let marker_deadline = Instant::now() + Duration::from_secs(3);
    while !marker.exists() && Instant::now() < marker_deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        marker.exists(),
        "child never received first byte from VT worker write"
    );
    assert!(
        !hold_task.is_finished(),
        "512 KiB write against non-reading raw PTY must still occupy VT worker"
    );

    // Drive `capture_session` with one synchronous poll: `acquire_permit()`
    // resolves immediately, `life.alive == true` skips drain, `send_command`
    // enqueues `WorkerCommand::Snapshot` carrying the permit behind the
    // blocked write, and awaiting the reply yields `Poll::Pending`.
    let mut cap_fut = Box::pin(mgr.capture_session(
        sid,
        CaptureRequest {
            delivery: ImageDelivery::File,
            format: ImageFormat::Png,
            crop: None,
            since_frame_hash: None,
            skip_if_unchanged: false,
            include_scrollback: None,
            include_styles: false,
            quiesced: false,
        },
    ));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        matches!(cap_fut.as_mut().poll(&mut cx), Poll::Pending),
        "Snapshot must enqueue and pend behind occupied VT worker"
    );
    assert_eq!(
        mgr.capture_admission().available_permits(),
        initial_permits - 1
    );

    // Drop the pending future synchronously (cancelling caller & closing
    // `reply_rx`) while the worker remains blocked: permit MUST stay held
    // inside the queued `WorkerCommand::Snapshot`.
    drop(cap_fut);
    assert_eq!(
        mgr.capture_admission().available_permits(),
        initial_permits - 1,
        "permit must remain held while queued Snapshot has not been skipped"
    );

    // Close session -> tears down `write_pollable` -> VT worker dequeues &
    // skips the dead `Snapshot` command and releases the permit cleanly.
    // Retaining `hold_res` catches write-timeout expiry (the 2s worker write
    // deadline still leaves a scheduling window, and hangup/EIO alone does not
    // prove close caused it).
    let close = mgr
        .close_session(sid, SignalKind::SigKill, Some(500))
        .await
        .expect("close");
    let hold_res = hold_task.await.expect("hold task join");
    assert!(
        matches!(
            &hold_res,
            Err(PtyError::Io(msg))
                if !msg.contains("timed out")
                    && (msg.contains("cancelled")
                        || msg.contains("closed during write")
                        || msg.contains("Input/output error"))
        ),
        "occupying write must end by close teardown (not write timeout), got {hold_res:?}"
    );
    assert!(close.reaped);
    assert_eq!(mgr.capture_admission().available_permits(), initial_permits);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn kitty_multi_apc_chunked_rejection_resynchronizes_for_fresh_image_and_text()
 {
    // 1. Streaming filter pin across arbitrary odd read splits: 6 chunks of
    //    3_800_000 base64 chars each (< 4 MiB single-APC cap, totaling
    //    ~17.1 MiB decoded > 16 MiB multi-APC cap) -> ZERO bytes forwarded,
    //    followed by a valid 2-chunk (m=1 + m=0) image + text forwarded intact.
    let mut filter = KittyIngressFilter::new();
    let chunk_payload = "A".repeat(3_800_000);
    let mut hostile = Vec::new();
    for idx in 0..6 {
        let m = if idx < 5 { 1 } else { 0 };
        let hdr = if idx == 0 {
            format!("\x1b_Ga=T,f=100,i=99,m={m};")
        } else {
            format!("\x1b_Gm={m};")
        };
        hostile.extend_from_slice(hdr.as_bytes());
        hostile.extend_from_slice(chunk_payload.as_bytes());
        hostile.extend_from_slice(b"\x1b\\");
    }
    let mut emitted = Vec::new();
    for slice in hostile.chunks(65_537) {
        emitted.extend_from_slice(&filter.filter(slice));
    }
    assert!(
        emitted.is_empty(),
        "rejected multi-APC chunked transfer must forward ZERO partial bytes"
    );
    assert!(filter.dropped_count() >= 1);

    let good_b64 = tiny_magenta_png_base64();
    let mid = (good_b64.len() / 8) * 4;
    let valid_chunked = format!(
        "\x1b_Ga=T,f=100,i=11,c=4,r=2,q=2,m=1;{}\x1b\\\
         \x1b_Gm=0;{}\x1b\\AFTER_VALID",
        &good_b64[..mid],
        &good_b64[mid..]
    );
    let mut valid_out = Vec::new();
    for slice in valid_chunked.as_bytes().chunks(13) {
        valid_out.extend_from_slice(&filter.filter(slice));
    }
    assert_eq!(valid_out, valid_chunked.as_bytes());

    // 2. Live SessionManager pin: emit oversized multi-APC m=1..m=0 (> 16 MiB
    //    accumulated across 6 sub-4-MiB chunks) followed immediately by a fresh
    //    valid 2-chunk PNG + text, verifying BOTH text and decoded magenta
    //    pixels render cleanly.
    let tmp = TempDir::new().expect("tempdir");
    let mgr = SessionManager::from_configuration(&build_config(&tmp))
        .expect("manager");
    let py = format!(
        concat!(
            "import sys, time\n",
            "payload = 'A' * 3800000\n",
            "for idx in range(6):\n",
            "    m = 1 if idx < 5 else 0\n",
            "    hdr = f'\\x1b_Ga=T,f=100,i=99,q=2,m={{m}};' if idx == 0 else f'\\x1b_Gm={{m}};'\n",
            "    sys.stdout.write(hdr + payload + '\\x1b\\\\')\n",
            "sys.stdout.write('\\x1b[2;4H\\x1b_Ga=T,f=100,i=11,c=4,r=2,q=2,m=1;{p1}\\x1b\\\\')\n",
            "sys.stdout.write('\\x1b_Gm=0;{p2}\\x1b\\\\')\n",
            "sys.stdout.write('\\x1b[1;1HFRESH_IMAGE_OK\\r\\n')\n",
            "sys.stdout.flush()\n",
            "time.sleep(5)\n",
        ),
        p1 = &good_b64[..mid],
        p2 = &good_b64[mid..],
    );
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "python3".to_string(),
            args: Some(vec!["-u".to_string(), "-c".to_string(), py]),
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
    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "FRESH_IMAGE_OK".to_string(),
            },
            8_000,
            Some(60),
        )
        .await
        .expect("wait fresh image")
        .matched
    );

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
        .expect("capture fresh png");
    let art = snap.cached_artifact.expect("cached png");
    let png_bytes = fs::read(&art.path).expect("read png");
    let mut reader = png::Decoder::new(std::io::Cursor::new(&png_bytes))
        .read_info()
        .expect("decode png");
    let mut rgba = vec![0u8; reader.output_buffer_size().expect("buf")];
    let info = reader.next_frame(&mut rgba).expect("frame");
    let px = 3 * snap.cell_width + snap.cell_width / 2;
    let py_px = snap.cell_height + snap.cell_height / 2;
    let idx = ((py_px * info.width + px) * 4) as usize;
    assert_eq!(
        &rgba[idx..idx + 4],
        &[240, 40, 120, 255],
        "fresh valid chunked PNG after rejected multi-APC transfer must render"
    );
    let _ = mgr
        .close_session(s.session_id, SignalKind::SigKill, None)
        .await;
}
