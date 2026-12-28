//! Native Windows ConPTY + Job Object integration tests covering launch
//! qualification, explicit env/cwd, zero parent handle leakage, `.bat`/`.cmd`
//! refusal, resize geometry, grandchild escalation, leader-first exit, fast
//! exit draining, busy writer cancellation, and end-to-end stdio MCP
//! screenshot capture.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};

use clap::Parser;
use intuitor::capture::ImageFormat;
use intuitor::capture::cache::windows_acl::verify_windows_private_acl;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, Configuration,
};
use intuitor::pty::{
    CaptureRequest, GroupClearance, ImageDelivery, SessionManager, SignalKind,
    SpawnRequest, WaitCondition,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::System::Pipes::CreatePipe;

fn system_cmd_exe() -> String {
    let root =
        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root)
        .join("System32")
        .join("cmd.exe")
        .display()
        .to_string()
}

fn build_windows_config(tmp: &TempDir, extra_args: &[&str]) -> Configuration {
    let mut argv = vec![
        "intuitor",
        "--allow-command",
        "--allow-arguments",
        "--allow-cd",
        "--allow-envvar-assignment",
    ];
    argv.extend_from_slice(extra_args);
    let opts = Cli::try_parse_from(argv)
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
    env.insert(
        "INTUITOR_AMBIENT_SECRET".to_string(),
        "supersecret99".to_string(),
    );
    Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect("load config")
}

fn cmd_spawn_req(cmd_line: &str, cwd: Option<PathBuf>) -> SpawnRequest {
    SpawnRequest {
        command: system_cmd_exe(),
        args: Some(vec!["/C".to_string(), cmd_line.to_string()]),
        cwd,
        env: None,
        cols: Some(80),
        rows: Some(24),
        term: None,
        color_depth: None,
        kitty_graphics: None,
        kitty_keyboard: None,
    }
}

#[tokio::test]
async fn windows_conpty_launch_explicit_env_cwd_and_zero_leaked_handles() {
    let tmp = TempDir::new().expect("tempdir");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&work_dir).expect("mkdir work");

    let cfg = build_windows_config(
        &tmp,
        &[
            "--clear-environment",
            "--inherit-envvar",
            "SystemRoot",
            "--inherit-envvar",
            "ComSpec",
            "--assign-envvar",
            "INTUITOR_EXACT=hello42",
        ],
    );
    let mgr = SessionManager::from_configuration(&cfg).expect("manager");

    // Create an explicitly INHERITABLE anonymous pipe pair in the parent.
    // Because Intuitor launches with `bInheritHandles = FALSE`, closing the
    // parent's write handle after spawn MUST immediately yield EOF
    // (ERROR_BROKEN_PIPE) on the read end even while the child is still alive!
    let mut read_h: HANDLE = INVALID_HANDLE_VALUE;
    let mut write_h: HANDLE = INVALID_HANDLE_VALUE;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    assert_ne!(
        unsafe {
            CreatePipe(&raw mut read_h, &raw mut write_h, &raw const sa, 0)
        },
        0,
        "CreatePipe must succeed"
    );

    let summary = mgr
        .spawn_session(cmd_spawn_req(
            "echo EXACT=%INTUITOR_EXACT% SECRET=%INTUITOR_AMBIENT_SECRET% & cd & ping -n 10 127.0.0.1 >nul",
            Some(work_dir.clone()),
        ))
        .await
        .expect("spawn windows ConPTY session");

    // Wait until the child is running and emitted output, then close the
    // parent write end and prove the live child did NOT inherit write_h.
    let wait = mgr
        .wait_for(
            summary.session_id,
            WaitCondition::Text {
                needle: "EXACT=hello42".to_string(),
            },
            5_000,
            Some(50),
        )
        .await
        .expect("wait text");
    assert!(wait.matched, "child output must stream into libghostty-vt");

    unsafe {
        CloseHandle(write_h);
    }
    let mut byte = [0u8; 1];
    let mut read_n: u32 = 0;
    let ok = unsafe {
        ReadFile(
            read_h,
            byte.as_mut_ptr(),
            1,
            &raw mut read_n,
            ptr::null_mut(),
        )
    };
    let last_err = unsafe { GetLastError() };
    unsafe {
        CloseHandle(read_h);
    }
    assert_eq!(
        ok, 0,
        "pipe read must hit EOF immediately (no leaked handle)"
    );
    assert_eq!(
        last_err, ERROR_BROKEN_PIPE,
        "child must NOT have inherited parent's inheritable pipe handle"
    );

    let snap = mgr
        .capture_session(
            summary.session_id,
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
        .expect("capture");
    assert!(
        snap.text.contains("EXACT=hello42"),
        "expected assigned env var, got:\n{}",
        snap.text
    );
    assert!(
        !snap.text.contains("supersecret99"),
        "ambient secret must NOT leak under --clear-environment:\n{}",
        snap.text
    );
    assert!(
        snap.text.to_ascii_lowercase().contains(
            &work_dir
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_ascii_lowercase()
        ),
        "expected granted cwd in output:\n{}",
        snap.text
    );

    let close = mgr
        .close_session(summary.session_id, SignalKind::SigTerm, Some(1_000))
        .await
        .expect("close");
    assert!(close.reaped);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn windows_batch_script_refused_without_cmd_exe_dispatch() {
    let tmp = TempDir::new().expect("tempdir");
    let marker = tmp.path().join("pwned.txt");
    let bat = tmp.path().join("evil.bat");
    let cmd = tmp.path().join("evil.cmd");
    let script =
        format!("@echo off\r\necho hacked > \"{}\"\r\n", marker.display());
    fs::write(&bat, &script).expect("write bat");
    fs::write(&cmd, &script).expect("write cmd");

    let mgr =
        SessionManager::from_configuration(&build_windows_config(&tmp, &[]))
            .expect("manager");
    for path in [&bat, &cmd] {
        let res = mgr
            .spawn_session(SpawnRequest {
                command: path.display().to_string(),
                args: None,
                cwd: None,
                env: None,
                cols: None,
                rows: None,
                term: None,
                color_depth: None,
                kitty_graphics: None,
                kitty_keyboard: None,
            })
            .await;
        assert!(res.is_err(), "{} must fail closed", path.display());
    }
    assert!(
        !marker.exists(),
        "batch script must never execute via cmd.exe"
    );
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn windows_resize_terminal_updates_conpty_and_vt_geometry() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr =
        SessionManager::from_configuration(&build_windows_config(&tmp, &[]))
            .expect("manager");
    let s = mgr
        .spawn_session(cmd_spawn_req(
            "echo RESIZE_READY & ping -n 10 127.0.0.1 >nul",
            None,
        ))
        .await
        .expect("spawn");
    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "RESIZE_READY".to_string(),
            },
            5_000,
            None,
        )
        .await
        .expect("wait")
        .matched
    );

    mgr.resize_terminal(s.session_id, 120, 40)
        .await
        .expect("resize_terminal");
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
        .expect("capture");
    assert_eq!(snap.cols, 120);
    assert_eq!(snap.rows, 40);
    assert_eq!(snap.pixel_width, 120 * snap.cell_width);
    assert_eq!(snap.pixel_height, 40 * snap.cell_height);

    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(1_000))
        .await
        .expect("close");
    assert!(close.reaped);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn windows_job_object_grandchild_escalation_and_leader_exit_wait() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr =
        SessionManager::from_configuration(&build_windows_config(&tmp, &[]))
            .expect("manager");

    // Part A: Leader spawns a grandchild (ping) inside the Job Object and
    // stays alive; close_session(SigTerm, 600ms) escalates to TerminateJobObject
    // and clears both leader and grandchild.
    let s1 = mgr
        .spawn_session(cmd_spawn_req(
            "start /B ping -n 30 127.0.0.1 >nul & echo TREE_READY & ping -n 30 127.0.0.1 >nul",
            None,
        ))
        .await
        .expect("spawn tree");
    assert!(
        mgr.wait_for(
            s1.session_id,
            WaitCondition::Text {
                needle: "TREE_READY".to_string(),
            },
            5_000,
            None,
        )
        .await
        .expect("wait tree ready")
        .matched
    );
    let close1 = mgr
        .close_session(s1.session_id, SignalKind::SigTerm, Some(600))
        .await
        .expect("close tree");
    assert!(close1.reaped);
    assert_eq!(close1.group_clearance, GroupClearance::Cleared);
    assert_eq!(mgr.slot_counts().total(), 0);

    // Part B: Direct leader exits immediately with code 7 while a grandchild
    // keeps running in the Job Object holding console pipes. wait_for(Exit)
    // MUST match promptly independent of pipe EOF!
    let s2 = mgr
        .spawn_session(cmd_spawn_req(
            "start /B ping -n 20 127.0.0.1 >nul & exit /B 7",
            None,
        ))
        .await
        .expect("spawn leader-first");
    let start = Instant::now();
    let exit_wait = mgr
        .wait_for(s2.session_id, WaitCondition::Exit, 4_000, None)
        .await
        .expect("wait exit");
    assert!(
        exit_wait.matched,
        "leader exit must match before grandchild"
    );
    assert_eq!(exit_wait.exit_status, Some(7));
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "leader exit wait must not stall for 20s grandchild"
    );

    let close2 = mgr
        .close_session(s2.session_id, SignalKind::SigTerm, Some(800))
        .await
        .expect("close leader-first");
    assert!(close2.reaped);
    assert_eq!(close2.exit_status, Some(7));
    assert_eq!(close2.group_clearance, GroupClearance::Cleared);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn windows_fast_exit_drains_output_and_busy_writer_cancels_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr =
        SessionManager::from_configuration(&build_windows_config(&tmp, &[]))
            .expect("manager");

    // Fast normal exit output drain.
    let s = mgr
        .spawn_session(cmd_spawn_req(
            "echo WIN_FAST_EXIT_OK & exit /B 0",
            None,
        ))
        .await
        .expect("spawn fast");
    let w = mgr
        .wait_for(s.session_id, WaitCondition::Exit, 5_000, None)
        .await
        .expect("wait exit");
    assert!(w.matched);
    assert_eq!(w.exit_status, Some(0));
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
        .expect("capture fast exit");
    assert!(
        snap.text.contains("WIN_FAST_EXIT_OK"),
        "expected fast exit output, got:\n{}",
        snap.text
    );
    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(1_000))
        .await
        .expect("close fast");
    assert!(close.reaped);
    assert_eq!(mgr.slot_counts().total(), 0);

    // Overlapped pipe cancellation under busy writer / non-reading child.
    let s2 = mgr
        .spawn_session(cmd_spawn_req(
            "echo BUSY_READY & ping -n 20 127.0.0.1 >nul",
            None,
        ))
        .await
        .expect("spawn busy");
    assert!(
        mgr.wait_for(
            s2.session_id,
            WaitCondition::Text {
                needle: "BUSY_READY".to_string(),
            },
            5_000,
            None,
        )
        .await
        .expect("wait busy")
        .matched
    );
    let _ = mgr.send_raw_bytes(s2.session_id, vec![b'A'; 4096]).await;
    let start = Instant::now();
    let close2 = mgr
        .close_session(s2.session_id, SignalKind::SigTerm, Some(800))
        .await
        .expect("close busy");
    assert!(close2.reaped);
    assert!(start.elapsed() < Duration::from_secs(3));
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[test]
fn windows_mcp_stdio_end_to_end_screenshot_capture() {
    let tmp = TempDir::new().expect("tempdir");
    let cache_dir = tmp.path().join("cache");
    let cfg_dir = tmp.path().join("cfg");
    fs::create_dir_all(&cfg_dir).expect("mkdir cfg");

    let mut child = Command::new(env!("CARGO_BIN_EXE_intuitor"))
        .args([
            "--allow-command",
            "--allow-arguments",
            "--allow-cd",
            "--shutdown-timeout-ms",
            "1500",
        ])
        .env(CACHE_DIRECTORY_ENVVAR, &cache_dir)
        .env(CONFIGURATION_DIRECTORY_ENVVAR, &cfg_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn intuitor.exe");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    fn send_rpc(
        stdin: &mut std::process::ChildStdin,
        reader: &mut BufReader<std::process::ChildStdout>,
        msg: Value,
    ) -> Value {
        let line = serde_json::to_string(&msg).expect("json");
        writeln!(stdin, "{line}").expect("write");
        stdin.flush().expect("flush");
        let mut resp = String::new();
        reader.read_line(&mut resp).expect("read response");
        serde_json::from_str(&resp).expect("parse response JSON")
    }

    // Initialize MCP session.
    let init = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "win-test", "version": "0.1" }
            }
        }),
    );
    assert!(init.get("result").is_some(), "initialize failed: {init}");

    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
    )
    .expect("write initialized");
    stdin.flush().expect("flush");

    // Spawn Windows ConPTY session via MCP.
    let spawn = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "spawn_session",
                "arguments": {
                    "command": system_cmd_exe(),
                    "args": ["/C", "echo WIN_MCP_SHOT & ping -n 15 127.0.0.1 >nul"],
                    "wait_quiet_ms": 100,
                    "wait_timeout_ms": 4000
                }
            }
        }),
    );
    assert_ne!(spawn["result"]["isError"], json!(true), "{spawn}");
    let spawn_text = spawn["result"]["content"][0]["text"]
        .as_str()
        .expect("spawn text");
    let spawn_json: Value =
        serde_json::from_str(spawn_text).expect("spawn payload");
    let session_id = spawn_json["session"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();

    // Wait for expected text.
    let wait = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "wait_for",
                "arguments": {
                    "session_id": session_id,
                    "condition": "text",
                    "pattern": "WIN_MCP_SHOT",
                    "timeout_ms": 5000
                }
            }
        }),
    );
    assert_ne!(wait["result"]["isError"], json!(true), "{wait}");

    // Capture deterministic CPU PNG screenshot (file + inline).
    let shot = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "capture_screenshot",
                "arguments": {
                    "session_id": session_id,
                    "image_delivery": "both",
                    "format": "png"
                }
            }
        }),
    );
    assert_ne!(shot["result"]["isError"], json!(true), "{shot}");
    let content = shot["result"]["content"].as_array().expect("content array");
    assert_eq!(content.len(), 2, "expected inline image + metadata blocks");
    assert_eq!(content[0]["type"], json!("image"));
    assert_eq!(content[0]["mimeType"], json!("image/png"));
    assert!(
        content[0]["data"].as_str().is_some_and(|s| !s.is_empty()),
        "inline image block must carry base64 PNG data"
    );
    let meta: Value =
        serde_json::from_str(content[1]["text"].as_str().expect("meta text"))
            .expect("shot meta");
    let artifact_path = meta["image"]["path"].as_str().expect("image path");
    let png_bytes = fs::read(artifact_path).expect("read cached png");
    assert!(
        png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "cached artifact must be valid PNG"
    );
    verify_windows_private_acl(Path::new(artifact_path))
        .expect("cached screenshot must have protected TokenUser ACL");

    // Close session and exit cleanly on stdin EOF.
    let close = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "close_session",
                "arguments": {
                    "session_id": session_id
                }
            }
        }),
    );
    assert_ne!(close["result"]["isError"], json!(true), "{close}");
    drop(stdin);
    let status = child.wait().expect("wait intuitor.exe");
    assert!(status.success(), "intuitor.exe must exit 0 on EOF");
}
