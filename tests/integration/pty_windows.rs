//! Native Windows ConPTY + Job Object integration tests.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::Arc;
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
    CloseHandle, ERROR_BROKEN_PIPE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

unsafe extern "system" fn ignore_ctrl_handler(ctrl_type: u32) -> i32 {
    if ctrl_type == 2 {
        std::thread::sleep(Duration::from_secs(10));
    }
    1
}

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
        .expect("parse")
        .into_serve_options();
    let mut env: BTreeMap<String, String> = std::env::vars().collect();
    env.insert(
        CACHE_DIRECTORY_ENVVAR.into(),
        tmp.path().join("cache").display().to_string(),
    );
    env.insert(
        CONFIGURATION_DIRECTORY_ENVVAR.into(),
        tmp.path().join("cfg").display().to_string(),
    );
    env.insert("INTUITOR_AMBIENT_SECRET".into(), "supersecret99".into());
    Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect("load config")
}

fn text_capture_req() -> CaptureRequest {
    CaptureRequest {
        delivery: ImageDelivery::None,
        format: ImageFormat::Png,
        crop: None,
        since_frame_hash: None,
        skip_if_unchanged: false,
        include_scrollback: None,
        include_styles: false,
        quiesced: true,
    }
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
            r"echo EXACT=%INTUITOR_EXACT% SECRET=%INTUITOR_AMBIENT_SECRET% & cd & %SystemRoot%\System32\PING.EXE -n 15 127.0.0.1 >nul",
            Some(work_dir.clone()),
        ))
        .await
        .expect("spawn windows ConPTY session");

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

    // Positive control: while parent still holds write_h, non-blocking
    // PeekNamedPipe succeeds (write end open).
    let mut avail: u32 = 0;
    assert_ne!(
        unsafe {
            PeekNamedPipe(
                read_h,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &raw mut avail,
                ptr::null_mut(),
            )
        },
        0,
        "positive control: PeekNamedPipe must succeed while write_h is open"
    );

    // Close parent's write handle; non-blocking PeekNamedPipe must report
    // ERROR_BROKEN_PIPE immediately while the child is STILL ALIVE.
    unsafe {
        CloseHandle(write_h);
    }
    let peek_after = unsafe {
        PeekNamedPipe(
            read_h,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &raw mut avail,
            ptr::null_mut(),
        )
    };
    let last_err = unsafe { GetLastError() };
    unsafe {
        CloseHandle(read_h);
    }
    assert_eq!(
        peek_after, 0,
        "PeekNamedPipe must immediately hit EOF (no inherited write_h)"
    );
    assert_eq!(
        last_err, ERROR_BROKEN_PIPE,
        "child must NOT have inherited parent's inheritable pipe handle"
    );

    // Causal proof: child is STILL ALIVE after EOF was observed.
    let live_after_eof = mgr
        .session_summary(summary.session_id)
        .await
        .expect("summary after EOF");
    assert!(
        live_after_eof.alive,
        "child must still be alive when pipe EOF was verified"
    );

    let snap = mgr
        .capture_session(summary.session_id, text_capture_req())
        .await
        .expect("capture");
    assert!(snap.text.contains("EXACT=hello42"), "{}", snap.text);
    assert!(
        !snap.text.contains("supersecret99"),
        "ambient secret must NOT leak:\n{}",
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
        .capture_session(s.session_id, text_capture_req())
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

/// Self-re-exec helper branch for deterministic resistant leader + grandchild
/// Job Object escalation and leader-first exit qualification.
#[allow(clippy::zombie_processes)]
fn maybe_run_resistant_tree_helper() -> bool {
    let Ok(role) = std::env::var("INTUITOR_WIN_TREE_ROLE") else {
        return false;
    };
    let pid_file = PathBuf::from(
        std::env::var("INTUITOR_WIN_GC_PID_FILE").expect("gc pid file"),
    );
    let ready_file = PathBuf::from(
        std::env::var("INTUITOR_WIN_GC_READY_FILE").expect("gc ready file"),
    );
    // Ignore CTRL_C_EVENT / CTRL_CLOSE_EVENT so graceful close MUST escalate
    // to TerminateJobObject after the grace window!
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(ignore_ctrl_handler), 1);
    }
    match role.as_str() {
        "grandchild" => {
            fs::write(&pid_file, std::process::id().to_string())
                .expect("write gc pid");
            fs::write(&ready_file, "ready").expect("write gc ready");
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        },
        "leader_stay" | "leader_exit" => {
            let exe = std::env::current_exe().expect("current_exe");
            let _gc = Command::new(exe)
                .args([
                    "--exact",
                    "pty_windows::windows_job_object_grandchild_escalation_and_leader_exit_wait",
                    "--nocapture",
                ])
                .env("INTUITOR_WIN_TREE_ROLE", "grandchild")
                .env("INTUITOR_WIN_GC_PID_FILE", &pid_file)
                .env("INTUITOR_WIN_GC_READY_FILE", &ready_file)
                .spawn()
                .expect("spawn resistant grandchild");
            let wait_end = Instant::now() + Duration::from_secs(8);
            while !ready_file.exists() && Instant::now() < wait_end {
                std::thread::sleep(Duration::from_millis(15));
            }
            if role == "leader_stay" {
                println!("RESISTANT_TREE_READY");
                let _ = std::io::stdout().flush();
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            } else {
                println!("LEADER_EXITING_NOW");
                let _ = std::io::stdout().flush();
                std::process::exit(7);
            }
        },
        _ => false,
    }
}

fn spawn_tree_helper_req(
    role: &str,
    pid_file: &Path,
    ready_file: &Path,
) -> SpawnRequest {
    let exe = std::env::current_exe().expect("current_exe");
    let mut env = BTreeMap::new();
    env.insert("INTUITOR_WIN_TREE_ROLE".to_string(), Some(role.to_string()));
    env.insert(
        "INTUITOR_WIN_GC_PID_FILE".to_string(),
        Some(pid_file.display().to_string()),
    );
    env.insert(
        "INTUITOR_WIN_GC_READY_FILE".to_string(),
        Some(ready_file.display().to_string()),
    );
    SpawnRequest {
        command: exe.display().to_string(),
        args: Some(vec![
            "--exact".to_string(),
            "pty_windows::windows_job_object_grandchild_escalation_and_leader_exit_wait"
                .to_string(),
            "--nocapture".to_string(),
        ]),
        cwd: None,
        env: Some(env),
        cols: Some(80),
        rows: Some(24),
        term: None,
        color_depth: None,
        kitty_graphics: None,
        kitty_keyboard: None,
    }
}

#[tokio::test]
async fn windows_job_object_grandchild_escalation_and_leader_exit_wait() {
    if maybe_run_resistant_tree_helper() {
        return;
    }

    let tmp = TempDir::new().expect("tempdir");
    let mgr =
        SessionManager::from_configuration(&build_windows_config(&tmp, &[]))
            .expect("manager");

    // Part A: Resistant leader spawns resistant grandchild inside the Job
    // Object; close_session(SigTerm, 500ms) MUST escalate to
    // TerminateJobObject (`forced_kill == true`) and terminate the actual
    // grandchild handle!
    let gc_pid_a = tmp.path().join("gc_a.pid");
    let gc_ready_a = tmp.path().join("gc_a.ready");
    let s1 = mgr
        .spawn_session(spawn_tree_helper_req(
            "leader_stay",
            &gc_pid_a,
            &gc_ready_a,
        ))
        .await
        .expect("spawn resistant tree");
    assert!(
        mgr.wait_for(
            s1.session_id,
            WaitCondition::Text {
                needle: "RESISTANT_TREE_READY".to_string(),
            },
            6_000,
            None,
        )
        .await
        .expect("wait resistant tree")
        .matched
    );
    let pid_a: u32 = fs::read_to_string(&gc_pid_a)
        .expect("read gc_a pid")
        .trim()
        .parse()
        .expect("parse gc_a pid");
    let gc_h_a = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid_a) };
    assert!(!gc_h_a.is_null(), "grandchild A handle must open");
    assert_eq!(
        unsafe { WaitForSingleObject(gc_h_a, 0) },
        WAIT_TIMEOUT,
        "grandchild A must be alive before close_session"
    );

    let close1 = mgr
        .close_session(s1.session_id, SignalKind::SigTerm, Some(500))
        .await
        .expect("close resistant tree");
    assert!(
        close1.forced_kill,
        "resistant tree must escalate to TerminateJobObject"
    );
    assert!(close1.reaped);
    assert_eq!(close1.group_clearance, GroupClearance::Cleared);
    let wait_gc_a = unsafe { WaitForSingleObject(gc_h_a, 1_000) };
    unsafe {
        CloseHandle(gc_h_a);
    }
    assert_eq!(
        wait_gc_a, WAIT_OBJECT_0,
        "grandchild A must actually terminate via Job Object escalation"
    );
    assert_eq!(mgr.slot_counts().total(), 0);

    // Part B: Direct leader exits immediately with code 7 while its resistant
    // grandchild stays alive in the Job Object holding console pipes.
    let gc_pid_b = tmp.path().join("gc_b.pid");
    let gc_ready_b = tmp.path().join("gc_b.ready");
    let s2 = mgr
        .spawn_session(spawn_tree_helper_req(
            "leader_exit",
            &gc_pid_b,
            &gc_ready_b,
        ))
        .await
        .expect("spawn leader-first");
    let start = Instant::now();
    let exit_wait = mgr
        .wait_for(s2.session_id, WaitCondition::Exit, 6_000, None)
        .await
        .expect("wait exit");
    assert!(
        exit_wait.matched,
        "leader exit must match while gc survives"
    );
    assert_eq!(exit_wait.exit_status, Some(7));
    assert!(start.elapsed() < Duration::from_secs(6));

    let pid_b: u32 = fs::read_to_string(&gc_pid_b)
        .expect("read gc_b pid")
        .trim()
        .parse()
        .expect("parse gc_b pid");
    let gc_h_b = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid_b) };
    assert!(!gc_h_b.is_null(), "grandchild B handle must open");
    assert_eq!(
        unsafe { WaitForSingleObject(gc_h_b, 0) },
        WAIT_TIMEOUT,
        "grandchild B must still be alive after leader exited"
    );

    let close2 = mgr
        .close_session(s2.session_id, SignalKind::SigTerm, Some(600))
        .await
        .expect("close leader-first");
    assert!(
        close2.forced_kill,
        "surviving resistant grandchild must escalate to TerminateJobObject"
    );
    assert!(close2.reaped);
    assert_eq!(close2.exit_status, Some(7));
    assert_eq!(close2.group_clearance, GroupClearance::Cleared);
    let wait_gc_b = unsafe { WaitForSingleObject(gc_h_b, 1_000) };
    unsafe {
        CloseHandle(gc_h_b);
    }
    assert_eq!(
        wait_gc_b, WAIT_OBJECT_0,
        "grandchild B must actually terminate via Job Object escalation"
    );
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn windows_fast_exit_drains_output_and_busy_writer_cancels_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = Arc::new(
        SessionManager::from_configuration(&build_windows_config(&tmp, &[]))
            .expect("manager"),
    );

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
        .capture_session(s.session_id, text_capture_req())
        .await
        .expect("capture fast exit");
    assert!(snap.text.contains("WIN_FAST_EXIT_OK"), "{}", snap.text);
    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(1_000))
        .await
        .expect("close fast");
    assert!(close.reaped);
    assert_eq!(mgr.slot_counts().total(), 0);

    // Overlapped pipe cancellation under demonstrably pending 256 KiB writer.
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
    let mgr_w = Arc::clone(&mgr);
    let sid2 = s2.session_id;
    let write_task = tokio::spawn(async move {
        mgr_w.send_raw_bytes(sid2, vec![b'A'; 262_144]).await
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        !write_task.is_finished(),
        "256 KiB write against non-reading child must be pending during close"
    );

    let start = Instant::now();
    let close2 = mgr
        .close_session(s2.session_id, SignalKind::SigTerm, Some(800))
        .await
        .expect("close busy");
    assert!(close2.reaped);
    assert!(start.elapsed() < Duration::from_secs(3));
    let write_res = write_task.await.expect("write task join");
    assert!(
        write_res.is_err(),
        "pending overlapped writer must cancel/error on close, got {write_res:?}"
    );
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

    fn call_tool(
        stdin: &mut std::process::ChildStdin,
        reader: &mut BufReader<std::process::ChildStdout>,
        id: u64,
        name: &str,
        arguments: Value,
    ) -> Value {
        let resp = send_rpc(
            stdin,
            reader,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }),
        );
        assert_ne!(resp["result"]["isError"], json!(true), "{resp}");
        resp
    }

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
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    )
    .expect("write initialized");
    stdin.flush().expect("flush");

    let spawn = call_tool(
        &mut stdin,
        &mut reader,
        2,
        "spawn_session",
        json!({
            "command": system_cmd_exe(),
            "args": ["/C", "echo WIN_MCP_SHOT & ping -n 15 127.0.0.1 >nul"],
            "wait_quiet_ms": 100,
            "wait_timeout_ms": 4000
        }),
    );
    let spawn_json: Value = serde_json::from_str(
        spawn["result"]["content"][0]["text"].as_str().expect("txt"),
    )
    .expect("spawn payload");
    let session_id = spawn_json["session"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();

    let _wait = call_tool(
        &mut stdin,
        &mut reader,
        3,
        "wait_for",
        json!({
            "session_id": session_id,
            "condition": "text",
            "pattern": "WIN_MCP_SHOT",
            "timeout_ms": 5000
        }),
    );

    let shot = call_tool(
        &mut stdin,
        &mut reader,
        4,
        "capture_screenshot",
        json!({
            "session_id": session_id,
            "image_delivery": "both",
            "format": "png"
        }),
    );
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
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    verify_windows_private_acl(Path::new(artifact_path))
        .expect("cached screenshot must have protected TokenUser ACL");

    let _close = call_tool(
        &mut stdin,
        &mut reader,
        5,
        "close_session",
        json!({ "session_id": session_id }),
    );
    drop(stdin);
    let status = child.wait().expect("wait intuitor.exe");
    assert!(status.success(), "intuitor.exe must exit 0 on EOF");
}
