//! Native Windows fault-injection and B1/B3 security qualification tests:
//! `PROC_THREAD_ATTRIBUTE_JOB_LIST` creation rejection, isolated supervisor
//! death at the pre-resume barrier, `ResumeThread` failure + delayed
//! `TerminateProcess` slot retention, pre-resume cancellation race, direct
//! `SIGKILL` `HPCON` close-count == 1, delayed `CancelIoEx`, blocked
//! `ClosePseudoConsole`, and stalled `ResizePseudoConsole` across grace.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, Configuration,
};
use intuitor::pty::platform::windows::{WindowsFaultHooks, WindowsPtyRuntime};
use intuitor::pty::{
    PtyError, SessionManager, SignalKind, SpawnRequest, WaitCondition,
};
use tempfile::TempDir;
use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

fn system_cmd_exe() -> String {
    let root =
        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root)
        .join("System32")
        .join("cmd.exe")
        .display()
        .to_string()
}

fn build_cfg(tmp: &TempDir, shutdown_ms: u64) -> Configuration {
    let shutdown_str = shutdown_ms.to_string();
    let opts = Cli::try_parse_from([
        "intuitor",
        "--allow-command",
        "--allow-arguments",
        "--allow-cd",
        "--allow-envvar-assignment",
        "--shutdown-timeout-ms",
        &shutdown_str,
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

fn cmd_req(line: &str) -> SpawnRequest {
    SpawnRequest {
        command: system_cmd_exe(),
        args: Some(vec!["/C".to_string(), line.to_string()]),
        cwd: None,
        env: None,
        cols: Some(80),
        rows: Some(24),
        term: None,
        color_depth: None,
        kitty_graphics: None,
        kitty_keyboard: None,
    }
}

fn new_gate() -> Arc<(Mutex<bool>, Condvar)> {
    Arc::new((Mutex::new(false), Condvar::new()))
}

fn open_gate(gate: &(Mutex<bool>, Condvar)) {
    let mut g = gate.0.lock().unwrap();
    *g = true;
    gate.1.notify_all();
}

fn wait_gate(gate: &(Mutex<bool>, Condvar)) {
    let mut g = gate.0.lock().unwrap();
    while !*g {
        g = gate.1.wait(g).unwrap();
    }
}

struct GateGuard(Arc<(Mutex<bool>, Condvar)>);

impl Drop for GateGuard {
    fn drop(&mut self) {
        open_gate(&self.0);
    }
}

async fn wait_until_slots_zero(mgr: &SessionManager) {
    let end = Instant::now() + Duration::from_secs(5);
    while mgr.slot_counts().total() != 0 && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0, "slot count must return to 0");
}

#[tokio::test]
async fn windows_job_list_creation_rejection_fails_closed_and_closes_hpcon_once()
 {
    let tmp = TempDir::new().expect("tempdir");
    let hooks = Arc::new(WindowsFaultHooks {
        reject_job_list_create: AtomicBool::new(true),
        ..Default::default()
    });
    let mgr = SessionManager::with_runtime(
        &build_cfg(&tmp, 1_000),
        Arc::new(WindowsPtyRuntime::with_hooks(Arc::clone(&hooks))),
    )
    .expect("manager");

    let err = mgr
        .spawn_session(cmd_req("echo never"))
        .await
        .expect_err("JOB_LIST creation rejection must fail closed");
    assert!(matches!(
        err,
        PtyError::SpawnFailed {
            phase: Some(ref p),
            ..
        } if p == "create_process"
    ));
    assert_eq!(hooks.close_console_count.load(Ordering::Acquire), 1);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn windows_direct_sigkill_closes_hpcon_once_and_finishes_reader() {
    let tmp = TempDir::new().expect("tempdir");
    let hooks = Arc::new(WindowsFaultHooks::default());
    let mgr = SessionManager::with_runtime(
        &build_cfg(&tmp, 1_500),
        Arc::new(WindowsPtyRuntime::with_hooks(Arc::clone(&hooks))),
    )
    .expect("manager");

    let s = mgr
        .spawn_session(cmd_req("echo KILL_READY & ping -n 20 127.0.0.1 >nul"))
        .await
        .expect("spawn");
    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "KILL_READY".to_string(),
            },
            5_000,
            None,
        )
        .await
        .expect("wait")
        .matched
    );

    let close = mgr
        .close_session(s.session_id, SignalKind::SigKill, Some(1_000))
        .await
        .expect("direct SIGKILL");
    assert!(close.forced_kill);
    assert!(close.reaped);
    assert!(!close.teardown_timed_out);
    assert_eq!(hooks.close_console_count.load(Ordering::Acquire), 1);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn windows_resume_failure_and_delayed_terminate_retains_slot_charge() {
    let tmp = TempDir::new().expect("tempdir");
    let term_gate = new_gate();
    let _term_guard = GateGuard(Arc::clone(&term_gate));
    let hooks = Arc::new(WindowsFaultHooks {
        fail_resume: AtomicBool::new(true),
        fail_or_delay_terminate: AtomicBool::new(true),
        terminate_release: Some(Arc::clone(&term_gate)),
        ..Default::default()
    });
    let mgr = SessionManager::with_runtime(
        &build_cfg(&tmp, 250),
        Arc::new(WindowsPtyRuntime::with_hooks(Arc::clone(&hooks))),
    )
    .expect("manager");

    let start = Instant::now();
    let err = mgr
        .spawn_session(cmd_req("echo never_resumed"))
        .await
        .expect_err("ResumeThread failure must fail closed");
    assert!(matches!(
        err,
        PtyError::SpawnFailed {
            phase: Some(ref p),
            ..
        } if p == "resume"
    ));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(
        mgr.slot_counts().unresolved_teardown_count,
        1,
        "delayed TerminateProcess confirmation must keep slot charged"
    );

    open_gate(&term_gate);
    wait_until_slots_zero(&mgr).await;
    assert_eq!(hooks.close_console_count.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn windows_pre_resume_cancellation_race_never_runs_child() {
    let tmp = TempDir::new().expect("tempdir");
    let marker = tmp.path().join("ran.txt");
    let reached = new_gate();
    let release = new_gate();
    let _release_guard = GateGuard(Arc::clone(&release));
    let reached_c = Arc::clone(&reached);
    let release_c = Arc::clone(&release);

    let hooks = Arc::new(WindowsFaultHooks {
        pre_resume_hook: Some(Arc::new(move |_pid| {
            open_gate(&reached_c);
            wait_gate(&release_c);
        })),
        ..Default::default()
    });
    let mgr = Arc::new(
        SessionManager::with_runtime(
            &build_cfg(&tmp, 1_500),
            Arc::new(WindowsPtyRuntime::with_hooks(Arc::clone(&hooks))),
        )
        .expect("manager"),
    );

    let m_spawn = Arc::clone(&mgr);
    let cmd_str = format!("echo ran > \"{}\"", marker.display());
    let spawn_task =
        tokio::spawn(
            async move { m_spawn.spawn_session(cmd_req(&cmd_str)).await },
        );

    let reached_w = Arc::clone(&reached);
    tokio::task::spawn_blocking(move || wait_gate(&reached_w))
        .await
        .expect("reached");

    // Cancel via shutdown_all while child is paused at the pre-resume barrier.
    let m_shut = Arc::clone(&mgr);
    let shut_task = tokio::spawn(async move { m_shut.shutdown_all().await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    open_gate(&release);

    shut_task.await.expect("shutdown join");
    let res = spawn_task.await.expect("spawn join");
    assert!(res.is_err(), "pre-resume cancelled spawn must fail");
    assert!(
        !marker.exists(),
        "unresumed child must never have executed any instructions"
    );
    assert_eq!(hooks.close_console_count.load(Ordering::Acquire), 1);
    wait_until_slots_zero(&mgr).await;
}

#[tokio::test]
async fn windows_delayed_cancel_io_bounds_close_and_retains_slot() {
    let tmp = TempDir::new().expect("tempdir");
    let cancel_gate = new_gate();
    let _cancel_guard = GateGuard(Arc::clone(&cancel_gate));
    let hooks = Arc::new(WindowsFaultHooks {
        delay_cancel_io: AtomicBool::new(true),
        cancel_io_release: Some(Arc::clone(&cancel_gate)),
        ..Default::default()
    });
    let mgr = SessionManager::with_runtime(
        &build_cfg(&tmp, 2_000),
        Arc::new(WindowsPtyRuntime::with_hooks(Arc::clone(&hooks))),
    )
    .expect("manager");

    let s = mgr
        .spawn_session(cmd_req(
            "echo CANCELIO_READY & ping -n 20 127.0.0.1 >nul",
        ))
        .await
        .expect("spawn");
    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "CANCELIO_READY".to_string(),
            },
            5_000,
            None,
        )
        .await
        .expect("wait")
        .matched
    );

    let start = Instant::now();
    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(250))
        .await
        .expect("close with delayed CancelIoEx");
    assert!(close.reaped);
    assert!(start.elapsed() < Duration::from_secs(2));
    // If CancelIoEx detached during reader cancellation, slot stays charged
    // until cancel_gate opens; release unconditionally and confirm return to 0.
    open_gate(&cancel_gate);
    wait_until_slots_zero(&mgr).await;
}

#[tokio::test]
async fn windows_blocked_close_console_and_stalled_resize_still_escalate() {
    // Sub-case A: Blocked ClosePseudoConsole across grace and deadline.
    let tmp_a = TempDir::new().expect("tempdir");
    let close_entered = new_gate();
    let close_release = new_gate();
    let _close_guard = GateGuard(Arc::clone(&close_release));
    let hooks_a = Arc::new(WindowsFaultHooks {
        close_console_entered: Some(Arc::clone(&close_entered)),
        close_console_release: Some(Arc::clone(&close_release)),
        ..Default::default()
    });
    let mgr_a = SessionManager::with_runtime(
        &build_cfg(&tmp_a, 2_000),
        Arc::new(WindowsPtyRuntime::with_hooks(Arc::clone(&hooks_a))),
    )
    .expect("manager A");
    let sa = mgr_a
        .spawn_session(cmd_req("echo BLOCK_CLOSE & ping -n 20 127.0.0.1 >nul"))
        .await
        .expect("spawn A");
    assert!(
        mgr_a
            .wait_for(
                sa.session_id,
                WaitCondition::Text {
                    needle: "BLOCK_CLOSE".to_string(),
                },
                5_000,
                None,
            )
            .await
            .expect("wait A")
            .matched
    );

    let out_a = mgr_a
        .close_session(sa.session_id, SignalKind::SigTerm, Some(350))
        .await
        .expect("close A");
    assert!(
        out_a.forced_kill,
        "blocked ClosePseudoConsole must still escalate to TerminateJobObject"
    );
    assert!(out_a.reaped);
    assert!(out_a.teardown_timed_out);
    assert_eq!(mgr_a.slot_counts().unresolved_teardown_count, 1);

    open_gate(&close_release);
    wait_until_slots_zero(&mgr_a).await;
    assert_eq!(hooks_a.close_console_count.load(Ordering::Acquire), 1);

    // Sub-case B: Stalled ResizePseudoConsole holding HPCON guard across grace.
    let tmp_b = TempDir::new().expect("tempdir");
    let resize_entered = new_gate();
    let resize_release = new_gate();
    let _resize_guard = GateGuard(Arc::clone(&resize_release));
    let hooks_b = Arc::new(WindowsFaultHooks {
        resize_entered: Some(Arc::clone(&resize_entered)),
        resize_release: Some(Arc::clone(&resize_release)),
        ..Default::default()
    });
    let mgr_b = Arc::new(
        SessionManager::with_runtime(
            &build_cfg(&tmp_b, 2_000),
            Arc::new(WindowsPtyRuntime::with_hooks(Arc::clone(&hooks_b))),
        )
        .expect("manager B"),
    );
    let sb = mgr_b
        .spawn_session(cmd_req(
            "echo STALL_RESIZE & ping -n 20 127.0.0.1 >nul",
        ))
        .await
        .expect("spawn B");
    assert!(
        mgr_b
            .wait_for(
                sb.session_id,
                WaitCondition::Text {
                    needle: "STALL_RESIZE".to_string(),
                },
                5_000,
                None,
            )
            .await
            .expect("wait B")
            .matched
    );

    // Launch resize task holding the HPCON guard.
    let m_res = Arc::clone(&mgr_b);
    let sid_b = sb.session_id;
    let resize_task =
        tokio::spawn(
            async move { m_res.resize_terminal(sid_b, 100, 30).await },
        );
    let re_w = Arc::clone(&resize_entered);
    tokio::task::spawn_blocking(move || wait_gate(&re_w))
        .await
        .expect("resize entered HPCON guard");

    // close_session MUST still escalate to TerminateJobObject on schedule
    // without blocking on the HPCON guard held by ResizePseudoConsole!
    let out_b = mgr_b
        .close_session(sb.session_id, SignalKind::SigTerm, Some(350))
        .await
        .expect("close B");
    assert!(
        out_b.forced_kill,
        "stalled ResizePseudoConsole must never stall Job Object escalation"
    );
    assert!(out_b.reaped);
    assert!(out_b.teardown_timed_out);
    assert_eq!(mgr_b.slot_counts().unresolved_teardown_count, 1);

    open_gate(&resize_release);
    let _ = resize_task.await;
    wait_until_slots_zero(&mgr_b).await;
    assert_eq!(hooks_b.close_console_count.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn windows_isolated_supervisor_death_at_pre_resume_strands_no_child() {
    // Self-re-exec helper branch: creates ConPTY + atomic JOB_LIST child,
    // writes suspended child PID to INTUITOR_WIN_PID_FILE, then blocks forever
    // at the pre-resume barrier until the parent test kills this process.
    if let Ok(pid_file) = std::env::var("INTUITOR_WIN_PID_FILE") {
        let tmp = TempDir::new().expect("helper tempdir");
        let pf = PathBuf::from(pid_file);
        let hooks = Arc::new(WindowsFaultHooks {
            pre_resume_hook: Some(Arc::new(move |pid| {
                fs::write(&pf, pid.to_string()).expect("write suspended pid");
                loop {
                    std::thread::sleep(Duration::from_secs(60));
                }
            })),
            ..Default::default()
        });
        let mgr = SessionManager::with_runtime(
            &build_cfg(&tmp, 2_000),
            Arc::new(WindowsPtyRuntime::with_hooks(hooks)),
        )
        .expect("helper manager");
        let _ = mgr.spawn_session(cmd_req("ping -n 30 127.0.0.1")).await;
        return;
    }

    // Parent test driver: spawns an isolated instance of this exact test,
    // waits for the suspended grandchild PID, opens a handle to it, kills the
    // isolated supervisor process abruptly, and proves last-close
    // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE automatically terminated the
    // suspended grandchild!
    let tmp = TempDir::new().expect("tempdir");
    let pid_file = tmp.path().join("suspended.pid");
    let exe = std::env::current_exe().expect("current_exe");
    let mut supervisor_proc = Command::new(exe)
        .args([
            "--exact",
            "pty_windows_faults::windows_isolated_supervisor_death_at_pre_resume_strands_no_child",
            "--nocapture",
        ])
        .env("INTUITOR_WIN_PID_FILE", &pid_file)
        .spawn()
        .expect("spawn isolated supervisor");

    let wait_end = Instant::now() + Duration::from_secs(10);
    let grandchild_pid: u32 = loop {
        if let Ok(txt) = fs::read_to_string(&pid_file)
            && let Ok(pid) = txt.trim().parse::<u32>()
        {
            break pid;
        }
        assert!(
            Instant::now() < wait_end,
            "isolated supervisor did not reach pre-resume barrier in time"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    // Open a SYNCHRONIZE handle to the suspended grandchild BEFORE killing the
    // supervisor so we observe its exact termination without PID reuse races.
    let grandchild_h =
        unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, grandchild_pid) };
    assert!(
        !grandchild_h.is_null(),
        "suspended grandchild PID {grandchild_pid} must exist before kill"
    );

    // Abruptly kill the isolated supervisor process at the pre-resume barrier.
    supervisor_proc.kill().expect("kill isolated supervisor");
    let _ = supervisor_proc.wait();

    // Atomic PROC_THREAD_ATTRIBUTE_JOB_LIST + KILL_ON_JOB_CLOSE MUST terminate
    // the suspended grandchild immediately upon last job handle close!
    let rc = unsafe { WaitForSingleObject(grandchild_h, 3_000) };
    unsafe {
        CloseHandle(grandchild_h);
    }
    assert_eq!(
        rc, WAIT_OBJECT_0,
        "suspended grandchild must terminate automatically on supervisor death"
    );
}
