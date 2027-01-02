//! Native Windows fault-injection and B1/B3 security qualification tests:
//! `PROC_THREAD_ATTRIBUTE_JOB_LIST` creation rejection, helper-reservation
//! failures, isolated supervisor death at the pre-resume barrier,
//! `ResumeThread` failure + delayed `TerminateProcess` slot retention,
//! pre-resume cancellation race, direct `SIGKILL` `HPCON` close-count == 1,
//! causal delayed `CancelIoEx` detachment with `unresolved_teardown_count == 1`,
//! blocked `ClosePseudoConsole` (including continuous output draining under
//! mailbox saturation), and stalled `ResizePseudoConsole` across grace.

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
use intuitor::pty::platform::windows::reaper::exercise_reaper_sender_drop_invariants;
use intuitor::pty::platform::windows::{WindowsFaultHooks, WindowsPtyRuntime};
use intuitor::pty::platform::{
    LaunchSpec, PlatformCancel, PlatformPty, PlatformPtyReader, PtySize,
    SpawnOutcome,
};
use intuitor::pty::worker::{
    TimedThread, WorkerMailbox, spawn_pty_reader_thread,
};
use intuitor::pty::{
    ProcessSupervisor, PtyError, PtyRuntime, SessionManager, SignalKind,
    SpawnRequest, WaitCondition,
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
    let dl = Instant::now() + Duration::from_secs(10);
    let mut g = gate.0.lock().unwrap();
    while !*g {
        let rem = dl.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "timed out waiting on test gate");
        let (next, _) = gate.1.wait_timeout(g, rem).unwrap();
        g = next;
    }
}

fn is_gate_open(gate: &(Mutex<bool>, Condvar)) -> bool {
    *gate.0.lock().unwrap()
}

struct GateGuard(Arc<(Mutex<bool>, Condvar)>);

impl Drop for GateGuard {
    fn drop(&mut self) {
        open_gate(&self.0);
    }
}

struct ObservingWindowsRuntime {
    inner: WindowsPtyRuntime,
    observed_cancel: Arc<Mutex<Option<Arc<PlatformCancel>>>>,
}

impl PtyRuntime for ObservingWindowsRuntime {
    fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
        self.inner.supervisor()
    }
    fn open_pty(&self, size: PtySize) -> std::io::Result<PlatformPty> {
        self.inner.open_pty(size)
    }
    fn spawn_reader_thread(
        &self,
        label: &str,
        reader: PlatformPtyReader,
        cancel: Arc<PlatformCancel>,
        mailbox: Arc<WorkerMailbox>,
    ) -> std::io::Result<TimedThread> {
        *self.observed_cancel.lock().unwrap() = Some(Arc::clone(&cancel));
        spawn_pty_reader_thread(label, reader, cancel, mailbox)
    }
    fn spawn_child(
        &self,
        spec: LaunchSpec<'_>,
        cancel: &PlatformCancel,
    ) -> std::io::Result<SpawnOutcome> {
        self.inner.spawn_child(spec, cancel)
    }
}

async fn wait_cancel_triggered(cancel: &PlatformCancel) {
    let dl = Instant::now() + Duration::from_secs(2);
    while !cancel.is_triggered() && Instant::now() < dl {
        tokio::task::yield_now().await;
    }
    assert!(
        cancel.is_triggered(),
        "shutdown_all must trigger pending launch cancel before release"
    );
}

async fn wait_until_slots_zero(mgr: &SessionManager) {
    let end = Instant::now() + Duration::from_secs(5);
    while mgr.slot_counts().total() != 0 && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0, "slot count must return to 0");
}

#[tokio::test]
async fn windows_helper_reservation_failure_fails_closed_without_leaks() {
    let cases = [
        (true, false, false, "open_pty", 0usize),
        (false, true, false, "open_pty", 0usize),
        (false, false, true, "reserve_cleanup", 1usize),
    ];
    for (fail_hpcon, fail_io, fail_term, expected_phase, expected_closes) in
        cases
    {
        let tmp = TempDir::new().expect("tempdir");
        let marker = tmp.path().join("must_not_exist.txt");
        let hooks = Arc::new(WindowsFaultHooks {
            fail_hpcon_closer_spawn: AtomicBool::new(fail_hpcon),
            fail_io_reaper_spawn: AtomicBool::new(fail_io),
            fail_term_reaper_spawn: AtomicBool::new(fail_term),
            ..Default::default()
        });
        let mgr = SessionManager::with_runtime(
            &build_cfg(&tmp, 1_000),
            Arc::new(WindowsPtyRuntime::with_hooks(Arc::clone(&hooks))),
        )
        .expect("manager");
        let err = mgr
            .spawn_session(cmd_req("echo ran > must_not_exist.txt"))
            .await
            .expect_err("helper reservation failure must fail closed");
        assert!(matches!(
            err,
            PtyError::SpawnFailed {
                phase: Some(ref p),
                ..
            } if p == expected_phase
        ));
        assert!(!marker.exists(), "child must never have been created");
        assert_eq!(
            hooks.close_console_count.load(Ordering::Acquire),
            expected_closes
        );
        assert_eq!(mgr.slot_counts().total(), 0);
    }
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
    let term_entered = new_gate();
    let term_gate = new_gate();
    let _term_guard = GateGuard(Arc::clone(&term_gate));
    let hooks = Arc::new(WindowsFaultHooks {
        fail_resume: AtomicBool::new(true),
        fail_or_delay_terminate: AtomicBool::new(true),
        terminate_entered: Some(Arc::clone(&term_entered)),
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
    let te_w = Arc::clone(&term_entered);
    tokio::task::spawn_blocking(move || wait_gate(&te_w))
        .await
        .expect("term reaper entered");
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
    let observed_cancel = Arc::new(Mutex::new(None));
    let mgr = Arc::new(
        SessionManager::with_runtime(
            &build_cfg(&tmp, 1_500),
            Arc::new(ObservingWindowsRuntime {
                inner: WindowsPtyRuntime::with_hooks(Arc::clone(&hooks)),
                observed_cancel: Arc::clone(&observed_cancel),
            }),
        )
        .expect("manager"),
    );

    let m_spawn = Arc::clone(&mgr);
    let spawn_task = tokio::spawn(async move {
        m_spawn.spawn_session(cmd_req("echo ran > ran.txt")).await
    });

    let reached_w = Arc::clone(&reached);
    tokio::task::spawn_blocking(move || wait_gate(&reached_w))
        .await
        .expect("reached");

    let launch_cancel =
        observed_cancel.lock().unwrap().clone().expect(
            "spawn_reader_thread must capture per-launch cancel token",
        );
    let m_shut = Arc::clone(&mgr);
    let shut_task = tokio::spawn(async move { m_shut.shutdown_all().await });
    wait_cancel_triggered(&launch_cancel).await;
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
    let write_pending = new_gate();
    let cancel_entered = new_gate();
    let cancel_gate = new_gate();
    let _cancel_guard = GateGuard(Arc::clone(&cancel_gate));
    let force_cancel_write = Arc::new(AtomicBool::new(true));
    let hooks = Arc::new(WindowsFaultHooks {
        delay_cancel_io: AtomicBool::new(true),
        write_io_pending_entered: Some(Arc::clone(&write_pending)),
        cancel_io_entered: Some(Arc::clone(&cancel_entered)),
        cancel_io_release: Some(Arc::clone(&cancel_gate)),
        ..Default::default()
    });
    let mgr = Arc::new(
        SessionManager::with_runtime(
            &build_cfg(&tmp, 2_000),
            Arc::new(WindowsPtyRuntime::with_hooks_and_pending_write_cancel(
                Arc::clone(&hooks),
                Arc::clone(&force_cancel_write),
            )),
        )
        .expect("manager"),
    );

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

    // Establish gated detached write ownership BEFORE close with the console
    // completely free: `WriteFile` returns `ERROR_IO_PENDING`, the fault hook
    // drives the production cancel/detach branch into `DetachedIoReaper`, and
    // we verify `Interrupted` cancellation before calling `close_session`.
    let mgr_w = Arc::clone(&mgr);
    let sid = s.session_id;
    let write_task = tokio::spawn(async move {
        mgr_w.send_raw_bytes(sid, vec![b'A'; 262_144]).await
    });
    let wp_w = Arc::clone(&write_pending);
    tokio::task::spawn_blocking(move || wait_gate(&wp_w))
        .await
        .expect("write_io_pending entered");
    let ce_w = Arc::clone(&cancel_entered);
    tokio::task::spawn_blocking(move || wait_gate(&ce_w))
        .await
        .expect("detached write entered DetachedIoReaper");

    // Disable delay/force flags now that the write IRP is parked in the reaper
    // so close-time teardown runs with console and reader completely unblocked.
    hooks.delay_cancel_io.store(false, Ordering::Release);
    force_cancel_write.store(false, Ordering::Release);

    let write_res = write_task.await.expect("write task join");
    assert!(
        matches!(
            &write_res,
            Err(PtyError::Io(msg)) if msg.contains("pty write cancelled")
        ),
        "detached pending write must fail with 'pty write cancelled', got {write_res:?}"
    );

    let start = Instant::now();
    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(300))
        .await
        .expect("close with parked DetachedIoReaper write");
    assert!(close.reaped);
    assert!(
        close.teardown_timed_out,
        "parked DetachedIoReaper write held past 300ms must report timeout"
    );
    assert!(
        close
            .timed_out_components
            .contains(&"platform_helper".to_string()),
        "timeout must attribute to platform_helper, got {:?}",
        close.timed_out_components
    );
    assert_eq!(hooks.close_console_count.load(Ordering::Acquire), 1);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(
        mgr.slot_counts().unresolved_teardown_count,
        1,
        "slot MUST remain charged to unresolved_teardown_count until reaper finishes"
    );
    assert_eq!(mgr.slot_counts().total(), 1);

    open_gate(&cancel_gate);
    wait_until_slots_zero(&mgr).await;
}

#[tokio::test]
async fn windows_blocked_close_console_drains_and_stalled_resize_escalates() {
    // Sub-case A: Blocked ClosePseudoConsole across grace and deadline while
    // child floods >64 chunks (mailbox saturation) — reader MUST keep draining
    // output while ClosePseudoConsole is pending and escalation MUST succeed.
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
        .spawn_session(cmd_req(
            "echo BLOCK_CLOSE & for /L %i in (1,1,4000) do @echo DRAIN_CHUNK_%i_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ & ping -n 20 127.0.0.1 >nul",
        ))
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
    assert!(is_gate_open(&close_entered));
    assert!(
        hooks_a.drained_bytes_during_close.load(Ordering::Acquire) > 0,
        "reader must keep draining ConPTY output while ClosePseudoConsole is pending"
    );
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

    let grandchild_h =
        unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, grandchild_pid) };
    assert!(
        !grandchild_h.is_null(),
        "suspended grandchild PID {grandchild_pid} must exist before kill"
    );

    supervisor_proc.kill().expect("kill isolated supervisor");
    let _ = supervisor_proc.wait();

    let rc = unsafe { WaitForSingleObject(grandchild_h, 3_000) };
    unsafe {
        CloseHandle(grandchild_h);
    }
    assert_eq!(
        rc, WAIT_OBJECT_0,
        "suspended grandchild must terminate automatically on supervisor death"
    );
}

#[test]
fn windows_reaper_sender_drop_preserves_wake_handle_and_pending_irp_slot() {
    let before_idle_entered = new_gate();
    let before_idle_release = new_gate();
    let _g1 = GateGuard(Arc::clone(&before_idle_release));
    let pending_entered = new_gate();
    let pending_release = new_gate();
    let _g2 = GateGuard(Arc::clone(&pending_release));

    exercise_reaper_sender_drop_invariants(
        before_idle_entered,
        before_idle_release,
        pending_entered,
        pending_release,
    )
    .expect("DetachedIoReaper sender-drop invariants must hold");
}

#[tokio::test]
async fn windows_early_post_resume_cancel_preserves_drain_through_delayed_close()
 {
    let tmp = TempDir::new().expect("tempdir");
    let ready_marker = tmp.path().join("child_live.marker");
    let post_entered = new_gate();
    let post_release = new_gate();
    let _g_post = GateGuard(Arc::clone(&post_release));
    let close_entered = new_gate();
    let close_release = new_gate();
    let _g_close = GateGuard(Arc::clone(&close_release));

    let pe_c = Arc::clone(&post_entered);
    let pr_c = Arc::clone(&post_release);
    let hooks = Arc::new(WindowsFaultHooks {
        post_resume_hook: Some(Arc::new(move |_pid| {
            open_gate(&pe_c);
            wait_gate(&pr_c);
        })),
        close_console_entered: Some(Arc::clone(&close_entered)),
        close_console_release: Some(Arc::clone(&close_release)),
        ..Default::default()
    });
    let observed_cancel = Arc::new(Mutex::new(None));
    let mgr = Arc::new(
        SessionManager::with_runtime(
            &build_cfg(&tmp, 350),
            Arc::new(ObservingWindowsRuntime {
                inner: WindowsPtyRuntime::with_hooks(Arc::clone(&hooks)),
                observed_cancel: Arc::clone(&observed_cancel),
            }),
        )
        .expect("manager"),
    );

    let m_spawn = Arc::clone(&mgr);
    let spawn_task = tokio::spawn(async move {
        m_spawn
            .spawn_session(cmd_req(
                "echo READY > child_live.marker & ping -n 20 127.0.0.1 >nul",
            ))
            .await
    });

    let pe_w = Arc::clone(&post_entered);
    tokio::task::spawn_blocking(move || wait_gate(&pe_w))
        .await
        .expect("post_resume barrier entered");
    let marker_dl = Instant::now() + Duration::from_secs(5);
    while !ready_marker.exists() && Instant::now() < marker_dl {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        ready_marker.exists(),
        "resumed child must establish readiness"
    );

    let launch_cancel =
        observed_cancel.lock().unwrap().clone().expect(
            "spawn_reader_thread must capture per-launch cancel token",
        );
    let m_shut = Arc::clone(&mgr);
    let shut_task = tokio::spawn(async move { m_shut.shutdown_all().await });
    wait_cancel_triggered(&launch_cancel).await;
    open_gate(&post_release);

    shut_task.await.expect("shutdown join");
    let spawn_res = spawn_task.await.expect("spawn join");
    assert!(
        spawn_res.is_err(),
        "cancelled spawn must fail pre-publication"
    );
    assert!(
        is_gate_open(&close_entered),
        "ClosePseudoConsole must be held"
    );
    assert_eq!(mgr.slot_counts().unresolved_teardown_count, 1);
    assert_eq!(mgr.slot_counts().total(), 1);

    open_gate(&close_release);
    wait_until_slots_zero(&mgr).await;
    assert_eq!(hooks.close_console_count.load(Ordering::Acquire), 1);
}
