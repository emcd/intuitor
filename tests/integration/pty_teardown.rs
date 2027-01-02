//! Integration tests for single-deadline `shutdown_all`, unified permit
//! reclamation across delayed lifecycle / helper-only / combined timeouts,
//! truthful `forced_kill` signaling, and strict wait budgets under busy
//! workers.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, Configuration,
};
use intuitor::pty::platform::unix::UnixProcessSupervisor;
use intuitor::pty::platform::{
    ChildExitStatus, PlatformCancel, PlatformPtyReader,
};
use intuitor::pty::worker::{
    TimedThread, WorkerMailbox, spawn_pty_reader_thread,
};
use intuitor::pty::{
    GroupState, ProcessSupervisor, PtyRuntime, ReapProbe, SessionManager,
    SignalKind, SpawnRequest, WaitCondition, WaitProbe,
};
use tempfile::TempDir;

fn build_config(tmp: &TempDir, extra_args: &[&str]) -> Configuration {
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
    Configuration::load_with_context(&opts, tmp.path(), &env, true)
        .expect("load config")
}

fn wait_gate(gate: &(Mutex<bool>, Condvar)) {
    let dl = Instant::now() + Duration::from_secs(10);
    let (lock, cvar) = gate;
    let mut g = lock.lock().unwrap();
    while !*g {
        let rem = dl.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "timed out waiting on teardown test gate");
        let (next, _) = cvar.wait_timeout(g, rem).unwrap();
        g = next;
    }
}

fn open_gate(gate: &(Mutex<bool>, Condvar)) {
    let (lock, cvar) = gate;
    *lock.lock().unwrap() = true;
    cvar.notify_all();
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

fn sh_req(script: &str) -> SpawnRequest {
    SpawnRequest {
        command: "/bin/sh".to_string(),
        args: Some(vec!["-c".to_string(), script.to_string()]),
        cwd: None,
        env: None,
        cols: None,
        rows: None,
        term: None,
        color_depth: None,
        kitty_graphics: None,
        kitty_keyboard: None,
    }
}

#[tokio::test]
async fn shutdown_all_enforces_one_shared_deadline_across_term_ignoring_sessions()
 {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = SessionManager::from_configuration(&build_config(
        &tmp,
        &["--shutdown-timeout-ms", "500"],
    ))
    .expect("manager");

    let mut ids = Vec::new();
    for _ in 0..4 {
        let s = mgr
            .spawn_session(SpawnRequest {
                command: "/bin/sh".to_string(),
                args: Some(vec![
                    "-c".to_string(),
                    "trap '' TERM; echo READY; sleep 30".to_string(),
                ]),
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
        let w = mgr
            .wait_for(
                s.session_id,
                WaitCondition::Text {
                    needle: "READY".to_string(),
                },
                3_000,
                None,
            )
            .await
            .expect("wait ready");
        assert!(w.matched);
        ids.push(s.session_id);
    }
    assert_eq!(mgr.slot_counts().live_count, 4);

    let start = Instant::now();
    mgr.shutdown_all().await;
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(650),
        "shutdown_all must share one 500ms cutoff across all 4 sessions \
         (serial would exceed 800ms), took {elapsed:?}"
    );
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn failed_sigkill_signal_group_does_not_claim_forced_kill() {
    struct EpermSigKillSupervisor {
        inner: UnixProcessSupervisor,
    }
    impl ProcessSupervisor for EpermSigKillSupervisor {
        fn probe_exit_no_reap(&self, pid: u32) -> WaitProbe {
            self.inner.probe_exit_no_reap(pid)
        }
        fn try_reap(&self, pid: u32) -> ReapProbe {
            self.inner.try_reap(pid)
        }
        fn signal_group(
            &self,
            pgid: u32,
            signal: SignalKind,
        ) -> Result<(), i32> {
            if signal == SignalKind::SigKill {
                // Deliver real SIGKILL so test leaves no orphan, while
                // simulating a failed signal_group return to lifecycle owner.
                let _ = self.inner.signal_group(pgid, SignalKind::SigKill);
                return Err(libc::EPERM);
            }
            self.inner.signal_group(pgid, signal)
        }
        fn inspect_group(
            &self,
            pgid: u32,
            leader_pid: u32,
            leader_exited: bool,
        ) -> GroupState {
            self.inner.inspect_group(pgid, leader_pid, leader_exited)
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let mgr = SessionManager::with_supervisor(
        &build_config(&tmp, &[]),
        Arc::new(EpermSigKillSupervisor {
            inner: UnixProcessSupervisor,
        }),
    )
    .expect("manager");
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "/bin/sh".to_string(),
            args: Some(vec![
                "-c".to_string(),
                "trap '' TERM; echo READY; sleep 30".to_string(),
            ]),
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
                needle: "READY".to_string()
            },
            3_000,
            None
        )
        .await
        .expect("wait")
        .matched
    );

    let close = mgr
        .close_session(s.session_id, SignalKind::SigKill, Some(500))
        .await
        .expect("close");
    assert!(
        !close.forced_kill,
        "forced_kill must be false when signal_group(SIGKILL) returns Err"
    );
    assert!(close.reaped);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn helper_only_timeout_after_normal_reap_preserves_exit_and_retains_slot()
 {
    struct DelayedReaderRuntime {
        release_reader: Arc<(Mutex<bool>, Condvar)>,
    }
    impl PtyRuntime for DelayedReaderRuntime {
        fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
            Arc::new(UnixProcessSupervisor)
        }
        fn spawn_reader_thread(
            &self,
            label: &str,
            reader: PlatformPtyReader,
            cancel: Arc<PlatformCancel>,
            mailbox: Arc<WorkerMailbox>,
        ) -> std::io::Result<TimedThread> {
            let release = Arc::clone(&self.release_reader);
            let inner =
                spawn_pty_reader_thread(label, reader, cancel, mailbox)?;
            TimedThread::spawn(format!("test-delay-rd-{label}"), move || {
                let _ =
                    inner.join_until(Instant::now() + Duration::from_secs(5));
                wait_gate(&release);
            })
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let release_reader = Arc::new((Mutex::new(false), Condvar::new()));
    let mgr = SessionManager::with_runtime(
        &build_config(&tmp, &[]),
        Arc::new(DelayedReaderRuntime {
            release_reader: Arc::clone(&release_reader),
        }),
    )
    .expect("manager");

    let s = mgr.spawn_session(sh_req("exit 0")).await.expect("spawn");
    assert!(
        mgr.wait_for(s.session_id, WaitCondition::Exit, 3_000, None)
            .await
            .expect("wait exit")
            .matched
    );

    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(150))
        .await
        .expect("close");
    assert!(close.reaped, "normal reap must be preserved");
    assert_eq!(close.exit_status, Some(0));
    assert!(!close.forced_kill);
    assert!(close.teardown_timed_out);
    assert_eq!(
        close.timed_out_components,
        vec!["reader_thread".to_string()]
    );
    assert_eq!(mgr.slot_counts().unresolved_teardown_count, 1);

    open_gate(&release_reader);
    let wait_end = Instant::now() + Duration::from_secs(2);
    while mgr.slot_counts().total() != 0 && Instant::now() < wait_end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn delayed_lifecycle_reply_retains_slot_until_lifecycle_thread_exits() {
    struct DelayedLifecycleSupervisor {
        inner: UnixProcessSupervisor,
        release_inspect: Arc<(Mutex<bool>, Condvar)>,
    }
    impl ProcessSupervisor for DelayedLifecycleSupervisor {
        fn probe_exit_no_reap(&self, pid: u32) -> WaitProbe {
            self.inner.probe_exit_no_reap(pid)
        }
        fn try_reap(&self, pid: u32) -> ReapProbe {
            self.inner.try_reap(pid)
        }
        fn signal_group(
            &self,
            pgid: u32,
            signal: SignalKind,
        ) -> Result<(), i32> {
            self.inner.signal_group(pgid, signal)
        }
        fn inspect_group(
            &self,
            pgid: u32,
            leader_pid: u32,
            leader_exited: bool,
        ) -> GroupState {
            wait_gate(&self.release_inspect);
            self.inner.inspect_group(pgid, leader_pid, leader_exited)
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let release_inspect = Arc::new((Mutex::new(false), Condvar::new()));
    let mgr = SessionManager::with_supervisor(
        &build_config(&tmp, &[]),
        Arc::new(DelayedLifecycleSupervisor {
            inner: UnixProcessSupervisor,
            release_inspect: Arc::clone(&release_inspect),
        }),
    )
    .expect("manager");

    let s = mgr.spawn_session(sh_req("exit 0")).await.expect("spawn");
    assert!(
        mgr.wait_for(s.session_id, WaitCondition::Exit, 3_000, None)
            .await
            .expect("wait exit")
            .matched
    );

    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(120))
        .await
        .expect("close");
    assert!(close.teardown_timed_out);
    assert!(
        close
            .timed_out_components
            .contains(&"lifecycle_owner".to_string())
    );
    assert_eq!(mgr.slot_counts().unresolved_teardown_count, 1);

    open_gate(&release_inspect);
    let wait_end = Instant::now() + Duration::from_secs(2);
    while mgr.slot_counts().total() != 0 && Instant::now() < wait_end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn combined_helper_and_reaper_timeout_keeps_single_charge_until_both_finish()
 {
    struct DelayedReapSupervisor {
        inner: UnixProcessSupervisor,
        release_reap: Arc<(Mutex<bool>, Condvar)>,
        reap_done: Arc<(Mutex<bool>, Condvar)>,
    }
    impl ProcessSupervisor for DelayedReapSupervisor {
        fn probe_exit_no_reap(&self, pid: u32) -> WaitProbe {
            self.inner.probe_exit_no_reap(pid)
        }
        fn try_reap(&self, pid: u32) -> ReapProbe {
            if !*self.release_reap.0.lock().unwrap() {
                return ReapProbe::StillRunning;
            }
            let res = self.inner.try_reap(pid);
            if matches!(res, ReapProbe::Reaped(_) | ReapProbe::OwnershipLost) {
                open_gate(&self.reap_done);
            }
            res
        }
        fn signal_group(
            &self,
            pgid: u32,
            signal: SignalKind,
        ) -> Result<(), i32> {
            self.inner.signal_group(pgid, signal)
        }
        fn inspect_group(
            &self,
            pgid: u32,
            leader_pid: u32,
            leader_exited: bool,
        ) -> GroupState {
            self.inner.inspect_group(pgid, leader_pid, leader_exited)
        }
    }

    struct CombinedTimeoutRuntime {
        supervisor: Arc<dyn ProcessSupervisor>,
        release_reader: Arc<(Mutex<bool>, Condvar)>,
    }
    impl PtyRuntime for CombinedTimeoutRuntime {
        fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
            Arc::clone(&self.supervisor)
        }
        fn spawn_reader_thread(
            &self,
            label: &str,
            reader: PlatformPtyReader,
            cancel: Arc<PlatformCancel>,
            mailbox: Arc<WorkerMailbox>,
        ) -> std::io::Result<TimedThread> {
            let release = Arc::clone(&self.release_reader);
            let inner =
                spawn_pty_reader_thread(label, reader, cancel, mailbox)?;
            TimedThread::spawn(format!("test-comb-rd-{label}"), move || {
                let _ =
                    inner.join_until(Instant::now() + Duration::from_secs(5));
                wait_gate(&release);
            })
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let release_reap = Arc::new((Mutex::new(false), Condvar::new()));
    let _reap_guard = GateGuard(Arc::clone(&release_reap));
    let reap_done = Arc::new((Mutex::new(false), Condvar::new()));
    let release_reader = Arc::new((Mutex::new(false), Condvar::new()));
    let _reader_guard = GateGuard(Arc::clone(&release_reader));
    let sup = Arc::new(DelayedReapSupervisor {
        inner: UnixProcessSupervisor,
        release_reap: Arc::clone(&release_reap),
        reap_done: Arc::clone(&reap_done),
    });
    let mgr = SessionManager::with_runtime(
        &build_config(&tmp, &[]),
        Arc::new(CombinedTimeoutRuntime {
            supervisor: sup,
            release_reader: Arc::clone(&release_reader),
        }),
    )
    .expect("manager");

    let s = mgr.spawn_session(sh_req("exit 0")).await.expect("spawn");
    assert!(
        mgr.wait_for(s.session_id, WaitCondition::Exit, 3_000, None)
            .await
            .expect("wait exit")
            .matched
    );

    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(150))
        .await
        .expect("close");
    assert!(!close.reaped);
    assert!(close.teardown_timed_out);
    assert!(
        close
            .timed_out_components
            .contains(&"child_reap".to_string())
    );
    assert!(
        close
            .timed_out_components
            .contains(&"lifecycle_owner".to_string())
    );
    assert!(
        close
            .timed_out_components
            .contains(&"reader_thread".to_string())
    );
    // Exactly ONE unresolved slot charge covers both reaper and reader.
    assert_eq!(mgr.slot_counts().unresolved_teardown_count, 1);

    // Release ONLY the reaper and wait causally for terminal reap completion:
    // reader is still blocked, so the single slot MUST remain charged.
    open_gate(&release_reap);
    let reap_done_w = Arc::clone(&reap_done);
    tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut g = reap_done_w.0.lock().unwrap();
        while !*g {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "delayed reaper never reached terminal reap"
            );
            let (next, _) = reap_done_w.1.wait_timeout(g, rem).unwrap();
            g = next;
        }
    })
    .await
    .expect("join reap_done");
    assert_eq!(
        mgr.slot_counts().unresolved_teardown_count,
        1,
        "reaper completion must not release slot while reader helper is live"
    );

    // Release the reader helper: now both are done and capacity returns to 0.
    open_gate(&release_reader);
    let wait_end = Instant::now() + Duration::from_secs(2);
    while mgr.slot_counts().total() != 0 && Instant::now() < wait_end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn strict_wait_budgets_bound_busy_worker_and_keep_exit_independent_of_eof()
 {
    // Hold the real VT worker genuinely busy inside `write_pollable` by
    // placing the child PTY in raw mode (no ICANON discard) while never
    // reading stdin, then filling the kernel PTY input buffer in a background
    // `send_raw_bytes` call (2000 ms write timeout).
    let tmp = TempDir::new().expect("tempdir");
    let mgr = Arc::new(
        SessionManager::from_configuration(&build_config(&tmp, &[]))
            .expect("manager"),
    );

    let py = r#"
import os, signal, sys, tty, time
tty.setraw(sys.stdin.fileno())
signal.signal(signal.SIGHUP, signal.SIG_IGN)
if os.fork() == 0:
    time.sleep(2.5)
    os._exit(0)
os.write(1, b"RAW_ARMED\r\n")
time.sleep(0.45)
os._exit(0)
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
            kitty_graphics: None,
            kitty_keyboard: None,
        })
        .await
        .expect("spawn");

    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "RAW_ARMED".to_string()
            },
            3_000,
            None
        )
        .await
        .expect("wait raw armed")
        .matched
    );

    // Block the real VT worker in `write_pollable` (~2000 ms) by overflowing
    // the raw-mode kernel PTY input buffer while no process reads stdin.
    let mgr_bg = Arc::clone(&mgr);
    let sid = s.session_id;
    let flood_task = tokio::spawn(async move {
        let _ = mgr_bg.send_raw_bytes(sid, vec![b'A'; 65_536]).await;
    });
    // Wait until the worker actually stops answering instant queries, proving
    // `write_pollable` is holding the worker thread busy (zero timing proxy).
    let arm_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < arm_deadline {
        let probe = mgr
            .wait_for(
                s.session_id,
                WaitCondition::Text {
                    needle: "RAW_ARMED".to_string(),
                },
                25,
                None,
            )
            .await
            .expect("probe busy");
        if !probe.matched {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !flood_task.is_finished(),
        "background send_raw_bytes must hold VT worker busy"
    );

    let t1 = Instant::now();
    let w_text = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "RAW_ARMED".to_string(),
            },
            70,
            None,
        )
        .await
        .expect("wait text under busy worker");
    assert!(!w_text.matched);
    assert!(
        t1.elapsed() < Duration::from_millis(220),
        "wait_for(text) exceeded strict budget under busy worker: {:?}",
        t1.elapsed()
    );

    let t2 = Instant::now();
    let w_change = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Change {
                since_frame_hash: "0".repeat(64),
            },
            70,
            None,
        )
        .await
        .expect("wait change under busy worker");
    assert!(!w_change.matched);
    assert!(
        t2.elapsed() < Duration::from_millis(220),
        "wait_for(change) exceeded strict budget under busy worker: {:?}",
        t2.elapsed()
    );

    // Wait for child exit (independent of PTY EOF from the sleeping forked
    // slave holder AND while the VT worker is STILL busy in write_pollable!):
    // exit MUST match promptly and post-exit drain MUST stop at deadline.
    let t3 = Instant::now();
    let w_exit = mgr
        .wait_for(s.session_id, WaitCondition::Exit, 700, None)
        .await
        .expect("wait exit under busy worker");
    assert!(w_exit.matched);
    assert!(!w_exit.alive);
    assert_eq!(w_exit.exit_status, Some(0));
    assert!(
        t3.elapsed() < Duration::from_millis(900),
        "wait_for(exit) + bounded drain exceeded budget: {:?}",
        t3.elapsed()
    );
    // On Darwin XNU, session-leader exit revokes the controlling tty and
    // unblocks pending master writes with EIO even while a forked descendant
    // retains the slave fd, freeing the worker before post-exit drain expires.
    #[cfg(not(target_os = "macos"))]
    {
        assert!(
            !w_exit.quiesced,
            "post-exit drain must time out at deadline while worker is busy"
        );
        assert!(
            !flood_task.is_finished(),
            "VT worker must still be busy until close cancels write_pollable"
        );
    }

    let close = mgr
        .close_session(s.session_id, SignalKind::SigKill, Some(500))
        .await
        .expect("close");
    let _ = flood_task.await;
    assert!(close.reaped);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn late_lifecycle_reply_preserves_forced_kill_and_exit_through_close_session()
 {
    struct ScriptedExitGatedReapSup {
        inner: UnixProcessSupervisor,
        killed: AtomicBool,
        reap_entered: Arc<(Mutex<bool>, Condvar)>,
        release_reap: Arc<(Mutex<bool>, Condvar)>,
    }
    impl ProcessSupervisor for ScriptedExitGatedReapSup {
        fn probe_exit_no_reap(&self, pid: u32) -> WaitProbe {
            if self.killed.load(Ordering::Acquire) {
                return WaitProbe::Exited(ChildExitStatus {
                    code: None,
                    signal: Some(libc::SIGKILL),
                });
            }
            self.inner.probe_exit_no_reap(pid)
        }
        fn try_reap(&self, pid: u32) -> ReapProbe {
            open_gate(&self.reap_entered);
            wait_gate(&self.release_reap);
            self.inner.try_reap(pid)
        }
        fn signal_group(
            &self,
            pgid: u32,
            signal: SignalKind,
        ) -> Result<(), i32> {
            let res = self.inner.signal_group(pgid, signal);
            if signal == SignalKind::SigKill && res.is_ok() {
                self.killed.store(true, Ordering::Release);
            }
            res
        }
        fn inspect_group(
            &self,
            _: u32,
            _: u32,
            leader_exited: bool,
        ) -> GroupState {
            if leader_exited && self.killed.load(Ordering::Acquire) {
                GroupState::Empty
            } else {
                GroupState::Occupied
            }
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let reap_entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release_reap = Arc::new((Mutex::new(false), Condvar::new()));
    let _guard = GateGuard(Arc::clone(&release_reap));
    let mgr = SessionManager::with_supervisor(
        &build_config(&tmp, &[]),
        Arc::new(ScriptedExitGatedReapSup {
            inner: UnixProcessSupervisor,
            killed: AtomicBool::new(false),
            reap_entered: Arc::clone(&reap_entered),
            release_reap: Arc::clone(&release_reap),
        }),
    )
    .expect("manager");

    let s = mgr
        .spawn_session(sh_req("echo ARMED; sleep 30"))
        .await
        .expect("spawn");
    assert!(
        mgr.wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "ARMED".to_string(),
            },
            3_000,
            None,
        )
        .await
        .expect("wait armed")
        .matched
    );

    let close = mgr
        .close_session(s.session_id, SignalKind::SigKill, Some(240))
        .await
        .expect("close");
    assert!(
        is_gate_open(&reap_entered),
        "lifecycle must have entered gated try_reap"
    );
    assert!(close.forced_kill, "fallback must preserve observed SIGKILL");
    assert!(!close.reaped, "try_reap is still gated past manager cutoff");
    assert!(!close.ownership_lost);
    assert_eq!(close.exit_status, Some(128 + libc::SIGKILL));
    assert!(close.teardown_timed_out);
    assert!(
        close
            .timed_out_components
            .contains(&"child_reap".to_string())
    );
    assert!(
        close
            .timed_out_components
            .contains(&"lifecycle_owner".to_string())
    );
    assert_eq!(mgr.slot_counts().unresolved_teardown_count, 1);
    assert_eq!(mgr.slot_counts().total(), 1);

    open_gate(&release_reap);
    let end = Instant::now() + Duration::from_secs(2);
    while mgr.slot_counts().total() != 0 && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0);
}
