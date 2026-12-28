//! Integration tests for qualified direct Unix launch invariants, handoff
//! classification, and atomic concurrent slot reservation.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, Configuration,
};
use intuitor::pty::{
    ChildExitStatus, GroupState, ProcessSupervisor, PtyError, ReapProbe,
    SessionManager, SessionSlotAccounting, SignalKind, SpawnRequest,
    WaitCondition, WaitProbe, run_handoff_failure_cleanup,
};
use tempfile::TempDir;

fn make_exec(path: &Path, body: &str) {
    fs::write(path, body).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .expect("chmod 0755");
}

fn permissive_manager(tmp: &TempDir, extra_args: &[&str]) -> SessionManager {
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
    SessionManager::from_configuration(&cfg).expect("session manager")
}

#[tokio::test]
async fn shebangless_file_fails_with_enoexec_without_running_shell() {
    let tmp = TempDir::new().expect("tempdir");
    let marker = tmp.path().join("shell_ran_marker");
    let script = tmp.path().join("no_shebang.sh");
    make_exec(&script, &format!("touch {}\nexit 0\n", marker.display()));

    let mgr = permissive_manager(&tmp, &[]);
    let err = mgr
        .spawn_session(SpawnRequest {
            command: script.to_str().unwrap().to_string(),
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
        .await
        .expect_err("shebang-less file must fail with ENOEXEC");
    match err {
        PtyError::SpawnFailed { errno, phase, .. } => {
            assert_eq!(phase.as_deref(), Some("execve"));
            assert_eq!(errno, Some(libc::ENOEXEC));
        },
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(!marker.exists(), "implicit /bin/sh must never run");
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn missing_shebang_interpreter_fails_at_spawn_without_leaking_slot() {
    let tmp = TempDir::new().expect("tempdir");
    let script = tmp.path().join("bad_interp.sh");
    make_exec(
        &script,
        "#!/nonexistent/intuitor_missing_interp\necho bad\n",
    );

    let mgr = permissive_manager(&tmp, &[]);
    let err = mgr
        .spawn_session(SpawnRequest {
            command: script.to_str().unwrap().to_string(),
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
        .await
        .expect_err("missing interpreter must fail at spawn");
    match err {
        PtyError::SpawnFailed { errno, phase, .. } => {
            assert_eq!(phase.as_deref(), Some("execve"));
            assert_eq!(errno, Some(libc::ENOENT));
        },
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(mgr.slot_counts().total(), 0);
    assert!(mgr.list_sessions().await.is_empty());
}

#[tokio::test]
async fn cleared_and_unset_shell_is_absent_in_native_env_probe() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = permissive_manager(
        &tmp,
        &["--clear-environment", "--inherit-envvar", "PATH"],
    );
    let summary = mgr
        .spawn_session(SpawnRequest {
            command: "/usr/bin/env".to_string(),
            args: None,
            cwd: None,
            env: None,
            cols: Some(80),
            rows: Some(24),
            term: None,
            color_depth: None,
            kitty_graphics: None,
            kitty_keyboard: None,
        })
        .await
        .expect("spawn /usr/bin/env");
    let wait = mgr
        .wait_for(summary.session_id, WaitCondition::Exit, 3_000, None)
        .await
        .expect("wait exit");
    assert!(wait.matched);
    assert_eq!(wait.exit_status, Some(0));

    let snap = mgr
        .capture_session(
            summary.session_id,
            intuitor::pty::CaptureRequest {
                delivery: intuitor::pty::ImageDelivery::None,
                format: intuitor::capture::ImageFormat::Png,
                crop: None,
                since_frame_hash: None,
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect("snapshot");
    assert!(
        !snap.text.lines().any(|l| l.starts_with("SHELL=")),
        "SHELL must not be injected; got:\n{}",
        snap.text
    );
    let close = mgr
        .close_session(summary.session_id, SignalKind::SigTerm, None)
        .await
        .expect("close");
    assert!(close.reaped);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn concurrent_last_slot_spawns_admit_exactly_one_atomically() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = Arc::new(permissive_manager(&tmp, &["--sessions-max", "1"]));
    let make_req = || SpawnRequest {
        command: "/bin/sh".to_string(),
        args: Some(vec!["-c".to_string(), "sleep 5".to_string()]),
        cwd: None,
        env: None,
        cols: None,
        rows: None,
        term: None,
        color_depth: None,
        kitty_graphics: None,
        kitty_keyboard: None,
    };

    let m1 = Arc::clone(&mgr);
    let m2 = Arc::clone(&mgr);
    let (r1, r2) = tokio::join!(
        tokio::spawn(async move { m1.spawn_session(make_req()).await }),
        tokio::spawn(async move { m2.spawn_session(make_req()).await }),
    );
    let r1 = r1.expect("join 1");
    let r2 = r2.expect("join 2");
    let (ok, err) = match (r1, r2) {
        (Ok(s), Err(e)) | (Err(e), Ok(s)) => (s, e),
        other => {
            panic!("expected exactly 1 ok and 1 limit err, got {other:?}")
        },
    };
    assert!(matches!(err, PtyError::SessionLimitReached(_)));
    assert_eq!(mgr.slot_counts().live_count, 1);

    let close = mgr
        .close_session(ok.session_id, SignalKind::SigKill, None)
        .await
        .expect("close winner");
    assert!(close.reaped);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[test]
fn handoff_signal_death_cleans_verified_group_before_reap_and_never_signals_pre_setsid()
 {
    struct OrderingSpy {
        events: Mutex<Vec<&'static str>>,
        signals_sent: AtomicUsize,
        group_killed: Mutex<bool>,
    }
    impl ProcessSupervisor for OrderingSpy {
        fn probe_exit_no_reap(&self, _pid: u32) -> WaitProbe {
            WaitProbe::Exited(ChildExitStatus {
                code: None,
                signal: Some(libc::SIGKILL),
            })
        }
        fn try_reap(&self, _pid: u32) -> ReapProbe {
            self.events.lock().unwrap().push("reap");
            ReapProbe::Reaped(ChildExitStatus {
                code: None,
                signal: Some(libc::SIGKILL),
            })
        }
        fn signal_group(
            &self,
            _pgid: u32,
            signal: SignalKind,
        ) -> Result<(), i32> {
            self.signals_sent.fetch_add(1, Ordering::AcqRel);
            self.events.lock().unwrap().push("signal_group");
            if signal == SignalKind::SigKill {
                *self.group_killed.lock().unwrap() = true;
            }
            Ok(())
        }
        fn inspect_group(
            &self,
            _pgid: u32,
            _leader_pid: u32,
            _leader_exited: bool,
        ) -> GroupState {
            if *self.group_killed.lock().unwrap() {
                GroupState::Empty
            } else {
                GroupState::Occupied
            }
        }
    }

    // Case A: clean EOF + already-signaled leader + surviving verified in-group
    // member -> group cleanup MUST precede leader reap and capacity release.
    let accounting = SessionSlotAccounting::new(2);
    let permit = accounting.try_reserve_spawn().expect("reserve");
    let spy_verified = Arc::new(OrderingSpy {
        events: Mutex::new(Vec::new()),
        signals_sent: AtomicUsize::new(0),
        group_killed: Mutex::new(false),
    });
    let out = run_handoff_failure_cleanup(
        4242,
        Some(4242),
        Some(ChildExitStatus {
            code: None,
            signal: Some(libc::SIGKILL),
        }),
        spy_verified.clone(),
        Instant::now() + Duration::from_millis(400),
        permit,
    );
    assert!(out.reaped);
    assert!(out.forced_kill);
    let events = spy_verified.events.lock().unwrap().clone();
    let first_sig = events.iter().position(|&e| e == "signal_group").unwrap();
    let first_reap = events.iter().position(|&e| e == "reap").unwrap();
    assert!(
        first_sig < first_reap,
        "group cleanup must precede leader reap: {events:?}"
    );
    assert_eq!(accounting.counts().total(), 0);
    assert_eq!(accounting.counts().exited_retained_count, 0);

    // Case B: death BEFORE setsid (`verified_pgid = None`) -> ZERO group
    // signals, direct child reaped, slot released cleanly.
    let permit_pre = accounting.try_reserve_spawn().expect("reserve");
    let spy_pre = Arc::new(OrderingSpy {
        events: Mutex::new(Vec::new()),
        signals_sent: AtomicUsize::new(0),
        group_killed: Mutex::new(false),
    });
    let out_pre = run_handoff_failure_cleanup(
        4243,
        None,
        Some(ChildExitStatus {
            code: None,
            signal: Some(libc::SIGKILL),
        }),
        spy_pre.clone(),
        Instant::now() + Duration::from_millis(400),
        permit_pre,
    );
    assert!(out_pre.reaped);
    assert!(!out_pre.forced_kill);
    assert_eq!(
        spy_pre.signals_sent.load(Ordering::Acquire),
        0,
        "death before setsid must never send an unverified group signal"
    );
    assert_eq!(accounting.counts().total(), 0);
}

fn spawn_test_config(tmp: &TempDir) -> Configuration {
    let opts = Cli::try_parse_from([
        "intuitor",
        "--allow-command",
        "--allow-arguments",
        "--allow-cd",
        "--allow-envvar-assignment",
        "--shutdown-timeout-ms",
        "500",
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

fn simple_spawn_req() -> SpawnRequest {
    SpawnRequest {
        command: "/bin/sh".to_string(),
        args: Some(vec!["-c".to_string(), "sleep 5".to_string()]),
        cwd: None,
        env: None,
        cols: Some(40),
        rows: Some(10),
        term: None,
        color_depth: None,
        kitty_graphics: None,
        kitty_keyboard: None,
    }
}

fn make_os_pipe() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    use std::os::fd::FromRawFd;
    let mut fds = [-1i32; 2];
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "pipe failed");
    unsafe {
        let _ = libc::fcntl(fds[0], libc::F_SETFL, libc::O_NONBLOCK);
        (
            std::os::fd::OwnedFd::from_raw_fd(fds[0]),
            std::os::fd::OwnedFd::from_raw_fd(fds[1]),
        )
    }
}

fn fork_setsid_sleeper() -> u32 {
    use std::os::fd::AsRawFd;
    let (sync_r, sync_w) = make_os_pipe();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        unsafe {
            let _ = libc::close(sync_r.as_raw_fd());
            let _ = libc::setsid();
            let byte = [1u8; 1];
            let _ = libc::write(sync_w.as_raw_fd(), byte.as_ptr().cast(), 1);
            let _ = libc::close(sync_w.as_raw_fd());
            libc::sleep(30);
            libc::_exit(0);
        }
    }
    drop(sync_w);
    // Wait until setsid() has completed in the child so verified_group == true
    // deterministically.
    let mut b = [0u8; 1];
    loop {
        let rc = unsafe {
            libc::read(sync_r.as_raw_fd(), b.as_mut_ptr().cast(), 1)
        };
        if rc > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    pid as u32
}

#[tokio::test]
async fn spawn_cancellation_during_handoff_wakes_poll_and_cleans_child() {
    use intuitor::pty::PtyRuntime;
    use intuitor::pty::platform::unix::{
        UnixProcessSupervisor, classify_error_pipe_handoff,
    };
    use intuitor::pty::platform::{
        LaunchSpec, PlatformCancel, SpawnOutcome, from_unix_spawn_outcome,
    };
    use std::os::fd::AsRawFd;

    struct BlockingHandoffRuntime {
        entered: Arc<(Mutex<bool>, std::sync::Condvar)>,
        observed_pid: Arc<Mutex<Option<u32>>>,
    }
    impl PtyRuntime for BlockingHandoffRuntime {
        fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
            Arc::new(UnixProcessSupervisor)
        }
        fn spawn_child(
            &self,
            spec: LaunchSpec<'_>,
            cancel: &PlatformCancel,
        ) -> std::io::Result<SpawnOutcome> {
            drop(spec.child_end);
            let child_pid = fork_setsid_sleeper();
            *self.observed_pid.lock().unwrap() = Some(child_pid);
            // Keep err_w open so classify_error_pipe_handoff blocks in poll(2)
            // until caller cancellation triggers `cancel`.
            let (err_r, _err_w) = make_os_pipe();
            {
                let (lock, cvar) = &*self.entered;
                *lock.lock().unwrap() = true;
                cvar.notify_all();
            }
            Ok(from_unix_spawn_outcome(classify_error_pipe_handoff(
                err_r.as_raw_fd(),
                child_pid,
                cancel.as_unix(),
                &UnixProcessSupervisor,
            )))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let entered = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let observed_pid = Arc::new(Mutex::new(None));
    let rt = Arc::new(BlockingHandoffRuntime {
        entered: Arc::clone(&entered),
        observed_pid: Arc::clone(&observed_pid),
    });
    let mgr = Arc::new(
        SessionManager::with_runtime(&spawn_test_config(&tmp), rt)
            .expect("manager"),
    );

    let mgr_c = Arc::clone(&mgr);
    let task =
        tokio::spawn(
            async move { mgr_c.spawn_session(simple_spawn_req()).await },
        );

    // Wait until the production classifier has entered poll(2).
    let entered_wait = Arc::clone(&entered);
    tokio::task::spawn_blocking(move || {
        let (lock, cvar) = &*entered_wait;
        let mut guard = lock.lock().unwrap();
        while !*guard {
            guard = cvar.wait(guard).unwrap();
        }
    })
    .await
    .expect("wait entered");

    // Cancel the async caller while blocked in handoff poll(2).
    task.abort();
    let _ = task.await;

    // Wait briefly for bounded cleanup inside the owned launch worker to reap
    // the child and release the reserved slot.
    let deadline = Instant::now() + Duration::from_secs(2);
    while mgr.slot_counts().total() != 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0);
    assert!(mgr.list_sessions().await.is_empty());
    let pid = observed_pid.lock().unwrap().expect("child pid recorded");
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    assert_eq!(rc, -1, "cancelled handoff child must be killed and reaped");
}

#[tokio::test]
async fn handoff_truncated_and_malformed_complete_records_trigger_bounded_cleanup()
 {
    use intuitor::pty::PtyRuntime;
    use intuitor::pty::platform::unix::{
        UnixProcessSupervisor, classify_error_pipe_handoff,
    };
    use intuitor::pty::platform::{
        LaunchSpec, PlatformCancel, SpawnOutcome, from_unix_spawn_outcome,
    };
    use std::os::fd::AsRawFd;

    struct CustomPipeRuntime {
        payload: Vec<u8>,
        observed_pid: Arc<Mutex<Option<u32>>>,
    }
    impl PtyRuntime for CustomPipeRuntime {
        fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
            Arc::new(UnixProcessSupervisor)
        }
        fn spawn_child(
            &self,
            spec: LaunchSpec<'_>,
            cancel: &PlatformCancel,
        ) -> std::io::Result<SpawnOutcome> {
            drop(spec.child_end);
            let child_pid = fork_setsid_sleeper();
            *self.observed_pid.lock().unwrap() = Some(child_pid);
            let (err_r, err_w) = make_os_pipe();
            unsafe {
                let _ = libc::write(
                    err_w.as_raw_fd(),
                    self.payload.as_ptr().cast(),
                    self.payload.len(),
                );
            }
            drop(err_w);
            Ok(from_unix_spawn_outcome(classify_error_pipe_handoff(
                err_r.as_raw_fd(),
                child_pid,
                cancel.as_unix(),
                &UnixProcessSupervisor,
            )))
        }
    }

    // Case A: Truncated 3-byte error record -> IndeterminateCleanupRequired.
    let tmp = TempDir::new().expect("tempdir");
    let pid_a = Arc::new(Mutex::new(None));
    let mgr_a = SessionManager::with_runtime(
        &spawn_test_config(&tmp),
        Arc::new(CustomPipeRuntime {
            payload: vec![5, 0, 0],
            observed_pid: Arc::clone(&pid_a),
        }),
    )
    .expect("mgr_a");
    let err_a = mgr_a
        .spawn_session(simple_spawn_req())
        .await
        .expect_err("truncated record must fail spawn");
    match err_a {
        PtyError::SpawnFailed { reason, phase, .. } => {
            assert_eq!(phase.as_deref(), Some("handoff"));
            assert!(reason.contains("truncated"), "reason: {reason}");
        },
        other => panic!("unexpected err: {other:?}"),
    }
    assert_eq!(mgr_a.slot_counts().total(), 0);
    assert!(mgr_a.list_sessions().await.is_empty());
    let pa = pid_a.lock().unwrap().unwrap();
    assert_eq!(unsafe { libc::kill(pa as libc::pid_t, 0) }, -1);

    // Case B: Malformed complete 8-byte record (unknown phase 99, errno 0)
    // MUST NOT be classified as ExecFailed or hang waiting on a live child.
    let pid_b = Arc::new(Mutex::new(None));
    let mut bad_rec = Vec::with_capacity(8);
    bad_rec.extend_from_slice(&99u32.to_le_bytes());
    bad_rec.extend_from_slice(&0i32.to_le_bytes());
    let mgr_b = SessionManager::with_runtime(
        &spawn_test_config(&tmp),
        Arc::new(CustomPipeRuntime {
            payload: bad_rec,
            observed_pid: Arc::clone(&pid_b),
        }),
    )
    .expect("mgr_b");
    let err_b = mgr_b
        .spawn_session(simple_spawn_req())
        .await
        .expect_err("malformed complete record must fail spawn");
    match err_b {
        PtyError::SpawnFailed {
            reason,
            phase,
            errno,
            ..
        } => {
            assert_eq!(phase.as_deref(), Some("handoff"));
            assert_eq!(errno, None);
            assert!(reason.contains("malformed"), "reason: {reason}");
        },
        other => panic!("unexpected err: {other:?}"),
    }
    assert_eq!(mgr_b.slot_counts().total(), 0);
    assert!(mgr_b.list_sessions().await.is_empty());
    let pb = pid_b.lock().unwrap().unwrap();
    assert_eq!(unsafe { libc::kill(pb as libc::pid_t, 0) }, -1);
}

#[tokio::test]
async fn handoff_fast_normal_exit_retains_session_drains_output_and_reaps() {
    use intuitor::pty::platform::unix::{
        UnixProcessSupervisor, classify_error_pipe_handoff,
    };
    use intuitor::pty::platform::{
        LaunchSpec, PlatformCancel, SpawnOutcome, from_unix_spawn_outcome,
    };
    use intuitor::pty::{CaptureRequest, ImageDelivery, PtyRuntime};
    use std::os::fd::AsRawFd;

    struct FastExitRuntime;
    impl PtyRuntime for FastExitRuntime {
        fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
            Arc::new(UnixProcessSupervisor)
        }
        fn spawn_child(
            &self,
            spec: LaunchSpec<'_>,
            cancel: &PlatformCancel,
        ) -> std::io::Result<SpawnOutcome> {
            let (err_r, err_w) = make_os_pipe();
            let slave_raw = spec.child_end.as_unix_slave_raw_fd();
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                unsafe {
                    let _ = libc::setsid();
                    let msg = b"FAST_EXIT_VISIBLE\r\n";
                    let _ =
                        libc::write(slave_raw, msg.as_ptr().cast(), msg.len());
                    let _ = libc::tcdrain(slave_raw);
                    let _ = libc::close(err_w.as_raw_fd());
                    libc::_exit(7);
                }
            }
            drop(spec.child_end);
            drop(err_w);
            let child_pid = pid as u32;
            // Wait until the real child is zombie before calling the classifier
            // so we deterministically exercise the ExitedFast handoff branch.
            let sup = UnixProcessSupervisor;
            while matches!(
                sup.probe_exit_no_reap(child_pid),
                WaitProbe::Running
            ) {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(from_unix_spawn_outcome(classify_error_pipe_handoff(
                err_r.as_raw_fd(),
                child_pid,
                cancel.as_unix(),
                &sup,
            )))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let mgr = SessionManager::with_runtime(
        &spawn_test_config(&tmp),
        Arc::new(FastExitRuntime),
    )
    .expect("manager");
    let summary = mgr
        .spawn_session(simple_spawn_req())
        .await
        .expect("fast normal exit must succeed and retain session");
    assert!(!summary.alive);
    assert_eq!(summary.exit_status, Some(7));
    assert_eq!(mgr.slot_counts().exited_retained_count, 1);

    let snap = mgr
        .capture_session(
            summary.session_id,
            CaptureRequest {
                delivery: ImageDelivery::None,
                format: intuitor::capture::ImageFormat::Png,
                crop: None,
                since_frame_hash: None,
                skip_if_unchanged: false,
                include_scrollback: None,
                include_styles: false,
                quiesced: true,
            },
        )
        .await
        .expect("snapshot");
    assert!(
        snap.text.contains("FAST_EXIT_VISIBLE"),
        "expected drained output, got:\n{}",
        snap.text
    );

    let close = mgr
        .close_session(summary.session_id, SignalKind::SigTerm, None)
        .await
        .expect("close");
    assert!(close.reaped);
    assert_eq!(close.exit_status, Some(7));
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn post_spawn_reader_setup_failure_cleans_up_child_and_releases_slot() {
    use intuitor::pty::PtyRuntime;
    use intuitor::pty::platform::unix::UnixProcessSupervisor;
    use intuitor::pty::platform::{
        LaunchSpec, PlatformCancel, PlatformPtyReader, SpawnOutcome,
        spawn_direct_unix_platform,
    };
    use intuitor::pty::worker::{TimedThread, WorkerMailbox};

    struct FailingReaderRuntime {
        observed_pid: Arc<Mutex<Option<u32>>>,
    }
    impl PtyRuntime for FailingReaderRuntime {
        fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
            Arc::new(UnixProcessSupervisor)
        }
        fn spawn_child(
            &self,
            spec: LaunchSpec<'_>,
            cancel: &PlatformCancel,
        ) -> std::io::Result<SpawnOutcome> {
            let outcome = spawn_direct_unix_platform(spec, cancel)?;
            if let SpawnOutcome::Live { pid, .. }
            | SpawnOutcome::ExitedFast { pid, .. } = outcome
            {
                *self.observed_pid.lock().unwrap() = Some(pid);
            }
            Ok(outcome)
        }
        fn spawn_reader_thread(
            &self,
            _label: &str,
            _reader: PlatformPtyReader,
            _cancel: Arc<PlatformCancel>,
            _mailbox: Arc<WorkerMailbox>,
        ) -> std::io::Result<TimedThread> {
            Err(std::io::Error::other("simulated reader spawn failure"))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let pid_cell = Arc::new(Mutex::new(None));
    let mgr = SessionManager::with_runtime(
        &spawn_test_config(&tmp),
        Arc::new(FailingReaderRuntime {
            observed_pid: Arc::clone(&pid_cell),
        }),
    )
    .expect("manager");

    let err = mgr
        .spawn_session(simple_spawn_req())
        .await
        .expect_err("reader thread failure must fail spawn");
    match err {
        PtyError::SpawnFailed { phase, .. } => {
            assert_eq!(phase.as_deref(), Some("reader_thread"));
        },
        other => panic!("unexpected err: {other:?}"),
    }
    assert!(mgr.list_sessions().await.is_empty());
    assert_eq!(mgr.slot_counts().total(), 0);
    // Reader thread starts before child fork so reader setup failure aborts
    // cleanly before any child process is created.
    assert!(pid_cell.lock().unwrap().is_none());
}
