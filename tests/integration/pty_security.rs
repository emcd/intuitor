//! Security and systems qualification tests covering B1 descriptor handoff,
//! B4 `/proc` partial-scan supervision and lost-ownership termination, and B4
//! shutdown vs pending-launch publication and fallible thread creation.

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, Configuration,
};
use intuitor::pty::platform::unix::{
    CancelPipe, FdCloseMode, UnixLaunchSpec, UnixProcessSupervisor,
    UnixSpawnOutcome, classify_error_pipe_handoff, classify_proc_dir,
    open_owned_pty, spawn_direct_unix_with_mode,
};
use intuitor::pty::platform::{
    LaunchSpec, PlatformCancel, PlatformPtyReader, SpawnOutcome,
    from_unix_spawn_outcome, spawn_direct_unix_platform,
};
use intuitor::pty::worker::{
    TimedThread, WorkerMailbox, spawn_pty_reader_thread,
};
use intuitor::pty::{
    GroupState, ProcessSupervisor, PtyError, PtyRuntime, PtySize, ReapProbe,
    SessionManager, SignalKind, SpawnRequest, WaitCondition, WaitProbe,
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

fn make_non_cloexec_pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [-1i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

fn which_python3() -> std::path::PathBuf {
    for candidate in [
        "/usr/bin/python3",
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
    ] {
        let p = std::path::PathBuf::from(candidate);
        if p.exists() {
            return p;
        }
    }
    panic!("python3 not found")
}

#[tokio::test]
async fn inherited_non_cloexec_fd_is_closed_and_parallel_launches_succeed() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = Arc::new(
        SessionManager::from_configuration(&build_config(
            &tmp,
            &["--sessions-max", "8"],
        ))
        .expect("manager"),
    );

    // Open a harmless pipe WITHOUT O_CLOEXEC in the parent process.
    let (pipe_r, pipe_w) = make_non_cloexec_pipe();
    let leaked_fd = pipe_w.as_raw_fd();

    let py = format!(
        concat!(
            "import os, errno\n",
            "try:\n",
            "    os.fstat({fd})\n",
            "    print('FD_LEAKED', flush=True)\n",
            "except OSError as e:\n",
            "    assert e.errno == errno.EBADF, f'unexpected {{e}}'\n",
            "    print('FD_CLOSED_EBADF', flush=True)\n",
        ),
        fd = leaked_fd,
    );

    // Launch 6 sessions concurrently while the non-CLOEXEC pipe endpoint is
    // open in the parent.
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let m = Arc::clone(&mgr);
        let code = py.clone();
        tasks.push(tokio::spawn(async move {
            let mut req = sh_req("");
            req.command = "python3".to_string();
            req.args = Some(vec!["-u".to_string(), "-c".to_string(), code]);
            m.spawn_session(req).await
        }));
    }
    let mut ids = Vec::new();
    for t in tasks {
        let s = t.await.expect("join").expect("parallel spawn");
        ids.push(s.session_id);
    }

    // Close parent's write end: read end MUST observe immediate EOF because no
    // child inherited `pipe_w`.
    drop(pipe_w);
    let mut b = [0u8; 1];
    let rc =
        unsafe { libc::read(pipe_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
    assert_eq!(rc, 0, "no child may hold parent's non-CLOEXEC write fd");

    for id in ids {
        let seen = mgr
            .wait_for(
                id,
                WaitCondition::Text {
                    needle: "FD_CLOSED_EBADF".to_string(),
                },
                3_000,
                None,
            )
            .await
            .expect("wait child EBADF output");
        assert!(
            seen.matched,
            "child must report FD_CLOSED_EBADF on inherited fd"
        );
        let w = mgr
            .wait_for(id, WaitCondition::Exit, 3_000, None)
            .await
            .expect("wait exit");
        assert!(w.matched);
        assert_eq!(w.exit_status, Some(0));
        let _ = mgr.close_session(id, SignalKind::SigTerm, None).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[test]
fn forced_bulk_close_failure_exercises_fallback_and_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");

    // Case A: FallbackOnly skips close_range and closes inherited non-CLOEXEC
    // fd via /proc/self/fd getdents64 before execve.
    let (pipe_r, pipe_w) = make_non_cloexec_pipe();
    let leaked_fd = pipe_w.as_raw_fd();
    let pty_a = open_owned_pty(PtySize {
        cols: 80,
        rows: 24,
        pixel_width: 640,
        pixel_height: 384,
    })
    .expect("pty");
    let cancel_a = CancelPipe::new().expect("cancel");
    let check_marker = tmp.path().join("fallback_ok");
    let py_a = format!(
        concat!(
            "import os, errno\n",
            "try:\n",
            "    os.fstat({fd})\n",
            "    raise SystemExit(2)\n",
            "except OSError as e:\n",
            "    assert e.errno == errno.EBADF\n",
            "    open({marker:?}, 'w').write('ok')\n",
        ),
        fd = leaked_fd,
        marker = check_marker.to_str().unwrap(),
    );
    let py_path = which_python3();
    let out_a = spawn_direct_unix_with_mode(
        UnixLaunchSpec {
            executable: &py_path,
            requested_command: "python3",
            args: &["-c".to_string(), py_a],
            cwd: tmp.path(),
            env: &BTreeMap::new(),
            slave_fd: pty_a.slave_fd,
            master_fd_raw: pty_a.master_fd.as_raw_fd(),
        },
        &cancel_a,
        FdCloseMode::FallbackOnly,
    )
    .expect("fallback launch");
    drop(pipe_w);
    let mut buf = [0u8; 1];
    assert_eq!(
        unsafe { libc::read(pipe_r.as_raw_fd(), buf.as_mut_ptr().cast(), 1) },
        0,
        "fallback closer must close non-CLOEXEC fd before exec"
    );
    let pid_a = match out_a {
        UnixSpawnOutcome::Live { pid }
        | UnixSpawnOutcome::ExitedFast { pid, .. } => pid,
        other => panic!("unexpected fallback outcome: {other:?}"),
    };
    let mut status = 0;
    unsafe {
        let _ = libc::waitpid(pid_a as libc::pid_t, &raw mut status, 0);
    }
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    assert!(check_marker.exists());

    // Case B: ForceFail fails launch cleanly with phase=close_fds and NEVER
    // executes the target program.
    let marker_b = tmp.path().join("must_not_run");
    let script_b = tmp.path().join("touch_marker.sh");
    fs::write(
        &script_b,
        format!("#!/bin/sh\ntouch {}\n", marker_b.display()),
    )
    .expect("write script");
    fs::set_permissions(&script_b, fs::Permissions::from_mode(0o755))
        .expect("chmod");
    let pty_b = open_owned_pty(PtySize {
        cols: 80,
        rows: 24,
        pixel_width: 640,
        pixel_height: 384,
    })
    .expect("pty");
    let cancel_b = CancelPipe::new().expect("cancel");
    let out_b = spawn_direct_unix_with_mode(
        UnixLaunchSpec {
            executable: &script_b,
            requested_command: script_b.to_str().unwrap(),
            args: &[],
            cwd: tmp.path(),
            env: &BTreeMap::new(),
            slave_fd: pty_b.slave_fd,
            master_fd_raw: pty_b.master_fd.as_raw_fd(),
        },
        &cancel_b,
        FdCloseMode::ForceFail,
    )
    .expect("force fail launch");
    match out_b {
        UnixSpawnOutcome::ExecFailed { phase, errno } => {
            assert_eq!(phase, "close_fds");
            assert_eq!(errno, libc::ENOSYS);
        },
        other => panic!("expected close_fds ExecFailed, got {other:?}"),
    }
    assert!(
        !marker_b.exists(),
        "execve must not run on fd-close failure"
    );
}

#[test]
fn proc_dir_classifier_preserves_unknown_on_partial_or_corrupt_scans() {
    let tmp = TempDir::new().expect("tempdir");
    let proc_root = tmp.path();

    fs::create_dir(proc_root.join("100")).unwrap();
    fs::write(proc_root.join("100/stat"), "100 (sh) Z 1 100 100 0\n").unwrap();
    fs::create_dir(proc_root.join("204")).unwrap();
    fs::write(proc_root.join("204/stat"), "204 (other) S 1 999 999 0\n")
        .unwrap();
    assert_eq!(
        classify_proc_dir(proc_root, 100, 100, true),
        GroupState::Empty
    );

    // Unreadable non-leader stat -> MUST report Unknown (not Empty).
    fs::create_dir(proc_root.join("200")).unwrap();
    let denied_stat = proc_root.join("200/stat");
    fs::write(&denied_stat, "200 (secret) S 1 100 100 0\n").unwrap();
    fs::set_permissions(&denied_stat, fs::Permissions::from_mode(0o000))
        .unwrap();
    let state_denied = classify_proc_dir(proc_root, 100, 100, true);
    assert!(
        matches!(state_denied, GroupState::Unknown(_)),
        "denied non-leader stat must yield Unknown, got {state_denied:?}"
    );

    // Live in-group member 202 alongside denied 200 -> Occupied wins.
    fs::create_dir(proc_root.join("202")).unwrap();
    fs::write(proc_root.join("202/stat"), "202 (worker) S 100 100 100 0\n")
        .unwrap();
    assert_eq!(
        classify_proc_dir(proc_root, 100, 100, true),
        GroupState::Occupied
    );

    // Corrupt unparsable stat 203 -> MUST report Unknown (not Empty).
    fs::remove_dir_all(proc_root.join("202")).unwrap();
    fs::set_permissions(&denied_stat, fs::Permissions::from_mode(0o644))
        .unwrap();
    fs::remove_dir_all(proc_root.join("200")).unwrap();
    fs::create_dir(proc_root.join("203")).unwrap();
    fs::write(proc_root.join("203/stat"), "corrupt_stat_without_parens\n")
        .unwrap();
    let state_corrupt = classify_proc_dir(proc_root, 100, 100, true);
    assert!(
        matches!(state_corrupt, GroupState::Unknown(_)),
        "unparsable stat must yield Unknown, got {state_corrupt:?}"
    );
}

#[tokio::test]
async fn handoff_echild_ownership_loss_performs_zero_further_pid_or_pgid_ops()
{
    struct EchildHandoffSpy {
        probes: AtomicUsize,
        reaps: AtomicUsize,
        group_signals: AtomicUsize,
        child_signals: AtomicUsize,
        inspections: AtomicUsize,
    }
    impl ProcessSupervisor for EchildHandoffSpy {
        fn probe_exit_no_reap(&self, _pid: u32) -> WaitProbe {
            self.probes.fetch_add(1, Ordering::AcqRel);
            WaitProbe::OwnershipLost
        }
        fn try_reap(&self, _pid: u32) -> ReapProbe {
            self.reaps.fetch_add(1, Ordering::AcqRel);
            ReapProbe::OwnershipLost
        }
        fn signal_group(
            &self,
            _pgid: u32,
            _signal: SignalKind,
        ) -> Result<(), i32> {
            self.group_signals.fetch_add(1, Ordering::AcqRel);
            Err(libc::ESRCH)
        }
        fn signal_child(
            &self,
            _pid: u32,
            _signal: SignalKind,
        ) -> Result<(), i32> {
            self.child_signals.fetch_add(1, Ordering::AcqRel);
            Err(libc::ESRCH)
        }
        fn inspect_group(
            &self,
            _pgid: u32,
            _leader_pid: u32,
            _leader_exited: bool,
        ) -> GroupState {
            self.inspections.fetch_add(1, Ordering::AcqRel);
            GroupState::Unknown("should never be called".into())
        }
    }

    struct EchildRuntime {
        spy: Arc<EchildHandoffSpy>,
    }
    impl PtyRuntime for EchildRuntime {
        fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
            self.spy.clone()
        }
        fn spawn_child(
            &self,
            spec: LaunchSpec<'_>,
            cancel: &PlatformCancel,
        ) -> std::io::Result<SpawnOutcome> {
            drop(spec.child_end);
            let (err_r, err_w) = make_non_cloexec_pipe();
            drop(err_w);
            Ok(from_unix_spawn_outcome(classify_error_pipe_handoff(
                err_r.as_raw_fd(),
                999_999,
                cancel.as_unix(),
                &*self.spy,
            )))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let spy = Arc::new(EchildHandoffSpy {
        probes: AtomicUsize::new(0),
        reaps: AtomicUsize::new(0),
        group_signals: AtomicUsize::new(0),
        child_signals: AtomicUsize::new(0),
        inspections: AtomicUsize::new(0),
    });
    let mgr = SessionManager::with_runtime(
        &build_config(&tmp, &[]),
        Arc::new(EchildRuntime {
            spy: Arc::clone(&spy),
        }),
    )
    .expect("manager");

    let err = mgr
        .spawn_session(sh_req("exit 0"))
        .await
        .expect_err("ECHILD at handoff must fail spawn");
    assert!(matches!(
        err,
        PtyError::SpawnFailed {
            errno: Some(libc::ECHILD),
            ..
        }
    ));
    assert_eq!(spy.probes.load(Ordering::Acquire), 1);
    assert_eq!(spy.reaps.load(Ordering::Acquire), 0);
    assert_eq!(spy.group_signals.load(Ordering::Acquire), 0);
    assert_eq!(spy.child_signals.load(Ordering::Acquire), 0);
    assert_eq!(spy.inspections.load(Ordering::Acquire), 0);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn shutdown_all_blocks_in_flight_launch_publication_and_rejects_new_spawns()
 {
    struct GateGuard(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for GateGuard {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.0;
            if let Ok(mut g) = lock.lock() {
                *g = true;
                cvar.notify_all();
            }
        }
    }

    struct PausedPrePublishRuntime {
        reached: Arc<(Mutex<bool>, Condvar)>,
        release: Arc<(Mutex<bool>, Condvar)>,
        observed_pid: Arc<Mutex<Option<u32>>>,
        observed_cancel: Arc<Mutex<Option<Arc<PlatformCancel>>>>,
    }
    impl PtyRuntime for PausedPrePublishRuntime {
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
            *self.observed_cancel.lock().unwrap() = Some(Arc::clone(&cancel));
            spawn_pty_reader_thread(label, reader, cancel, mailbox)
        }
        fn spawn_child(
            &self,
            spec: LaunchSpec<'_>,
            cancel: &PlatformCancel,
        ) -> std::io::Result<SpawnOutcome> {
            let out = spawn_direct_unix_platform(spec, cancel)?;
            if let SpawnOutcome::Live { pid, .. }
            | SpawnOutcome::ExitedFast { pid, .. } = out
            {
                *self.observed_pid.lock().unwrap() = Some(pid);
            }
            Ok(out)
        }
        fn spawn_lifecycle_thread(
            &self,
            name: String,
            body: Box<dyn FnOnce() + Send>,
        ) -> std::io::Result<std::thread::JoinHandle<()>> {
            let h = std::thread::Builder::new().name(name).spawn(body)?;
            {
                let (lock, cvar) = &*self.reached;
                *lock.lock().unwrap() = true;
                cvar.notify_all();
            }
            let (lock, cvar) = &*self.release;
            let mut g = lock.lock().unwrap();
            while !*g {
                g = cvar.wait(g).unwrap();
            }
            Ok(h)
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let reached = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let _release_guard = GateGuard(Arc::clone(&release));
    let observed_pid = Arc::new(Mutex::new(None));
    let observed_cancel = Arc::new(Mutex::new(None));
    let mgr = Arc::new(
        SessionManager::with_runtime(
            &build_config(&tmp, &["--shutdown-timeout-ms", "600"]),
            Arc::new(PausedPrePublishRuntime {
                reached: Arc::clone(&reached),
                release: Arc::clone(&release),
                observed_pid: Arc::clone(&observed_pid),
                observed_cancel: Arc::clone(&observed_cancel),
            }),
        )
        .expect("manager"),
    );

    let m_spawn = Arc::clone(&mgr);
    let spawn_task = tokio::spawn(async move {
        m_spawn.spawn_session(sh_req("sleep 10")).await
    });

    let reached_w = Arc::clone(&reached);
    tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let (lock, cvar) = &*reached_w;
        let mut g = lock.lock().unwrap();
        while !*g {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for pre-publish gate");
            let (next, _) = cvar.wait_timeout(g, rem).unwrap();
            g = next;
        }
    })
    .await
    .expect("wait reached");

    let launch_cancel =
        observed_cancel.lock().unwrap().clone().expect(
            "spawn_reader_thread must capture per-launch cancel token",
        );
    let m_shut = Arc::clone(&mgr);
    let shut_task = tokio::spawn(async move { m_shut.shutdown_all().await });
    let cancel_deadline = Instant::now() + Duration::from_secs(2);
    while !launch_cancel.is_triggered() && Instant::now() < cancel_deadline {
        tokio::task::yield_now().await;
    }
    assert!(
        launch_cancel.is_triggered(),
        "shutdown_all must trigger pending launch cancel before gate release"
    );

    {
        let (lock, cvar) = &*release;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }

    shut_task.await.expect("shutdown join");
    let spawn_res = spawn_task.await.expect("spawn join");
    assert!(
        spawn_res.is_err(),
        "launch paused across shutdown must not succeed"
    );
    assert!(
        mgr.list_sessions().await.is_empty(),
        "paused launch must never publish after shutdown"
    );
    assert_eq!(mgr.slot_counts().total(), 0);
    let pid = observed_pid.lock().unwrap().expect("forked pid");
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, -1);

    let late = mgr.spawn_session(sh_req("exit 0")).await;
    assert!(matches!(late, Err(PtyError::SessionClosed(_))));
}

#[tokio::test]
async fn injected_lifecycle_thread_start_failure_reaps_child_inline_without_panic()
 {
    struct FailingLifecycleThreadRuntime {
        observed_pid: Arc<Mutex<Option<u32>>>,
    }
    impl PtyRuntime for FailingLifecycleThreadRuntime {
        fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
            Arc::new(UnixProcessSupervisor)
        }
        fn spawn_child(
            &self,
            spec: LaunchSpec<'_>,
            cancel: &PlatformCancel,
        ) -> std::io::Result<SpawnOutcome> {
            let out = spawn_direct_unix_platform(spec, cancel)?;
            if let SpawnOutcome::Live { pid, .. }
            | SpawnOutcome::ExitedFast { pid, .. } = out
            {
                *self.observed_pid.lock().unwrap() = Some(pid);
            }
            Ok(out)
        }
        fn spawn_lifecycle_thread(
            &self,
            _name: String,
            _body: Box<dyn FnOnce() + Send>,
        ) -> std::io::Result<std::thread::JoinHandle<()>> {
            Err(std::io::Error::other("simulated EAGAIN thread exhaustion"))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let observed_pid = Arc::new(Mutex::new(None));
    let mgr = SessionManager::with_runtime(
        &build_config(&tmp, &[]),
        Arc::new(FailingLifecycleThreadRuntime {
            observed_pid: Arc::clone(&observed_pid),
        }),
    )
    .expect("manager");

    let err = mgr
        .spawn_session(sh_req("sleep 10"))
        .await
        .expect_err("lifecycle thread start failure must fail spawn cleanly");
    match err {
        PtyError::SpawnFailed { phase, .. } => {
            assert_eq!(phase.as_deref(), Some("lifecycle_thread"));
        },
        other => panic!("unexpected err: {other:?}"),
    }
    assert!(mgr.list_sessions().await.is_empty());
    assert_eq!(mgr.slot_counts().total(), 0);
    let pid = observed_pid.lock().unwrap().expect("child pid");
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, -1);
}

#[test]
fn inherited_fd_above_lowered_nofile_is_closed_or_refused_in_isolated_process()
{
    const TEST_NAME: &str = "pty_security::inherited_fd_above_lowered_nofile_is_closed_or_refused_in_isolated_process";
    if std::env::var_os("INTUITOR_NOFILE_HELPER").is_none() {
        let exe = std::env::current_exe().expect("current test exe");
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg(TEST_NAME)
            .arg("--nocapture")
            .arg("--test-threads=1")
            .env("INTUITOR_NOFILE_HELPER", "1")
            .output()
            .expect("spawn isolated nofile helper");
        assert!(
            output.status.success(),
            "isolated NOFILE helper failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    const HIGH_FD: libc::c_int = 80;
    const SOFT_LIMIT: libc::rlim_t = 64;

    let devnull =
        fs::File::open("/dev/null").expect("open /dev/null for high fd");
    assert_eq!(unsafe { libc::dup2(devnull.as_raw_fd(), HIGH_FD) }, HIGH_FD);
    drop(devnull);
    // Explicitly clear FD_CLOEXEC so HIGH_FD would leak unless closed.
    assert_eq!(unsafe { libc::fcntl(HIGH_FD, libc::F_SETFD, 0) }, 0);

    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut rlim) },
        0
    );
    // On macOS, getrlimit(RLIMIT_NOFILE) may report RLIM_INFINITY for rlim_max
    // while setrlimit rejects RLIM_INFINITY with EINVAL; clamp safely.
    #[cfg(target_os = "macos")]
    let max_limit = rlim.rlim_max.min(10_240);
    #[cfg(not(target_os = "macos"))]
    let max_limit = rlim.rlim_max;
    let lowered = libc::rlimit {
        rlim_cur: SOFT_LIMIT.min(max_limit),
        rlim_max: max_limit,
    };
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lowered) },
        0
    );
    assert!(
        unsafe { libc::fcntl(HIGH_FD, libc::F_GETFD) } >= 0,
        "HIGH_FD must remain open above lowered soft RLIMIT_NOFILE"
    );

    let tmp = TempDir::new().expect("tempdir");
    let py = which_python3();
    let probe_out = tmp.path().join("fd80-probe.txt");
    let script = format!(
        "import errno, os\ntry:\n    os.fstat({HIGH_FD})\n    res = 'OPEN'\nexcept OSError as e:\n    res = 'EBADF' if e.errno == errno.EBADF else f'ERR:{{e.errno}}'\nopen({path:?}, 'w').write(res)\n",
        path = probe_out.display().to_string()
    );
    let pty = open_owned_pty(PtySize {
        cols: 80,
        rows: 24,
        pixel_width: 640,
        pixel_height: 384,
    })
    .expect("openpty");
    let cancel = CancelPipe::new().expect("cancel");
    let out = spawn_direct_unix_with_mode(
        UnixLaunchSpec {
            executable: &py,
            requested_command: "python3",
            args: &["-c".to_string(), script],
            cwd: tmp.path(),
            env: &BTreeMap::new(),
            slave_fd: pty.slave_fd,
            master_fd_raw: pty.master_fd.as_raw_fd(),
        },
        &cancel,
        FdCloseMode::FallbackOnly,
    )
    .expect("fallback launch");
    let pid = match out {
        UnixSpawnOutcome::Live { pid }
        | UnixSpawnOutcome::ExitedFast { pid, .. } => pid,
        other => panic!("expected Live or ExitedFast, got {other:?}"),
    };
    let mut status = 0;
    assert_eq!(
        unsafe { libc::waitpid(pid as libc::pid_t, &raw mut status, 0) },
        pid as libc::pid_t
    );
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    assert_eq!(
        fs::read_to_string(&probe_out).expect("read fd80 probe"),
        "EBADF",
        "complete fallback closer must close inherited FD above soft NOFILE"
    );

    // When complete closers fail, launch MUST refuse with phase=close_fds
    // BEFORE execve (never falling back to an incomplete 4..rlim_cur scan).
    let marker = tmp.path().join("must-not-run");
    let pty2 = open_owned_pty(PtySize {
        cols: 80,
        rows: 24,
        pixel_width: 640,
        pixel_height: 384,
    })
    .expect("openpty2");
    let out2 = spawn_direct_unix_with_mode(
        UnixLaunchSpec {
            executable: std::path::Path::new("/bin/sh"),
            requested_command: "/bin/sh",
            args: &[
                "-c".to_string(),
                format!("echo LEAK > '{}'", marker.display()),
            ],
            cwd: tmp.path(),
            env: &BTreeMap::new(),
            slave_fd: pty2.slave_fd,
            master_fd_raw: pty2.master_fd.as_raw_fd(),
        },
        &cancel,
        FdCloseMode::ForceFail,
    )
    .expect("force fail launch");
    assert!(matches!(
        out2,
        UnixSpawnOutcome::ExecFailed {
            phase: "close_fds",
            ..
        }
    ));
    assert!(!marker.exists(), "execve must not run when FD closer fails");

    let _ = unsafe { libc::close(HIGH_FD) };
}
