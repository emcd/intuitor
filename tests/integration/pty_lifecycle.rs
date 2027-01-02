//! Integration tests for PTY lifecycle observation, silent exit, leader-first
//! exit/escalation, escaped slave-holder cancellation, resize, and lost/unknown
//! supervision invariants.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use clap::Parser;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, Configuration,
};
use intuitor::pty::{
    CaptureRequest, GroupClearance, GroupState, ImageDelivery,
    ProcessSupervisor, ReapProbe, SessionManager, SignalKind, SpawnRequest,
    WaitCondition, WaitProbe,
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

#[tokio::test]
async fn silent_child_exit_wakes_exit_wait_promptly() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = SessionManager::from_configuration(&build_config(&tmp, &[]))
        .expect("manager");
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "/bin/sh".to_string(),
            args: Some(vec![
                "-c".to_string(),
                "sleep 0.08; exit 0".to_string(),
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
        .expect("spawn silent child");
    let start = Instant::now();
    let wait = mgr
        .wait_for(s.session_id, WaitCondition::Exit, 5_000, None)
        .await
        .expect("wait exit");
    assert!(wait.matched);
    assert!(!wait.alive);
    assert_eq!(wait.exit_status, Some(0));
    assert!(
        start.elapsed() < Duration::from_millis(1_500),
        "silent exit must wake promptly, took {:?}",
        start.elapsed()
    );
    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, None)
        .await
        .expect("close");
    assert!(close.reaped);
    assert!(!close.forced_kill);
    assert_eq!(close.exit_status, Some(0));
    assert_eq!(close.group_clearance, GroupClearance::Cleared);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn leader_first_exit_wakes_wait_and_close_escalates_in_group_survivor() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = SessionManager::from_configuration(&build_config(&tmp, &[]))
        .expect("manager");
    // Spawn an in-group child trapping HUP and TERM (so session-leader exit
    // SIGHUP does not kill it) and holding the PTY slave open; wait until the
    // survivor confirms its traps are installed before the leader exits 0.
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "/bin/sh".to_string(),
            args: Some(vec![
                "-c".to_string(),
                "python3 -c 'import signal, time; \
                 signal.signal(signal.SIGTERM, signal.SIG_IGN); \
                 signal.signal(signal.SIGHUP, signal.SIG_IGN); \
                 print(\"SURVIVOR_ARMED\", flush=True); \
                 time.sleep(30)' & \
                 sleep 0.25; exit 0"
                    .to_string(),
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

    let wait = mgr
        .wait_for(s.session_id, WaitCondition::Exit, 3_000, None)
        .await
        .expect("wait exit");
    assert!(wait.matched);
    assert!(!wait.alive);
    assert_eq!(wait.exit_status, Some(0));

    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(1_000))
        .await
        .expect("close leader-first with survivor");
    assert!(close.forced_kill, "must escalate SIGKILL against survivor");
    assert!(close.reaped);
    assert_eq!(close.exit_status, Some(0));
    assert_eq!(close.group_clearance, GroupClearance::Cleared);
    assert!(!close.teardown_timed_out);
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn sigterm_trapping_live_child_forcibly_killed_within_500ms_deadline() {
    struct LiveProbeSupervisor {
        inner: intuitor::pty::platform::unix::UnixProcessSupervisor,
        observed_live: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }
    impl ProcessSupervisor for LiveProbeSupervisor {
        fn probe_exit_no_reap(&self, pid: u32) -> WaitProbe {
            let probe = self.inner.probe_exit_no_reap(pid);
            if matches!(probe, WaitProbe::Running) {
                let mut g = self.observed_live.0.lock().unwrap();
                *g = true;
                self.observed_live.1.notify_all();
            }
            probe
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
            self.inner.inspect_group(pgid, leader_pid, leader_exited)
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let observed_live =
        Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let mgr = SessionManager::with_supervisor(
        &build_config(&tmp, &[]),
        Arc::new(LiveProbeSupervisor {
            inner: intuitor::pty::platform::unix::UnixProcessSupervisor,
            observed_live: Arc::clone(&observed_live),
        }),
    )
    .expect("manager");
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "/bin/sh".to_string(),
            args: Some(vec![
                "-c".to_string(),
                "trap '' TERM; (trap '' TERM; sleep 30) & echo ARMED; sleep 30"
                    .to_string(),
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
                needle: "ARMED".to_string(),
            },
            3_000,
            None,
        )
        .await
        .expect("wait armed");
    assert!(w.matched);

    // Wait causally for the lifecycle observer to confirm `probe_exit_no_reap`
    // observed the live child before closing.
    tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut g = observed_live.0.lock().unwrap();
        while !*g {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "lifecycle observer never probed live");
            let (next, _) = observed_live.1.wait_timeout(g, rem).unwrap();
            g = next;
        }
    })
    .await
    .expect("join observed_live");

    let start = Instant::now();
    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(500))
        .await
        .expect("close");
    assert!(close.forced_kill);
    assert!(close.reaped);
    assert!(!close.ownership_lost);
    assert_eq!(close.group_clearance, GroupClearance::Cleared);
    assert!(!close.teardown_timed_out);
    assert!(close.timed_out_components.is_empty());
    assert!(start.elapsed() < Duration::from_millis(800));
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn escaped_setsid_slave_holder_does_not_block_reader_cancellation() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = SessionManager::from_configuration(&build_config(&tmp, &[]))
        .expect("manager");
    // Spawn a descendant that calls os.setsid(), verifies it actually leads
    // a new session (os.getsid(0) == os.getpid()), and ONLY THEN prints
    // ESCAPED_DESCENDANT_READY from inside the detached session while keeping
    // the PTY slave open for 3 seconds.
    let py = r#"
import os, sys, time
pid = os.fork()
if pid == 0:
    os.setsid()
    assert os.getsid(0) == os.getpid()
    os.write(1, b"ESCAPED_DESCENDANT_READY\r\n")
    time.sleep(3)
    os._exit(0)
time.sleep(30)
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
    let w = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "ESCAPED_DESCENDANT_READY".to_string(),
            },
            3_000,
            None,
        )
        .await
        .expect("wait escaped descendant ready");
    assert!(w.matched);

    let start = Instant::now();
    let close = mgr
        .close_session(s.session_id, SignalKind::SigKill, Some(1_000))
        .await
        .expect("close");
    assert!(close.reaped);
    assert!(!close.teardown_timed_out);
    assert!(
        start.elapsed() < Duration::from_millis(800),
        "reader cancel pipe must unblock without waiting for escaped slave \
         holder; took {:?}",
        start.elapsed()
    );
    assert_eq!(mgr.slot_counts().total(), 0);
}

#[tokio::test]
async fn saturated_reader_channel_unblocks_immediately_on_close() {
    use intuitor::pty::worker::WorkerMailbox;

    // Exercise the real spawn_pty_reader_thread hitting exact queue saturation
    // on a live PTY and unblocking immediately via cancel_pty_input + cancel.
    let pty = intuitor::pty::platform::unix::open_owned_pty(
        intuitor::pty::PtySize {
            cols: 80,
            rows: 24,
            pixel_width: 640,
            pixel_height: 384,
        },
    )
    .expect("open pty");
    let cancel =
        intuitor::pty::platform::PlatformCancel::new().expect("cancel");
    let mailbox = WorkerMailbox::new(4);
    let reader = intuitor::pty::worker::spawn_pty_reader_thread(
        "sat",
        intuitor::pty::platform::PlatformPtyReader::from_unix_fd(
            pty.reader_fd,
        ),
        Arc::clone(&cancel),
        Arc::clone(&mailbox),
    )
    .expect("spawn reader");

    // Flood the PTY slave from a background writer (using non-blocking
    // writes + stop flag so teardown never stalls on a blocked slave write)
    // until all 4 mailbox slots saturate. Exact blocked `send_pty_chunk`
    // wakeup is pinned deterministically in `worker::tests`.
    let slave_fd = pty.slave_fd;
    let stop_writer = Arc::new(AtomicBool::new(false));
    let stop_w = Arc::clone(&stop_writer);
    let writer = intuitor::pty::worker::TimedThread::spawn(
        "test-sat-writer".to_string(),
        move || {
            use std::os::fd::AsRawFd;
            let fd = slave_fd.as_raw_fd();
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 {
                    let _ = libc::fcntl(
                        fd,
                        libc::F_SETFL,
                        flags | libc::O_NONBLOCK,
                    );
                }
            }
            let payload = vec![b'X'; 4096];
            while !stop_w.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&raw mut pfd, 1, 20) };
                if prc <= 0 {
                    continue;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP)) != 0 {
                    break;
                }
                let rc = unsafe {
                    libc::write(fd, payload.as_ptr().cast(), payload.len())
                };
                if rc <= 0 {
                    let err = std::io::Error::last_os_error().raw_os_error();
                    if matches!(err, Some(libc::EAGAIN | libc::EINTR)) {
                        continue;
                    }
                    break;
                }
            }
            drop(slave_fd);
        },
    )
    .expect("spawn writer");

    let sat_deadline = Instant::now() + Duration::from_secs(2);
    while mailbox.queued_chunk_count() < 4 && Instant::now() < sat_deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        mailbox.queued_chunk_count(),
        4,
        "reader must saturate bounded mailbox"
    );

    // Trigger teardown cancellation: saturated reader MUST unblock promptly.
    let start = Instant::now();
    cancel.trigger();
    mailbox.cancel_pty_input();
    assert!(
        reader.join_until(Instant::now() + Duration::from_millis(500)),
        "saturated reader must join promptly upon cancel_pty_input"
    );
    assert!(start.elapsed() < Duration::from_millis(300));
    stop_writer.store(true, Ordering::Release);
    drop(pty.master_fd);
    drop(pty.writer_fd);
    assert!(
        writer.join_until(Instant::now() + Duration::from_secs(2)),
        "bounded writer helper must exit cleanly after master close"
    );
}

#[tokio::test]
async fn resize_updates_pty_and_vt_pixel_geometry() {
    let tmp = TempDir::new().expect("tempdir");
    let mgr = SessionManager::from_configuration(&build_config(&tmp, &[]))
        .expect("manager");
    let py = r#"
import fcntl, signal, struct, sys, termios, time
def on_winch(_sig, _frame):
    r, c, _, _ = struct.unpack('HHHH', fcntl.ioctl(sys.stdout.fileno(), termios.TIOCGWINSZ, b'\x00' * 8))
    print(f"WINCH {r} {c}", flush=True)
signal.signal(signal.SIGWINCH, on_winch)
print("READY", flush=True)
time.sleep(5)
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
            kitty_keyboard: None,
        })
        .await
        .expect("spawn");
    mgr.wait_for(
        s.session_id,
        WaitCondition::Text {
            needle: "READY".to_string(),
        },
        3_000,
        None,
    )
    .await
    .expect("wait ready");

    mgr.resize_terminal(s.session_id, 120, 40)
        .await
        .expect("resize");
    let w = mgr
        .wait_for(
            s.session_id,
            WaitCondition::Text {
                needle: "WINCH 40 120".to_string(),
            },
            3_000,
            None,
        )
        .await
        .expect("wait sigwinch");
    assert!(w.matched, "child must observe SIGWINCH 40x120");

    let snap = mgr
        .capture_session(
            s.session_id,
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
    assert_eq!(snap.cols, 120);
    assert_eq!(snap.rows, 40);
    assert_eq!(snap.pixel_width, 120 * snap.cell_width);
    assert_eq!(snap.pixel_height, 40 * snap.cell_height);
    let _ = mgr
        .close_session(s.session_id, SignalKind::SigKill, None)
        .await;
}

#[tokio::test]
async fn unknown_group_visibility_escalates_and_reports_unconfirmed_clearance()
{
    struct UnknownGroupSupervisor {
        inner: intuitor::pty::platform::unix::UnixProcessSupervisor,
        sigkill_count: AtomicUsize,
    }
    impl ProcessSupervisor for UnknownGroupSupervisor {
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
                self.sigkill_count.fetch_add(1, Ordering::AcqRel);
            }
            self.inner.signal_group(pgid, signal)
        }
        fn inspect_group(
            &self,
            _pgid: u32,
            _leader_pid: u32,
            _leader_exited: bool,
        ) -> GroupState {
            GroupState::Unknown("simulated /proc unavailable".to_string())
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let sup = Arc::new(UnknownGroupSupervisor {
        inner: intuitor::pty::platform::unix::UnixProcessSupervisor,
        sigkill_count: AtomicUsize::new(0),
    });
    let mgr =
        SessionManager::with_supervisor(&build_config(&tmp, &[]), sup.clone())
            .expect("manager");
    let py = r#"
import os, signal, time
signal.signal(signal.SIGHUP, signal.SIG_IGN)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
r, w = os.pipe()
if os.fork() == 0:
    os.close(r)
    os.write(w, b"1")
    os.close(w)
    time.sleep(30)
    os._exit(0)
os.close(w)
os.read(r, 1)
os.close(r)
os._exit(0)
"#;
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "python3".to_string(),
            args: Some(vec!["-c".to_string(), py.to_string()]),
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
    let exited = mgr
        .wait_for(s.session_id, WaitCondition::Exit, 3_000, None)
        .await
        .expect("wait leader exit");
    assert!(exited.matched, "leader must exit before close_session");
    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(300))
        .await
        .expect("close");
    let kills = sup.sigkill_count.load(Ordering::Acquire);
    assert!(
        close.forced_kill,
        "expected forced_kill=true, close={close:?}, sigkill_count={kills}"
    );
    assert!(
        close.reaped,
        "expected reaped=true, close={close:?}, sigkill_count={kills}"
    );
    assert_eq!(close.group_clearance, GroupClearance::Unknown);
    assert!(close.teardown_timed_out);
    assert!(
        close
            .timed_out_components
            .contains(&"group_clearance".to_string())
    );
    assert!(kills >= 1);
    let slot_deadline = Instant::now() + Duration::from_secs(2);
    while mgr.slot_counts().total() != 0 && Instant::now() < slot_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        mgr.slot_counts().total(),
        0,
        "slot count must return to 0 once teardown helpers finish; close={close:?}"
    );
}

#[tokio::test]
async fn lost_ownership_echild_invalidates_pgid_with_zero_delayed_signals() {
    struct LostOwnershipSupervisor {
        lost: AtomicBool,
        signals_after_loss: AtomicUsize,
        inner: intuitor::pty::platform::unix::UnixProcessSupervisor,
    }
    impl ProcessSupervisor for LostOwnershipSupervisor {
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
            if self.lost.load(Ordering::Acquire) {
                self.signals_after_loss.fetch_add(1, Ordering::AcqRel);
                return Err(libc::ESRCH);
            }
            self.inner.signal_group(pgid, signal)
        }
        fn inspect_group(
            &self,
            pgid: u32,
            leader_pid: u32,
            leader_exited: bool,
        ) -> GroupState {
            if self.lost.load(Ordering::Acquire) {
                // Simulate a non-empty group so teardown would signal `pgid`
                // if it failed to re-verify zombie ownership before signaling.
                return GroupState::Occupied;
            }
            self.inner.inspect_group(pgid, leader_pid, leader_exited)
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let sup = Arc::new(LostOwnershipSupervisor {
        lost: AtomicBool::new(false),
        signals_after_loss: AtomicUsize::new(0),
        inner: intuitor::pty::platform::unix::UnixProcessSupervisor,
    });
    let mgr =
        SessionManager::with_supervisor(&build_config(&tmp, &[]), sup.clone())
            .expect("manager");
    let s = mgr
        .spawn_session(SpawnRequest {
            command: "/bin/sh".to_string(),
            args: Some(vec!["-c".to_string(), "exit 0".to_string()]),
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
    let waited = mgr
        .wait_for(s.session_id, WaitCondition::Exit, 3_000, None)
        .await
        .expect("wait_for exit");
    assert!(waited.matched, "child must exit before external reap");
    assert_eq!(waited.exit_status, Some(0));

    // Act as an external reaper consuming the real WNOWAIT zombie so real
    // `waitid` inside `probe_exit_no_reap` returns ECHILD (`OwnershipLost`)
    // and zero zombie is leaked.
    assert!(
        matches!(
            sup.inner.try_reap(s.pid),
            ReapProbe::Reaped(st) if st.as_numeric() == Some(0)
        ),
        "external reap must consume real child zombie cleanly"
    );
    sup.lost.store(true, Ordering::Release);

    let close = mgr
        .close_session(s.session_id, SignalKind::SigTerm, Some(500))
        .await
        .expect("close");
    assert!(close.ownership_lost);
    assert!(!close.reaped);
    assert_eq!(
        sup.signals_after_loss.load(Ordering::Acquire),
        0,
        "must never signal remembered PGID after ECHILD"
    );
    assert_eq!(mgr.slot_counts().total(), 0);
}
