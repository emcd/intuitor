//! Supervision and cleanup-ownership qualification tests covering Darwin
//! `proc_listpgrppids` PID-count/byte conversion and post-cutoff single-owner
//! retention across injected lifecycle thread-start failures.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use intuitor::configuration::{
    CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli, Configuration,
};
use intuitor::pty::platform::unix::{
    DarwinPidProbe, UnixProcessSupervisor, classify_darwin_pgrp_with,
};
use intuitor::pty::platform::{
    LaunchSpec, PlatformCancel, PlatformPtyReader, SpawnOutcome,
    spawn_direct_unix_platform,
};
use intuitor::pty::worker::{
    TimedThread, VtWorkerConfig, WorkerMailbox, spawn_pty_reader_thread,
    spawn_vt_worker_thread,
};
use intuitor::pty::{
    GroupState, ProcessSupervisor, PtyError, PtyRuntime, ReapProbe,
    SessionManager, SignalKind, SpawnRequest, WaitProbe,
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

struct GateGuard(Arc<(Mutex<bool>, Condvar)>);

impl Drop for GateGuard {
    fn drop(&mut self) {
        signal_gate(&self.0);
    }
}

fn signal_gate(gate: &(Mutex<bool>, Condvar)) {
    let mut g = gate.0.lock().unwrap();
    *g = true;
    gate.1.notify_all();
}

async fn wait_gate_bounded_async(
    gate: Arc<(Mutex<bool>, Condvar)>,
    label: &'static str,
) {
    tokio::task::spawn_blocking(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut g = gate.0.lock().unwrap();
        while !*g {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for gate: {label}");
            let (next, _) = gate.1.wait_timeout(g, rem).unwrap();
            g = next;
        }
    })
    .await
    .expect("join gate wait");
}

struct DelayedReapSup {
    inner: UnixProcessSupervisor,
    release_reap: Arc<(Mutex<bool>, Condvar)>,
    reap_done: Arc<(Mutex<bool>, Condvar)>,
}

impl ProcessSupervisor for DelayedReapSup {
    fn probe_exit_no_reap(&self, pid: u32) -> WaitProbe {
        self.inner.probe_exit_no_reap(pid)
    }

    fn try_reap(&self, pid: u32) -> ReapProbe {
        if !*self.release_reap.0.lock().unwrap() {
            return ReapProbe::StillRunning;
        }
        let res = self.inner.try_reap(pid);
        if matches!(res, ReapProbe::Reaped(_) | ReapProbe::OwnershipLost) {
            signal_gate(&self.reap_done);
        }
        res
    }

    fn signal_group(&self, pgid: u32, signal: SignalKind) -> Result<(), i32> {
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

struct FailingStartDelayedCleanupRuntime {
    sup: Arc<DelayedReapSup>,
    release_reader: Arc<(Mutex<bool>, Condvar)>,
    reader_done: Arc<(Mutex<bool>, Condvar)>,
    observed_pid: Arc<Mutex<Option<u32>>>,
}

impl PtyRuntime for FailingStartDelayedCleanupRuntime {
    fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
        self.sup.clone()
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

    fn spawn_reader_thread(
        &self,
        label: &str,
        reader: PlatformPtyReader,
        cancel: Arc<PlatformCancel>,
        mailbox: Arc<WorkerMailbox>,
    ) -> std::io::Result<TimedThread> {
        let rel = Arc::clone(&self.release_reader);
        let done = Arc::clone(&self.reader_done);
        let inner = spawn_pty_reader_thread(label, reader, cancel, mailbox)?;
        TimedThread::spawn(format!("test-delay-rd-{label}"), move || {
            let _done_guard = GateGuard(done);
            let _ = inner.join_until(Instant::now() + Duration::from_secs(5));
            let (lock, cvar) = &*rel;
            let mut g = lock.lock().unwrap();
            while !*g {
                g = cvar.wait(g).unwrap();
            }
        })
    }

    fn spawn_lifecycle_thread(
        &self,
        _name: String,
        _body: Box<dyn FnOnce() + Send>,
    ) -> std::io::Result<std::thread::JoinHandle<()>> {
        Err(std::io::Error::other("simulated thread start failure"))
    }
}

#[test]
fn darwin_pgrp_classifier_handles_pid_counts_survivors_and_saturation() {
    // Case 1: One zombie leader (PID count = 1, NOT byte count) -> Empty.
    let saw_bytes = Cell::new(0usize);
    let res_leader_only = classify_darwin_pgrp_with(
        100,
        true,
        |buf_opt, buf_bytes| match buf_opt {
            None => 1,
            Some(buf) => {
                saw_bytes.set(buf_bytes);
                assert_eq!(buf_bytes, std::mem::size_of_val(buf));
                buf[0] = 100;
                1
            },
        },
        |pid| match pid {
            100 => DarwinPidProbe::Zombie,
            _ => unreachable!(),
        },
    );
    assert_eq!(res_leader_only, GroupState::Empty);
    assert!(saw_bytes.get() >= 33 * 4);

    // Case 1b: Single zombie leader with leader_exited = false -> Empty.
    let res_zombie_unflagged = classify_darwin_pgrp_with(
        100,
        false,
        |buf_opt, buf_bytes| match buf_opt {
            None => 1,
            Some(buf) => {
                assert_eq!(buf_bytes, std::mem::size_of_val(buf));
                buf[0] = 100;
                1
            },
        },
        |pid| match pid {
            100 => DarwinPidProbe::Zombie,
            _ => unreachable!(),
        },
    );
    assert_eq!(res_zombie_unflagged, GroupState::Empty);

    // Case 2: Leader (zombie) + 1 live survivor (PID count = 2 -> previously
    // truncated to 2 / 4 == 0!) -> MUST return Occupied.
    let res_survivor = classify_darwin_pgrp_with(
        100,
        true,
        |buf_opt, buf_bytes| match buf_opt {
            None => 2,
            Some(buf) => {
                assert_eq!(buf_bytes, std::mem::size_of_val(buf));
                buf[0] = 100;
                buf[1] = 101;
                2
            },
        },
        |pid| match pid {
            100 => DarwinPidProbe::Zombie,
            101 => DarwinPidProbe::Live,
            _ => unreachable!(),
        },
    );
    assert_eq!(res_survivor, GroupState::Occupied);

    // Case 3: Retry succeeds on second attempt after first fill saturates.
    let fill_attempts = Cell::new(0usize);
    let res_retry_ok = classify_darwin_pgrp_with(
        100,
        true,
        |buf_opt, buf_bytes| match buf_opt {
            None => 2,
            Some(buf) => {
                assert_eq!(buf_bytes, std::mem::size_of_val(buf));
                let n = fill_attempts.get() + 1;
                fill_attempts.set(n);
                if n == 1 {
                    buf.len() as i32
                } else {
                    buf[0] = 100;
                    buf[1] = 101;
                    2
                }
            },
        },
        |pid| match pid {
            101 => DarwinPidProbe::Live,
            _ => DarwinPidProbe::Zombie,
        },
    );
    assert_eq!(res_retry_ok, GroupState::Occupied);
    assert_eq!(fill_attempts.get(), 2);

    // Case 4: Persistent buffer saturation (filled_count == cap) -> Unknown.
    let res_sat = classify_darwin_pgrp_with(
        100,
        true,
        |buf_opt, _buf_bytes| match buf_opt {
            None => 4,
            Some(buf) => buf.len() as i32,
        },
        |_| DarwinPidProbe::Zombie,
    );
    assert!(matches!(res_sat, GroupState::Unknown(_)));

    // Case 5: Uninspectable survivor -> Unknown (never Empty).
    let res_unknown = classify_darwin_pgrp_with(
        100,
        true,
        |buf_opt, _| match buf_opt {
            None => 2,
            Some(buf) => {
                buf[0] = 100;
                buf[1] = 102;
                2
            },
        },
        |pid| match pid {
            102 => DarwinPidProbe::Unknown,
            _ => DarwinPidProbe::Zombie,
        },
    );
    assert!(matches!(res_unknown, GroupState::Unknown(_)));
}

#[tokio::test]
async fn injected_lifecycle_start_failure_keeps_owner_through_delayed_reap_and_helper()
 {
    let tmp = TempDir::new().expect("tempdir");
    let release_reap = Arc::new((Mutex::new(false), Condvar::new()));
    let _g_reap = GateGuard(Arc::clone(&release_reap));
    let reap_done = Arc::new((Mutex::new(false), Condvar::new()));
    let release_reader = Arc::new((Mutex::new(false), Condvar::new()));
    let _g_reader = GateGuard(Arc::clone(&release_reader));
    let reader_done = Arc::new((Mutex::new(false), Condvar::new()));
    let observed_pid = Arc::new(Mutex::new(None));
    let sup = Arc::new(DelayedReapSup {
        inner: UnixProcessSupervisor,
        release_reap: Arc::clone(&release_reap),
        reap_done: Arc::clone(&reap_done),
    });
    let mgr = SessionManager::with_runtime(
        &build_config(&tmp, &["--shutdown-timeout-ms", "150"]),
        Arc::new(FailingStartDelayedCleanupRuntime {
            sup,
            release_reader: Arc::clone(&release_reader),
            reader_done: Arc::clone(&reader_done),
            observed_pid: Arc::clone(&observed_pid),
        }),
    )
    .expect("manager");

    let start = Instant::now();
    let err = mgr
        .spawn_session(SpawnRequest {
            command: "/bin/sh".to_string(),
            args: Some(vec!["-c".to_string(), "sleep 10".to_string()]),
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
        .expect_err("failed lifecycle thread must return SpawnFailed");
    assert!(matches!(
        err,
        PtyError::SpawnFailed {
            phase: Some(ref p),
            ..
        } if p == "lifecycle_thread"
    ));
    assert!(
        start.elapsed() < Duration::from_millis(600),
        "bounded spawn failure must return promptly at cutoff"
    );
    assert!(mgr.list_sessions().await.is_empty());
    assert_eq!(mgr.slot_counts().unresolved_teardown_count, 1);

    // Release ONLY reap first and wait causally for terminal reap: unfinished
    // reader MUST keep slot charged.
    signal_gate(&release_reap);
    wait_gate_bounded_async(Arc::clone(&reap_done), "reap_done").await;
    assert_eq!(
        mgr.slot_counts().unresolved_teardown_count,
        1,
        "slot must remain charged while unfinished reader helper is still live"
    );

    // Now release reader helper: both reap and helper done -> charge = 0.
    signal_gate(&release_reader);
    wait_gate_bounded_async(Arc::clone(&reader_done), "reader_done").await;
    let deadline = Instant::now() + Duration::from_secs(2);
    while mgr.slot_counts().total() != 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0);
    let pid = observed_pid.lock().unwrap().expect("forked pid");
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, -1);
}

#[tokio::test]
async fn injected_lifecycle_start_failure_keeps_owner_through_helper_then_delayed_reap()
 {
    let tmp = TempDir::new().expect("tempdir");
    let release_reap = Arc::new((Mutex::new(false), Condvar::new()));
    let _g_reap = GateGuard(Arc::clone(&release_reap));
    let reap_done = Arc::new((Mutex::new(false), Condvar::new()));
    let release_reader = Arc::new((Mutex::new(false), Condvar::new()));
    let _g_reader = GateGuard(Arc::clone(&release_reader));
    let reader_done = Arc::new((Mutex::new(false), Condvar::new()));
    let observed_pid = Arc::new(Mutex::new(None));
    let sup = Arc::new(DelayedReapSup {
        inner: UnixProcessSupervisor,
        release_reap: Arc::clone(&release_reap),
        reap_done: Arc::clone(&reap_done),
    });
    let mgr = SessionManager::with_runtime(
        &build_config(&tmp, &["--shutdown-timeout-ms", "150"]),
        Arc::new(FailingStartDelayedCleanupRuntime {
            sup,
            release_reader: Arc::clone(&release_reader),
            reader_done: Arc::clone(&reader_done),
            observed_pid: Arc::clone(&observed_pid),
        }),
    )
    .expect("manager");

    let err = mgr
        .spawn_session(SpawnRequest {
            command: "/bin/sh".to_string(),
            args: Some(vec!["-c".to_string(), "sleep 10".to_string()]),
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
        .expect_err("failed lifecycle thread must return SpawnFailed");
    assert!(matches!(
        err,
        PtyError::SpawnFailed {
            phase: Some(ref p),
            ..
        } if p == "lifecycle_thread"
    ));
    assert_eq!(mgr.slot_counts().unresolved_teardown_count, 1);

    // Release ONLY reader helper first and wait causally for reader exit:
    // delayed reap MUST keep slot charged.
    signal_gate(&release_reader);
    wait_gate_bounded_async(Arc::clone(&reader_done), "reader_done").await;
    assert_eq!(
        mgr.slot_counts().unresolved_teardown_count,
        1,
        "slot must remain charged while child reap is still pending"
    );

    // Now release reap: both helper and reap done -> charge = 0.
    signal_gate(&release_reap);
    wait_gate_bounded_async(Arc::clone(&reap_done), "reap_done").await;
    let deadline = Instant::now() + Duration::from_secs(2);
    while mgr.slot_counts().total() != 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0);
    let pid = observed_pid.lock().unwrap().expect("forked pid");
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, -1);
}

#[tokio::test]
async fn handoff_cleanup_lifecycle_start_failure_preserves_unfinished_helper_signals()
 {
    struct HandoffCleanupFailRuntime {
        release_vt: Arc<(Mutex<bool>, Condvar)>,
        observed_pid: Arc<Mutex<Option<u32>>>,
    }
    impl PtyRuntime for HandoffCleanupFailRuntime {
        fn supervisor(&self) -> Arc<dyn ProcessSupervisor> {
            Arc::new(UnixProcessSupervisor)
        }
        fn spawn_vt_worker(
            &self,
            config: VtWorkerConfig,
        ) -> Result<TimedThread, PtyError> {
            let rel = Arc::clone(&self.release_vt);
            let inner = spawn_vt_worker_thread(config)?;
            TimedThread::spawn("test-delay-vt".to_string(), move || {
                let _ =
                    inner.join_until(Instant::now() + Duration::from_secs(5));
                let (lock, cvar) = &*rel;
                let mut g = lock.lock().unwrap();
                while !*g {
                    g = cvar.wait(g).unwrap();
                }
            })
            .map_err(|e| PtyError::Internal(e.to_string()))
        }
        fn spawn_child(
            &self,
            spec: LaunchSpec<'_>,
            cancel: &PlatformCancel,
        ) -> std::io::Result<SpawnOutcome> {
            let out = spawn_direct_unix_platform(spec, cancel)?;
            let pid = match out {
                SpawnOutcome::Live { pid, .. }
                | SpawnOutcome::ExitedFast { pid, .. } => pid,
                other => return Ok(other),
            };
            *self.observed_pid.lock().unwrap() = Some(pid);
            // Force `cleanup_child_and_helpers` while VT helper is blocked and
            // `spawn_lifecycle_thread` fails, while the child reaps quickly.
            Ok(SpawnOutcome::IndeterminateCleanupRequired {
                pid,
                verified_group: true,
                reason:
                    "simulated handoff cleanup with failing lifecycle start"
                        .to_string(),
                supervisor: None,
            })
        }
        fn spawn_lifecycle_thread(
            &self,
            _name: String,
            _body: Box<dyn FnOnce() + Send>,
        ) -> std::io::Result<std::thread::JoinHandle<()>> {
            Err(std::io::Error::other("simulated lifecycle start failure"))
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let release_vt = Arc::new((Mutex::new(false), Condvar::new()));
    let observed_pid = Arc::new(Mutex::new(None));
    let mgr = SessionManager::with_runtime(
        &build_config(&tmp, &["--shutdown-timeout-ms", "150"]),
        Arc::new(HandoffCleanupFailRuntime {
            release_vt: Arc::clone(&release_vt),
            observed_pid: Arc::clone(&observed_pid),
        }),
    )
    .expect("manager");

    let err = mgr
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
        .expect_err("handoff cleanup failure must return SpawnFailed");
    assert!(matches!(
        err,
        PtyError::SpawnFailed {
            phase: Some(ref p),
            ..
        } if p == "handoff"
    ));
    // Child reaped inline immediately, yet unfinished VT helper MUST keep the
    // permit charged in unresolved_teardown_count (not discarded!).
    assert_eq!(mgr.slot_counts().unresolved_teardown_count, 1);
    let pid = observed_pid.lock().unwrap().expect("child pid");
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, -1);

    // Release VT helper: now charge returns to 0.
    {
        let (lock, cvar) = &*release_vt;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while mgr.slot_counts().total() != 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.slot_counts().total(), 0);
}
