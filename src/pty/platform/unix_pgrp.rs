//! Unix process-group membership inspection (Linux `/proc`, Darwin `libproc`,
//! and conservative fallback on other Unix targets).

#[cfg(target_os = "macos")]
use std::ffi::c_int;
use std::io;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::ptr;

use super::super::GroupState;

/// Inspects live membership of `pgid` on the active Unix target.
#[cfg(target_os = "linux")]
pub(super) fn inspect_unix_process_group(
    pgid: u32,
    leader_pid: u32,
    leader_exited: bool,
) -> GroupState {
    classify_proc_dir(Path::new("/proc"), pgid, leader_pid, leader_exited)
}

/// Classifies tri-state process-group membership by scanning a Linux-format
/// `proc_root` directory. Preserves any directory-entry error, unreadable
/// numeric PID stat (other than `NotFound`), or unparsable `stat` record as
/// [`GroupState::Unknown`] unless a live non-zombie member proves
/// [`GroupState::Occupied`].
#[must_use]
pub fn classify_proc_dir(
    proc_root: &std::path::Path,
    pgid: u32,
    leader_pid: u32,
    leader_exited: bool,
) -> GroupState {
    let entries = match std::fs::read_dir(proc_root) {
        Ok(it) => it,
        Err(err) => {
            return GroupState::Unknown(format!(
                "cannot read {}: {err}",
                proc_root.display()
            ));
        },
    };
    let mut saw_any_proc = false;
    let mut uncertainty: Option<String> = None;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                uncertainty.get_or_insert_with(|| {
                    format!("proc directory entry error: {err}")
                });
                continue;
            },
        };
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        saw_any_proc = true;
        if leader_exited && pid == leader_pid {
            continue;
        }
        let stat_path = proc_root.join(name_str).join("stat");
        let content = match std::fs::read_to_string(&stat_path) {
            Ok(s) => s,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                uncertainty.get_or_insert_with(|| {
                    format!("failed reading {}: {err}", stat_path.display())
                });
                continue;
            },
        };
        let Some((state_ch, proc_pgid)) = parse_proc_stat(&content) else {
            uncertainty.get_or_insert_with(|| {
                format!("unparsable proc stat record: {}", stat_path.display())
            });
            continue;
        };
        if proc_pgid == pgid as i32 && state_ch != 'Z' && state_ch != 'X' {
            return GroupState::Occupied;
        }
    }
    if !saw_any_proc {
        return GroupState::Unknown(format!(
            "no process entries visible in {}",
            proc_root.display()
        ));
    }
    if let Some(reason) = uncertainty {
        return GroupState::Unknown(reason);
    }
    GroupState::Empty
}

/// Process state probe result for Darwin `proc_pidinfo(PROC_PIDTBSDINFO)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DarwinPidProbe {
    /// Non-zombie live process.
    Live,
    /// Zombie process (`SZOMB`).
    Zombie,
    /// Process exited concurrently (`ESRCH`).
    Exited,
    /// Probe failed or returned incomplete/denied data.
    Unknown,
}

/// Classifies Darwin `proc_listpgrppids` results where `list_pids` receives
/// `buffersize` in **bytes** and returns a **PID count** (`-1` on error),
/// retrying on buffer saturation (`count >= cap`) and preserving uncertainty
/// as [`GroupState::Unknown`].
pub fn classify_darwin_pgrp_with<L, P>(
    leader_pid: u32,
    leader_exited: bool,
    mut list_pids: L,
    mut probe_pid: P,
) -> GroupState
where
    L: FnMut(Option<&mut [i32]>, usize) -> i32,
    P: FnMut(i32) -> DarwinPidProbe,
{
    const MAX_RETRIES: usize = 3;
    let pid_size = std::mem::size_of::<i32>();
    let mut pids: Vec<i32> = Vec::new();
    let mut count: usize = 0;
    let mut saturated = false;

    for attempt in 0..MAX_RETRIES {
        let estimated = list_pids(None, 0);
        if estimated < 0 {
            return GroupState::Unknown(
                "proc_listpgrppids count query failed".to_string(),
            );
        }
        if estimated == 0 {
            return GroupState::Empty;
        }
        // Apple's `proc_listpgrppids` returns a PID count (already divided by
        // `sizeof(int)`), while `buffersize` is passed in bytes.
        let cap = (estimated as usize)
            .saturating_add(32usize << attempt)
            .min((i32::MAX as usize) / pid_size);
        pids.resize(cap, 0);
        let buf_bytes = cap * pid_size;
        let filled_count = list_pids(Some(&mut pids), buf_bytes);
        if filled_count < 0 {
            return GroupState::Unknown(
                "proc_listpgrppids fill query failed".to_string(),
            );
        }
        let n = filled_count as usize;
        if n >= cap {
            saturated = true;
            continue;
        }
        count = n;
        saturated = false;
        break;
    }

    if saturated {
        return GroupState::Unknown(
            "proc_listpgrppids buffer saturated across retries".to_string(),
        );
    }

    let mut uncertainty = false;
    for &raw_pid in &pids[..count] {
        if raw_pid <= 0 {
            continue;
        }
        if leader_exited && raw_pid as u32 == leader_pid {
            continue;
        }
        match probe_pid(raw_pid) {
            DarwinPidProbe::Live => return GroupState::Occupied,
            DarwinPidProbe::Zombie | DarwinPidProbe::Exited => {},
            DarwinPidProbe::Unknown => uncertainty = true,
        }
    }
    if uncertainty {
        GroupState::Unknown(
            "proc_pidinfo returned incomplete or denied status".to_string(),
        )
    } else {
        GroupState::Empty
    }
}

#[cfg(target_os = "macos")]
pub(super) fn inspect_unix_process_group(
    pgid: u32,
    leader_pid: u32,
    leader_exited: bool,
) -> GroupState {
    classify_darwin_pgrp_with(
        leader_pid,
        leader_exited,
        |buf_opt, buf_bytes| unsafe {
            let ptr =
                buf_opt.map_or(ptr::null_mut(), |s| s.as_mut_ptr().cast());
            libc::proc_listpgrppids(
                pgid as libc::pid_t,
                ptr,
                buf_bytes.min(c_int::MAX as usize) as c_int,
            )
        },
        |raw_pid| {
            let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
            let info_size = std::mem::size_of::<libc::proc_bsdinfo>() as c_int;
            let rc = unsafe {
                libc::proc_pidinfo(
                    raw_pid,
                    libc::PROC_PIDTBSDINFO,
                    0,
                    (&raw mut info).cast(),
                    info_size,
                )
            };
            if rc == info_size {
                if info.pbi_status == libc::SZOMB {
                    DarwinPidProbe::Zombie
                } else {
                    DarwinPidProbe::Live
                }
            } else if rc == 0 {
                let errno =
                    io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == libc::ESRCH {
                    DarwinPidProbe::Exited
                } else {
                    DarwinPidProbe::Unknown
                }
            } else {
                DarwinPidProbe::Unknown
            }
        },
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn inspect_unix_process_group(
    pgid: u32,
    _leader_pid: u32,
    _leader_exited: bool,
) -> GroupState {
    let rc = unsafe { libc::killpg(pgid as libc::pid_t, 0) };
    if rc != 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == libc::ESRCH {
            return GroupState::Empty;
        }
        return GroupState::Unknown(format!(
            "killpg(0) returned errno {errno}"
        ));
    }
    GroupState::Unknown(
        "live-member distinction unavailable on this Unix target".into(),
    )
}

fn parse_proc_stat(content: &str) -> Option<(char, i32)> {
    let close_paren = content.rfind(')')?;
    let rest = content.get(close_paren + 2..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let _ppid = fields.next()?;
    let pgrp = fields.next()?.parse::<i32>().ok()?;
    Some((state, pgrp))
}
