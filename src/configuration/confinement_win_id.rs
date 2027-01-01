//! Windows OS object identity (`FileIdInfo`) and native allow/deny path
//! equivalence helpers.

#[cfg(windows)]
use std::path::{Component, Path, PathBuf};

#[cfg(windows)]
use super::{
    compare_ordinal_ignore_case, is_dir_verified_case_insensitive,
    strip_windows_verbatim_for_comparison,
};

#[cfg(all(test, windows))]
std::thread_local! {
    static FILE_ID_FAULT_TARGET: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Tri-state outcome of comparing Windows `FileIdInfo` identity between two
/// paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsFileIdMatch {
    /// Both handles opened and yielded identical `(VolumeSerialNumber, FileId)`.
    Same,
    /// Both handles opened and yielded distinct `(VolumeSerialNumber, FileId)`.
    Different,
    /// Opening or querying `FileIdInfo` failed on at least one path; deny
    /// rules on present targets MUST fail closed on this outcome.
    Indeterminate,
}

/// Classifies a present-target Windows deny equality check from string
/// equivalence and tri-state `FileIdInfo` comparison (failing closed on
/// [`WindowsFileIdMatch::Indeterminate`]).
#[must_use]
pub const fn deny_match_from_file_id(
    string_eq: bool,
    file_id: WindowsFileIdMatch,
) -> bool {
    string_eq
        || matches!(
            file_id,
            WindowsFileIdMatch::Same | WindowsFileIdMatch::Indeterminate
        )
}

/// Compares native OS object identity via
/// `GetFileInformationByHandleEx(FileIdInfo)` (`VolumeSerialNumber` +
/// `FileId`), preserving open/query failures as
/// [`WindowsFileIdMatch::Indeterminate`].
#[cfg(windows)]
#[must_use]
pub fn windows_compare_file_id(a: &Path, b: &Path) -> WindowsFileIdMatch {
    let (Some(id_a), Some(id_b)) =
        (query_windows_file_id(a), query_windows_file_id(b))
    else {
        return WindowsFileIdMatch::Indeterminate;
    };
    if id_a == id_b {
        WindowsFileIdMatch::Same
    } else {
        WindowsFileIdMatch::Different
    }
}

/// Checks native OS object identity equality via
/// `GetFileInformationByHandleEx(FileIdInfo)` (`VolumeSerialNumber` +
/// `FileId`), returning `false` on indeterminate failures (appropriate for
/// fail-closed allow checks).
#[cfg(windows)]
#[must_use]
pub fn windows_same_file_id(a: &Path, b: &Path) -> bool {
    matches!(windows_compare_file_id(a, b), WindowsFileIdMatch::Same)
}

#[cfg(windows)]
fn query_windows_file_id(path: &Path) -> Option<(u64, [u8; 16])> {
    #[cfg(test)]
    if FILE_ID_FAULT_TARGET.with(|cell| {
        cell.borrow().as_deref().is_some_and(|target| {
            path.to_str()
                .and_then(strip_windows_verbatim_for_comparison)
                .is_some_and(|norm| compare_ordinal_ignore_case(&norm, target))
        })
    }) {
        return None;
    }

    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_INFO,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandleEx,
        OPEN_EXISTING,
    };

    let wide: Vec<u16> = OsStr::new(path.as_os_str())
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&raw mut info).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return None;
    }
    Some((info.VolumeSerialNumber, info.FileId.Identifier))
}

/// Checks exact allow-side path equality on Windows using strict
/// component-by-component correspondence plus native OS object identity
/// (`FileIdInfo`):
/// - Exact normalized comparison equality always succeeds.
/// - Non-exact equality requires identical component depth where every
///   differing component is natively case-equivalent
///   (`CompareStringOrdinal(..., bIgnoreCase=TRUE)`, never Unicode simple
///   folding) AND that differing component's containing directory is
///   positively proven case-insensitive (`FileCaseSensitiveInformation`).
/// - `FileIdInfo` equality is checked as an additional confirmation only and
///   NEVER authorizes a hard link in a different directory or under a
///   different filename.
#[cfg(windows)]
#[must_use]
pub fn windows_allow_path_eq(candidate: &Path, granted: &Path) -> bool {
    if candidate == granted {
        return true;
    }
    let (Some(c_str), Some(g_str)) = (candidate.to_str(), granted.to_str())
    else {
        return false;
    };
    let (Some(cn), Some(gn)) = (
        strip_windows_verbatim_for_comparison(c_str),
        strip_windows_verbatim_for_comparison(g_str),
    ) else {
        return false;
    };
    if cn == gn {
        return true;
    }

    let c_path = Path::new(&cn);
    let g_path = Path::new(&gn);
    let c_comps: Vec<Component<'_>> = c_path.components().collect();
    let g_comps: Vec<Component<'_>> = g_path.components().collect();
    if c_comps.len() != g_comps.len() {
        return false;
    }

    let mut cur_dir = PathBuf::new();
    for (cc, gc) in c_comps.into_iter().zip(g_comps) {
        match (cc, gc) {
            (Component::Prefix(cp), Component::Prefix(gp)) => {
                let (Some(cs), Some(gs)) =
                    (cp.as_os_str().to_str(), gp.as_os_str().to_str())
                else {
                    return false;
                };
                if !compare_ordinal_ignore_case(cs, gs) {
                    return false;
                }
                cur_dir.push(cp.as_os_str());
            },
            (Component::RootDir, Component::RootDir) => {
                cur_dir.push(Component::RootDir.as_os_str());
            },
            (Component::Normal(c_name), Component::Normal(g_name)) => {
                if c_name != g_name {
                    let (Some(cs), Some(gs)) =
                        (c_name.to_str(), g_name.to_str())
                    else {
                        return false;
                    };
                    if !compare_ordinal_ignore_case(cs, gs)
                        || !is_dir_verified_case_insensitive(&cur_dir)
                    {
                        return false;
                    }
                }
                cur_dir.push(c_name);
            },
            _ => return false,
        }
    }

    windows_same_file_id(candidate, granted)
}

/// Checks allow-side `cd-constraints` ancestry on Windows (`effective_cwd` at
/// or below `root`) using exact UTF-16 equality or verified case-insensitive
/// native OS identity (`FileIdInfo`).
#[cfg(windows)]
#[must_use]
pub fn windows_allow_path_at_or_below(
    effective_cwd: &Path,
    root: &Path,
) -> bool {
    let mut cur: Option<&Path> = Some(effective_cwd);
    while let Some(anc) = cur {
        if windows_allow_path_eq(anc, root) {
            return true;
        }
        let next = anc.parent();
        if next == cur {
            break;
        }
        cur = next;
    }
    false
}

/// Checks fail-safe deny-side path equality against a startup-anchored target
/// without probing `FileIdInfo` (used when target presence is evaluated
/// separately via prefix-verified runtime probing).
#[cfg(windows)]
#[must_use]
pub fn windows_deny_path_eq_anchored(candidate: &Path, target: &Path) -> bool {
    if candidate == target {
        return true;
    }
    if let (Some(cs), Some(ts)) = (candidate.to_str(), target.to_str()) {
        return compare_ordinal_ignore_case(cs, ts);
    }
    false
}

/// Checks fail-safe deny-side path equality against a verified-present target
/// (exact OR native ordinal case-insensitive OR tri-state `FileIdInfo`,
/// failing closed on `FileIdInfo` errors).
#[cfg(windows)]
#[must_use]
pub fn windows_deny_path_eq_present(
    candidate: &Path,
    present_target: &Path,
) -> bool {
    if windows_deny_path_eq_anchored(candidate, present_target) {
        return true;
    }
    deny_match_from_file_id(
        false,
        windows_compare_file_id(candidate, present_target),
    )
}

/// Checks fail-safe deny-side `cd-constraints` ancestry against a
/// startup-anchored root (exact OR native ordinal case-insensitive).
#[cfg(windows)]
#[must_use]
pub fn windows_deny_path_at_or_below_anchored(
    effective_cwd: &Path,
    root: &Path,
) -> bool {
    let mut cur: Option<&Path> = Some(effective_cwd);
    while let Some(anc) = cur {
        if windows_deny_path_eq_anchored(anc, root) {
            return true;
        }
        let next = anc.parent();
        if next == cur {
            break;
        }
        cur = next;
    }
    false
}

/// Checks fail-safe deny-side `cd-constraints` ancestry against a
/// verified-present root (exact OR native ordinal case-insensitive OR
/// tri-state `FileIdInfo`, failing closed on `FileIdInfo` errors).
#[cfg(windows)]
#[must_use]
pub fn windows_deny_path_at_or_below_present(
    effective_cwd: &Path,
    present_root: &Path,
) -> bool {
    let mut cur: Option<&Path> = Some(effective_cwd);
    while let Some(anc) = cur {
        if windows_deny_path_eq_present(anc, present_root) {
            return true;
        }
        let next = anc.parent();
        if next == cur {
            break;
        }
        cur = next;
    }
    false
}

#[cfg(all(test, windows))]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

    use clap::Parser;
    use tempfile::TempDir;

    use super::super::normalize_canonical_path;
    use super::{
        FILE_ID_FAULT_TARGET, WindowsFileIdMatch, windows_compare_file_id,
    };
    use crate::configuration::{
        CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR, Cli,
        ColorDepth, Configuration, SpawnAuthorizationRequest,
    };

    struct FileIdFaultGuard;

    impl FileIdFaultGuard {
        fn for_path(path: &Path) -> Self {
            let norm = normalize_canonical_path(
                fs::canonicalize(path).expect("canonicalize fault target"),
            )
            .expect("normalize fault target")
            .to_str()
            .expect("utf-8 fault target")
            .to_string();
            FILE_ID_FAULT_TARGET.with(|cell| {
                *cell.borrow_mut() = Some(norm);
            });
            Self
        }
    }

    impl Drop for FileIdFaultGuard {
        fn drop(&mut self) {
            FILE_ID_FAULT_TARGET.with(|cell| {
                *cell.borrow_mut() = None;
            });
        }
    }

    fn write_pe(path: &Path) {
        let mut pe = vec![0u8; 68];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        fs::write(path, &pe).expect("write PE");
    }

    #[test]
    fn windows_present_deny_file_id_query_failure_fails_closed_through_policy()
    {
        let tmp = TempDir::new().expect("tempdir");
        let repo = tmp.path().join("repo");
        let ok_dir = tmp.path().join("ok_dir");
        let forbidden_dir = tmp.path().join("forbidden_dir");
        fs::create_dir_all(&repo).expect("repo");
        fs::create_dir_all(&ok_dir).expect("ok_dir");
        fs::create_dir_all(&forbidden_dir).expect("forbidden_dir");

        let deny_exe = repo.join("deny_me.exe");
        let alias_exe = repo.join("alias.exe");
        let unrelated_exe = repo.join("unrelated.exe");
        let app_exe = repo.join("app.exe");
        let other_exe = repo.join("other.exe");
        write_pe(&deny_exe);
        fs::hard_link(&deny_exe, &alias_exe).expect("hard link");
        write_pe(&unrelated_exe);
        write_pe(&app_exe);
        write_pe(&other_exe);

        // 1) Direct production windows_compare_file_id controls.
        let deny_exe_norm = normalize_canonical_path(
            fs::canonicalize(&deny_exe).expect("canon deny_exe"),
        )
        .expect("norm deny_exe");
        assert_eq!(
            windows_compare_file_id(&deny_exe_norm, &alias_exe),
            WindowsFileIdMatch::Same
        );
        assert_eq!(
            windows_compare_file_id(&deny_exe_norm, &unrelated_exe),
            WindowsFileIdMatch::Different
        );
        {
            let _fault = FileIdFaultGuard::for_path(&deny_exe);
            assert_eq!(
                windows_compare_file_id(&deny_exe_norm, &unrelated_exe),
                WindowsFileIdMatch::Indeterminate
            );
        }

        let mut env = BTreeMap::new();
        env.insert("Path".to_string(), repo.display().to_string());
        env.insert(
            CONFIGURATION_DIRECTORY_ENVVAR.to_string(),
            tmp.path().display().to_string(),
        );
        env.insert(
            CACHE_DIRECTORY_ENVVAR.to_string(),
            tmp.path().display().to_string(),
        );

        let load = |name: &str, toml: &str| {
            let p = tmp.path().join(name);
            fs::write(&p, toml).expect("write toml");
            let opts = Cli::try_parse_from([
                "intuitor",
                "--allow-command",
                "--allow-arguments",
                "--allow-cd",
                "--config",
                p.to_str().unwrap(),
            ])
            .expect("cli")
            .into_serve_options();
            Configuration::load_with_context(&opts, &repo, &env, true)
                .expect("load")
        };

        let auth = |cfg: &Configuration,
                    cmd: &str,
                    args: Option<&[String]>,
                    cwd: Option<&Path>| {
            cfg.confinement
                .authorize(&SpawnAuthorizationRequest {
                    command: cmd,
                    args,
                    cwd,
                    env: None,
                    color_depth: ColorDepth::Truecolor,
                    term: None,
                })
                .is_ok()
        };

        // 2) Production ConfinementPolicy path for present command deny
        //    (command-only + multi-predicate conjunction control).
        let cfg_cmd_only = load(
            "cmd_only.toml",
            &format!(
                "[[deny-commands]]\ncommand = '{}'\n",
                deny_exe.display()
            ),
        );
        let cfg_cmd_args = load(
            "cmd_args.toml",
            &format!(
                "[[deny-commands]]\ncommand = '{}'\nargument-regex = '^--only$'\n",
                deny_exe.display()
            ),
        );
        assert!(auth(
            &cfg_cmd_only,
            unrelated_exe.to_str().unwrap(),
            None,
            None
        ));
        assert!(!auth(
            &cfg_cmd_only,
            alias_exe.to_str().unwrap(),
            None,
            None
        ));

        // 3) Production ConfinementPolicy path for present cd-constraints deny.
        let cfg_cd = load(
            "cd_deny.toml",
            &format!(
                "[[deny-commands]]\ncommand = 'app'\ncd-constraints = ['{}']\n",
                forbidden_dir.display()
            ),
        );
        assert!(auth(&cfg_cd, "app", None, Some(&ok_dir)));
        assert!(!auth(&cfg_cd, "app", None, Some(&forbidden_dir)));
        assert!(auth(&cfg_cd, "other", None, Some(&forbidden_dir)));

        // Inject deterministic target-scoped FileIdInfo query failures:
        // - faulting `deny_exe` fails closed on distinct unrelated_exe for
        //   command-only deny while preserving multi-predicate arg control;
        // - faulting `forbidden_dir` fails closed on distinct ok_dir for
        //   matching command `app` while preserving unblocked `other` (whose
        //   `app` startup_path_target comparison does not hit the fault).
        let only_arg = vec!["--only".to_string()];
        let safe_arg = vec!["--safe".to_string()];
        {
            let _fault = FileIdFaultGuard::for_path(&deny_exe);
            assert!(
                !auth(
                    &cfg_cmd_only,
                    unrelated_exe.to_str().unwrap(),
                    None,
                    None
                ),
                "present command deny must fail closed on FileIdInfo error"
            );
            assert!(
                auth(
                    &cfg_cmd_args,
                    unrelated_exe.to_str().unwrap(),
                    Some(&safe_arg),
                    None,
                ),
                "multi-predicate command deny must preserve non-matching arg"
            );
            assert!(
                !auth(
                    &cfg_cmd_args,
                    unrelated_exe.to_str().unwrap(),
                    Some(&only_arg),
                    None,
                ),
                "multi-predicate command deny must fail closed when arg matches"
            );
        }
        {
            let _fault = FileIdFaultGuard::for_path(&forbidden_dir);
            assert!(
                !auth(&cfg_cd, "app", None, Some(&ok_dir)),
                "present cd-constraints deny must fail closed on FileIdInfo error"
            );
            assert!(
                auth(&cfg_cd, "other", None, Some(&ok_dir)),
                "present cd-constraints deny must preserve command conjunction"
            );
        }
    }
}
