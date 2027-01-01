//! Forward component-by-component startup path resolution and prefix-verified
//! runtime deny path probing for deferred confinement targets.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use super::ConfigurationError;
use super::confinement_env::path_contains_nul;
use super::confinement_win::{
    has_embedded_windows_drive_component, is_windows_device_or_reserved_path,
    is_windows_drive_relative, is_windows_prefix_component,
    is_windows_root_relative, normalize_canonical_path,
};
#[cfg(windows)]
use super::confinement_win::{
    windows_deny_path_at_or_below_anchored,
    windows_deny_path_at_or_below_present, windows_deny_path_eq_anchored,
    windows_deny_path_eq_present,
};

/// Compiled path-bearing policy target storing both the startup-resolved
/// canonical anchor and the startup-joined configured spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPolicyPath {
    /// Startup-resolved canonical anchor (frozen for allow; primary for deny).
    pub anchored: PathBuf,
    /// Startup-joined original spelling (`raw` if absolute, else
    /// `startup_cwd.join(raw)`).
    pub configured: PathBuf,
}

/// Outcome of prefix-verified runtime probing of a `[[deny-commands]]` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeDenyProbe {
    /// Verified genuinely absent by forward prefix walk (every existing
    /// ancestor resolved cleanly to a directory and the first missing
    /// component returned `NotFound` from `symlink_metadata`).
    Absent,
    /// All components exist and canonicalized cleanly to a normalized UTF-8
    /// path.
    Present(PathBuf),
    /// Non-absent lookup failure (dangling intermediate or leaf symlink /
    /// junction, `PermissionDenied`, `ELOOP`, `NotADirectory`, non-UTF-8, or
    /// non-round-tripping Windows target): callers MUST fail closed.
    Indeterminate,
}

/// Resolves a startup path-bearing `command` / `--command-constraint` literal
/// or `--cd-constraint` / `cd-constraints` directory via forward
/// component-by-component validation before any collapsing join or whole-path
/// `fs::canonicalize`.
///
/// # Errors
///
/// Returns [`ConfigurationError::InvalidPolicy`] on syntax errors, NUL bytes,
/// non-UTF-8, Windows drive-relative/root-relative/device paths, dangling
/// symlinks/junctions at leaf or ancestor, `..` traversing missing or
/// non-directory segments, non-directory existing ancestors, non-directory
/// existing `cd-constraints`, or indeterminate metadata errors.
pub(super) fn resolve_startup_policy_path(
    label: &str,
    raw: &Path,
    startup_cwd: &Path,
    require_dir_if_exists: bool,
) -> Result<ResolvedPolicyPath, ConfigurationError> {
    if raw.as_os_str().is_empty() {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: policy path must not be empty"
        )));
    }
    if path_contains_nul(raw) {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: policy path must not contain NUL bytes"
        )));
    }
    let raw_str = raw.to_str().ok_or_else(|| {
        ConfigurationError::InvalidPolicy(format!(
            "{label}: policy path must be valid UTF-8"
        ))
    })?;
    if cfg!(windows) {
        if is_windows_drive_relative(raw_str) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "{label}: drive-relative Windows path '{raw_str}' is refused"
            )));
        }
        if is_windows_root_relative(raw_str) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "{label}: root-relative Windows path '{raw_str}' without \
                 drive or UNC prefix is refused"
            )));
        }
        if is_windows_device_or_reserved_path(raw_str) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "{label}: Win32 device or reserved path '{raw_str}' is refused"
            )));
        }
        if has_embedded_windows_drive_component(raw_str) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "{label}: Windows path '{raw_str}' contains an embedded \
                 drive-prefix segment"
            )));
        }
    }

    let trailing_dir_hint = has_trailing_directory_syntax(raw_str);
    if !require_dir_if_exists && trailing_dir_hint {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: command path '{raw_str}' uses directory syntax and \
             cannot reference an executable"
        )));
    }
    let (mut raw_prefix, configured, rest) =
        split_initial_anchor(label, raw, startup_cwd)?;

    let mut missing_tail: Option<PathBuf> = None;
    for comp in rest {
        match comp {
            Component::CurDir => {
                if missing_tail.is_none() {
                    ensure_existing_dir(label, &raw_prefix, raw_str)?;
                }
            },
            Component::ParentDir => {
                if missing_tail.is_some() {
                    return Err(ConfigurationError::InvalidPolicy(format!(
                        "{label}: cannot traverse '..' through non-existent \
                         path segment in '{raw_str}'"
                    )));
                }
                ensure_existing_dir(label, &raw_prefix, raw_str)?;
                let next_raw = raw_prefix.join("..");
                let canon = fs::canonicalize(&next_raw).map_err(|source| {
                    ConfigurationError::InvalidPolicy(format!(
                        "{label}: cannot resolve parent traversal in \
                         '{raw_str}': {source}"
                    ))
                })?;
                ensure_existing_dir(label, &canon, raw_str)?;
                let _ = normalize_canonical_path(canon).map_err(|reason| {
                    ConfigurationError::InvalidPolicy(format!(
                        "{label}: {reason}"
                    ))
                })?;
                raw_prefix = next_raw;
            },
            Component::Normal(name) => {
                if is_unsafe_normal_component(name) {
                    return Err(ConfigurationError::InvalidPolicy(format!(
                        "{label}: path component '{}' in '{raw_str}' is a \
                         disallowed prefix-bearing segment",
                        Path::new(name).display()
                    )));
                }
                if let Some(ref mut final_path) = missing_tail {
                    final_path.push(name);
                    continue;
                }
                ensure_existing_dir(label, &raw_prefix, raw_str)?;
                let next_raw = raw_prefix.join(name);
                match fs::symlink_metadata(&next_raw) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        let canon_prefix = canonicalize_and_normalize(
                            label,
                            &raw_prefix,
                            raw_str,
                        )?;
                        let mut final_path = canon_prefix;
                        final_path.push(name);
                        missing_tail = Some(final_path);
                    },
                    Err(err) => {
                        return Err(ConfigurationError::InvalidPolicy(
                            format!(
                                "{label}: cannot inspect path component in \
                                 '{raw_str}': {err}"
                            ),
                        ));
                    },
                    Ok(_) => {
                        let _ = canonicalize_and_normalize(
                            label, &next_raw, raw_str,
                        )?;
                        raw_prefix = next_raw;
                    },
                }
            },
            Component::RootDir | Component::Prefix(_) => {
                return Err(ConfigurationError::InvalidPolicy(format!(
                    "{label}: unexpected root or prefix component in \
                     '{raw_str}'"
                )));
            },
        }
    }

    let anchored = match missing_tail {
        Some(final_path) => {
            let final_str = final_path.to_str().ok_or_else(|| {
                ConfigurationError::InvalidPolicy(format!(
                    "{label}: resolved path is not valid UTF-8"
                ))
            })?;
            if cfg!(windows) && is_windows_device_or_reserved_path(final_str) {
                return Err(ConfigurationError::InvalidPolicy(format!(
                    "{label}: resolved Windows path '{final_str}' is a \
                     disallowed device or reserved path"
                )));
            }
            final_path
        },
        None => {
            let canon =
                canonicalize_and_normalize(label, &raw_prefix, raw_str)?;
            if require_dir_if_exists || trailing_dir_hint {
                ensure_existing_dir(label, &canon, raw_str)?;
            }
            canon
        },
    };

    if !anchored.is_absolute() || !configured.is_absolute() {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: resolved policy path for '{raw_str}' is not absolute"
        )));
    }

    Ok(ResolvedPolicyPath {
        anchored,
        configured,
    })
}

/// Probes an absolute deny path (`anchored` or `configured`) forward from its
/// root using `fs::symlink_metadata` and `fs::canonicalize` at each component
/// so dangling intermediate links are never misclassified as genuinely absent.
#[must_use]
pub(super) fn probe_runtime_deny_path(path: &Path) -> RuntimeDenyProbe {
    if cfg!(windows)
        && path
            .to_str()
            .is_none_or(has_embedded_windows_drive_component)
    {
        return RuntimeDenyProbe::Indeterminate;
    }
    let mut comps = path.components();
    let mut raw_prefix = PathBuf::new();

    if cfg!(windows) {
        match (comps.next(), comps.next()) {
            (Some(Component::Prefix(p)), Some(Component::RootDir)) => {
                raw_prefix.push(p.as_os_str());
                raw_prefix.push(Component::RootDir.as_os_str());
            },
            _ => return RuntimeDenyProbe::Indeterminate,
        }
    } else {
        match comps.next() {
            Some(Component::RootDir) => {
                raw_prefix.push(Component::RootDir.as_os_str());
            },
            _ => return RuntimeDenyProbe::Indeterminate,
        }
    }

    if !is_valid_canonical_dir(&raw_prefix) {
        return RuntimeDenyProbe::Indeterminate;
    }

    for comp in comps {
        match comp {
            Component::CurDir => {
                if !is_existing_dir(&raw_prefix) {
                    return RuntimeDenyProbe::Indeterminate;
                }
            },
            Component::ParentDir => {
                if !is_existing_dir(&raw_prefix) {
                    return RuntimeDenyProbe::Indeterminate;
                }
                let next_raw = raw_prefix.join("..");
                if !is_valid_canonical_dir(&next_raw) {
                    return RuntimeDenyProbe::Indeterminate;
                }
                raw_prefix = next_raw;
            },
            Component::Normal(name) => {
                if is_unsafe_normal_component(name)
                    || !is_existing_dir(&raw_prefix)
                {
                    return RuntimeDenyProbe::Indeterminate;
                }
                let next_raw = raw_prefix.join(name);
                match fs::symlink_metadata(&next_raw) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        return RuntimeDenyProbe::Absent;
                    },
                    Err(_) => return RuntimeDenyProbe::Indeterminate,
                    Ok(_) => {
                        let Ok(canon) = fs::canonicalize(&next_raw) else {
                            return RuntimeDenyProbe::Indeterminate;
                        };
                        if normalize_canonical_path(canon).is_err() {
                            return RuntimeDenyProbe::Indeterminate;
                        }
                        raw_prefix = next_raw;
                    },
                }
            },
            Component::RootDir | Component::Prefix(_) => {
                return RuntimeDenyProbe::Indeterminate;
            },
        }
    }

    let Ok(canon) = fs::canonicalize(&raw_prefix) else {
        return RuntimeDenyProbe::Indeterminate;
    };
    let Ok(norm) = normalize_canonical_path(canon) else {
        return RuntimeDenyProbe::Indeterminate;
    };
    if !norm.is_absolute() {
        return RuntimeDenyProbe::Indeterminate;
    }
    RuntimeDenyProbe::Present(norm)
}

fn has_trailing_directory_syntax(raw_str: &str) -> bool {
    if raw_str == "." || raw_str == ".." {
        return true;
    }
    if raw_str.ends_with('/')
        || raw_str.ends_with("/.")
        || raw_str.ends_with("/..")
    {
        return true;
    }
    if cfg!(windows)
        && (raw_str.ends_with('\\')
            || raw_str.ends_with("\\.")
            || raw_str.ends_with("\\.."))
    {
        return true;
    }
    false
}

fn is_unsafe_normal_component(name: &OsStr) -> bool {
    if cfg!(windows) {
        if name.to_str().is_none_or(is_windows_prefix_component) {
            return true;
        }
        let mut sub = Path::new(name).components();
        if !matches!(
            (sub.next(), sub.next()),
            (Some(Component::Normal(_)), None)
        ) {
            return true;
        }
    }
    false
}

fn split_initial_anchor<'a>(
    label: &str,
    raw: &'a Path,
    startup_cwd: &Path,
) -> Result<(PathBuf, PathBuf, Vec<Component<'a>>), ConfigurationError> {
    let raw_str = raw.to_string_lossy();
    let mut comps: Vec<Component<'a>> = raw.components().collect();
    if raw.is_absolute() {
        let mut root = PathBuf::new();
        if cfg!(windows) {
            if comps.len() < 2
                || !matches!(comps[0], Component::Prefix(_))
                || !matches!(comps[1], Component::RootDir)
            {
                return Err(ConfigurationError::InvalidPolicy(format!(
                    "{label}: Windows path '{raw_str}' lacks a valid drive \
                     or UNC root"
                )));
            }
            root.push(comps[0].as_os_str());
            root.push(comps[1].as_os_str());
            comps.drain(..2);
        } else {
            if comps.is_empty() || !matches!(comps[0], Component::RootDir) {
                return Err(ConfigurationError::InvalidPolicy(format!(
                    "{label}: absolute path '{raw_str}' lacks root component"
                )));
            }
            root.push(comps[0].as_os_str());
            comps.drain(..1);
        }
        let canon_root = canonicalize_and_normalize(label, &root, &raw_str)?;
        ensure_existing_dir(label, &canon_root, &raw_str)?;
        Ok((root, raw.to_path_buf(), comps))
    } else {
        Ok((startup_cwd.to_path_buf(), startup_cwd.join(raw), comps))
    }
}

fn ensure_existing_dir(
    label: &str,
    path: &Path,
    raw_str: &str,
) -> Result<(), ConfigurationError> {
    let meta = fs::metadata(path).map_err(|source| {
        ConfigurationError::InvalidPolicy(format!(
            "{label}: cannot stat directory component '{}' for '{raw_str}': \
             {source}",
            path.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: path component '{}' in '{raw_str}' is not a directory",
            path.display()
        )));
    }
    Ok(())
}

fn canonicalize_and_normalize(
    label: &str,
    path: &Path,
    raw_str: &str,
) -> Result<PathBuf, ConfigurationError> {
    let canon = fs::canonicalize(path).map_err(|source| {
        ConfigurationError::InvalidPolicy(format!(
            "{label}: cannot resolve path component '{}' in '{raw_str}': \
             {source}",
            path.display()
        ))
    })?;
    normalize_canonical_path(canon).map_err(|reason| {
        ConfigurationError::InvalidPolicy(format!("{label}: {reason}"))
    })
}

fn is_existing_dir(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn is_valid_canonical_dir(path: &Path) -> bool {
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    if !is_existing_dir(&canon) {
        return false;
    }
    normalize_canonical_path(canon).is_ok()
}

pub(super) fn deny_path_eq_anchored(candidate: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        windows_deny_path_eq_anchored(candidate, target)
    }
    #[cfg(not(windows))]
    {
        candidate == target
    }
}

pub(super) fn deny_path_eq_present(
    candidate: &Path,
    present_target: &Path,
) -> bool {
    #[cfg(windows)]
    {
        windows_deny_path_eq_present(candidate, present_target)
    }
    #[cfg(not(windows))]
    {
        candidate == present_target
    }
}

fn deny_path_at_or_below_anchored(effective_cwd: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        windows_deny_path_at_or_below_anchored(effective_cwd, root)
    }
    #[cfg(not(windows))]
    {
        effective_cwd.starts_with(root)
    }
}

fn deny_path_at_or_below_present(
    effective_cwd: &Path,
    present_root: &Path,
) -> bool {
    #[cfg(windows)]
    {
        windows_deny_path_at_or_below_present(effective_cwd, present_root)
    }
    #[cfg(not(windows))]
    {
        effective_cwd.starts_with(present_root)
    }
}

/// Evaluates a deferred-capable `[[deny-commands]]` path target against
/// `canonical_exec`, checking the startup-anchored target and current targets
/// of both `anchored` and `configured` spellings (failing closed on
/// indeterminate probes).
pub(super) fn deny_resolved_path_matches(
    canonical_exec: &Path,
    target: &ResolvedPolicyPath,
) -> bool {
    if deny_path_eq_anchored(canonical_exec, &target.anchored) {
        return true;
    }
    match probe_runtime_deny_path(&target.anchored) {
        RuntimeDenyProbe::Present(cur) => {
            if deny_path_eq_present(canonical_exec, &cur) {
                return true;
            }
        },
        RuntimeDenyProbe::Indeterminate => return true,
        RuntimeDenyProbe::Absent => {},
    }
    if target.configured != target.anchored {
        match probe_runtime_deny_path(&target.configured) {
            RuntimeDenyProbe::Present(cur) => {
                if deny_path_eq_present(canonical_exec, &cur) {
                    return true;
                }
            },
            RuntimeDenyProbe::Indeterminate => return true,
            RuntimeDenyProbe::Absent => {},
        }
    }
    false
}

/// Evaluates a deferred-capable `[[deny-commands]]` `cd-constraints` root
/// against `effective_cwd` (including descendants), checking both `anchored`
/// and `configured` spellings and failing closed on indeterminate probes.
pub(super) fn deny_resolved_cd_matches(
    effective_cwd: &Path,
    root: &ResolvedPolicyPath,
) -> bool {
    if deny_path_at_or_below_anchored(effective_cwd, &root.anchored) {
        return true;
    }
    match probe_runtime_deny_path(&root.anchored) {
        RuntimeDenyProbe::Present(cur) => {
            if deny_path_at_or_below_present(effective_cwd, &cur) {
                return true;
            }
        },
        RuntimeDenyProbe::Indeterminate => return true,
        RuntimeDenyProbe::Absent => {},
    }
    if root.configured != root.anchored {
        match probe_runtime_deny_path(&root.configured) {
            RuntimeDenyProbe::Present(cur) => {
                if deny_path_at_or_below_present(effective_cwd, &cur) {
                    return true;
                }
            },
            RuntimeDenyProbe::Indeterminate => return true,
            RuntimeDenyProbe::Absent => {},
        }
    }
    false
}
