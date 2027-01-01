//! Environment, path, and regex validation helpers for execution confinement.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use regex::{Regex, RegexBuilder};

use super::confinement_win::{
    find_env_key, has_windows_drive_prefix,
    is_windows_device_or_reserved_path, is_windows_drive_relative,
    is_windows_root_relative, normalize_canonical_path, remove_env_var,
    upsert_env_var,
};
#[cfg(windows)]
use super::confinement_win::{
    has_native_pe_extension, is_dir_verified_case_insensitive,
    is_native_pe_executable, is_windows_absolute_path,
};
use super::{ColorDepth, ConfigurationError};

/// Resolved bare command executable plus whether the entire searched baseline
/// `PATH` prefix up through and including the winning directory was positively
/// verified case-insensitive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBareExecutable {
    /// Verified canonical (and Windows comparison-normalized) executable path.
    pub executable: PathBuf,
    /// Canonical baseline `PATH` directory where the executable was found.
    pub matched_path_dir: PathBuf,
    /// `true` ONLY on Windows when EVERY searched baseline `PATH` directory up
    /// through and including `matched_path_dir` was positively verified
    /// case-insensitive (no preceding case-sensitive or uncertain directory
    /// could have caused a case variant to fall through to a different
    /// executable). Always `false` on Unix.
    pub search_prefix_verified_ci: bool,
}

/// Validates a POSIX environment variable name (`[A-Za-z_][A-Za-z0-9_]*`).
#[must_use]
pub fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Validates an environment variable value (no NUL or ASCII control chars
/// other than horizontal tab `0x09`).
#[must_use]
pub fn is_valid_env_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (!byte.is_ascii_control() && byte != 0))
}

/// Validates the typed `term` spawn parameter (`^[A-Za-z0-9._+-]{1,64}$`).
#[must_use]
pub fn is_valid_term(term: &str) -> bool {
    if term.is_empty() || term.len() > 64 {
        return false;
    }
    term.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'.' | b'_' | b'+' | b'-')
    })
}

/// Reports whether a command token is path-bearing (contains `/` on Unix, or
/// `/`, `\`, or a drive prefix `C:` on Windows).
#[must_use]
pub fn has_path_separator(value: &str) -> bool {
    value.contains('/')
        || (cfg!(windows)
            && (value.contains('\\') || has_windows_drive_prefix(value)))
}

/// Reports whether a path contains an embedded NUL byte.
#[must_use]
pub fn path_contains_nul(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().contains('\0')
    }
}

/// Compiles a full-match regular expression (`\A(?:<pattern>)\z`) with
/// `multi_line(false)` and `dot_matches_new_line(false)`.
///
/// # Errors
///
/// Returns [`ConfigurationError::InvalidPolicy`] if the pattern fails to
/// compile.
pub fn compile_full_match_regex(
    context: &str,
    pattern: &str,
) -> Result<Regex, ConfigurationError> {
    compile_full_match_regex_with_case(context, pattern, false)
}

/// Compiles a full-match regular expression (`\A(?:<pattern>)\z`) with
/// configurable outer `case_insensitive` mode.
///
/// # Errors
///
/// Returns [`ConfigurationError::InvalidPolicy`] if the pattern fails to
/// compile.
pub fn compile_full_match_regex_with_case(
    context: &str,
    pattern: &str,
    case_insensitive: bool,
) -> Result<Regex, ConfigurationError> {
    if pattern.contains('\0') {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{context} regex must not contain NUL bytes"
        )));
    }
    let anchored = format!(r"\A(?:{pattern})\z");
    RegexBuilder::new(&anchored)
        .multi_line(false)
        .dot_matches_new_line(false)
        .case_insensitive(case_insensitive)
        .build()
        .map_err(|source| {
            ConfigurationError::InvalidPolicy(format!(
                "invalid regex for {context}: {source}"
            ))
        })
}

fn env_names_equal(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// Validates and merges startup baseline environment inputs from ambient
/// environment, `--clear-environment`, `--inherit-envvar`, and
/// `--assign-envvar`.
///
/// # Errors
///
/// Returns [`ConfigurationError::InvalidPolicy`] on invalid names, invalid
/// control bytes, duplicate keys, or inherit/assign collisions.
pub fn build_baseline_environment(
    ambient: &BTreeMap<String, String>,
    clear_environment: bool,
    raw_inherits: &[String],
    raw_assigns: &[(String, String)],
) -> Result<BTreeMap<String, String>, ConfigurationError> {
    let mut seen_inherits: Vec<String> =
        Vec::with_capacity(raw_inherits.len());
    for name in raw_inherits {
        if !is_valid_env_name(name) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "invalid --inherit-envvar name: '{name}'"
            )));
        }
        if seen_inherits
            .iter()
            .any(|existing| env_names_equal(existing, name))
        {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "duplicate --inherit-envvar name: '{name}'"
            )));
        }
        seen_inherits.push(name.clone());
    }
    let mut assigns: Vec<(String, String)> =
        Vec::with_capacity(raw_assigns.len());
    for (name, value) in raw_assigns {
        if !is_valid_env_name(name) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "invalid --assign-envvar name: '{name}'"
            )));
        }
        if !is_valid_env_value(value) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "invalid control character in --assign-envvar value for \
                 '{name}'"
            )));
        }
        if seen_inherits
            .iter()
            .any(|existing| env_names_equal(existing, name))
        {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "--inherit-envvar and --assign-envvar collide on '{name}'"
            )));
        }
        if assigns
            .iter()
            .any(|(existing, _)| env_names_equal(existing, name))
        {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "duplicate --assign-envvar name: '{name}'"
            )));
        }
        assigns.push((name.clone(), value.clone()));
    }
    let mut resolved = if clear_environment {
        let mut filtered = BTreeMap::new();
        for name in &seen_inherits {
            if let Some(actual_key) = find_env_key(ambient, name)
                && let Some(value) = ambient.get(actual_key)
            {
                upsert_env_var(
                    &mut filtered,
                    actual_key.to_string(),
                    value.clone(),
                );
            }
        }
        filtered
    } else if cfg!(windows) {
        let mut deduped = BTreeMap::new();
        for (k, v) in ambient {
            upsert_env_var(&mut deduped, k.clone(), v.clone());
        }
        deduped
    } else {
        ambient.clone()
    };
    for (name, value) in assigns {
        upsert_env_var(&mut resolved, name, value);
    }
    Ok(resolved)
}

/// Parses CLI `--assign-envvar NAME=VALUE` entries into `(name, value)` pairs.
///
/// # Errors
///
/// Returns [`ConfigurationError::InvalidPolicy`] when an entry lacks `=`.
pub fn parse_assign_envvars(
    entries: &[String],
) -> Result<Vec<(String, String)>, ConfigurationError> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some((name, value)) = entry.split_once('=') else {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "--assign-envvar must use NAME=VALUE syntax: '{entry}'"
            )));
        };
        out.push((name.to_string(), value.to_string()));
    }
    Ok(out)
}

/// Applies `color_depth` and optional typed `term` defaults onto a baseline
/// child environment.
pub fn apply_terminal_env_defaults(
    env: &mut BTreeMap<String, String>,
    color_depth: ColorDepth,
    typed_term: Option<&str>,
) {
    match color_depth {
        ColorDepth::Truecolor => {
            upsert_env_var(
                env,
                "TERM".to_string(),
                "xterm-256color".to_string(),
            );
            upsert_env_var(
                env,
                "COLORTERM".to_string(),
                "truecolor".to_string(),
            );
        },
        ColorDepth::Color256 => {
            upsert_env_var(
                env,
                "TERM".to_string(),
                "xterm-256color".to_string(),
            );
            remove_env_var(env, "COLORTERM");
        },
        ColorDepth::Color16 => {
            upsert_env_var(env, "TERM".to_string(), "xterm".to_string());
            remove_env_var(env, "COLORTERM");
        },
    }
    if let Some(term) = typed_term {
        upsert_env_var(env, "TERM".to_string(), term.to_string());
    }
}

/// Canonicalizes an existing directory relative to `base` (when relative),
/// enforcing Windows drive-relative/device rejection, comparison normalization,
/// round-trip verification, and UTF-8 representability.
///
/// # Errors
///
/// Returns a descriptive reason string on NUL bytes, drive-relative or device
/// paths, non-directory, failed canonicalization/round-trip, or non-UTF-8
/// canonical path.
pub fn canonicalize_existing_directory(
    raw: &Path,
    base: Option<&Path>,
) -> Result<PathBuf, String> {
    if raw.as_os_str().is_empty() {
        return Err("directory path must not be empty".to_string());
    }
    if path_contains_nul(raw) {
        return Err("directory path must not contain NUL bytes".to_string());
    }
    if cfg!(windows)
        && let Some(raw_str) = raw.to_str()
    {
        if is_windows_drive_relative(raw_str) {
            return Err(format!(
                "drive-relative Windows directory path '{raw_str}' is refused"
            ));
        }
        if is_windows_root_relative(raw_str) {
            return Err(format!(
                "root-relative Windows directory path '{raw_str}' without \
                 drive or UNC prefix is refused"
            ));
        }
        if is_windows_device_or_reserved_path(raw_str) {
            return Err(format!(
                "Win32 device or reserved path '{raw_str}' is refused"
            ));
        }
    }
    let joined = match (raw.is_absolute(), base) {
        (true, _) | (false, None) => raw.to_path_buf(),
        (false, Some(origin)) => origin.join(raw),
    };
    let canonical = fs::canonicalize(&joined).map_err(|source| {
        format!(
            "cannot canonicalize directory '{}': {source}",
            raw.display()
        )
    })?;
    let meta = fs::metadata(&canonical).map_err(|source| {
        format!("cannot stat directory '{}': {source}", canonical.display())
    })?;
    if !meta.is_dir() {
        return Err(format!("path '{}' is not a directory", raw.display()));
    }
    normalize_canonical_path(canonical)
}

/// Resolves a bare command name strictly against absolute existing directory
/// entries in `baseline_path` (ignoring empty and relative entries).
///
/// On Windows, splits on `;`, strips optional surrounding quotes, ignores
/// empty/relative/drive-relative entries, probes `<name>` (when already
/// `.exe`/`.com`) or `<name>.exe` then `<name>.com`, and validates genuine PE
/// magic headers (`MZ` + `PE\0\0`).
///
/// # Errors
///
/// Returns `Err(reason)` if a matched executable's canonical path is non-UTF-8
/// or fails Windows round-trip verification.
pub fn resolve_bare_in_baseline_path(
    command: &str,
    baseline_path: Option<&str>,
) -> Result<Option<ResolvedBareExecutable>, String> {
    if cfg!(windows) && is_windows_device_or_reserved_path(command) {
        return Err(format!(
            "Win32 reserved device name '{command}' is refused"
        ));
    }
    let Some(path_var) = baseline_path else {
        return Ok(None);
    };
    if path_var.is_empty() {
        return Ok(None);
    }

    #[cfg(windows)]
    {
        let mut prefix_all_verified_ci = true;
        for raw_entry in path_var.split(';') {
            let trimmed = raw_entry.trim();
            let entry = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            if entry.is_empty() || !is_windows_absolute_path(entry) {
                continue;
            }
            let dir = Path::new(entry);
            let Ok(dir_meta) = fs::metadata(dir) else {
                prefix_all_verified_ci = false;
                continue;
            };
            if !dir_meta.is_dir() {
                prefix_all_verified_ci = false;
                continue;
            }
            let Ok(canonical_dir_raw) = fs::canonicalize(dir) else {
                prefix_all_verified_ci = false;
                continue;
            };
            let Ok(canonical_dir) =
                normalize_canonical_path(canonical_dir_raw)
            else {
                prefix_all_verified_ci = false;
                continue;
            };
            if !is_dir_verified_case_insensitive(&canonical_dir) {
                prefix_all_verified_ci = false;
            }
            let candidates: Vec<String> =
                if has_native_pe_extension(Path::new(command)) {
                    vec![command.to_string()]
                } else {
                    vec![format!("{command}.exe"), format!("{command}.com")]
                };
            for cand_name in candidates {
                let candidate = dir.join(&cand_name);
                if !is_native_pe_executable(&candidate) {
                    continue;
                }
                let Ok(canonical_raw) = fs::canonicalize(&candidate) else {
                    continue;
                };
                if !is_native_pe_executable(&canonical_raw) {
                    continue;
                }
                let executable = normalize_canonical_path(canonical_raw)?;
                return Ok(Some(ResolvedBareExecutable {
                    executable,
                    matched_path_dir: canonical_dir,
                    search_prefix_verified_ci: prefix_all_verified_ci,
                }));
            }
        }
        Ok(None)
    }

    #[cfg(not(windows))]
    {
        for entry in path_var.split(':') {
            if entry.is_empty() {
                continue;
            }
            let dir = Path::new(entry);
            if !dir.is_absolute() {
                continue;
            }
            let Ok(dir_meta) = fs::metadata(dir) else {
                continue;
            };
            if !dir_meta.is_dir() {
                continue;
            }
            let candidate = dir.join(command);
            if !is_executable_file(&candidate) {
                continue;
            }
            let Ok(canonical) = fs::canonicalize(&candidate) else {
                continue;
            };
            if !is_executable_file(&canonical) {
                continue;
            }
            let executable = normalize_canonical_path(canonical)?;
            let matched_path_dir =
                fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
            return Ok(Some(ResolvedBareExecutable {
                executable,
                matched_path_dir,
                search_prefix_verified_ci: false,
            }));
        }
        Ok(None)
    }
}

/// Resolves a path-bearing command against `effective_cwd` and canonicalizes
/// it to an existing executable regular file with a valid UTF-8 path (and on
/// Windows, native PE validation plus round-trip verification).
///
/// # Errors
///
/// Returns a descriptive reason string on NUL bytes, Windows drive-relative or
/// device paths, missing/non-executable/non-PE file, failed canonicalization,
/// or non-UTF-8 canonical path.
pub fn resolve_path_bearing_executable(
    command: &str,
    effective_cwd: &Path,
) -> Result<PathBuf, String> {
    let raw = Path::new(command);
    if path_contains_nul(raw) {
        return Err("command path must not contain NUL bytes".to_string());
    }
    if cfg!(windows) {
        if is_windows_drive_relative(command) {
            return Err(format!(
                "drive-relative Windows command path '{command}' is refused"
            ));
        }
        if is_windows_root_relative(command) {
            return Err(format!(
                "root-relative Windows command path '{command}' without drive \
                 or UNC prefix is refused"
            ));
        }
        if is_windows_device_or_reserved_path(command) {
            return Err(format!(
                "Win32 device or reserved command path '{command}' is refused"
            ));
        }
    }
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        effective_cwd.join(raw)
    };
    let canonical = fs::canonicalize(&joined).map_err(|source| {
        format!("cannot resolve executable '{command}': {source}")
    })?;
    if !is_executable_file(&canonical) {
        return Err(format!(
            "resolved path '{}' is not an executable file",
            canonical.display()
        ));
    }
    normalize_canonical_path(canonical)
}

/// Reports whether `path` refers to an existing executable regular file (POSIX
/// executable bit on Unix; `.exe`/`.com` + `MZ`/`PE\0\0` header on Windows).
#[must_use]
pub fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(windows)]
    {
        is_native_pe_executable(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::metadata(path).is_ok_and(|meta| meta.is_file())
    }
}

/// Validates injective argument tokens prior to joining with `" "` under
/// `arguments-regex`.
///
/// # Errors
///
/// Returns a descriptive reason string if any token is empty or contains ASCII
/// control characters, `0x7F`, or ASCII whitespace.
pub fn validate_injective_tokens(args: &[String]) -> Result<(), String> {
    for (index, token) in args.iter().enumerate() {
        if token.is_empty() {
            return Err(format!(
                "argument at index {index} must not be empty under \
                 arguments-regex"
            ));
        }
        for byte in token.bytes() {
            if byte.is_ascii_control() || byte == 0x7F {
                return Err(format!(
                    "argument at index {index} contains disallowed control \
                     byte 0x{byte:02x}"
                ));
            }
            if byte.is_ascii_whitespace() {
                return Err(format!(
                    "argument at index {index} contains disallowed whitespace \
                     byte 0x{byte:02x} under arguments-regex"
                ));
            }
        }
    }
    Ok(())
}
