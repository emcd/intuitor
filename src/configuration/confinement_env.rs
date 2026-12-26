//! Environment, path, and regex validation helpers for execution confinement.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use regex::{Regex, RegexBuilder};

use super::{ColorDepth, ConfigurationError};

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

/// Reports whether a command token contains an OS path separator.
#[must_use]
pub fn has_path_separator(value: &str) -> bool {
    value.contains('/') || (cfg!(windows) && value.contains('\\'))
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
    if pattern.contains('\0') {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{context} regex must not contain NUL bytes"
        )));
    }
    let anchored = format!(r"\A(?:{pattern})\z");
    RegexBuilder::new(&anchored)
        .multi_line(false)
        .dot_matches_new_line(false)
        .build()
        .map_err(|source| {
            ConfigurationError::InvalidPolicy(format!(
                "invalid regex for {context}: {source}"
            ))
        })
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
        if seen_inherits.iter().any(|existing| existing == name) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "duplicate --inherit-envvar name: '{name}'"
            )));
        }
        seen_inherits.push(name.clone());
    }
    let mut assigns = BTreeMap::new();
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
        if seen_inherits.iter().any(|existing| existing == name) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "--inherit-envvar and --assign-envvar collide on '{name}'"
            )));
        }
        if assigns.contains_key(name) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "duplicate --assign-envvar name: '{name}'"
            )));
        }
        assigns.insert(name.clone(), value.clone());
    }
    let mut resolved = if clear_environment {
        let mut filtered = BTreeMap::new();
        for name in &seen_inherits {
            if let Some(value) = ambient.get(name) {
                filtered.insert(name.clone(), value.clone());
            }
        }
        filtered
    } else {
        ambient.clone()
    };
    for (name, value) in assigns {
        resolved.insert(name, value);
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
            env.insert("TERM".to_string(), "xterm-256color".to_string());
            env.insert("COLORTERM".to_string(), "truecolor".to_string());
        },
        ColorDepth::Color256 => {
            env.insert("TERM".to_string(), "xterm-256color".to_string());
            env.remove("COLORTERM");
        },
        ColorDepth::Color16 => {
            env.insert("TERM".to_string(), "xterm".to_string());
            env.remove("COLORTERM");
        },
    }
    if let Some(term) = typed_term {
        env.insert("TERM".to_string(), term.to_string());
    }
}

/// Canonicalizes an existing directory relative to `base` (when relative) and
/// verifies UTF-8 representability.
///
/// # Errors
///
/// Returns a descriptive reason string on NUL bytes, non-directory, failed
/// canonicalization, or non-UTF-8 canonical path.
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
    if canonical.to_str().is_none() {
        return Err("canonical directory path is not valid UTF-8".to_string());
    }
    Ok(canonical)
}

/// Resolves a bare command name strictly against absolute existing directory
/// entries in `baseline_path` (ignoring empty and relative entries).
///
/// Returns `Ok(Some(canonical_path))` when an executable regular file is
/// found and its canonical path is valid UTF-8, `Ok(None)` when not found, or
/// `Err(reason)` when the resolved executable's canonical path is non-UTF-8.
pub fn resolve_bare_in_baseline_path(
    command: &str,
    baseline_path: Option<&str>,
) -> Result<Option<PathBuf>, String> {
    let Some(path_var) = baseline_path else {
        return Ok(None);
    };
    if path_var.is_empty() {
        return Ok(None);
    }
    let separator = if cfg!(windows) { ';' } else { ':' };
    for entry in path_var.split(separator) {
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
        if canonical.to_str().is_none() {
            return Err(
                "canonical executable path is not valid UTF-8".to_string()
            );
        }
        return Ok(Some(canonical));
    }
    Ok(None)
}

/// Resolves a path-bearing command against `effective_cwd` and canonicalizes
/// it to an existing executable regular file with a valid UTF-8 path.
///
/// # Errors
///
/// Returns a descriptive reason string on NUL bytes, missing/non-executable
/// file, failed canonicalization, or non-UTF-8 canonical path.
pub fn resolve_path_bearing_executable(
    command: &str,
    effective_cwd: &Path,
) -> Result<PathBuf, String> {
    let raw = Path::new(command);
    if path_contains_nul(raw) {
        return Err("command path must not contain NUL bytes".to_string());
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
    if canonical.to_str().is_none() {
        return Err("canonical executable path is not valid UTF-8".to_string());
    }
    Ok(canonical)
}

/// Reports whether `path` refers to an existing executable regular file.
#[must_use]
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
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
