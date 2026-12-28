//! Startup compilation helpers for execution confinement grants and deny
//! rules.

use std::fs;
use std::path::{Path, PathBuf};

use super::ConfigurationError;
use super::cli::ServeOptions;
use super::confinement::{
    AllowCommandMatcher, AllowGrant, ArgumentsPolicy, DenyArgumentsMatcher,
    DenyCommandMatcher, DenyRule, DirectoryPolicy, EnvironmentPolicy,
};
use super::confinement_env::{
    canonicalize_existing_directory, compile_full_match_regex,
    compile_full_match_regex_with_case, has_path_separator, path_contains_nul,
    resolve_bare_in_baseline_path,
};
use super::confinement_win::{
    AllowRegex, DualRegex, is_windows_device_or_reserved_path,
    is_windows_drive_relative, normalize_canonical_path,
};
use super::file::{AllowCommandRule, DenyCommandRule};

/// Compiles the CLI grant unit, validating contradictory flags even when no
/// command grant flag is enabled.
///
/// # Errors
///
/// Returns [`ConfigurationError::InvalidPolicy`] on contradictory flags,
/// invalid regex syntax, or invalid directory constraints.
pub(super) fn compile_cli_grant(
    cli: &ServeOptions,
    startup_cwd: &Path,
) -> Result<Option<AllowGrant>, ConfigurationError> {
    let command_count = usize::from(cli.allow_command)
        + usize::from(cli.command_regex.is_some())
        + usize::from(cli.command_path_regex.is_some());
    if command_count > 1 {
        return Err(ConfigurationError::InvalidPolicy(
            "--allow-command, --command-regex, and --command-path-regex are \
             mutually exclusive"
                .to_string(),
        ));
    }
    let directory = compile_directory_policy(
        cli.allow_cd,
        &cli.cd_constraint,
        startup_cwd,
        "CLI",
    )?;
    let arguments = compile_arguments_policy(
        cli.allow_arguments,
        cli.arguments_regex.as_deref(),
        "CLI",
    )?;
    let environment = compile_environment_policy(
        cli.allow_envvar_assignment,
        cli.envvar_regex.as_deref(),
        "CLI",
    )?;
    let command = if cli.allow_command {
        AllowCommandMatcher::Any
    } else if let Some(pattern) = &cli.command_regex {
        let compiled = AllowRegex::compile("--command-regex", pattern)?;
        AllowCommandMatcher::BareRegex(compiled)
    } else if let Some(pattern) = &cli.command_path_regex {
        let compiled = AllowRegex::compile("--command-path-regex", pattern)?;
        AllowCommandMatcher::PathRegex(compiled)
    } else {
        return Ok(None);
    };
    Ok(Some(AllowGrant {
        label: "CLI grant".to_string(),
        command,
        arguments,
        directory,
        environment,
    }))
}

/// Compiles one `[[allow-commands]]` TOML rule into a self-contained grant.
///
/// # Errors
///
/// Returns [`ConfigurationError::InvalidPolicy`] on malformed rule fields.
pub(super) fn compile_allow_rule(
    index: usize,
    rule: &AllowCommandRule,
    startup_cwd: &Path,
) -> Result<AllowGrant, ConfigurationError> {
    let label = format!("allow-commands[{index}]");
    let count = usize::from(rule.command.is_some())
        + usize::from(rule.command_path.is_some())
        + usize::from(rule.command_regex.is_some())
        + usize::from(rule.command_path_regex.is_some());
    if count != 1 {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label} must specify exactly one of command, command-path, \
             command-regex, or command-path-regex"
        )));
    }
    let command = if let Some(bare) = &rule.command {
        validate_bare_literal(&label, bare)?;
        AllowCommandMatcher::BareExact(bare.clone())
    } else if let Some(raw_path) = &rule.command_path {
        let canonical =
            canonicalize_startup_command_path(&label, raw_path, startup_cwd)?;
        AllowCommandMatcher::PathExact(canonical)
    } else if let Some(pattern) = &rule.command_regex {
        let compiled = AllowRegex::compile(&label, pattern)?;
        AllowCommandMatcher::BareRegex(compiled)
    } else if let Some(pattern) = &rule.command_path_regex {
        let compiled = AllowRegex::compile(&label, pattern)?;
        AllowCommandMatcher::PathRegex(compiled)
    } else {
        unreachable!("count == 1 verified above")
    };
    let arguments = compile_arguments_policy(
        rule.allow_arguments,
        rule.arguments_regex.as_deref(),
        &label,
    )?;
    let directory = compile_directory_policy(
        rule.allow_cd,
        &rule.cd_constraints,
        startup_cwd,
        &label,
    )?;
    let environment = compile_environment_policy(
        rule.allow_envvar_assignment,
        rule.envvar_regex.as_deref(),
        &label,
    )?;
    Ok(AllowGrant {
        label,
        command,
        arguments,
        directory,
        environment,
    })
}

/// Compiles one `[[deny-commands]]` TOML rule, binding trusted baseline
/// `PATH` targets for exact bare rules at startup.
///
/// # Errors
///
/// Returns [`ConfigurationError::InvalidPolicy`] on malformed rule fields.
pub(super) fn compile_deny_rule(
    index: usize,
    rule: &DenyCommandRule,
    startup_cwd: &Path,
    baseline_path: Option<&str>,
) -> Result<DenyRule, ConfigurationError> {
    let label = format!("deny-commands[{index}]");
    let count = usize::from(rule.command.is_some())
        + usize::from(rule.command_path.is_some())
        + usize::from(rule.command_regex.is_some())
        + usize::from(rule.command_path_regex.is_some());
    if count != 1 {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label} must specify exactly one of command, command-path, \
             command-regex, or command-path-regex"
        )));
    }
    let command = if let Some(bare) = &rule.command {
        validate_bare_literal(&label, bare)?;
        let startup_path_target =
            resolve_bare_in_baseline_path(bare, baseline_path)
                .map_err(ConfigurationError::InvalidPolicy)?
                .map(|r| r.executable);
        DenyCommandMatcher::BareExact {
            literal: bare.clone(),
            startup_path_target,
        }
    } else if let Some(raw_path) = &rule.command_path {
        let canonical =
            canonicalize_startup_command_path(&label, raw_path, startup_cwd)?;
        DenyCommandMatcher::PathExact(canonical)
    } else if let Some(pattern) = &rule.command_regex {
        let compiled = DualRegex::compile(&label, pattern)?;
        DenyCommandMatcher::BareRegex(compiled)
    } else if let Some(pattern) = &rule.command_path_regex {
        let compiled = DualRegex::compile(&label, pattern)?;
        DenyCommandMatcher::PathRegex(compiled)
    } else {
        unreachable!("count == 1 verified above")
    };
    if rule.argument_regex.is_some() && rule.arguments_regex.is_some() {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: argument-regex and arguments-regex are mutually \
             exclusive"
        )));
    }
    let arguments = if let Some(pattern) = &rule.argument_regex {
        let compiled = compile_full_match_regex(&label, pattern)?;
        DenyArgumentsMatcher::PerToken {
            pattern: pattern.clone(),
            compiled,
        }
    } else if let Some(pattern) = &rule.arguments_regex {
        let compiled = compile_full_match_regex(&label, pattern)?;
        DenyArgumentsMatcher::Joined {
            pattern: pattern.clone(),
            compiled,
        }
    } else {
        DenyArgumentsMatcher::Any
    };
    let mut cd_constraints = Vec::with_capacity(rule.cd_constraints.len());
    for raw in &rule.cd_constraints {
        cd_constraints.push(
            canonicalize_existing_directory(raw, Some(startup_cwd))
                .map_err(ConfigurationError::InvalidPolicy)?,
        );
    }
    let envvar_regex = match &rule.envvar_regex {
        Some(pattern) => Some(DualRegex::compile(&label, pattern)?),
        None => None,
    };
    Ok(DenyRule {
        label,
        command,
        arguments,
        cd_constraints,
        envvar_regex,
    })
}

fn validate_bare_literal(
    label: &str,
    literal: &str,
) -> Result<(), ConfigurationError> {
    if literal.is_empty() || literal.contains('\0') {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: command must be non-empty without NUL bytes"
        )));
    }
    if has_path_separator(literal) {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: bare command '{literal}' must not contain path \
             separators or drive prefixes (use command-path instead)"
        )));
    }
    if cfg!(windows) && is_windows_device_or_reserved_path(literal) {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: bare command '{literal}' is a reserved Win32 device name"
        )));
    }
    Ok(())
}

fn canonicalize_startup_command_path(
    label: &str,
    raw: &Path,
    startup_cwd: &Path,
) -> Result<PathBuf, ConfigurationError> {
    if path_contains_nul(raw) {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: command-path must not contain NUL bytes"
        )));
    }
    let raw_str = raw.to_str().ok_or_else(|| {
        ConfigurationError::InvalidPolicy(format!(
            "{label}: command-path must be valid UTF-8"
        ))
    })?;
    if cfg!(windows) {
        if is_windows_drive_relative(raw_str) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "{label}: drive-relative Windows command-path '{raw_str}' is \
                 refused"
            )));
        }
        if is_windows_device_or_reserved_path(raw_str) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "{label}: Win32 device or reserved command-path '{raw_str}' \
                 is refused"
            )));
        }
    }
    if !has_path_separator(raw_str) {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: command-path '{raw_str}' must contain a path separator"
        )));
    }
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        startup_cwd.join(raw)
    };
    let canonical = fs::canonicalize(&joined).map_err(|source| {
        ConfigurationError::InvalidPolicy(format!(
            "{label}: cannot canonicalize command-path '{raw_str}': {source}"
        ))
    })?;
    normalize_canonical_path(canonical).map_err(|reason| {
        ConfigurationError::InvalidPolicy(format!("{label}: {reason}"))
    })
}

fn compile_directory_policy(
    allow_cd: bool,
    constraints: &[PathBuf],
    startup_cwd: &Path,
    label: &str,
) -> Result<DirectoryPolicy, ConfigurationError> {
    if allow_cd && !constraints.is_empty() {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: allow-cd and cd-constraint(s) are mutually exclusive"
        )));
    }
    if allow_cd {
        return Ok(DirectoryPolicy::Unconstrained);
    }
    if constraints.is_empty() {
        return Ok(DirectoryPolicy::Disabled);
    }
    let mut roots = Vec::with_capacity(constraints.len());
    for raw in constraints {
        roots.push(
            canonicalize_existing_directory(raw, Some(startup_cwd))
                .map_err(ConfigurationError::InvalidPolicy)?,
        );
    }
    Ok(DirectoryPolicy::Constrained(roots))
}

fn compile_arguments_policy(
    allow_arguments: bool,
    arguments_regex: Option<&str>,
    label: &str,
) -> Result<ArgumentsPolicy, ConfigurationError> {
    if allow_arguments && arguments_regex.is_some() {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: allow-arguments and arguments-regex are mutually \
             exclusive"
        )));
    }
    if let Some(pattern) = arguments_regex {
        let compiled = compile_full_match_regex(label, pattern)?;
        return Ok(ArgumentsPolicy::Regex {
            pattern: pattern.to_string(),
            compiled,
        });
    }
    if allow_arguments {
        Ok(ArgumentsPolicy::AllowUnconstrained)
    } else {
        Ok(ArgumentsPolicy::Disabled)
    }
}

fn compile_environment_policy(
    allow_assignment: bool,
    envvar_regex: Option<&str>,
    label: &str,
) -> Result<EnvironmentPolicy, ConfigurationError> {
    if allow_assignment && envvar_regex.is_some() {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: allow-envvar-assignment and envvar-regex are mutually \
             exclusive"
        )));
    }
    if let Some(pattern) = envvar_regex {
        let compiled =
            compile_full_match_regex_with_case(label, pattern, cfg!(windows))?;
        return Ok(EnvironmentPolicy::Regex {
            pattern: pattern.to_string(),
            compiled,
        });
    }
    if allow_assignment {
        Ok(EnvironmentPolicy::AllowUnconstrained)
    } else {
        Ok(EnvironmentPolicy::Disabled)
    }
}
