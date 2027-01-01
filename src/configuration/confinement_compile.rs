//! Startup compilation helpers for execution confinement grants and deny
//! rules.

use std::path::{Path, PathBuf};

use super::ConfigurationError;
use super::cli::ServeOptions;
use super::confinement::{
    AllowCommandMatcher, AllowGrant, ArgumentsPolicy, CommandLiteral,
    DenyArgumentsMatcher, DenyCommandMatcher, DenyRule, DirectoryPolicy,
    EnvironmentPolicy,
};
use super::confinement_env::{
    compile_full_match_regex, compile_full_match_regex_with_case,
    has_path_separator, resolve_bare_in_baseline_path,
};
use super::confinement_path::{
    ResolvedPolicyPath, resolve_startup_policy_path,
};
use super::confinement_win::{
    DualRegex, has_windows_drive_prefix, is_windows_device_or_reserved_path,
    is_windows_drive_relative, is_windows_root_relative,
};
use super::file::{AllowCommandRule, DenyCommandRule};

/// Compiles the CLI grant unit, validating contradictory flags even when no
/// command grant flag is enabled.
///
/// # Errors
///
/// Returns [`ConfigurationError::InvalidPolicy`] on contradictory flags,
/// invalid regex syntax, or invalid command/directory constraints.
pub(super) fn compile_cli_grant(
    cli: &ServeOptions,
    startup_cwd: &Path,
) -> Result<Option<AllowGrant>, ConfigurationError> {
    if cli.allow_command && !cli.command_constraint.is_empty() {
        return Err(ConfigurationError::InvalidPolicy(
            "--allow-command and --command-constraint are mutually exclusive"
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
    } else if !cli.command_constraint.is_empty() {
        let mut literals = Vec::with_capacity(cli.command_constraint.len());
        for (idx, raw) in cli.command_constraint.iter().enumerate() {
            let label = format!("--command-constraint[{idx}]");
            literals.push(compile_allow_command_literal(
                &label,
                raw,
                startup_cwd,
            )?);
        }
        AllowCommandMatcher::ExactList(literals)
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
    let literal =
        compile_allow_command_literal(&label, &rule.command, startup_cwd)?;
    let command = AllowCommandMatcher::ExactList(vec![literal]);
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
/// `PATH` targets for bare rules and deferred dual-spelling paths for
/// path-bearing rules at startup.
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
    let command = compile_deny_command_literal(
        &label,
        &rule.command,
        startup_cwd,
        baseline_path,
    )?;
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
        cd_constraints.push(resolve_startup_policy_path(
            &label,
            raw,
            startup_cwd,
            true,
        )?);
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

fn compile_allow_command_literal(
    label: &str,
    raw: &str,
    startup_cwd: &Path,
) -> Result<CommandLiteral, ConfigurationError> {
    validate_command_literal_common(label, raw)?;
    if has_path_separator(raw) {
        let resolved = resolve_startup_policy_path(
            label,
            Path::new(raw),
            startup_cwd,
            false,
        )?;
        Ok(CommandLiteral::Path(resolved.anchored))
    } else {
        Ok(CommandLiteral::Bare(raw.to_string()))
    }
}

fn compile_deny_command_literal(
    label: &str,
    raw: &str,
    startup_cwd: &Path,
    baseline_path: Option<&str>,
) -> Result<DenyCommandMatcher, ConfigurationError> {
    validate_command_literal_common(label, raw)?;
    if has_path_separator(raw) {
        let resolved: ResolvedPolicyPath = resolve_startup_policy_path(
            label,
            Path::new(raw),
            startup_cwd,
            false,
        )?;
        Ok(DenyCommandMatcher::PathExact(resolved))
    } else {
        let startup_path_target =
            resolve_bare_in_baseline_path(raw, baseline_path)
                .map_err(ConfigurationError::InvalidPolicy)?
                .map(|r| r.executable);
        Ok(DenyCommandMatcher::BareExact {
            literal: raw.to_string(),
            startup_path_target,
        })
    }
}

fn validate_command_literal_common(
    label: &str,
    literal: &str,
) -> Result<(), ConfigurationError> {
    if literal.is_empty() || literal.contains('\0') {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: command must be non-empty without NUL bytes"
        )));
    }
    if literal == "." || literal == ".." {
        return Err(ConfigurationError::InvalidPolicy(format!(
            "{label}: command '{literal}' uses directory syntax and cannot \
             reference an executable"
        )));
    }
    if cfg!(windows) {
        if is_windows_drive_relative(literal) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "{label}: drive-relative Windows command '{literal}' is \
                 refused"
            )));
        }
        if is_windows_root_relative(literal) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "{label}: root-relative Windows command '{literal}' without \
                 drive or UNC prefix is refused"
            )));
        }
        if is_windows_device_or_reserved_path(literal) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "{label}: Win32 device or reserved command '{literal}' is \
                 refused"
            )));
        }
        if !has_path_separator(literal) && has_windows_drive_prefix(literal) {
            return Err(ConfigurationError::InvalidPolicy(format!(
                "{label}: Windows command '{literal}' with drive prefix must \
                 include a root separator"
            )));
        }
    }
    Ok(())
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
        let resolved =
            resolve_startup_policy_path(label, raw, startup_cwd, true)?;
        roots.push(resolved.anchored);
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
