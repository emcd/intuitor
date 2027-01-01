//! Fail-closed execution confinement policy types and runtime evaluation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use regex::Regex;
use thiserror::Error;

use super::cli::ServeOptions;
use super::confinement_compile::{
    compile_allow_rule, compile_cli_grant, compile_deny_rule,
};
use super::confinement_env::{
    apply_terminal_env_defaults, build_baseline_environment,
    canonicalize_existing_directory, has_path_separator, is_valid_env_name,
    is_valid_env_value, is_valid_term, parse_assign_envvars,
    resolve_bare_in_baseline_path, resolve_path_bearing_executable,
    validate_injective_tokens,
};
use super::confinement_path::{
    ResolvedPolicyPath, RuntimeDenyProbe, deny_path_eq_anchored,
    deny_path_eq_present, deny_resolved_cd_matches,
    deny_resolved_path_matches, probe_runtime_deny_path,
};
use super::confinement_win::{
    DualRegex, get_env_value, remove_env_var, upsert_env_var,
};
#[cfg(windows)]
use super::confinement_win::{
    compare_ordinal_ignore_case, windows_allow_path_at_or_below,
    windows_allow_path_eq, windows_bare_deny_eq,
};
use super::file::FileConfiguration;
use super::{ColorDepth, ConfigurationError};

/// Error produced when a runtime spawn request violates policy or validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConfinementError {
    /// Request violated a confinement policy rule or lacked a complete grant.
    #[error("confinement denied: {0}")]
    Denied(String),
    /// Typed spawn parameter (such as `term`) failed syntax validation.
    #[error("invalid spawn parameter: {0}")]
    InvalidParameter(String),
}

/// One compiled exact command literal (bare name or startup-anchored path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandLiteral {
    /// Exact bare command name (matches bare requests only on allow grants).
    Bare(String),
    /// Startup-anchored canonical executable path (path-bearing requests only
    /// on allow grants).
    Path(PathBuf),
}

/// Command subject matcher on an allow grant.
#[derive(Debug, Clone)]
pub enum AllowCommandMatcher {
    /// CLI `--allow-command`: permits bare and path-bearing requests.
    Any,
    /// Disjunction over one or more exact bare or path-bearing literals.
    ExactList(Vec<CommandLiteral>),
}

/// Command subject matcher on a global `[[deny-commands]]` rule.
#[derive(Debug, Clone)]
pub enum DenyCommandMatcher {
    /// Exact bare name matching requested bare name, canonical basename, OR
    /// startup-resolved trusted-`PATH` canonical target.
    BareExact {
        /// Configured bare command literal.
        literal: String,
        /// Startup canonical target resolved via trusted baseline `PATH`.
        startup_path_target: Option<PathBuf>,
    },
    /// Deferred-capable path-bearing executable literal (covers bare and
    /// path-bearing requests resolving to the anchored or current target).
    PathExact(ResolvedPolicyPath),
}

/// Policy governing runtime `args` on an allow grant.
#[derive(Debug, Clone)]
pub enum ArgumentsPolicy {
    /// Permits omitted or empty `args` only; rejects non-empty `args`.
    Disabled,
    /// Permits arbitrary `args` without NUL bytes.
    AllowUnconstrained,
    /// Requires injective tokens joined by `" "` matching `compiled`.
    Regex {
        /// Original pattern string.
        pattern: String,
        /// Anchored full-match regex.
        compiled: Regex,
    },
}

/// Optional argument predicate on a `[[deny-commands]]` rule.
#[derive(Debug, Clone)]
pub enum DenyArgumentsMatcher {
    /// Matches any `args` unconditionally.
    Any,
    /// Matches when ANY element of `args` full-matches `compiled`.
    PerToken {
        /// Original pattern string.
        pattern: String,
        /// Anchored full-match regex.
        compiled: Regex,
    },
    /// Matches when `args.join(" ")` full-matches `compiled`.
    Joined {
        /// Original pattern string.
        pattern: String,
        /// Anchored full-match regex.
        compiled: Regex,
    },
}

/// Policy governing effective launch `cwd` on an allow grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryPolicy {
    /// Permits omitted `cwd` (launching in startup `-C`); rejects explicit
    /// runtime `cwd`.
    Disabled,
    /// Permits omitted `cwd` and any existing canonicalizable runtime `cwd`.
    Unconstrained,
    /// Requires effective canonical `cwd` (explicit OR defaulted from `-C`)
    /// to lie at or below at least one canonical root.
    Constrained(Vec<PathBuf>),
}

/// Policy governing runtime `env` overrides on an allow grant.
#[derive(Debug, Clone)]
pub enum EnvironmentPolicy {
    /// Rejects non-empty runtime `env`.
    Disabled,
    /// Permits valid names and clean values.
    AllowUnconstrained,
    /// Permits valid names full-matching `compiled` and clean values.
    Regex {
        /// Original pattern string.
        pattern: String,
        /// Anchored full-match regex.
        compiled: Regex,
    },
}

/// One self-contained allow grant (CLI unit OR one `[[allow-commands]]` rule).
#[derive(Debug, Clone)]
pub struct AllowGrant {
    /// Human-readable grant origin label for diagnostics.
    pub label: String,
    /// Command matcher.
    pub command: AllowCommandMatcher,
    /// Runtime arguments policy.
    pub arguments: ArgumentsPolicy,
    /// Effective working directory policy.
    pub directory: DirectoryPolicy,
    /// Runtime environment policy.
    pub environment: EnvironmentPolicy,
}

/// One global-precedence `[[deny-commands]]` rule.
#[derive(Debug, Clone)]
pub struct DenyRule {
    /// Human-readable rule label for diagnostics.
    pub label: String,
    /// Command matcher.
    pub command: DenyCommandMatcher,
    /// Argument matcher.
    pub arguments: DenyArgumentsMatcher,
    /// Optional deferred-capable `cwd` roots (empty means unconditional).
    pub cd_constraints: Vec<ResolvedPolicyPath>,
    /// Optional runtime `env` key regex (`None` means unconditional).
    pub envvar_regex: Option<DualRegex>,
}

/// Runtime spawn inputs evaluated against [`ConfinementPolicy`].
#[derive(Debug, Clone)]
pub struct SpawnAuthorizationRequest<'a> {
    /// Requested command string (bare or path-bearing).
    pub command: &'a str,
    /// Optional runtime arguments (omitted and empty are identical).
    pub args: Option<&'a [String]>,
    /// Optional runtime working directory override.
    pub cwd: Option<&'a Path>,
    /// Optional runtime environment overrides (`Some` sets, `None` unsets).
    pub env: Option<&'a BTreeMap<String, Option<String>>>,
    /// Effective color depth for this session.
    pub color_depth: ColorDepth,
    /// Optional typed `TERM` override (does not require an `env` grant).
    pub term: Option<&'a str>,
}

/// Resolved, policy-authorized launch inputs ready for direct execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedSpawn {
    /// Canonical UTF-8 path to the executable file for direct launch.
    pub executable: PathBuf,
    /// Original requested command string for `argv[0]` / metadata.
    pub requested_command: String,
    /// Validated runtime arguments.
    pub args: Vec<String>,
    /// Single canonical effective working directory for child launch.
    pub cwd: PathBuf,
    /// Complete child environment ready for direct launch.
    pub env: BTreeMap<String, String>,
}

/// Compiled startup execution confinement policy.
#[derive(Debug, Clone)]
pub struct ConfinementPolicy {
    startup_cwd: PathBuf,
    baseline_env: BTreeMap<String, String>,
    allow_grants: Vec<AllowGrant>,
    deny_rules: Vec<DenyRule>,
}

impl ConfinementPolicy {
    /// Compiles and validates startup confinement rules from CLI options,
    /// TOML rules, startup directory, and ambient environment.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigurationError::InvalidPolicy`] on contradictory flags,
    /// invalid regexes, missing startup `-C`, invalid command or directory
    /// constraints, duplicate envvars, or malformed rules.
    pub fn compile(
        cli: &ServeOptions,
        file: &FileConfiguration,
        process_cwd: &Path,
        ambient_env: &BTreeMap<String, String>,
    ) -> Result<Self, ConfigurationError> {
        let raw_cd = cli
            .cd
            .as_deref()
            .or(file.cd.as_deref())
            .unwrap_or(process_cwd);
        let startup_cwd =
            canonicalize_existing_directory(raw_cd, Some(process_cwd))
                .map_err(ConfigurationError::InvalidPolicy)?;

        let clear_environment =
            cli.clear_environment || file.clear_environment.unwrap_or(false);
        let mut inherits = file.inherit_envvars.clone();
        inherits.extend(cli.inherit_envvar.iter().cloned());
        let mut assigns: Vec<(String, String)> = file
            .assign_envvars
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        assigns.extend(parse_assign_envvars(&cli.assign_envvar)?);
        let baseline_env = build_baseline_environment(
            ambient_env,
            clear_environment,
            &inherits,
            &assigns,
        )?;
        let baseline_path = get_env_value(&baseline_env, "PATH");

        let mut allow_grants = Vec::new();
        if let Some(cli_grant) = compile_cli_grant(cli, &startup_cwd)? {
            allow_grants.push(cli_grant);
        }
        for (index, rule) in file.allow_commands.iter().enumerate() {
            allow_grants.push(compile_allow_rule(index, rule, &startup_cwd)?);
        }

        let mut deny_rules = Vec::with_capacity(file.deny_commands.len());
        for (index, rule) in file.deny_commands.iter().enumerate() {
            deny_rules.push(compile_deny_rule(
                index,
                rule,
                &startup_cwd,
                baseline_path,
            )?);
        }

        Ok(Self {
            startup_cwd,
            baseline_env,
            allow_grants,
            deny_rules,
        })
    }

    /// Returns the canonicalized startup `-C` directory.
    #[must_use]
    pub fn startup_cwd(&self) -> &Path {
        &self.startup_cwd
    }

    /// Returns the number of compiled allow grants.
    #[must_use]
    pub fn allow_grant_count(&self) -> usize {
        self.allow_grants.len()
    }

    /// Returns the number of compiled deny rules.
    #[must_use]
    pub fn deny_rule_count(&self) -> usize {
        self.deny_rules.len()
    }

    /// Evaluates a runtime spawn request against global deny rules and single
    /// complete allow grants, returning resolved canonical launch parameters.
    ///
    /// # Errors
    ///
    /// Returns [`ConfinementError::InvalidParameter`] for malformed typed
    /// parameters or [`ConfinementError::Denied`] if any deny rule matches or
    /// no single complete allow grant authorizes the request.
    pub fn authorize(
        &self,
        request: &SpawnAuthorizationRequest<'_>,
    ) -> Result<AuthorizedSpawn, ConfinementError> {
        if let Some(term) = request.term
            && !is_valid_term(term)
        {
            return Err(ConfinementError::InvalidParameter(format!(
                "invalid term value '{term}': must match \
                 ^[A-Za-z0-9._+-]{{1,64}}$"
            )));
        }
        if self.allow_grants.is_empty() {
            return Err(ConfinementError::Denied(
                "no command allow grant configured (default-deny); grant \
                 commands via CLI flags (--command-constraint, \
                 --allow-command, --cd-constraint, --allow-arguments) or \
                 [[allow-commands]] entries in intuitor.toml"
                    .to_string(),
            ));
        }
        if request.command.is_empty() || request.command.contains('\0') {
            return Err(ConfinementError::Denied(
                "command must be non-empty and must not contain NUL bytes"
                    .to_string(),
            ));
        }
        let args = request.args.unwrap_or(&[]);
        for (index, arg) in args.iter().enumerate() {
            if arg.contains('\0') {
                return Err(ConfinementError::Denied(format!(
                    "argument at index {index} contains NUL byte"
                )));
            }
        }
        let effective_cwd = match request.cwd {
            Some(raw) => {
                canonicalize_existing_directory(raw, Some(&self.startup_cwd))
                    .map_err(ConfinementError::Denied)?
            },
            None => {
                let current =
                    canonicalize_existing_directory(&self.startup_cwd, None)
                        .map_err(|reason| {
                        ConfinementError::Denied(format!(
                            "default working directory '{}' is no longer \
                                 available: {reason}",
                            self.startup_cwd.display()
                        ))
                    })?;
                if !allow_path_eq(&current, &self.startup_cwd) {
                    return Err(ConfinementError::Denied(format!(
                        "default working directory '{}' no longer resolves \
                         to its frozen startup path '{}'",
                        self.startup_cwd.display(),
                        current.display()
                    )));
                }
                current
            },
        };

        let is_path_bearing = has_path_separator(request.command);
        let (executable, bare_prefix_verified_ci) = if is_path_bearing {
            let exec = resolve_path_bearing_executable(
                request.command,
                &effective_cwd,
            )
            .map_err(ConfinementError::Denied)?;
            (exec, false)
        } else {
            let baseline_path = get_env_value(&self.baseline_env, "PATH");
            let resolved =
                resolve_bare_in_baseline_path(request.command, baseline_path)
                    .map_err(ConfinementError::Denied)?
                    .ok_or_else(|| {
                        ConfinementError::Denied(format!(
                            "bare command '{}' not found in absolute entries \
                             of trusted baseline PATH",
                            request.command
                        ))
                    })?;
            (resolved.executable, resolved.search_prefix_verified_ci)
        };
        let _canonical_exec_str = executable.to_str().ok_or_else(|| {
            ConfinementError::Denied(
                "canonical executable path is not valid UTF-8".to_string(),
            )
        })?;
        let canonical_basename =
            executable.file_name().and_then(|name| name.to_str());
        let runtime_env = request.env;
        validate_runtime_env_syntax(runtime_env)?;

        for deny in &self.deny_rules {
            if deny_rule_matches(
                deny,
                request.command,
                is_path_bearing,
                &executable,
                canonical_basename,
                args,
                &effective_cwd,
                runtime_env,
            ) {
                return Err(ConfinementError::Denied(format!(
                    "request matched deny rule {}",
                    deny.label
                )));
            }
        }

        let mut last_reason = String::new();
        let mut authorized = false;
        for grant in &self.allow_grants {
            match allow_grant_authorizes(
                grant,
                request.command,
                is_path_bearing,
                &executable,
                bare_prefix_verified_ci,
                args,
                request.cwd.is_some(),
                &effective_cwd,
                runtime_env,
            ) {
                Ok(()) => {
                    authorized = true;
                    break;
                },
                Err(reason) => last_reason = reason,
            }
        }
        if !authorized {
            return Err(ConfinementError::Denied(format!(
                "no single complete grant authorized request ({last_reason})"
            )));
        }

        let mut env = self.baseline_env.clone();
        apply_terminal_env_defaults(
            &mut env,
            request.color_depth,
            request.term,
        );
        if let Some(overrides) = runtime_env {
            for (key, value_opt) in overrides {
                match value_opt {
                    Some(value) => {
                        upsert_env_var(&mut env, key.clone(), value.clone());
                    },
                    None => {
                        remove_env_var(&mut env, key);
                    },
                }
            }
        }
        Ok(AuthorizedSpawn {
            executable,
            requested_command: request.command.to_string(),
            args: args.to_vec(),
            cwd: effective_cwd,
            env,
        })
    }
}

fn validate_runtime_env_syntax(
    runtime_env: Option<&BTreeMap<String, Option<String>>>,
) -> Result<(), ConfinementError> {
    let Some(map) = runtime_env else {
        return Ok(());
    };
    let mut seen: Vec<&str> = Vec::with_capacity(map.len());
    for (name, value_opt) in map {
        if !is_valid_env_name(name) {
            return Err(ConfinementError::Denied(format!(
                "invalid runtime environment variable name '{name}'"
            )));
        }
        if cfg!(windows)
            && seen.iter().any(|prev| prev.eq_ignore_ascii_case(name))
        {
            return Err(ConfinementError::Denied(format!(
                "conflicting case-colliding runtime environment variable \
                 '{name}'"
            )));
        }
        seen.push(name.as_str());
        if let Some(value) = value_opt
            && !is_valid_env_value(value)
        {
            return Err(ConfinementError::Denied(format!(
                "runtime environment variable '{name}' contains disallowed \
                 control characters"
            )));
        }
    }
    Ok(())
}

fn allow_path_eq(candidate: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        windows_allow_path_eq(candidate, target)
    }
    #[cfg(not(windows))]
    {
        candidate == target
    }
}

fn allow_path_at_or_below(effective_cwd: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        windows_allow_path_at_or_below(effective_cwd, root)
    }
    #[cfg(not(windows))]
    {
        effective_cwd.starts_with(root)
    }
}

#[allow(clippy::too_many_arguments)]
fn deny_rule_matches(
    rule: &DenyRule,
    requested_command: &str,
    is_path_bearing: bool,
    canonical_exec: &Path,
    canonical_basename: Option<&str>,
    args: &[String],
    effective_cwd: &Path,
    runtime_env: Option<&BTreeMap<String, Option<String>>>,
) -> bool {
    let command_matches = match &rule.command {
        DenyCommandMatcher::BareExact {
            literal,
            startup_path_target,
        } => {
            let startup_target_hit =
                startup_path_target.as_deref().is_some_and(|t| {
                    if deny_path_eq_anchored(canonical_exec, t) {
                        return true;
                    }
                    match probe_runtime_deny_path(t) {
                        RuntimeDenyProbe::Present(cur) => {
                            deny_path_eq_present(canonical_exec, &cur)
                        },
                        RuntimeDenyProbe::Indeterminate => true,
                        RuntimeDenyProbe::Absent => false,
                    }
                });
            #[cfg(windows)]
            {
                (!is_path_bearing
                    && windows_bare_deny_eq(requested_command, literal))
                    || canonical_basename
                        .is_some_and(|b| windows_bare_deny_eq(b, literal))
                    || startup_target_hit
            }
            #[cfg(not(windows))]
            {
                (!is_path_bearing && requested_command == literal)
                    || canonical_basename == Some(literal.as_str())
                    || startup_target_hit
            }
        },
        DenyCommandMatcher::PathExact(target) => {
            deny_resolved_path_matches(canonical_exec, target)
        },
    };
    if !command_matches {
        return false;
    }
    let args_match = match &rule.arguments {
        DenyArgumentsMatcher::Any => true,
        DenyArgumentsMatcher::PerToken { compiled, .. } => {
            args.iter().any(|arg| compiled.is_match(arg))
        },
        DenyArgumentsMatcher::Joined { compiled, .. } => {
            let joined = args.join(" ");
            compiled.is_match(&joined)
        },
    };
    if !args_match {
        return false;
    }
    if !rule.cd_constraints.is_empty()
        && !rule
            .cd_constraints
            .iter()
            .any(|root| deny_resolved_cd_matches(effective_cwd, root))
    {
        return false;
    }
    if let Some(dual) = &rule.envvar_regex {
        let Some(map) = runtime_env else {
            return false;
        };
        if !map.keys().any(|key| dual.matches_platform(key)) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn allow_grant_authorizes(
    grant: &AllowGrant,
    requested_command: &str,
    is_path_bearing: bool,
    canonical_exec: &Path,
    bare_prefix_verified_ci: bool,
    args: &[String],
    cwd_explicitly_supplied: bool,
    effective_cwd: &Path,
    runtime_env: Option<&BTreeMap<String, Option<String>>>,
) -> Result<(), String> {
    let command_ok = match &grant.command {
        AllowCommandMatcher::Any => true,
        AllowCommandMatcher::ExactList(literals) => {
            literals.iter().any(|entry| match entry {
                CommandLiteral::Bare(literal) => {
                    if is_path_bearing {
                        false
                    } else if requested_command == literal {
                        true
                    } else {
                        #[cfg(windows)]
                        {
                            bare_prefix_verified_ci
                                && compare_ordinal_ignore_case(
                                    requested_command,
                                    literal,
                                )
                        }
                        #[cfg(not(windows))]
                        {
                            let _ = bare_prefix_verified_ci;
                            false
                        }
                    }
                },
                CommandLiteral::Path(target) => {
                    is_path_bearing && allow_path_eq(canonical_exec, target)
                },
            })
        },
    };
    if !command_ok {
        return Err(format!("{}: command not authorized", grant.label));
    }
    match &grant.arguments {
        ArgumentsPolicy::Disabled => {
            if !args.is_empty() {
                return Err(format!(
                    "{}: runtime arguments disabled",
                    grant.label
                ));
            }
        },
        ArgumentsPolicy::AllowUnconstrained => {},
        ArgumentsPolicy::Regex { pattern, compiled } => {
            if !args.is_empty() {
                validate_injective_tokens(args)?;
            }
            let joined = args.join(" ");
            if !compiled.is_match(&joined) {
                return Err(format!(
                    "{}: arguments '{joined}' do not match '{pattern}'",
                    grant.label
                ));
            }
        },
    }
    match &grant.directory {
        DirectoryPolicy::Disabled => {
            if cwd_explicitly_supplied {
                return Err(format!(
                    "{}: runtime cwd override disabled",
                    grant.label
                ));
            }
        },
        DirectoryPolicy::Unconstrained => {},
        DirectoryPolicy::Constrained(roots) => {
            if !roots
                .iter()
                .any(|root| allow_path_at_or_below(effective_cwd, root))
            {
                return Err(format!(
                    "{}: effective cwd '{}' is outside cd-constraints",
                    grant.label,
                    effective_cwd.display()
                ));
            }
        },
    }
    if let Some(map) = runtime_env
        && !map.is_empty()
    {
        match &grant.environment {
            EnvironmentPolicy::Disabled => {
                return Err(format!(
                    "{}: runtime env overrides disabled",
                    grant.label
                ));
            },
            EnvironmentPolicy::AllowUnconstrained => {},
            EnvironmentPolicy::Regex { pattern, compiled } => {
                for key in map.keys() {
                    if !compiled.is_match(key) {
                        return Err(format!(
                            "{}: envvar '{key}' does not match '{pattern}'",
                            grant.label
                        ));
                    }
                }
            },
        }
    }
    Ok(())
}
