//! Strict TOML configuration schema and `approots` directory discovery.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use approots::{DirectoryClass, Environment, Resolver};
use serde::Deserialize;

use super::{ColorDepth, ConfigurationError, LogLevel, ResolvedDirectories};

/// Environment variable overriding the resolved cache directory.
pub const CACHE_DIRECTORY_ENVVAR: &str = "INTUITOR_CACHE_DIRECTORY";

/// Environment variable overriding the resolved configuration directory.
pub const CONFIGURATION_DIRECTORY_ENVVAR: &str =
    "INTUITOR_CONFIGURATION_DIRECTORY";

/// Default configuration filename inside the configuration directory.
pub const DEFAULT_CONFIG_FILENAME: &str = "intuitor.toml";

/// Strict TOML file representation (`deny_unknown_fields`, `kebab-case`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct FileConfiguration {
    /// Maximum tracked sessions.
    pub sessions_max: Option<usize>,
    /// Explicit cache directory override.
    pub cache_directory: Option<PathBuf>,
    /// Custom primary font path.
    pub font_path: Option<PathBuf>,
    /// Default font size in pixels.
    pub font_size: Option<f32>,
    /// Color scheme name or path.
    pub color_scheme: Option<String>,
    /// Default emulated color depth.
    pub color_depth: Option<ColorDepth>,
    /// Default Kitty graphics opt-out.
    pub disable_kitty_graphics: Option<bool>,
    /// Default Kitty keyboard opt-out.
    pub disable_kitty_keyboard: Option<bool>,
    /// Inline image byte limit.
    pub inline_bytes_max: Option<usize>,
    /// Decoded RGBA raster byte budget.
    pub capture_bytes_max: Option<usize>,
    /// Maximum retained managed cache files.
    pub cache_files_max: Option<usize>,
    /// Default teardown deadline in milliseconds.
    pub shutdown_timeout_ms: Option<u64>,
    /// Default diagnostic log level.
    pub log_level: Option<LogLevel>,
    /// Optional diagnostic log file path.
    pub log_file: Option<PathBuf>,
    /// Default startup working directory.
    pub cd: Option<PathBuf>,
    /// Clears inherited ambient environment before baseline assignments.
    pub clear_environment: Option<bool>,
    /// Ambient variable names retained when `clear-environment = true`.
    #[serde(default)]
    pub inherit_envvars: Vec<String>,
    /// Static `NAME = VALUE` baseline environment assignments.
    #[serde(default)]
    pub assign_envvars: BTreeMap<String, String>,
    /// Self-contained allow rules (`[[allow-commands]]`).
    #[serde(default)]
    pub allow_commands: Vec<AllowCommandRule>,
    /// Global precedence deny rules (`[[deny-commands]]`).
    #[serde(default)]
    pub deny_commands: Vec<DenyCommandRule>,
}

/// Self-contained `[[allow-commands]]` TOML rule.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AllowCommandRule {
    /// Exact bare command name (no path separators).
    pub command: Option<String>,
    /// Explicit path-bearing executable literal.
    pub command_path: Option<PathBuf>,
    /// Full-match regex evaluated against bare command requests.
    pub command_regex: Option<String>,
    /// Full-match regex evaluated against canonical UTF-8 executable paths.
    pub command_path_regex: Option<String>,
    /// Permits arbitrary runtime arguments (excluding NUL bytes).
    #[serde(default)]
    pub allow_arguments: bool,
    /// Full-match regex over injective joined argv.
    pub arguments_regex: Option<String>,
    /// Permits arbitrary existing runtime working directories.
    #[serde(default)]
    pub allow_cd: bool,
    /// Canonicalized directory roots governing effective launch `cwd`.
    #[serde(default)]
    pub cd_constraints: Vec<PathBuf>,
    /// Permits arbitrary valid runtime environment variable overrides.
    #[serde(default)]
    pub allow_envvar_assignment: bool,
    /// Full-match regex evaluated against runtime environment variable names.
    pub envvar_regex: Option<String>,
}

/// Global-precedence `[[deny-commands]]` TOML rule.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DenyCommandRule {
    /// Exact bare command name (also binds startup trusted-`PATH` target).
    pub command: Option<String>,
    /// Explicit path-bearing executable literal.
    pub command_path: Option<PathBuf>,
    /// Full-match regex against bare name or canonical basename.
    pub command_regex: Option<String>,
    /// Full-match regex against canonical UTF-8 executable path.
    pub command_path_regex: Option<String>,
    /// Per-token existential full-match regex across `args`.
    pub argument_regex: Option<String>,
    /// Joined-argv full-match regex across `args.join(" ")`.
    pub arguments_regex: Option<String>,
    /// Matches when effective canonical `cwd` lies at or below any root.
    #[serde(default)]
    pub cd_constraints: Vec<PathBuf>,
    /// Matches when any runtime environment variable name matches.
    pub envvar_regex: Option<String>,
}

/// Resolves a single `approots` directory class (`Cache` or `Configuration`)
/// with precedence `CLI > env > platform`.
///
/// # Errors
///
/// Returns [`ConfigurationError::DirectoryResolution`] if `approots` fails to
/// resolve the requested directory class.
pub fn resolve_directory(
    class: DirectoryClass,
    explicit: Option<&Path>,
    origin: Option<&Path>,
    env: Option<&BTreeMap<String, String>>,
) -> Result<PathBuf, ConfigurationError> {
    let mut resolver = Resolver::new("intuitor")
        .map_err(|source| {
            ConfigurationError::DirectoryResolution(source.to_string())
        })?
        .env_directory(DirectoryClass::Cache, CACHE_DIRECTORY_ENVVAR)
        .env_directory(
            DirectoryClass::Configuration,
            CONFIGURATION_DIRECTORY_ENVVAR,
        );
    if let Some(map) = env {
        let mut approots_env = Environment::empty();
        for (key, value) in map {
            approots_env = approots_env.with(key.clone(), value.clone());
        }
        resolver = resolver.assign_environment(approots_env);
    }
    let resolved =
        resolver
            .resolve(class, explicit, origin)
            .map_err(|source| {
                ConfigurationError::DirectoryResolution(source.to_string())
            })?;
    Ok(resolved.path)
}

/// Resolves cache and configuration directories using `approots` with
/// precedence `CLI > env > platform`.
///
/// # Errors
///
/// Returns [`ConfigurationError::DirectoryResolution`] if `approots` fails to
/// resolve either directory class.
pub fn resolve_directories(
    explicit_cache: Option<&Path>,
    explicit_configuration: Option<&Path>,
    origin: Option<&Path>,
    env: Option<&BTreeMap<String, String>>,
) -> Result<ResolvedDirectories, ConfigurationError> {
    let cache_directory =
        resolve_directory(DirectoryClass::Cache, explicit_cache, origin, env)?;
    let configuration_directory = resolve_directory(
        DirectoryClass::Configuration,
        explicit_configuration,
        origin,
        env,
    )?;
    Ok(ResolvedDirectories {
        cache_directory,
        configuration_directory,
    })
}

/// Loads and strictly parses a TOML configuration file.
///
/// When `explicit_path` is `Some`, a missing file fails fast. When `None`, an
/// absent `<config_dir>/intuitor.toml` returns default empty configuration.
///
/// # Errors
///
/// Returns [`ConfigurationError::ConfigFileRead`] or
/// [`ConfigurationError::ConfigFileParse`] on unreadable or malformed TOML.
pub fn load_file_configuration(
    explicit_path: Option<&Path>,
    configuration_directory: &Path,
) -> Result<(FileConfiguration, Option<PathBuf>), ConfigurationError> {
    match explicit_path {
        Some(path) => {
            let content = fs::read_to_string(path).map_err(|source| {
                ConfigurationError::ConfigFileRead {
                    path: path.to_path_buf(),
                    source,
                }
            })?;
            let parsed = parse_file_configuration(path, &content)?;
            Ok((parsed, Some(path.to_path_buf())))
        },
        None => {
            let candidate =
                configuration_directory.join(DEFAULT_CONFIG_FILENAME);
            if !candidate.exists() {
                return Ok((FileConfiguration::default(), None));
            }
            let content =
                fs::read_to_string(&candidate).map_err(|source| {
                    ConfigurationError::ConfigFileRead {
                        path: candidate.clone(),
                        source,
                    }
                })?;
            let parsed = parse_file_configuration(&candidate, &content)?;
            Ok((parsed, Some(candidate)))
        },
    }
}

fn parse_file_configuration(
    path: &Path,
    content: &str,
) -> Result<FileConfiguration, ConfigurationError> {
    toml::from_str::<FileConfiguration>(content).map_err(|source| {
        ConfigurationError::ConfigFileParse {
            path: path.to_path_buf(),
            message: source.to_string(),
        }
    })
}
