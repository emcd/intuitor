//! CLI parsing, configuration loading, directory discovery, and execution
//! confinement policy enforcement.

pub mod cli;
pub mod confinement;
mod confinement_compile;
pub mod confinement_env;
pub mod file;
pub mod logging;

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use cli::{Cli, Command, ServeOptions};
pub use confinement::{
    AllowGrant, AuthorizedSpawn, ConfinementError, ConfinementPolicy,
    DenyRule, SpawnAuthorizationRequest,
};
pub use file::{
    AllowCommandRule, CACHE_DIRECTORY_ENVVAR, CONFIGURATION_DIRECTORY_ENVVAR,
    DEFAULT_CONFIG_FILENAME, DenyCommandRule, FileConfiguration,
    load_file_configuration, resolve_directories,
};
pub use logging::initialize_logging;

/// Default maximum concurrent tracked sessions.
pub const SESSIONS_MAX_DEFAULT: usize = 16;
/// Minimum valid `--sessions-max`.
pub const SESSIONS_MAX_MINIMUM: usize = 1;
/// Default font size in pixels.
pub const FONT_SIZE_DEFAULT: f32 = 16.0;
/// Minimum valid `--font-size`.
pub const FONT_SIZE_MINIMUM: f32 = 6.0;
/// Maximum valid `--font-size`.
pub const FONT_SIZE_MAXIMUM: f32 = 96.0;
/// Default color scheme name.
pub const COLOR_SCHEME_DEFAULT: &str = "default";
/// Default inline MCP image byte limit (512 KiB).
pub const INLINE_BYTES_MAX_DEFAULT: usize = 524_288;
/// Minimum valid `--inline-bytes-max`.
pub const INLINE_BYTES_MAX_MINIMUM: usize = 1_024;
/// Default decoded RGBA rasterization byte budget (64 MiB).
pub const CAPTURE_BYTES_MAX_DEFAULT: usize = 67_108_864;
/// Minimum valid `--capture-bytes-max` (1 MiB).
pub const CAPTURE_BYTES_MAX_MINIMUM: usize = 1_048_576;
/// Default maximum retained managed capture files on disk.
pub const CACHE_FILES_MAX_DEFAULT: usize = 256;
/// Minimum valid `--cache-files-max`.
pub const CACHE_FILES_MAX_MINIMUM: usize = 1;
/// Default session teardown and shutdown deadline in milliseconds.
pub const SHUTDOWN_TIMEOUT_MS_DEFAULT: u64 = 5_000;
/// Minimum valid `--shutdown-timeout-ms`.
pub const SHUTDOWN_TIMEOUT_MS_MINIMUM: u64 = 100;

/// Emulated terminal color depth controlling default `TERM`/`COLORTERM` and
/// raster color quantization.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ColorDepth {
    /// Full 24-bit RGB truecolor.
    #[default]
    Truecolor,
    /// 256-color indexed palette.
    Color256,
    /// 16-color ANSI palette.
    Color16,
}

/// Diagnostic log severity level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Warnings and errors.
    #[default]
    Warn,
    /// Informational diagnostics.
    Info,
    /// Verbose debugging diagnostics.
    Debug,
    /// Finest-grained tracing diagnostics.
    Trace,
}

impl LogLevel {
    /// Returns the `tracing_subscriber::EnvFilter` directive for this level.
    #[must_use]
    pub const fn as_filter_directive(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

/// Platform directories resolved via `approots` and explicit overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDirectories {
    /// Resolved cache directory root (screenshots live in `captures/`).
    pub cache_directory: PathBuf,
    /// Resolved configuration directory root.
    pub configuration_directory: PathBuf,
}

/// Startup configuration error.
#[derive(Debug, Error)]
pub enum ConfigurationError {
    /// Numeric or structural startup option out of bounds.
    #[error("invalid startup option: {0}")]
    InvalidOption(String),
    /// Directory discovery failure via `approots`.
    #[error("directory resolution failed: {0}")]
    DirectoryResolution(String),
    /// Could not read TOML configuration file.
    #[error("failed to read configuration file '{}': {source}", path.display())]
    ConfigFileRead {
        /// Path attempted.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// Strict TOML deserialization failure (including unknown fields).
    #[error("failed to parse configuration file '{}': {message}", path.display())]
    ConfigFileParse {
        /// Path attempted.
        path: PathBuf,
        /// Parser diagnostic.
        message: String,
    },
    /// Execution confinement policy validation failure.
    #[error("invalid confinement policy: {0}")]
    InvalidPolicy(String),
    /// Could not open configured diagnostic log file.
    #[error("failed to open log file '{}': {source}", path.display())]
    LogFileOpen {
        /// Path attempted.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
}

/// Validated effective server configuration.
#[derive(Debug, Clone)]
pub struct Configuration {
    /// Maximum tracked sessions.
    pub sessions_max: usize,
    /// Resolved cache directory root.
    pub cache_directory: PathBuf,
    /// Resolved configuration directory root.
    pub configuration_directory: PathBuf,
    /// Loaded TOML configuration file path, if any.
    pub loaded_config_file: Option<PathBuf>,
    /// Optional custom monospace font file path.
    pub font_path: Option<PathBuf>,
    /// Font size in pixels.
    pub font_size: f32,
    /// Color scheme name or path.
    pub color_scheme: String,
    /// Default terminal color depth.
    pub color_depth: ColorDepth,
    /// Whether Kitty graphics are enabled by default.
    pub kitty_graphics_enabled: bool,
    /// Whether Kitty keyboard protocol is enabled by default.
    pub kitty_keyboard_enabled: bool,
    /// Maximum inline MCP image block byte length.
    pub inline_bytes_max: usize,
    /// Maximum decoded RGBA framebuffer byte budget.
    pub capture_bytes_max: usize,
    /// Maximum retained managed cache files on disk.
    pub cache_files_max: usize,
    /// Overall teardown and shutdown deadline in milliseconds.
    pub shutdown_timeout_ms: u64,
    /// Diagnostic log level.
    pub log_level: LogLevel,
    /// Optional diagnostic log file path.
    pub log_file: Option<PathBuf>,
    /// Compiled execution confinement policy.
    pub confinement: ConfinementPolicy,
}

impl Configuration {
    /// Loads and validates effective server configuration from parsed CLI
    /// options using the current process working directory and environment.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigurationError`] if directory discovery, TOML loading,
    /// numeric bounds, or confinement policy validation fails.
    pub fn load_from_cli(cli: Cli) -> Result<Self, ConfigurationError> {
        let options = cli.into_serve_options();
        let cwd = std::env::current_dir().map_err(|source| {
            ConfigurationError::InvalidOption(format!(
                "cannot determine current working directory: {source}"
            ))
        })?;
        let ambient: BTreeMap<String, String> = std::env::vars().collect();
        Self::load_with_context(&options, &cwd, &ambient, false)
    }

    /// Loads and validates configuration with explicit `process_cwd` and
    /// `ambient_env` for deterministic testing without process-global
    /// environment mutation.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigurationError`] if any startup validation check fails.
    pub fn load_with_context(
        options: &ServeOptions,
        process_cwd: &Path,
        ambient_env: &BTreeMap<String, String>,
        isolate_approots_env: bool,
    ) -> Result<Self, ConfigurationError> {
        let env_ref = isolate_approots_env.then_some(ambient_env);
        let initial_dirs = resolve_directories(
            options.cache_directory.as_deref(),
            options.configuration_directory.as_deref(),
            Some(process_cwd),
            env_ref,
        )?;
        let (file_cfg, loaded_config_file) = load_file_configuration(
            options.config.as_deref(),
            &initial_dirs.configuration_directory,
        )?;
        let env_cache_set = if isolate_approots_env {
            ambient_env.contains_key(CACHE_DIRECTORY_ENVVAR)
        } else {
            std::env::var_os(CACHE_DIRECTORY_ENVVAR).is_some()
        };
        let cache_directory = match (
            options.cache_directory.as_deref(),
            env_cache_set,
            file_cfg.cache_directory.as_deref(),
        ) {
            (Some(_), _, _) | (None, true, _) => initial_dirs.cache_directory,
            (None, false, Some(file_cache)) => {
                let dirs = resolve_directories(
                    Some(file_cache),
                    options.configuration_directory.as_deref(),
                    Some(process_cwd),
                    env_ref,
                )?;
                dirs.cache_directory
            },
            (None, false, None) => initial_dirs.cache_directory,
        };

        let sessions_max = options
            .sessions_max
            .or(file_cfg.sessions_max)
            .unwrap_or(SESSIONS_MAX_DEFAULT);
        if sessions_max < SESSIONS_MAX_MINIMUM {
            return Err(ConfigurationError::InvalidOption(format!(
                "--sessions-max must be >= {SESSIONS_MAX_MINIMUM}, got \
                 {sessions_max}"
            )));
        }

        let font_size = options
            .font_size
            .or(file_cfg.font_size)
            .unwrap_or(FONT_SIZE_DEFAULT);
        if !font_size.is_finite()
            || !(FONT_SIZE_MINIMUM..=FONT_SIZE_MAXIMUM).contains(&font_size)
        {
            return Err(ConfigurationError::InvalidOption(format!(
                "--font-size must be finite in \
                 [{FONT_SIZE_MINIMUM}, {FONT_SIZE_MAXIMUM}], got {font_size}"
            )));
        }

        let inline_bytes_max = options
            .inline_bytes_max
            .or(file_cfg.inline_bytes_max)
            .unwrap_or(INLINE_BYTES_MAX_DEFAULT);
        if inline_bytes_max < INLINE_BYTES_MAX_MINIMUM {
            return Err(ConfigurationError::InvalidOption(format!(
                "--inline-bytes-max must be >= {INLINE_BYTES_MAX_MINIMUM}, \
                 got {inline_bytes_max}"
            )));
        }

        let capture_bytes_max = options
            .capture_bytes_max
            .or(file_cfg.capture_bytes_max)
            .unwrap_or(CAPTURE_BYTES_MAX_DEFAULT);
        if capture_bytes_max < CAPTURE_BYTES_MAX_MINIMUM {
            return Err(ConfigurationError::InvalidOption(format!(
                "--capture-bytes-max must be >= {CAPTURE_BYTES_MAX_MINIMUM}, \
                 got {capture_bytes_max}"
            )));
        }

        let cache_files_max = options
            .cache_files_max
            .or(file_cfg.cache_files_max)
            .unwrap_or(CACHE_FILES_MAX_DEFAULT);
        if cache_files_max < CACHE_FILES_MAX_MINIMUM {
            return Err(ConfigurationError::InvalidOption(format!(
                "--cache-files-max must be >= {CACHE_FILES_MAX_MINIMUM}, got \
                 {cache_files_max}"
            )));
        }

        let shutdown_timeout_ms = options
            .shutdown_timeout_ms
            .or(file_cfg.shutdown_timeout_ms)
            .unwrap_or(SHUTDOWN_TIMEOUT_MS_DEFAULT);
        if shutdown_timeout_ms < SHUTDOWN_TIMEOUT_MS_MINIMUM {
            return Err(ConfigurationError::InvalidOption(format!(
                "--shutdown-timeout-ms must be >= \
                 {SHUTDOWN_TIMEOUT_MS_MINIMUM}, got {shutdown_timeout_ms}"
            )));
        }

        let color_scheme = options
            .color_scheme
            .clone()
            .or_else(|| file_cfg.color_scheme.clone())
            .unwrap_or_else(|| COLOR_SCHEME_DEFAULT.to_string());
        let color_depth = options
            .color_depth
            .map(ColorDepth::from)
            .or(file_cfg.color_depth)
            .unwrap_or_default();
        let disable_kitty_graphics = options.disable_kitty_graphics
            || file_cfg.disable_kitty_graphics.unwrap_or(false);
        let disable_kitty_keyboard = options.disable_kitty_keyboard
            || file_cfg.disable_kitty_keyboard.unwrap_or(false);
        let log_level = options
            .log_level
            .map(LogLevel::from)
            .or(file_cfg.log_level)
            .unwrap_or_default();
        let font_path = options
            .font_path
            .clone()
            .or_else(|| file_cfg.font_path.clone());
        let log_file = options
            .log_file
            .clone()
            .or_else(|| file_cfg.log_file.clone());

        let confinement = ConfinementPolicy::compile(
            options,
            &file_cfg,
            process_cwd,
            ambient_env,
        )?;

        Ok(Self {
            sessions_max,
            cache_directory,
            configuration_directory: initial_dirs.configuration_directory,
            loaded_config_file,
            font_path,
            font_size,
            color_scheme,
            color_depth,
            kitty_graphics_enabled: !disable_kitty_graphics,
            kitty_keyboard_enabled: !disable_kitty_keyboard,
            inline_bytes_max,
            capture_bytes_max,
            cache_files_max,
            shutdown_timeout_ms,
            log_level,
            log_file,
            confinement,
        })
    }
}
