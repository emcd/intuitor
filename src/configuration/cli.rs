//! CLI argument grammar for the `intuitor` executable.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use super::{ColorDepth, LogLevel};

/// Top-level CLI invocation supporting both `intuitor [options]` and
/// `intuitor serve [options]`.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "intuitor",
    version,
    about = "A camera obscura for terminals: MCP server for PTY control and \
             deterministic headless terminal screenshots.",
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    /// Optional explicit subcommand (`serve`).
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Server options supplied directly on the top-level command.
    #[command(flatten)]
    pub options: ServeOptions,
}

impl Cli {
    /// Extracts the effective [`ServeOptions`] regardless of whether the
    /// operator invoked `intuitor [options]` or `intuitor serve [options]`.
    #[must_use]
    pub fn into_serve_options(self) -> ServeOptions {
        match self.command {
            Some(Command::Serve(options)) => options,
            None => self.options,
        }
    }
}

/// Supported CLI subcommands.
#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Runs the MCP stdio server.
    Serve(ServeOptions),
}

/// CLI options for configuring the Intuitor MCP server.
#[derive(Debug, Clone, Default, Args)]
pub struct ServeOptions {
    /// Maximum concurrent tracked sessions (live, spawning, exited, closing,
    /// and unresolved teardown).
    #[arg(long = "sessions-max", value_name = "N")]
    pub sessions_max: Option<usize>,

    /// Explicit directory for cached screenshot artifacts.
    #[arg(long = "cache-directory", value_name = "PATH")]
    pub cache_directory: Option<PathBuf>,

    /// Explicit configuration root directory.
    #[arg(long = "configuration-directory", value_name = "PATH")]
    pub configuration_directory: Option<PathBuf>,

    /// Explicit path to a TOML configuration file.
    #[arg(long = "config", value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Path to a custom monospace font file overriding the bundled fallback.
    #[arg(long = "font-path", value_name = "PATH")]
    pub font_path: Option<PathBuf>,

    /// Font size in pixels (`[6.0, 96.0]`).
    #[arg(long = "font-size", value_name = "PX")]
    pub font_size: Option<f32>,

    /// Color scheme name or path to a custom TOML scheme file.
    #[arg(long = "color-scheme", value_name = "NAME_OR_PATH")]
    pub color_scheme: Option<String>,

    /// Default terminal color depth (`truecolor`, `color256`, `color16`).
    #[arg(long = "color-depth", value_enum)]
    pub color_depth: Option<ColorDepthArg>,

    /// Disables Kitty graphics storage and protocol responses by default.
    #[arg(long = "disable-kitty-graphics", default_value_t = false)]
    pub disable_kitty_graphics: bool,

    /// Suppresses Kitty keyboard protocol queries and encoding by default.
    #[arg(long = "disable-kitty-keyboard", default_value_t = false)]
    pub disable_kitty_keyboard: bool,

    /// Maximum byte length for inline MCP image blocks (minimum `1024`).
    #[arg(long = "inline-bytes-max", value_name = "BYTES")]
    pub inline_bytes_max: Option<usize>,

    /// Maximum decoded RGBA framebuffer byte budget (minimum `1048576`).
    #[arg(long = "capture-bytes-max", value_name = "BYTES")]
    pub capture_bytes_max: Option<usize>,

    /// Maximum number of managed capture files retained on disk (minimum `1`).
    #[arg(long = "cache-files-max", value_name = "N")]
    pub cache_files_max: Option<usize>,

    /// Overall session teardown and shutdown deadline in milliseconds
    /// (minimum `100`).
    #[arg(long = "shutdown-timeout-ms", value_name = "MS")]
    pub shutdown_timeout_ms: Option<u64>,

    /// Minimum diagnostic log level written to `stderr`.
    #[arg(long = "log-level", value_enum)]
    pub log_level: Option<LogLevelArg>,

    /// Optional file receiving diagnostic logs alongside `stderr`.
    #[arg(long = "log-file", value_name = "PATH")]
    pub log_file: Option<PathBuf>,

    /// Default startup working directory for spawned sessions.
    #[arg(
        short = 'C',
        long = "cd",
        visible_alias = "cwd",
        value_name = "DIR"
    )]
    pub cd: Option<PathBuf>,

    /// Permits arbitrary existing runtime working directories on CLI grant.
    #[arg(long = "allow-cd", default_value_t = false)]
    pub allow_cd: bool,

    /// Restricts effective launch working directory to canonicalized roots.
    #[arg(long = "cd-constraint", value_name = "PATH")]
    pub cd_constraint: Vec<PathBuf>,

    /// Permits any command on the CLI grant (subject to deny rules).
    #[arg(long = "allow-command", default_value_t = false)]
    pub allow_command: bool,

    /// Full-match regex authorizing bare command names on the CLI grant.
    #[arg(long = "command-regex", value_name = "PATTERN")]
    pub command_regex: Option<String>,

    /// Full-match regex authorizing canonical UTF-8 paths on the CLI grant.
    #[arg(long = "command-path-regex", value_name = "PATTERN")]
    pub command_path_regex: Option<String>,

    /// Permits arbitrary runtime arguments on the CLI grant.
    #[arg(long = "allow-arguments", default_value_t = false)]
    pub allow_arguments: bool,

    /// Full-match regex over injective joined argv on the CLI grant.
    #[arg(long = "arguments-regex", value_name = "PATTERN")]
    pub arguments_regex: Option<String>,

    /// Starts the baseline child environment empty instead of inheriting
    /// ambient variables.
    #[arg(long = "clear-environment", default_value_t = false)]
    pub clear_environment: bool,

    /// Ambient environment variable name to retain under
    /// `--clear-environment`.
    #[arg(long = "inherit-envvar", value_name = "NAME")]
    pub inherit_envvar: Vec<String>,

    /// Static `NAME=VALUE` assignment added to the baseline child environment.
    #[arg(long = "assign-envvar", value_name = "NAME=VALUE")]
    pub assign_envvar: Vec<String>,

    /// Permits arbitrary valid runtime environment variable overrides on the
    /// CLI grant.
    #[arg(long = "allow-envvar-assignment", default_value_t = false)]
    pub allow_envvar_assignment: bool,

    /// Full-match regex authorizing runtime environment variable names on the
    /// CLI grant.
    #[arg(long = "envvar-regex", value_name = "PATTERN")]
    pub envvar_regex: Option<String>,
}

/// CLI value enum for `--color-depth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum ColorDepthArg {
    /// 24-bit RGB truecolor.
    Truecolor,
    /// 256-color indexed palette.
    Color256,
    /// 16-color ANSI palette.
    Color16,
}

impl From<ColorDepthArg> for ColorDepth {
    fn from(value: ColorDepthArg) -> Self {
        match value {
            ColorDepthArg::Truecolor => Self::Truecolor,
            ColorDepthArg::Color256 => Self::Color256,
            ColorDepthArg::Color16 => Self::Color16,
        }
    }
}

/// CLI value enum for `--log-level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum LogLevelArg {
    /// Errors only.
    Error,
    /// Warnings and errors.
    Warn,
    /// Informational diagnostics.
    Info,
    /// Verbose debugging diagnostics.
    Debug,
    /// Finest-grained tracing diagnostics.
    Trace,
}

impl From<LogLevelArg> for LogLevel {
    fn from(value: LogLevelArg) -> Self {
        match value {
            LogLevelArg::Error => Self::Error,
            LogLevelArg::Warn => Self::Warn,
            LogLevelArg::Info => Self::Info,
            LogLevelArg::Debug => Self::Debug,
            LogLevelArg::Trace => Self::Trace,
        }
    }
}
