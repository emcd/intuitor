//! Diagnostic logging initialization isolating `stdout` strictly for MCP.

use std::fs::OpenOptions;
use std::io;
use std::path::Path;
use std::sync::Mutex;

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::fmt::writer::MakeWriterExt;

use super::{ConfigurationError, LogLevel};

/// Initializes `tracing` diagnostics directed exclusively to `stderr` (and
/// optionally to `log_file`), never writing to `stdout`.
///
/// # Errors
///
/// Returns [`ConfigurationError::LogFileOpen`] if `log_file` cannot be opened
/// for appending.
pub fn initialize_logging(
    level: LogLevel,
    log_file: Option<&Path>,
) -> Result<(), ConfigurationError> {
    let filter = EnvFilter::new(level.as_filter_directive());
    match log_file {
        Some(path) => {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|source| ConfigurationError::LogFileOpen {
                    path: path.to_path_buf(),
                    source,
                })?;
            let writer = io::stderr.and(Mutex::new(file));
            let _ = fmt()
                .with_env_filter(filter)
                .with_writer(writer)
                .with_ansi(false)
                .try_init();
        },
        None => {
            let _ = fmt()
                .with_env_filter(filter)
                .with_writer(io::stderr)
                .with_ansi(false)
                .try_init();
        },
    }
    Ok(())
}
