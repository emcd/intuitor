//! Hermetic unit test suite (compiles and runs Zig-free under
//! `--no-default-features` as well as default features).

#[path = "unit/capture.rs"]
mod capture;
#[cfg(windows)]
#[path = "unit/capture_win.rs"]
mod capture_win;
#[path = "unit/configuration.rs"]
mod configuration;
#[path = "unit/configuration_deferred.rs"]
mod configuration_deferred;
#[path = "unit/configuration_deferred_guards.rs"]
mod configuration_deferred_guards;
#[path = "unit/configuration_win.rs"]
mod configuration_win;
#[cfg(windows)]
#[path = "unit/configuration_win_deferred.rs"]
mod configuration_win_deferred;
#[cfg(windows)]
#[path = "unit/configuration_win_ntfs.rs"]
mod configuration_win_ntfs;
#[path = "unit/mcp.rs"]
mod mcp;
