//! Hermetic unit test suite (compiles and runs Zig-free under
//! `--no-default-features` as well as default features).

#[path = "unit/capture.rs"]
mod capture;
#[path = "unit/configuration.rs"]
mod configuration;
#[path = "unit/mcp.rs"]
mod mcp;
