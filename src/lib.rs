//! Intuitor: headless terminal PTY control and deterministic screenshot
//! capture over MCP.
//!
//! The crate is organized around strict subsystem boundaries:
//! - [`configuration`]: CLI parsing, TOML loading, `approots` directory
//!   precedence, and fail-closed execution confinement policies.
//! - [`capture`]: Pure-Rust terminal frame IR, deterministic CPU rasterizer,
//!   color schemes, font loading, Kitty graphics compositing, PNG/WebP
//!   encoding, and managed disk artifact caching (builds Zig-free under
//!   `--no-default-features`).
//! - [`mcp`]: Strict `snake_case` MCP stdio server interface and schemas.
//! - `vt` (feature `runtime`): `libghostty-vt` state extraction, owned PNG
//!   decoding, Kitty ingress bounds, and capability toggles.
//! - `pty` (feature `runtime`): Qualified direct Unix launch, pollable owned
//!   FDs, exclusive single-owner lifecycle supervision, and session manager.

pub mod capture;
pub mod configuration;
pub mod mcp;
#[cfg(feature = "runtime")]
pub mod pty;
#[cfg(feature = "runtime")]
pub mod vt;
