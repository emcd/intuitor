//! Isolated deterministic terminal screenshot capture engine.
//!
//! This module has zero dependency on `libghostty-vt`, `portable-pty`, `pty`,
//! or `mcp` so it can compile and test under `--no-default-features` and be
//! extracted into a standalone library crate if a second consumer appears.
