//! Runtime-gated integration test suite exercising real OS PTYs, qualified
//! direct Unix launch, process-group supervision, and `libghostty-vt` capture.

#![cfg(all(feature = "runtime", unix))]

#[path = "integration/mcp_stdio.rs"]
mod mcp_stdio;
#[path = "integration/pty_launch.rs"]
mod pty_launch;
#[path = "integration/pty_lifecycle.rs"]
mod pty_lifecycle;
#[path = "integration/pty_security.rs"]
mod pty_security;
#[path = "integration/pty_supervision.rs"]
mod pty_supervision;
#[path = "integration/pty_teardown.rs"]
mod pty_teardown;
#[path = "integration/vt_and_capture.rs"]
mod vt_and_capture;
#[path = "integration/vt_security.rs"]
mod vt_security;
