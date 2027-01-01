//! Runtime-gated integration test suite exercising real OS PTYs, qualified
//! direct Unix/Windows launch, process-group / Job Object supervision, and
//! `libghostty-vt` capture.

#![cfg(feature = "runtime")]

#[cfg(unix)]
#[path = "integration/mcp_stdio.rs"]
mod mcp_stdio;
#[cfg(unix)]
#[path = "integration/mcp_stdio_deferred.rs"]
mod mcp_stdio_deferred;
#[cfg(unix)]
#[path = "integration/mcp_stdio_harness.rs"]
mod mcp_stdio_harness;
#[cfg(unix)]
#[path = "integration/pty_launch.rs"]
mod pty_launch;
#[cfg(unix)]
#[path = "integration/pty_lifecycle.rs"]
mod pty_lifecycle;
#[cfg(unix)]
#[path = "integration/pty_security.rs"]
mod pty_security;
#[cfg(unix)]
#[path = "integration/pty_supervision.rs"]
mod pty_supervision;
#[cfg(unix)]
#[path = "integration/pty_teardown.rs"]
mod pty_teardown;
#[cfg(windows)]
#[path = "integration/pty_windows.rs"]
mod pty_windows;
#[cfg(windows)]
#[path = "integration/pty_windows_faults.rs"]
mod pty_windows_faults;
#[cfg(unix)]
#[path = "integration/vt_and_capture.rs"]
mod vt_and_capture;
#[cfg(unix)]
#[path = "integration/vt_security.rs"]
mod vt_security;
