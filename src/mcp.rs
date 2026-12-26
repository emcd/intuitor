//! MCP stdio server interface, strict `snake_case` parameter/response
//! envelopes, and structured error mapping.

pub mod catalog;
pub mod error;
pub mod params;
#[cfg(feature = "runtime")]
mod response;
#[cfg(feature = "runtime")]
pub mod server;

pub use catalog::{
    TOOL_NAMES, all_tools, build_help_payload, deserialize_strict_params,
    find_tool,
};
pub use error::{ToolErrorPayload, codes};
pub use params::{
    CaptureScreenshotParams, CloseSessionParams, FocusParam,
    GetSnapshotParams, HelpParams, ImageDeliveryParam, ListSessionsParams,
    MCP_MAX_WAIT_TIMEOUT_MS, MouseActionParam, MouseButtonParam,
    ResizeTerminalParams, SendInputParams, SendMouseParams, SignalParam,
    SpawnSessionParams, ValidatedInputPayload, WaitConditionParam,
    WaitForParams, validate_wait_bounds, validate_wait_for_bounds,
};
#[cfg(feature = "runtime")]
pub use server::{IntuitorServer, serve_stdio};
