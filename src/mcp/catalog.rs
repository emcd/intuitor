//! Tool catalog, JSON Schema emission (`additionalProperties: false`), strict
//! runtime parameter deserialization, and `help` output generation.

use std::borrow::Cow;
use std::sync::Arc;

use rmcp::model::{JsonObject, Tool};
use schemars::{JsonSchema, schema_for};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::error::ToolErrorPayload;
use super::params::{
    CaptureScreenshotParams, CloseSessionParams, GetSnapshotParams,
    HelpParams, ListSessionsParams, ResizeTerminalParams, SendInputParams,
    SendMouseParams, SpawnSessionParams, WaitForParams,
};

/// Ordered list of all ten registered v1 MCP tool names.
pub const TOOL_NAMES: &[&str] = &[
    "spawn_session",
    "list_sessions",
    "send_input",
    "send_mouse",
    "wait_for",
    "get_snapshot",
    "capture_screenshot",
    "resize_terminal",
    "close_session",
    "help",
];

/// Deserializes MCP tool arguments strictly (enforcing `deny_unknown_fields`)
/// and maps any deserialization error to a `validation_invalid_params`
/// [`ToolErrorPayload`].
///
/// # Errors
///
/// Returns [`ToolErrorPayload`] (`validation_invalid_params`) naming the
/// rejected field or type error.
pub fn deserialize_strict_params<T: DeserializeOwned>(
    arguments: Option<JsonObject>,
) -> Result<T, ToolErrorPayload> {
    let value = Value::Object(arguments.unwrap_or_default());
    serde_json::from_value::<T>(value).map_err(|err| {
        ToolErrorPayload::invalid_params(
            err.to_string(),
            json!({ "serde_error": err.to_string() }),
        )
    })
}

/// Builds the full list of all ten MCP [`Tool`] definitions with strict JSON
/// Schemas (`"additionalProperties": false`).
#[must_use]
pub fn all_tools() -> Vec<Tool> {
    vec![
        build_tool::<SpawnSessionParams>(
            "spawn_session",
            "Spawn a confined PTY session backed by libghostty-vt.",
        ),
        build_tool::<ListSessionsParams>(
            "list_sessions",
            "List all tracked PTY sessions (live and retained exited).",
        ),
        build_tool::<SendInputParams>(
            "send_input",
            "Send literal text/paste, structured keys, raw hex bytes, or DEC \
             1004 focus events to a live PTY session.",
        ),
        build_tool::<SendMouseParams>(
            "send_mouse",
            "Send a mode-aware mouse action at 0-based (col, row) cell \
             coordinates.",
        ),
        build_tool::<WaitForParams>(
            "wait_for",
            "Wait event-driven for quiescence, text, regex, frame change, or \
             direct-child exit.",
        ),
        build_tool::<GetSnapshotParams>(
            "get_snapshot",
            "Capture grounded plain text and structured viewport metadata \
             (graphical image delivery opt-in).",
        ),
        build_tool::<CaptureScreenshotParams>(
            "capture_screenshot",
            "Wait for quiescence and render a deterministic PNG or lossless \
             WebP terminal screenshot paired with grounded plain text and \
             metadata.",
        ),
        build_tool::<ResizeTerminalParams>(
            "resize_terminal",
            "Resize both OS PTY and VT state with active cell pixel metrics.",
        ),
        build_tool::<CloseSessionParams>(
            "close_session",
            "Terminate a session (or release a retained exited session) and \
             return orthogonal teardown and reaping status.",
        ),
        build_tool::<HelpParams>(
            "help",
            "Return the self-describing Intuitor tool catalog and strict JSON \
             Schemas.",
        ),
    ]
}

/// Looks up one registered [`Tool`] by exact `snake_case` name.
#[must_use]
pub fn find_tool(name: &str) -> Option<Tool> {
    all_tools().into_iter().find(|t| t.name.as_ref() == name)
}

/// Generates the structured JSON payload returned by the `help` tool.
///
/// # Errors
///
/// Returns [`ToolErrorPayload`] (`validation_invalid_params`) if `tool_filter`
/// names an unknown tool.
pub fn build_help_payload(
    tool_filter: Option<&str>,
) -> Result<Value, ToolErrorPayload> {
    let tools = all_tools();
    if let Some(name) = tool_filter {
        let Some(tool) = tools.into_iter().find(|t| t.name.as_ref() == name)
        else {
            return Err(ToolErrorPayload::invalid_params(
                format!("unknown tool '{name}'"),
                json!({
                    "tool": name,
                    "available_tools": TOOL_NAMES,
                }),
            ));
        };
        return Ok(json!({
            "tool": tool_help_entry(&tool),
        }));
    }
    let catalog: Vec<Value> = tools.iter().map(tool_help_entry).collect();
    Ok(json!({
        "server": "intuitor",
        "version": env!("CARGO_PKG_VERSION"),
        "tools": catalog,
    }))
}

fn tool_help_entry(tool: &Tool) -> Value {
    json!({
        "name": tool.name.as_ref(),
        "description": tool.description.as_deref().unwrap_or(""),
        "input_schema": Value::Object((*tool.input_schema).clone()),
    })
}

fn build_tool<T: JsonSchema>(
    name: &'static str,
    description: &'static str,
) -> Tool {
    let schema = schema_for!(T);
    let schema_val = serde_json::to_value(schema)
        .unwrap_or_else(|_| json!({ "type": "object" }));
    let mut obj = match schema_val {
        Value::Object(map) => map,
        _ => JsonObject::new(),
    };
    obj.entry("type".to_string())
        .or_insert_with(|| Value::String("object".to_string()));
    obj.entry("additionalProperties".to_string())
        .or_insert(Value::Bool(false));
    let mut tool = Tool::default();
    tool.name = Cow::Borrowed(name);
    tool.description = Some(Cow::Borrowed(description));
    tool.input_schema = Arc::new(obj);
    tool
}
