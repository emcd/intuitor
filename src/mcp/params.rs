//! Strict `snake_case` MCP tool parameter types enforcing both runtime
//! `#[serde(deny_unknown_fields)]` and JSON Schema
//! `#[schemars(deny_unknown_fields)]`.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::capture::{ColorDepth, CropSpec, ImageFormat};

use super::error::ToolErrorPayload;

/// Maximum permitted wait/timeout duration in milliseconds (`[0, 60000]`).
pub const MCP_MAX_WAIT_TIMEOUT_MS: u64 = 60_000;

/// Validates optional `wait_quiet_ms` and `wait_timeout_ms` parameters BEFORE
/// executing any session side effects (spawn, input, mouse, resize, or wait).
///
/// # Errors
///
/// Returns [`ToolErrorPayload`] (`validation_invalid_params`) with structured
/// `field`, `value`, and `max` details when either bound is exceeded.
pub fn validate_wait_bounds(
    wait_quiet_ms: Option<u64>,
    wait_timeout_ms: Option<u64>,
) -> Result<(), ToolErrorPayload> {
    if let Some(ms) = wait_quiet_ms
        && ms > MCP_MAX_WAIT_TIMEOUT_MS
    {
        return Err(ToolErrorPayload::invalid_params(
            format!(
                "wait_quiet_ms {ms} exceeds maximum {MCP_MAX_WAIT_TIMEOUT_MS}"
            ),
            json!({
                "field": "wait_quiet_ms",
                "value": ms,
                "max": MCP_MAX_WAIT_TIMEOUT_MS,
            }),
        ));
    }
    if let Some(ms) = wait_timeout_ms
        && ms > MCP_MAX_WAIT_TIMEOUT_MS
    {
        return Err(ToolErrorPayload::invalid_params(
            format!(
                "wait_timeout_ms {ms} exceeds maximum {MCP_MAX_WAIT_TIMEOUT_MS}"
            ),
            json!({
                "field": "wait_timeout_ms",
                "value": ms,
                "max": MCP_MAX_WAIT_TIMEOUT_MS,
            }),
        ));
    }
    Ok(())
}

/// Validates `wait_for` timing bounds (`timeout_ms`, `quiet_ms`, `settle_ms`).
///
/// # Errors
///
/// Returns [`ToolErrorPayload`] (`validation_invalid_params`) with structured
/// `field`, `value`, and `max` details when any bound is exceeded.
pub fn validate_wait_for_bounds(
    timeout_ms: Option<u64>,
    quiet_ms: Option<u64>,
    settle_ms: Option<u64>,
) -> Result<(), ToolErrorPayload> {
    for (field, value) in [
        ("timeout_ms", timeout_ms),
        ("quiet_ms", quiet_ms),
        ("settle_ms", settle_ms),
    ] {
        if let Some(ms) = value
            && ms > MCP_MAX_WAIT_TIMEOUT_MS
        {
            return Err(ToolErrorPayload::invalid_params(
                format!(
                    "{field} {ms} exceeds maximum {MCP_MAX_WAIT_TIMEOUT_MS}"
                ),
                json!({
                    "field": field,
                    "value": ms,
                    "max": MCP_MAX_WAIT_TIMEOUT_MS,
                }),
            ));
        }
    }
    Ok(())
}

/// Image delivery channel requested on snapshot/screenshot tools.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ImageDeliveryParam {
    /// Text and metadata only.
    #[default]
    None,
    /// Write deterministic image to private disk cache.
    File,
    /// Return inline MCP `ContentBlock::image` bounded by `--inline-bytes-max`.
    Inline,
    /// Write to disk cache and also emit inline image when within limit.
    Both,
}

/// Focus direction accepted by `send_input.focus`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FocusParam {
    /// Terminal gained focus.
    Gained,
    /// Terminal lost focus.
    Lost,
}

/// Mouse action accepted by `send_mouse.action`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MouseActionParam {
    /// Press button.
    Press,
    /// Release button.
    Release,
    /// Press then release button.
    Click,
    /// Pointer movement or drag.
    Move,
    /// Scroll wheel up.
    ScrollUp,
    /// Scroll wheel down.
    ScrollDown,
}

/// Mouse button accepted by `send_mouse.button`.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum MouseButtonParam {
    /// Left button.
    #[default]
    Left,
    /// Middle button.
    Middle,
    /// Right button.
    Right,
    /// No button (hover move).
    None,
}

/// Condition kind accepted by `wait_for.condition`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WaitConditionParam {
    /// Quiescence wait.
    Quiet,
    /// Literal substring match.
    Text,
    /// Regular expression match.
    Regex,
    /// Full-viewport `frame_hash` change relative to `since_frame_hash`.
    Change,
    /// Direct child process exit.
    Exit,
}

/// Signal name accepted by `close_session.signal`.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    JsonSchema,
)]
pub enum SignalParam {
    /// Graceful `SIGTERM` (default).
    #[default]
    #[serde(rename = "SIGTERM")]
    SigTerm,
    /// Immediate forced `SIGKILL`.
    #[serde(rename = "SIGKILL")]
    SigKill,
    /// Hangup `SIGHUP`.
    #[serde(rename = "SIGHUP")]
    SigHup,
    /// Interrupt `SIGINT`.
    #[serde(rename = "SIGINT")]
    SigInt,
}

/// Parameters for `spawn_session`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct SpawnSessionParams {
    /// Bare command name or path-bearing executable.
    pub command: String,
    /// Optional runtime arguments.
    pub args: Option<Vec<String>>,
    /// Optional runtime working directory override.
    pub cwd: Option<String>,
    /// Optional runtime environment overrides (`string` sets, `null` unsets).
    pub env: Option<BTreeMap<String, Option<String>>>,
    /// Initial viewport columns (`[10, 500]`, default `80`).
    pub cols: Option<u16>,
    /// Initial viewport rows (`[5, 200]`, default `24`).
    pub rows: Option<u16>,
    /// Optional typed `TERM` override (`^[A-Za-z0-9._+-]{1,64}$`).
    pub term: Option<String>,
    /// Optional per-session color depth override.
    pub color_depth: Option<ColorDepth>,
    /// Optional per-session Kitty graphics toggle.
    pub kitty_graphics: Option<bool>,
    /// Optional per-session Kitty keyboard protocol toggle.
    pub kitty_keyboard: Option<bool>,
    /// Optional post-spawn quiescence window in milliseconds.
    pub wait_quiet_ms: Option<u64>,
    /// Optional post-spawn quiescence timeout in milliseconds.
    pub wait_timeout_ms: Option<u64>,
    /// Optional initial snapshot image delivery mode.
    pub image_delivery: Option<ImageDeliveryParam>,
}

/// Parameters for `list_sessions` (no fields accepted).
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct ListSessionsParams {}

/// Validated exclusive payload variant extracted from [`SendInputParams`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedInputPayload {
    /// Literal UTF-8 text with optional bracketed paste modifier.
    Text {
        /// Literal text payload.
        text: String,
        /// Wrap in bracketed paste when DEC mode 2004 is enabled.
        paste: bool,
    },
    /// One or more structured key names.
    Keys(Vec<String>),
    /// Decoded raw bytes from `raw_bytes_hex`.
    RawBytes(Vec<u8>),
    /// DEC 1004 focus event.
    Focus(FocusParam),
}

/// Parameters for `send_input`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct SendInputParams {
    /// Target session UUID.
    pub session_id: String,
    /// Literal UTF-8 text (exclusive with `special_key`, `keys`,
    /// `raw_bytes_hex`, `focus`).
    pub text: Option<String>,
    /// Optional bracketed paste modifier (valid ONLY alongside `text`).
    pub paste: Option<bool>,
    /// Single structured key name (e.g. `"ctrl+enter"`, `"shift+tab"`).
    pub special_key: Option<String>,
    /// Non-empty ordered list of structured key names.
    pub keys: Option<Vec<String>>,
    /// Non-empty even-length hexadecimal byte payload.
    pub raw_bytes_hex: Option<String>,
    /// DEC 1004 focus notification (`"gained"` or `"lost"`).
    pub focus: Option<FocusParam>,
    /// Optional post-input quiescence window in milliseconds.
    pub wait_quiet_ms: Option<u64>,
    /// Optional post-input quiescence timeout in milliseconds.
    pub wait_timeout_ms: Option<u64>,
    /// Whether to include a post-input text snapshot (default `true`).
    pub include_snapshot: Option<bool>,
}

impl SendInputParams {
    /// Validates mutual exclusivity of the five input variants and the
    /// `paste`-requires-`text` rule.
    ///
    /// # Errors
    ///
    /// Returns [`ToolErrorPayload`] (`validation_invalid_params`) on missing,
    /// ambiguous, or malformed input fields.
    pub fn validate_payload(
        &self,
    ) -> Result<ValidatedInputPayload, ToolErrorPayload> {
        let count = usize::from(self.text.is_some())
            + usize::from(self.special_key.is_some())
            + usize::from(self.keys.is_some())
            + usize::from(self.raw_bytes_hex.is_some())
            + usize::from(self.focus.is_some());
        if count != 1 {
            return Err(ToolErrorPayload::invalid_params(
                "send_input requires exactly one of text, special_key, keys, \
                 raw_bytes_hex, or focus",
                json!({ "provided_variants": count }),
            ));
        }
        if self.paste.is_some() && self.text.is_none() {
            return Err(ToolErrorPayload::invalid_params(
                "paste modifier may only be supplied alongside text",
                json!({}),
            ));
        }
        if let Some(text) = &self.text {
            return Ok(ValidatedInputPayload::Text {
                text: text.clone(),
                paste: self.paste.unwrap_or(false),
            });
        }
        if let Some(special) = &self.special_key {
            return Ok(ValidatedInputPayload::Keys(vec![special.clone()]));
        }
        if let Some(keys) = &self.keys {
            if keys.is_empty() {
                return Err(ToolErrorPayload::invalid_params(
                    "keys array must not be empty",
                    json!({}),
                ));
            }
            return Ok(ValidatedInputPayload::Keys(keys.clone()));
        }
        if let Some(hex) = &self.raw_bytes_hex {
            let bytes = decode_hex_strict(hex)?;
            return Ok(ValidatedInputPayload::RawBytes(bytes));
        }
        if let Some(focus) = self.focus {
            return Ok(ValidatedInputPayload::Focus(focus));
        }
        unreachable!("count == 1 verified above")
    }
}

/// Parameters for `send_mouse`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct SendMouseParams {
    /// Target session UUID.
    pub session_id: String,
    /// Mouse action.
    pub action: MouseActionParam,
    /// 0-based column index.
    pub col: u16,
    /// 0-based row index.
    pub row: u16,
    /// Mouse button (default `"left"`).
    pub button: Option<MouseButtonParam>,
    /// Optional modifier names (`ctrl`, `alt`, `shift`, `super`).
    pub modifiers: Option<Vec<String>>,
    /// Optional post-mouse quiescence window in milliseconds.
    pub wait_quiet_ms: Option<u64>,
    /// Optional post-mouse quiescence timeout in milliseconds.
    pub wait_timeout_ms: Option<u64>,
    /// Whether to include a post-mouse text snapshot (default `true`).
    pub include_snapshot: Option<bool>,
}

/// Parameters for `wait_for`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct WaitForParams {
    /// Target session UUID.
    pub session_id: String,
    /// Wait condition kind.
    pub condition: WaitConditionParam,
    /// Overall wait timeout in milliseconds (`[0, 60000]`, default `5000`).
    pub timeout_ms: Option<u64>,
    /// Quiescence window for `condition = "quiet"` (default `100`).
    pub quiet_ms: Option<u64>,
    /// Optional trailing quiescence settle window after match.
    pub settle_ms: Option<u64>,
    /// Substring or regex pattern required for `text` and `regex` conditions.
    pub pattern: Option<String>,
    /// Prior full-viewport `frame_hash` required for `change` condition.
    pub since_frame_hash: Option<String>,
}

/// Parameters for `get_snapshot`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct GetSnapshotParams {
    /// Target session UUID.
    pub session_id: String,
    /// Optional max scrollback lines to include.
    pub include_scrollback: Option<usize>,
    /// Include non-default styled cell summaries (default `false`).
    pub include_styles: Option<bool>,
    /// Optional focused crop specification.
    pub crop: Option<CropSpec>,
    /// Optional prior `frame_hash` for retained-baseline diffing.
    pub since_frame_hash: Option<String>,
    /// Skip image rasterization when `changed == false`.
    pub skip_if_unchanged: Option<bool>,
    /// Opt-in image delivery mode (default `"none"`).
    pub image_delivery: Option<ImageDeliveryParam>,
    /// Encoded image format (default `"png"`).
    pub format: Option<ImageFormat>,
}

/// Parameters for `capture_screenshot`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct CaptureScreenshotParams {
    /// Target session UUID.
    pub session_id: String,
    /// Pre-capture quiescence window in milliseconds (default `100`).
    pub wait_quiet_ms: Option<u64>,
    /// Pre-capture quiescence timeout in milliseconds (default `5000`).
    pub wait_timeout_ms: Option<u64>,
    /// Encoded image format (`"png"` or `"webp"`, default `"png"`).
    pub format: Option<ImageFormat>,
    /// Image delivery channel (default `"file"`).
    pub image_delivery: Option<ImageDeliveryParam>,
    /// Optional focused crop specification.
    pub crop: Option<CropSpec>,
    /// Optional prior `frame_hash` for retained-baseline diffing.
    pub since_frame_hash: Option<String>,
    /// Skip image rasterization when `changed == false`.
    pub skip_if_unchanged: Option<bool>,
    /// Include non-default styled cell summaries (default `false`).
    pub include_styles: Option<bool>,
}

/// Parameters for `resize_terminal`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct ResizeTerminalParams {
    /// Target session UUID.
    pub session_id: String,
    /// New column width (`[10, 500]`).
    pub cols: u16,
    /// New row height (`[5, 200]`).
    pub rows: u16,
    /// Optional post-resize quiescence window in milliseconds.
    pub wait_quiet_ms: Option<u64>,
    /// Optional post-resize quiescence timeout in milliseconds.
    pub wait_timeout_ms: Option<u64>,
    /// Whether to include a post-resize text snapshot (default `false`).
    pub include_snapshot: Option<bool>,
}

/// Parameters for `close_session`.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct CloseSessionParams {
    /// Target session UUID.
    pub session_id: String,
    /// Signal to send first (`SIGTERM`, `SIGKILL`, `SIGHUP`, `SIGINT`; default
    /// `SIGTERM`).
    pub signal: Option<SignalParam>,
}

/// Parameters for `help`.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(deny_unknown_fields)]
pub struct HelpParams {
    /// Optional specific tool name to inspect.
    pub tool: Option<String>,
}

fn decode_hex_strict(hex: &str) -> Result<Vec<u8>, ToolErrorPayload> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return Err(ToolErrorPayload::invalid_params(
            "raw_bytes_hex must be a non-empty even-length hex string",
            json!({}),
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or_else(|| {
            ToolErrorPayload::invalid_params(
                "raw_bytes_hex contains non-hex character",
                json!({}),
            )
        })?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| {
            ToolErrorPayload::invalid_params(
                "raw_bytes_hex contains non-hex character",
                json!({}),
            )
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
