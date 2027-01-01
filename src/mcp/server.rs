//! `rmcp` 3.x stdio MCP server wiring all ten tools to [`SessionManager`].

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rmcp::ErrorData as McpError;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    Tool,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::capture::ImageFormat;
use crate::configuration::Configuration;
use crate::pty::{
    CaptureRequest, ImageDelivery, PtyError, SessionManager, SignalKind,
    SpawnRequest, WaitCondition,
};

use super::catalog::{
    all_tools, build_help_payload, deserialize_strict_params, find_tool,
};
use super::error::{ToolErrorPayload, codes};
use super::params::{
    CaptureScreenshotParams, CloseSessionParams, GetSnapshotParams,
    HelpParams, ImageDeliveryParam, ListSessionsParams, ResizeTerminalParams,
    SendInputParams, SendMouseParams, SpawnSessionParams,
    ValidatedInputPayload, WaitConditionParam, WaitForParams,
    validate_wait_bounds, validate_wait_for_bounds,
};
use super::response::{
    json_text_result, map_delivery, map_focus, map_mouse_action,
    map_mouse_button, map_signal, parse_session_uuid, snapshot_to_call_result,
};

/// Default pre-capture quiescence window in milliseconds for
/// `capture_screenshot`.
pub const CAPTURE_WAIT_QUIET_MS_DEFAULT: u64 = 100;
/// Default pre-capture quiescence timeout in milliseconds for
/// `capture_screenshot`.
pub const CAPTURE_WAIT_TIMEOUT_MS_DEFAULT: u64 = 5_000;
/// Default `wait_for` timeout in milliseconds.
pub const WAIT_FOR_TIMEOUT_MS_DEFAULT: u64 = 5_000;
/// Default `wait_for(condition = "quiet")` window in milliseconds.
pub const WAIT_FOR_QUIET_MS_DEFAULT: u64 = 100;

/// MCP server handler backed by [`SessionManager`].
#[derive(Clone)]
pub struct IntuitorServer {
    manager: Arc<SessionManager>,
}

impl IntuitorServer {
    /// Creates a new MCP server wrapping `manager`.
    #[must_use]
    pub fn new(manager: Arc<SessionManager>) -> Self {
        Self { manager }
    }

    /// Returns a handle to the underlying [`SessionManager`].
    #[must_use]
    pub fn manager(&self) -> &Arc<SessionManager> {
        &self.manager
    }

    async fn dispatch_tool(
        &self,
        name: &str,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        match name {
            "spawn_session" => self.handle_spawn_session(arguments).await,
            "list_sessions" => self.handle_list_sessions(arguments).await,
            "send_input" => self.handle_send_input(arguments).await,
            "send_mouse" => self.handle_send_mouse(arguments).await,
            "wait_for" => self.handle_wait_for(arguments).await,
            "get_snapshot" => self.handle_get_snapshot(arguments).await,
            "capture_screenshot" => {
                self.handle_capture_screenshot(arguments).await
            },
            "resize_terminal" => self.handle_resize_terminal(arguments).await,
            "close_session" => self.handle_close_session(arguments).await,
            "help" => self.handle_help(arguments),
            unknown => Err(ToolErrorPayload::invalid_params(
                format!("unknown tool '{unknown}'"),
                json!({ "tool": unknown }),
            )),
        }
    }

    async fn handle_spawn_session(
        &self,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        let params: SpawnSessionParams = deserialize_strict_params(arguments)?;
        // Validate ALL wait parameters BEFORE spawning or reserving slots.
        validate_wait_bounds(params.wait_quiet_ms, params.wait_timeout_ms)?;

        let mut summary = self
            .manager
            .spawn_session(SpawnRequest {
                command: params.command,
                args: params.args,
                cwd: params.cwd.map(PathBuf::from),
                env: params.env,
                cols: params.cols,
                rows: params.rows,
                term: params.term,
                color_depth: params.color_depth,
                kitty_graphics: params.kitty_graphics,
                kitty_keyboard: params.kitty_keyboard,
            })
            .await
            .map_err(ToolErrorPayload::from)?;

        let quiesced = match self
            .maybe_wait_quiet(
                summary.session_id,
                params.wait_quiet_ms,
                params.wait_timeout_ms,
            )
            .await
        {
            Ok(q) => q,
            Err(err) => {
                return Err(self
                    .cleanup_failed_post_spawn(summary.session_id, err)
                    .await);
            },
        };

        if params.wait_quiet_ms.is_some()
            && let Ok(refreshed) =
                self.manager.session_summary(summary.session_id).await
        {
            summary = refreshed;
        }

        if let Some(delivery) = params.image_delivery {
            let snap = match self
                .manager
                .capture_session(
                    summary.session_id,
                    CaptureRequest {
                        delivery: map_delivery(delivery),
                        format: ImageFormat::Png,
                        crop: None,
                        since_frame_hash: None,
                        skip_if_unchanged: false,
                        include_scrollback: None,
                        include_styles: false,
                        quiesced,
                    },
                )
                .await
            {
                Ok(s) => s,
                Err(pty_err) => {
                    return Err(self
                        .cleanup_failed_post_spawn(
                            summary.session_id,
                            ToolErrorPayload::from(pty_err),
                        )
                        .await);
                },
            };
            return Ok(snapshot_to_call_result(snap, Some(json!(summary))));
        }

        let body = json!({
            "session": summary,
            "quiesced": quiesced,
        });
        Ok(json_text_result(body))
    }

    async fn cleanup_failed_post_spawn(
        &self,
        session_id: Uuid,
        mut err: ToolErrorPayload,
    ) -> ToolErrorPayload {
        let cleanup = self
            .manager
            .close_session(session_id, SignalKind::SigKill, None)
            .await;
        if !err.details.is_object() {
            err.details = json!({});
        }
        if let Value::Object(map) = &mut err.details {
            map.insert(
                "session_id".to_string(),
                Value::String(session_id.to_string()),
            );
            match cleanup {
                Ok(outcome) => {
                    map.insert(
                        "session_cleaned_up".to_string(),
                        Value::Bool(true),
                    );
                    map.insert("cleanup".to_string(), json!(outcome));
                },
                Err(close_err) => {
                    map.insert(
                        "session_cleaned_up".to_string(),
                        Value::Bool(false),
                    );
                    map.insert(
                        "cleanup_error".to_string(),
                        Value::String(close_err.to_string()),
                    );
                },
            }
        }
        err
    }

    async fn handle_list_sessions(
        &self,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        let _params: ListSessionsParams =
            deserialize_strict_params(arguments)?;
        let sessions = self.manager.list_sessions().await;
        let slots = self.manager.slot_counts();
        Ok(json_text_result(json!({
            "sessions": sessions,
            "slot_counts": slots,
        })))
    }

    async fn handle_send_input(
        &self,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        let params: SendInputParams = deserialize_strict_params(arguments)?;
        let session_id = parse_session_uuid(&params.session_id)?;
        let payload = params.validate_payload()?;
        // Validate wait options BEFORE writing any input to the PTY.
        validate_wait_bounds(params.wait_quiet_ms, params.wait_timeout_ms)?;

        let bytes_written = match payload {
            ValidatedInputPayload::Text { text, paste } => self
                .manager
                .send_text(session_id, text, paste)
                .await
                .map_err(ToolErrorPayload::from)?,
            ValidatedInputPayload::Keys(keys) => self
                .manager
                .send_keys(session_id, &keys)
                .await
                .map_err(ToolErrorPayload::from)?,
            ValidatedInputPayload::RawBytes(bytes) => self
                .manager
                .send_raw_bytes(session_id, bytes)
                .await
                .map_err(ToolErrorPayload::from)?,
            ValidatedInputPayload::Focus(dir) => self
                .manager
                .send_focus(session_id, map_focus(dir))
                .await
                .map_err(ToolErrorPayload::from)?,
        };

        let quiesced = self
            .maybe_wait_quiet(
                session_id,
                params.wait_quiet_ms,
                params.wait_timeout_ms,
            )
            .await?;

        if params.include_snapshot.unwrap_or(true) {
            let snap = self
                .manager
                .capture_session(
                    session_id,
                    CaptureRequest {
                        delivery: ImageDelivery::None,
                        format: ImageFormat::Png,
                        crop: None,
                        since_frame_hash: None,
                        skip_if_unchanged: false,
                        include_scrollback: None,
                        include_styles: false,
                        quiesced,
                    },
                )
                .await
                .map_err(ToolErrorPayload::from)?;
            return Ok(snapshot_to_call_result(
                snap,
                Some(json!({ "bytes_written": bytes_written })),
            ));
        }

        Ok(json_text_result(json!({
            "session_id": session_id.to_string(),
            "bytes_written": bytes_written,
            "quiesced": quiesced,
        })))
    }

    async fn handle_send_mouse(
        &self,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        let params: SendMouseParams = deserialize_strict_params(arguments)?;
        let session_id = parse_session_uuid(&params.session_id)?;
        // Validate wait options BEFORE sending any mouse event to the PTY.
        validate_wait_bounds(params.wait_quiet_ms, params.wait_timeout_ms)?;

        let bytes_written = self
            .manager
            .send_mouse(
                session_id,
                map_mouse_action(params.action),
                map_mouse_button(params.button.unwrap_or_default()),
                params.modifiers.unwrap_or_default(),
                params.col,
                params.row,
            )
            .await
            .map_err(ToolErrorPayload::from)?;

        let quiesced = self
            .maybe_wait_quiet(
                session_id,
                params.wait_quiet_ms,
                params.wait_timeout_ms,
            )
            .await?;

        if params.include_snapshot.unwrap_or(true) {
            let snap = self
                .manager
                .capture_session(
                    session_id,
                    CaptureRequest {
                        delivery: ImageDelivery::None,
                        format: ImageFormat::Png,
                        crop: None,
                        since_frame_hash: None,
                        skip_if_unchanged: false,
                        include_scrollback: None,
                        include_styles: false,
                        quiesced,
                    },
                )
                .await
                .map_err(ToolErrorPayload::from)?;
            return Ok(snapshot_to_call_result(
                snap,
                Some(json!({ "bytes_written": bytes_written })),
            ));
        }

        Ok(json_text_result(json!({
            "session_id": session_id.to_string(),
            "bytes_written": bytes_written,
            "quiesced": quiesced,
        })))
    }

    async fn handle_wait_for(
        &self,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        let params: WaitForParams = deserialize_strict_params(arguments)?;
        let session_id = parse_session_uuid(&params.session_id)?;
        validate_wait_for_bounds(
            params.timeout_ms,
            params.quiet_ms,
            params.settle_ms,
        )?;
        let timeout_ms =
            params.timeout_ms.unwrap_or(WAIT_FOR_TIMEOUT_MS_DEFAULT);
        let condition = match params.condition {
            WaitConditionParam::Quiet => WaitCondition::Quiet {
                quiet_ms: params.quiet_ms.unwrap_or(WAIT_FOR_QUIET_MS_DEFAULT),
            },
            WaitConditionParam::Text => {
                let needle = params.pattern.ok_or_else(|| {
                    ToolErrorPayload::invalid_params(
                        "pattern is required for wait_for condition 'text'",
                        json!({ "field": "pattern" }),
                    )
                })?;
                WaitCondition::Text { needle }
            },
            WaitConditionParam::Regex => {
                let pattern = params.pattern.ok_or_else(|| {
                    ToolErrorPayload::invalid_params(
                        "pattern is required for wait_for condition 'regex'",
                        json!({ "field": "pattern" }),
                    )
                })?;
                WaitCondition::Regex { pattern }
            },
            WaitConditionParam::Change => {
                let since_frame_hash =
                    params.since_frame_hash.ok_or_else(|| {
                        ToolErrorPayload::invalid_params(
                            "since_frame_hash is required for wait_for \
                             condition 'change'",
                            json!({ "field": "since_frame_hash" }),
                        )
                    })?;
                WaitCondition::Change { since_frame_hash }
            },
            WaitConditionParam::Exit => WaitCondition::Exit,
        };
        let start = Instant::now();
        let deadline = start + Duration::from_millis(timeout_ms);
        let outcome = self
            .manager
            .wait_for(session_id, condition, timeout_ms, params.settle_ms)
            .await
            .map_err(ToolErrorPayload::from)?;

        if !outcome.matched {
            let elapsed_ms = start.elapsed().as_millis() as u64;
            return Err(ToolErrorPayload::new(
                codes::WAIT_TIMEOUT,
                format!("wait_for timed out after {elapsed_ms} ms"),
                json!({
                    "session_id": session_id.to_string(),
                    "matched": false,
                    "quiesced": outcome.quiesced,
                    "alive": outcome.alive,
                    "exit_status": outcome.exit_status,
                    "elapsed_ms": elapsed_ms,
                }),
            ));
        }

        if Instant::now() < deadline {
            let snap_fut = self.manager.capture_session(
                session_id,
                CaptureRequest {
                    delivery: ImageDelivery::None,
                    format: ImageFormat::Png,
                    crop: None,
                    since_frame_hash: None,
                    skip_if_unchanged: false,
                    include_scrollback: None,
                    include_styles: false,
                    quiesced: outcome.quiesced,
                },
            );
            match tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                snap_fut,
            )
            .await
            {
                Ok(Ok(snap)) => {
                    return Ok(snapshot_to_call_result(
                        snap,
                        Some(json!({
                            "matched": true,
                            "elapsed_ms": start.elapsed().as_millis() as u64,
                        })),
                    ));
                },
                Ok(Err(err)) => return Err(ToolErrorPayload::from(err)),
                Err(_) => {},
            }
        }

        Ok(json_text_result(json!({
            "session_id": session_id.to_string(),
            "matched": true,
            "quiesced": outcome.quiesced,
            "alive": outcome.alive,
            "exit_status": outcome.exit_status,
            "elapsed_ms": start.elapsed().as_millis() as u64,
            "snapshot_omitted_reason": "wait_deadline_exhausted",
        })))
    }

    async fn handle_get_snapshot(
        &self,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        let params: GetSnapshotParams = deserialize_strict_params(arguments)?;
        let session_id = parse_session_uuid(&params.session_id)?;
        let snap = self
            .manager
            .capture_session(
                session_id,
                CaptureRequest {
                    delivery: map_delivery(
                        params
                            .image_delivery
                            .unwrap_or(ImageDeliveryParam::None),
                    ),
                    format: params.format.unwrap_or(ImageFormat::Png),
                    crop: params.crop,
                    since_frame_hash: params.since_frame_hash,
                    skip_if_unchanged: params
                        .skip_if_unchanged
                        .unwrap_or(false),
                    include_scrollback: params.include_scrollback,
                    include_styles: params.include_styles.unwrap_or(false),
                    quiesced: false,
                },
            )
            .await
            .map_err(ToolErrorPayload::from)?;
        Ok(snapshot_to_call_result(snap, None))
    }

    async fn handle_capture_screenshot(
        &self,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        let params: CaptureScreenshotParams =
            deserialize_strict_params(arguments)?;
        let session_id = parse_session_uuid(&params.session_id)?;
        validate_wait_bounds(params.wait_quiet_ms, params.wait_timeout_ms)?;
        let quiet_ms = params
            .wait_quiet_ms
            .unwrap_or(CAPTURE_WAIT_QUIET_MS_DEFAULT);
        let timeout_ms = params
            .wait_timeout_ms
            .unwrap_or(CAPTURE_WAIT_TIMEOUT_MS_DEFAULT);
        let quiesced = if quiet_ms > 0 {
            self.manager
                .wait_for(
                    session_id,
                    WaitCondition::Quiet { quiet_ms },
                    timeout_ms,
                    None,
                )
                .await
                .map_err(ToolErrorPayload::from)?
                .quiesced
        } else {
            false
        };

        let snap = self
            .manager
            .capture_session(
                session_id,
                CaptureRequest {
                    delivery: map_delivery(
                        params
                            .image_delivery
                            .unwrap_or(ImageDeliveryParam::File),
                    ),
                    format: params.format.unwrap_or(ImageFormat::Png),
                    crop: params.crop,
                    since_frame_hash: params.since_frame_hash,
                    skip_if_unchanged: params
                        .skip_if_unchanged
                        .unwrap_or(false),
                    include_scrollback: None,
                    include_styles: params.include_styles.unwrap_or(false),
                    quiesced,
                },
            )
            .await
            .map_err(ToolErrorPayload::from)?;
        Ok(snapshot_to_call_result(snap, None))
    }

    async fn handle_resize_terminal(
        &self,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        let params: ResizeTerminalParams =
            deserialize_strict_params(arguments)?;
        let session_id = parse_session_uuid(&params.session_id)?;
        // Validate wait options BEFORE applying TIOCSWINSZ / VT resize.
        validate_wait_bounds(params.wait_quiet_ms, params.wait_timeout_ms)?;

        self.manager
            .resize_terminal(session_id, params.cols, params.rows)
            .await
            .map_err(ToolErrorPayload::from)?;
        let quiesced = self
            .maybe_wait_quiet(
                session_id,
                params.wait_quiet_ms,
                params.wait_timeout_ms,
            )
            .await?;

        if params.include_snapshot.unwrap_or(false) {
            let snap = self
                .manager
                .capture_session(
                    session_id,
                    CaptureRequest {
                        delivery: ImageDelivery::None,
                        format: ImageFormat::Png,
                        crop: None,
                        since_frame_hash: None,
                        skip_if_unchanged: false,
                        include_scrollback: None,
                        include_styles: false,
                        quiesced,
                    },
                )
                .await
                .map_err(ToolErrorPayload::from)?;
            return Ok(snapshot_to_call_result(snap, None));
        }

        Ok(json_text_result(json!({
            "session_id": session_id.to_string(),
            "cols": params.cols,
            "rows": params.rows,
            "quiesced": quiesced,
        })))
    }

    async fn handle_close_session(
        &self,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        let params: CloseSessionParams = deserialize_strict_params(arguments)?;
        let session_id = parse_session_uuid(&params.session_id)?;
        let signal = map_signal(params.signal.unwrap_or_default());
        let outcome = self
            .manager
            .close_session(session_id, signal, None)
            .await
            .map_err(ToolErrorPayload::from)?;
        Ok(json_text_result(json!(outcome)))
    }

    fn handle_help(
        &self,
        arguments: Option<rmcp::model::JsonObject>,
    ) -> Result<CallToolResult, ToolErrorPayload> {
        let params: HelpParams = deserialize_strict_params(arguments)?;
        let payload = build_help_payload(params.tool.as_deref())?;
        Ok(json_text_result(payload))
    }

    async fn maybe_wait_quiet(
        &self,
        session_id: Uuid,
        wait_quiet_ms: Option<u64>,
        wait_timeout_ms: Option<u64>,
    ) -> Result<bool, ToolErrorPayload> {
        let Some(quiet_ms) = wait_quiet_ms else {
            return Ok(false);
        };
        let timeout_ms =
            wait_timeout_ms.unwrap_or(CAPTURE_WAIT_TIMEOUT_MS_DEFAULT);
        let outcome = self
            .manager
            .wait_for(
                session_id,
                WaitCondition::Quiet { quiet_ms },
                timeout_ms,
                None,
            )
            .await
            .map_err(ToolErrorPayload::from)?;
        Ok(outcome.quiesced)
    }
}

impl ServerHandler for IntuitorServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "intuitor",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions("Intuitor headless terminal MCP server.")
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, McpError>>
    + Send
    + '_ {
        std::future::ready(Ok(ListToolsResult::with_all_items(all_tools())))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        find_tool(name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let res = match self
            .dispatch_tool(request.name.as_ref(), request.arguments)
            .await
        {
            Ok(ok) => ok,
            Err(err) => err.into_call_tool_result(),
        };
        Ok(CallToolResponse::from(res))
    }
}

/// Runs the Intuitor MCP server over `stdin`/`stdout` until transport EOF or
/// process termination signal, cleanly closing all PTY sessions before exit.
///
/// # Errors
///
/// Returns [`PtyError`] if session manager setup or transport serving fails.
pub async fn serve_stdio(cfg: Configuration) -> Result<(), PtyError> {
    if cfg.confinement.allow_grant_count() == 0 {
        tracing::warn!(
            "starting in default-deny confinement mode with zero command \
             allow grants; spawn_session will refuse all commands until \
             grants are configured via CLI flags (--command-path-regex, \
             --command-regex, --allow-command, --cd-constraint, \
             --allow-arguments) or [[allow-commands]] in intuitor.toml \
             (configuration directory: '{}')",
            cfg.configuration_directory.display(),
        );
    }
    let manager = Arc::new(SessionManager::from_configuration(&cfg)?);
    let server = IntuitorServer::new(Arc::clone(&manager));
    let running =
        server
            .serve(rmcp::transport::io::stdio())
            .await
            .map_err(|e| {
                PtyError::Internal(format!("MCP stdio serve failed: {e}"))
            })?;

    tokio::select! {
        res = running.waiting() => {
            if let Err(err) = res {
                tracing::warn!("MCP server task ended with error: {err}");
            }
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("received interrupt signal; shutting down sessions");
        }
    }
    manager.shutdown_all().await;
    Ok(())
}
