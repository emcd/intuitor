//! JSON payload formatting and MCP parameter-to-domain enum conversion helpers
//! for [`super::server::IntuitorServer`].

use base64::Engine;
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::pty::{CapturedSnapshot, ImageDelivery, SignalKind};
use crate::vt::{FocusDirection, MouseActionKind, MouseButtonKind};

use super::error::ToolErrorPayload;
use super::params::{
    FocusParam, ImageDeliveryParam, MouseActionParam, MouseButtonParam,
    SignalParam,
};

pub(super) fn parse_session_uuid(raw: &str) -> Result<Uuid, ToolErrorPayload> {
    Uuid::parse_str(raw).map_err(|_| {
        ToolErrorPayload::invalid_params(
            format!("invalid session_id '{raw}': expected UUID"),
            json!({ "field": "session_id", "session_id": raw }),
        )
    })
}

pub(super) fn json_text_result(value: Value) -> CallToolResult {
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".into());
    CallToolResult::success(vec![ContentBlock::text(text)])
}

pub(super) fn snapshot_to_call_result(
    snap: CapturedSnapshot,
    extra: Option<Value>,
) -> CallToolResult {
    let meta = snapshot_metadata_json(&snap, extra);
    let mut blocks = Vec::new();
    if let Some(encoded) = &snap.inline_image {
        let b64 =
            base64::engine::general_purpose::STANDARD.encode(&encoded.bytes);
        blocks.push(ContentBlock::image(b64, encoded.format.mime_type()));
    }
    let text = serde_json::to_string(&meta).unwrap_or_else(|_| "{}".into());
    blocks.push(ContentBlock::text(text));
    CallToolResult::success(blocks)
}

pub(super) fn snapshot_metadata_json(
    snap: &CapturedSnapshot,
    extra: Option<Value>,
) -> Value {
    let image = if let Some(art) = &snap.cached_artifact {
        let delivery = if snap.inline_image.is_some()
            || snap.inline_omitted_reason.is_some()
        {
            "both"
        } else {
            "file"
        };
        let mut obj = json!({
            "format": art.format,
            "mime_type": art.mime_type,
            "byte_length": art.byte_length,
            "sha256": art.sha256,
            "delivery": delivery,
            "path": art.path.display().to_string(),
        });
        if let Some(reason) = &snap.inline_omitted_reason {
            obj["inline_omitted_reason"] = json!(reason);
        }
        Some(obj)
    } else {
        snap.rendered_meta.as_ref().map(|meta| {
            json!({
                "format": meta.format,
                "mime_type": meta.mime_type,
                "byte_length": meta.byte_length,
                "sha256": meta.sha256,
                "delivery": "inline",
            })
        })
    };

    let mut payload = json!({
        "session_id": snap.session_id.to_string(),
        "alive": snap.alive,
        "exit_status": snap.exit_status,
        "output_eof": snap.output_eof,
        "active_buffer": snap.active_buffer,
        "title": snap.title,
        "quiesced": snap.quiesced,
        "cols": snap.cols,
        "rows": snap.rows,
        "cell_width": snap.cell_width,
        "cell_height": snap.cell_height,
        "pixel_width": snap.pixel_width,
        "pixel_height": snap.pixel_height,
        "cursor": snap.cursor,
        "selection": snap.selection,
        "crop": snap.crop,
        "frame_hash": snap.frame_hash,
        "changed": snap.changed,
        "baseline_known": snap.baseline_known,
        "dirty_rows": snap.dirty_rows,
        "text": snap.text,
    });
    if let Some(sb) = &snap.scrollback {
        payload["scrollback"] = json!(sb);
    }
    if let Some(styles) = &snap.styles {
        payload["styles"] = json!(styles);
    }
    if let Some(img) = image {
        payload["image"] = img;
    }
    if let Some(Value::Object(map)) = extra
        && let Value::Object(root) = &mut payload
    {
        for (k, v) in map {
            root.entry(k).or_insert(v);
        }
    }
    payload
}

pub(super) const fn map_delivery(p: ImageDeliveryParam) -> ImageDelivery {
    match p {
        ImageDeliveryParam::None => ImageDelivery::None,
        ImageDeliveryParam::File => ImageDelivery::File,
        ImageDeliveryParam::Inline => ImageDelivery::Inline,
        ImageDeliveryParam::Both => ImageDelivery::Both,
    }
}

pub(super) const fn map_focus(p: FocusParam) -> FocusDirection {
    match p {
        FocusParam::Gained => FocusDirection::Gained,
        FocusParam::Lost => FocusDirection::Lost,
    }
}

pub(super) const fn map_mouse_action(p: MouseActionParam) -> MouseActionKind {
    match p {
        MouseActionParam::Press => MouseActionKind::Press,
        MouseActionParam::Release => MouseActionKind::Release,
        MouseActionParam::Click => MouseActionKind::Click,
        MouseActionParam::Move => MouseActionKind::Move,
        MouseActionParam::ScrollUp => MouseActionKind::ScrollUp,
        MouseActionParam::ScrollDown => MouseActionKind::ScrollDown,
    }
}

pub(super) const fn map_mouse_button(p: MouseButtonParam) -> MouseButtonKind {
    match p {
        MouseButtonParam::Left => MouseButtonKind::Left,
        MouseButtonParam::Middle => MouseButtonKind::Middle,
        MouseButtonParam::Right => MouseButtonKind::Right,
        MouseButtonParam::None => MouseButtonKind::None,
    }
}

pub(super) const fn map_signal(p: SignalParam) -> SignalKind {
    match p {
        SignalParam::SigTerm => SignalKind::SigTerm,
        SignalParam::SigKill => SignalKind::SigKill,
        SignalParam::SigHup => SignalKind::SigHup,
        SignalParam::SigInt => SignalKind::SigInt,
    }
}
