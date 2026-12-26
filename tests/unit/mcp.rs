//! Hermetic Zig-free unit tests for MCP parameter validation, schema emission,
//! error payloads, and `help` catalog generation.

use intuitor::mcp::{
    HelpParams, SendInputParams, TOOL_NAMES, ValidatedInputPayload, all_tools,
    build_help_payload, codes, deserialize_strict_params,
};
use serde_json::{Map, Value, json};

fn json_obj(v: Value) -> Option<Map<String, Value>> {
    match v {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

#[test]
fn all_ten_tools_registered_with_snake_case_and_strict_schemas() {
    let tools = all_tools();
    assert_eq!(tools.len(), 10);
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names, TOOL_NAMES);

    for tool in &tools {
        assert!(
            tool.name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_'),
            "tool name must be snake_case: {}",
            tool.name
        );
        assert_eq!(
            tool.input_schema.get("additionalProperties"),
            Some(&Value::Bool(false)),
            "tool {} schema must set additionalProperties: false",
            tool.name
        );
    }
}

#[test]
fn unknown_camel_case_field_rejected_at_runtime_with_typed_error() {
    let args = json_obj(json!({
        "sessionId": "00000000-0000-0000-0000-000000000000",
        "text": "hello"
    }));
    let err = deserialize_strict_params::<SendInputParams>(args)
        .expect_err("camelCase field must fail");
    assert_eq!(err.code, codes::VALIDATION_INVALID_PARAMS);
    assert!(
        err.message.contains("sessionId"),
        "error should name rejected field, got: {}",
        err.message
    );
    let mcp_res = err.into_call_tool_result();
    assert_eq!(mcp_res.is_error, Some(true));
}

#[test]
fn send_input_enforces_exclusive_variants_and_paste_rule() {
    // Valid text + paste.
    let p: SendInputParams = deserialize_strict_params(json_obj(json!({
        "session_id": "00000000-0000-0000-0000-000000000000",
        "text": "hello",
        "paste": true
    })))
    .expect("parse");
    assert_eq!(
        p.validate_payload().expect("valid"),
        ValidatedInputPayload::Text {
            text: "hello".to_string(),
            paste: true,
        }
    );

    // paste without text rejected.
    let bad_paste: SendInputParams =
        deserialize_strict_params(json_obj(json!({
            "session_id": "00000000-0000-0000-0000-000000000000",
            "special_key": "enter",
            "paste": true
        })))
        .expect("parse");
    assert_eq!(
        bad_paste.validate_payload().unwrap_err().code,
        codes::VALIDATION_INVALID_PARAMS
    );

    // Two exclusive variants rejected.
    let both: SendInputParams = deserialize_strict_params(json_obj(json!({
        "session_id": "00000000-0000-0000-0000-000000000000",
        "text": "hi",
        "focus": "gained"
    })))
    .expect("parse");
    assert_eq!(
        both.validate_payload().unwrap_err().code,
        codes::VALIDATION_INVALID_PARAMS
    );

    // Odd-length hex rejected.
    let bad_hex: SendInputParams =
        deserialize_strict_params(json_obj(json!({
            "session_id": "00000000-0000-0000-0000-000000000000",
            "raw_bytes_hex": "abc"
        })))
        .expect("parse");
    assert_eq!(
        bad_hex.validate_payload().unwrap_err().code,
        codes::VALIDATION_INVALID_PARAMS
    );
}

#[test]
fn help_catalog_supports_all_single_and_unknown_tool() {
    let all = build_help_payload(None).expect("all help");
    assert_eq!(all["tools"].as_array().unwrap().len(), 10);

    let single =
        build_help_payload(Some("capture_screenshot")).expect("single help");
    assert_eq!(single["tool"]["name"], "capture_screenshot");
    assert_eq!(
        single["tool"]["input_schema"]["additionalProperties"],
        Value::Bool(false)
    );

    let err = build_help_payload(Some("nonexistent_tool")).unwrap_err();
    assert_eq!(err.code, codes::VALIDATION_INVALID_PARAMS);

    // Strict HelpParams rejects unknown field.
    let bad_help = deserialize_strict_params::<HelpParams>(json_obj(json!({
        "toolName": "help"
    })));
    assert!(bad_help.is_err());
}

#[test]
fn wait_bound_validators_reject_overflow_with_structured_details() {
    use intuitor::mcp::{
        MCP_MAX_WAIT_TIMEOUT_MS, validate_wait_bounds,
        validate_wait_for_bounds,
    };

    assert!(
        validate_wait_bounds(Some(10), Some(MCP_MAX_WAIT_TIMEOUT_MS)).is_ok()
    );
    let err =
        validate_wait_bounds(Some(10), Some(MCP_MAX_WAIT_TIMEOUT_MS + 1))
            .expect_err("wait_timeout_ms > max must fail");
    assert_eq!(err.code, codes::VALIDATION_INVALID_PARAMS);
    assert_eq!(err.details["field"], json!("wait_timeout_ms"));
    assert_eq!(err.details["value"], json!(MCP_MAX_WAIT_TIMEOUT_MS + 1));
    assert_eq!(err.details["max"], json!(MCP_MAX_WAIT_TIMEOUT_MS));

    let err_q = validate_wait_bounds(Some(MCP_MAX_WAIT_TIMEOUT_MS + 1), None)
        .expect_err("wait_quiet_ms > max must fail");
    assert_eq!(err_q.details["field"], json!("wait_quiet_ms"));

    let err_wf = validate_wait_for_bounds(
        Some(100),
        Some(100),
        Some(MCP_MAX_WAIT_TIMEOUT_MS + 1),
    )
    .expect_err("settle_ms > max must fail");
    assert_eq!(err_wf.details["field"], json!("settle_ms"));
}
