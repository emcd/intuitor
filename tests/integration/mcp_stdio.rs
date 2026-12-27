//! End-to-end stdio JSON-RPC integration tests driving the compiled `intuitor`
//! binary over real stdin/stdout pipes.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

struct StdioClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl StdioClient {
    fn spawn(tmp: &TempDir, extra_args: &[&str]) -> Self {
        let bin = env!("CARGO_BIN_EXE_intuitor");
        let mut cmd = Command::new(bin);
        cmd.arg("--cache-directory")
            .arg(tmp.path().join("cache"))
            .arg("--configuration-directory")
            .arg(tmp.path().join("cfg"))
            .arg("--log-level")
            .arg("debug")
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn intuitor binary");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        }
    }

    fn send_request_async(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let line = serde_json::to_string(&req).expect("encode req");
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{line}").expect("write req");
        stdin.flush().expect("flush");
        id
    }

    fn read_response(&mut self) -> Value {
        let mut resp_line = String::new();
        let n = self.stdout.read_line(&mut resp_line).expect("read resp");
        assert!(n > 0, "unexpected EOF waiting for JSON-RPC response");
        serde_json::from_str(&resp_line)
            .unwrap_or_else(|e| panic!("non-JSON stdout {resp_line:?}: {e}"))
    }

    fn send_request(&mut self, method: &str, params: Value) -> Value {
        let id = self.send_request_async(method, params);
        let resp = self.read_response();
        assert_eq!(resp["id"], json!(id));
        resp
    }

    fn send_notification(&mut self, method: &str, params: Value) {
        let note = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let line = serde_json::to_string(&note).expect("encode note");
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{line}").expect("write note");
        stdin.flush().expect("flush");
    }

    fn initialize(&mut self) -> Value {
        let init = self.send_request(
            "initialize",
            json!({
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }),
        );
        self.send_notification("notifications/initialized", json!({}));
        init
    }

    fn call_tool_async(&mut self, name: &str, arguments: Value) -> u64 {
        self.send_request_async(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        self.send_request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )
    }

    fn close_and_wait(mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        self.child.wait().expect("wait intuitor exit")
    }
}

fn parse_tool_error(resp: &Value) -> Value {
    let result = &resp["result"];
    assert_eq!(
        result["isError"],
        json!(true),
        "expected isError=true: {resp}"
    );
    let text = result["content"][0]["text"]
        .as_str()
        .expect("content[0].text string");
    serde_json::from_str(text).expect("structured error json")
}

#[test]
fn stdio_discover_before_initialize_and_default_deny_enforced() {
    let tmp = TempDir::new().expect("tempdir");
    let mut client = StdioClient::spawn(&tmp, &[]);

    // SEP-2575 server/discover BEFORE initialize preserves native MCP camelCase.
    let discover = client.send_request(
        "server/discover",
        json!({
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {}
            }
        }),
    );
    let res = &discover["result"];
    assert_eq!(res["resultType"], json!("complete"));
    assert!(res["supportedVersions"].is_array());
    assert!(res["capabilities"]["tools"].is_object());
    assert!(res["ttlMs"].is_number());
    assert!(res["cacheScope"].is_string());

    let _ = client.initialize();
    let list = client.send_request("tools/list", json!({}));
    assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 10);

    // Default-deny: help succeeds, spawn_session returns confinement_denied.
    let help = client.call_tool("help", json!({}));
    assert_ne!(help["result"]["isError"], json!(true));

    let denied = client.call_tool("spawn_session", json!({ "command": "sh" }));
    let err = parse_tool_error(&denied);
    assert_eq!(err["code"], json!("confinement_denied"));

    // Runtime unknown camelCase parameter rejected with validation_invalid_params.
    let bad = client.call_tool(
        "send_input",
        json!({
            "sessionId": "00000000-0000-0000-0000-000000000000",
            "text": "hi"
        }),
    );
    let bad_err = parse_tool_error(&bad);
    assert_eq!(bad_err["code"], json!("validation_invalid_params"));
    assert!(bad_err["message"].as_str().unwrap().contains("sessionId"));

    // Unknown session returns pinned session_not_found error envelope.
    let missing = client.call_tool(
        "get_snapshot",
        json!({ "session_id": "00000000-0000-0000-0000-000000000000" }),
    );
    let missing_err = parse_tool_error(&missing);
    assert_eq!(missing_err["code"], json!("session_not_found"));

    let status = client.close_and_wait();
    assert!(status.success(), "server must exit cleanly on stdin EOF");
}

#[test]
fn stdio_end_to_end_capture_file_inline_and_oversized_inline_paths() {
    let tmp = TempDir::new().expect("tempdir");
    // Use tight --inline-bytes-max 1024 to test oversized inline refusal cleanly,
    // plus a second tiny crop test for in-limit inline delivery.
    let mut client = StdioClient::spawn(
        &tmp,
        &[
            "--allow-command",
            "--allow-arguments",
            "--allow-cd",
            "--inline-bytes-max",
            "1024",
        ],
    );
    let _ = client.initialize();

    let spawned = client.call_tool(
        "spawn_session",
        json!({
            "command": "/bin/sh",
            "args": ["-c", "printf '\\033]2;STDIO_TITLE\\007HELLO_STDIO_MCP\\n'; sleep 10"],
            "cols": 80,
            "rows": 24,
            "wait_quiet_ms": 120,
            "wait_timeout_ms": 3000
        }),
    );
    assert_ne!(spawned["result"]["isError"], json!(true), "{spawned}");
    let spawn_json: Value = serde_json::from_str(
        spawned["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(spawn_json["session"]["title"], json!("STDIO_TITLE"));
    let session_id = spawn_json["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let waited = client.call_tool(
        "wait_for",
        json!({
            "session_id": session_id,
            "condition": "text",
            "pattern": "HELLO_STDIO_MCP",
            "timeout_ms": 3000
        }),
    );
    assert_ne!(waited["result"]["isError"], json!(true), "{waited}");

    // 1. Default capture_screenshot writes disk file with grounded text.
    let file_cap = client.call_tool(
        "capture_screenshot",
        json!({
            "session_id": session_id,
            "wait_quiet_ms": 50
        }),
    );
    assert_ne!(file_cap["result"]["isError"], json!(true), "{file_cap}");
    let blocks = file_cap["result"]["content"].as_array().unwrap();
    assert_eq!(blocks.len(), 1, "file delivery emits text block only");
    let meta: Value =
        serde_json::from_str(blocks[0]["text"].as_str().unwrap()).unwrap();
    assert!(meta["text"].as_str().unwrap().contains("HELLO_STDIO_MCP"));
    let img_path = meta["image"]["path"].as_str().unwrap();
    assert!(Path::new(img_path).exists());

    // 2. Oversized full-screen inline capture returns capture_inline_limit_exceeded.
    let over = client.call_tool(
        "capture_screenshot",
        json!({
            "session_id": session_id,
            "wait_quiet_ms": 0,
            "image_delivery": "inline"
        }),
    );
    let over_err = parse_tool_error(&over);
    assert_eq!(over_err["code"], json!("capture_inline_limit_exceeded"));

    // 3. Oversized `both` still writes disk file and sets inline_omitted_reason.
    let both_over = client.call_tool(
        "capture_screenshot",
        json!({
            "session_id": session_id,
            "wait_quiet_ms": 0,
            "image_delivery": "both"
        }),
    );
    assert_ne!(both_over["result"]["isError"], json!(true));
    let both_meta: Value = serde_json::from_str(
        both_over["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(
        both_meta["image"]["inline_omitted_reason"],
        json!("inline_limit_exceeded")
    );
    assert!(Path::new(both_meta["image"]["path"].as_str().unwrap()).exists());

    // 4. Tiny crop under 1024 bytes emits BOTH image and text content blocks!
    let small_inline = client.call_tool(
        "capture_screenshot",
        json!({
            "session_id": session_id,
            "wait_quiet_ms": 0,
            "image_delivery": "inline",
            "crop": { "kind": "rect", "col": 0, "row": 0, "width": 4, "height": 1 }
        }),
    );
    assert_ne!(
        small_inline["result"]["isError"],
        json!(true),
        "{small_inline}"
    );
    let inline_blocks = small_inline["result"]["content"].as_array().unwrap();
    assert_eq!(inline_blocks.len(), 2);
    assert_eq!(inline_blocks[0]["type"], json!("image"));
    assert_eq!(inline_blocks[0]["mimeType"], json!("image/png"));
    assert_eq!(inline_blocks[1]["type"], json!("text"));

    // 5. Close session cleanly and verify server exits cleanly on EOF.
    let closed = client.call_tool(
        "close_session",
        json!({ "session_id": session_id, "signal": "SIGKILL" }),
    );
    assert_ne!(closed["result"]["isError"], json!(true));
    let status = client.close_and_wait();
    assert!(status.success());
}

#[test]
fn stdio_rejects_invalid_wait_params_before_mutations_and_cleans_up_capture_failures()
 {
    let tmp = TempDir::new().expect("tempdir");
    let mut client = StdioClient::spawn(
        &tmp,
        &[
            "--allow-command",
            "--allow-arguments",
            "--allow-cd",
            "--inline-bytes-max",
            "1024",
        ],
    );
    let _ = client.initialize();

    // 1. Rejected spawn with wait_timeout_ms=60001 MUST NOT create a session
    //    or charge any slot, and MUST populate structured error details.
    let bad_spawn = client.call_tool(
        "spawn_session",
        json!({
            "command": "/bin/true",
            "wait_quiet_ms": 10,
            "wait_timeout_ms": 60001
        }),
    );
    let bad_err = parse_tool_error(&bad_spawn);
    assert_eq!(bad_err["code"], json!("validation_invalid_params"));
    assert_eq!(bad_err["details"]["field"], json!("wait_timeout_ms"));
    assert_eq!(bad_err["details"]["value"], json!(60001));

    let inv = client.call_tool("list_sessions", json!({}));
    let inv_json: Value = serde_json::from_str(
        inv["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(inv_json["sessions"].as_array().unwrap().len(), 0);
    assert_eq!(inv_json["slot_counts"]["live_count"], json!(0));
    assert_eq!(inv_json["slot_counts"]["exited_retained_count"], json!(0));

    // 2. Post-spawn follow-on capture failure (inline > 64 bytes) MUST clean
    //    up the newly spawned session atomically and report recovery metadata.
    let cap_fail = client.call_tool(
        "spawn_session",
        json!({
            "command": "/bin/sh",
            "args": ["-c", "echo CAPTURE_FAIL_TEST; sleep 10"],
            "image_delivery": "inline"
        }),
    );
    let cap_err = parse_tool_error(&cap_fail);
    assert_eq!(cap_err["code"], json!("capture_inline_limit_exceeded"));
    assert_eq!(cap_err["details"]["session_cleaned_up"], json!(true));
    assert!(cap_err["details"]["session_id"].is_string());

    let inv_after = client.call_tool("list_sessions", json!({}));
    let inv_after_json: Value = serde_json::from_str(
        inv_after["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(inv_after_json["sessions"].as_array().unwrap().len(), 0);
    assert_eq!(inv_after_json["slot_counts"]["live_count"], json!(0));
    assert_eq!(
        inv_after_json["slot_counts"]["unresolved_teardown_count"],
        json!(0)
    );

    // 3. Rejected send_input and resize_terminal MUST NOT write input or resize
    //    an existing live session.
    let spawned = client.call_tool(
        "spawn_session",
        json!({
            "command": "/bin/sh",
            "args": ["-c", "echo READY; cat"],
            "cols": 80,
            "rows": 24
        }),
    );
    assert_ne!(spawned["result"]["isError"], json!(true), "{spawned}");
    let sid = serde_json::from_str::<Value>(
        spawned["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap()["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let _ = client.call_tool(
        "wait_for",
        json!({
            "session_id": sid,
            "condition": "text",
            "pattern": "READY",
            "timeout_ms": 3000
        }),
    );

    let bad_input = client.call_tool(
        "send_input",
        json!({
            "session_id": sid,
            "text": "SHOULD_NOT_BE_WRITTEN\n",
            "wait_quiet_ms": 10,
            "wait_timeout_ms": 60001
        }),
    );
    assert_eq!(
        parse_tool_error(&bad_input)["code"],
        json!("validation_invalid_params")
    );

    let bad_resize = client.call_tool(
        "resize_terminal",
        json!({
            "session_id": sid,
            "cols": 100,
            "rows": 30,
            "wait_quiet_ms": 10,
            "wait_timeout_ms": 60001
        }),
    );
    assert_eq!(
        parse_tool_error(&bad_resize)["code"],
        json!("validation_invalid_params")
    );

    let snap = client.call_tool("get_snapshot", json!({ "session_id": sid }));
    let snap_json: Value = serde_json::from_str(
        snap["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert!(
        !snap_json["text"]
            .as_str()
            .unwrap()
            .contains("SHOULD_NOT_BE_WRITTEN"),
        "rejected send_input must not write to PTY"
    );
    assert_eq!(snap_json["cols"], json!(80));
    assert_eq!(snap_json["rows"], json!(24));

    let _ = client.call_tool(
        "close_session",
        json!({ "session_id": sid, "signal": "SIGKILL" }),
    );
    assert!(client.close_and_wait().success());
}

#[test]
fn stdio_kitty_frame_hash_consistent_across_tools_and_eof_shutdown_shares_deadline()
 {
    use base64::Engine;
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().expect("tempdir");
    let mut client = StdioClient::spawn(
        &tmp,
        &[
            "--allow-command",
            "--allow-arguments",
            "--allow-cd",
            "--shutdown-timeout-ms",
            "500",
        ],
    );
    let _ = client.initialize();

    // 1. Static 1x1 RGBA Kitty image placed over 4 cols x 2 rows:
    //    screenshot -> get_snapshot -> screenshot MUST produce identical
    //    frame_hash, changed=false, and wait_for(change) MUST NOT spuriously
    //    match without a real change.
    let px_b64 =
        base64::engine::general_purpose::STANDARD.encode([255u8, 80, 40, 255]);
    let py = format!(
        "import sys, time\n\
         sys.stdout.write('\\x1b[?25l\\x1b[2;2H\\x1b_Ga=T,f=32,s=1,v=1,i=1,c=4,r=2,q=2,C=1;{px_b64}\\x1b\\\\')\n\
         sys.stdout.write('\\x1b[1;1HREADY')\n\
         sys.stdout.flush()\n\
         time.sleep(10)\n"
    );
    let img_spawn = client.call_tool(
        "spawn_session",
        json!({
            "command": "python3",
            "args": ["-u", "-c", py],
            "cols": 20,
            "rows": 6
        }),
    );
    assert_ne!(img_spawn["result"]["isError"], json!(true), "{img_spawn}");
    let img_sid = serde_json::from_str::<Value>(
        img_spawn["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap()["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = client.call_tool(
        "wait_for",
        json!({
            "session_id": img_sid,
            "condition": "text",
            "pattern": "READY",
            "timeout_ms": 3000,
            "settle_ms": 50
        }),
    );

    let shot1: Value = serde_json::from_str(
        client.call_tool(
            "capture_screenshot",
            json!({ "session_id": img_sid, "wait_quiet_ms": 0 }),
        )["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let h1 = shot1["frame_hash"].as_str().unwrap().to_string();

    let snap1: Value = serde_json::from_str(
        client.call_tool(
            "get_snapshot",
            json!({ "session_id": img_sid, "since_frame_hash": h1 }),
        )["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(snap1["frame_hash"], json!(h1));
    assert_eq!(snap1["changed"], json!(false));
    assert_eq!(snap1["dirty_rows"], json!([]));

    let shot2: Value = serde_json::from_str(
        client.call_tool(
            "capture_screenshot",
            json!({
                "session_id": img_sid,
                "wait_quiet_ms": 0,
                "since_frame_hash": h1
            }),
        )["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(shot2["frame_hash"], json!(h1));
    assert_eq!(shot2["changed"], json!(false));

    let wait_no_change = client.call_tool(
        "wait_for",
        json!({
            "session_id": img_sid,
            "condition": "change",
            "since_frame_hash": h1,
            "timeout_ms": 120
        }),
    );
    assert_eq!(
        parse_tool_error(&wait_no_change)["code"],
        json!("wait_timeout")
    );
    let _ = client.call_tool(
        "close_session",
        json!({ "session_id": img_sid, "signal": "SIGKILL" }),
    );

    // 2. Four READY-confirmed TERM-ignoring sessions shut down on stdin EOF
    //    under --shutdown-timeout-ms 500 MUST complete within one shared
    //    deadline (not 4x serial grace >= 800 ms).
    for _ in 0..4 {
        let s = client.call_tool(
            "spawn_session",
            json!({
                "command": "/bin/sh",
                "args": ["-c", "trap '' TERM; echo READY; sleep 30"]
            }),
        );
        assert_ne!(s["result"]["isError"], json!(true), "{s}");
        let sid = serde_json::from_str::<Value>(
            s["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap()["session"]["session_id"]
            .as_str()
            .unwrap()
            .to_string();
        let w = client.call_tool(
            "wait_for",
            json!({
                "session_id": sid,
                "condition": "text",
                "pattern": "READY",
                "timeout_ms": 3000
            }),
        );
        assert_ne!(w["result"]["isError"], json!(true), "{w}");
    }

    let start = Instant::now();
    let status = client.close_and_wait();
    let elapsed = start.elapsed();
    assert!(status.success());
    assert!(
        elapsed < Duration::from_millis(650),
        "stdio EOF shutdown across 4 TERM-ignoring sessions must share one \
         500ms cutoff, took {elapsed:?}"
    );
}

#[test]
fn stdio_wait_for_returns_promptly_under_busy_worker_with_concurrent_requests()
{
    use std::collections::HashSet;
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().expect("tempdir");
    let mut client = StdioClient::spawn(
        &tmp,
        &["--allow-command", "--allow-arguments", "--allow-cd"],
    );
    let _ = client.initialize();

    // Raw-mode PTY child that never reads stdin and spawns a SIGHUP-ignoring
    // slave holder so the kernel PTY input buffer stalls `send_input` while
    // the leader exits cleanly at ~0.45 s without PTY EOF.
    let py = r#"
import os, signal, sys, tty, time
tty.setraw(sys.stdin.fileno())
signal.signal(signal.SIGHUP, signal.SIG_IGN)
if os.fork() == 0:
    time.sleep(2.5)
    os._exit(0)
os.write(1, b"RAW_READY\r\n")
time.sleep(0.45)
os._exit(0)
"#;
    let spawned = client.call_tool(
        "spawn_session",
        json!({
            "command": "python3",
            "args": ["-u", "-c", py]
        }),
    );
    assert_ne!(spawned["result"]["isError"], json!(true), "{spawned}");
    let sid = serde_json::from_str::<Value>(
        spawned["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap()["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ready = client.call_tool(
        "wait_for",
        json!({
            "session_id": sid,
            "condition": "text",
            "pattern": "RAW_READY",
            "timeout_ms": 3000
        }),
    );
    assert_ne!(ready["result"]["isError"], json!(true), "{ready}");

    // Dispatch concurrent 65536-byte send_input that holds the VT worker busy
    // inside write_pollable (~2000 ms), then wait until a short probe confirms
    // the worker is actually busy.
    let send_id = client.call_tool_async(
        "send_input",
        json!({
            "session_id": sid,
            "raw_bytes_hex": "41".repeat(65_536),
            "include_snapshot": false
        }),
    );
    let arm_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < arm_deadline {
        let probe_id = client.call_tool_async(
            "wait_for",
            json!({
                "session_id": sid,
                "condition": "text",
                "pattern": "RAW_READY",
                "timeout_ms": 25
            }),
        );
        let probe_resp = client.read_response();
        assert_eq!(
            probe_resp["id"],
            json!(probe_id),
            "probe must complete before stalled send_input"
        );
        if probe_resp["result"]["isError"] == json!(true) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // 1. wait_for(text, ABSENT, 70ms) MUST return wait_timeout promptly over
    //    stdio (matching its request ID BEFORE send_input finishes!).
    let t_text = Instant::now();
    let wait_text_id = client.call_tool_async(
        "wait_for",
        json!({
            "session_id": sid,
            "condition": "text",
            "pattern": "ABSENT",
            "timeout_ms": 70
        }),
    );
    let text_resp = client.read_response();
    let text_latency = t_text.elapsed();
    assert_eq!(
        text_resp["id"],
        json!(wait_text_id),
        "wait_for(text) must return before stalled send_input"
    );
    let text_err = parse_tool_error(&text_resp);
    assert_eq!(text_err["code"], json!("wait_timeout"));
    assert!(
        text_latency < Duration::from_millis(300),
        "stdio wait_for(text) stalled past budget: {text_latency:?}"
    );

    // 2. wait_for(exit, 700ms) MUST observe child exit and return promptly at
    //    deadline without queuing an unbounded response snapshot on the busy
    //    worker, preserving matched/exit facts.
    let t_exit = Instant::now();
    let wait_exit_id = client.call_tool_async(
        "wait_for",
        json!({
            "session_id": sid,
            "condition": "exit",
            "timeout_ms": 700
        }),
    );
    let exit_resp = client.read_response();
    let exit_latency = t_exit.elapsed();
    assert_eq!(
        exit_resp["id"],
        json!(wait_exit_id),
        "wait_for(exit) must return before stalled send_input"
    );
    assert_ne!(exit_resp["result"]["isError"], json!(true), "{exit_resp}");
    let exit_body: Value = serde_json::from_str(
        exit_resp["result"]["content"][0]["text"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(exit_body["matched"], json!(true));
    assert_eq!(exit_body["alive"], json!(false));
    assert_eq!(exit_body["exit_status"], json!(0));
    assert_eq!(
        exit_body["snapshot_omitted_reason"],
        json!("wait_deadline_exhausted")
    );
    assert!(
        exit_latency < Duration::from_millis(900),
        "stdio wait_for(exit) stalled past budget: {exit_latency:?}"
    );

    // 3. Close session (cancelling write_pollable immediately) and collect
    //    both remaining responses by ID.
    let close_id = client.call_tool_async(
        "close_session",
        json!({ "session_id": sid, "signal": "SIGKILL" }),
    );
    let mut seen = HashSet::new();
    for _ in 0..2 {
        let resp = client.read_response();
        seen.insert(resp["id"].as_u64().expect("numeric id"));
    }
    assert!(seen.contains(&send_id));
    assert!(seen.contains(&close_id));
    assert!(client.close_and_wait().success());
}
