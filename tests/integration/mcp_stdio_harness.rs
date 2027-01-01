//! Minimal stdio JSON-RPC test harness driving the compiled `intuitor`
//! binary over real stdin/stdout pipes.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

pub(super) struct StdioClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl StdioClient {
    pub(super) fn spawn(tmp: &TempDir, extra_args: &[&str]) -> Self {
        Self::spawn_with_log_level(tmp, Some("debug"), extra_args)
    }

    pub(super) fn spawn_with_default_log_level(
        tmp: &TempDir,
        extra_args: &[&str],
    ) -> Self {
        Self::spawn_with_log_level(tmp, None, extra_args)
    }

    fn spawn_with_log_level(
        tmp: &TempDir,
        log_level: Option<&str>,
        extra_args: &[&str],
    ) -> Self {
        let bin = env!("CARGO_BIN_EXE_intuitor");
        let mut cmd = Command::new(bin);
        cmd.arg("--cache-directory")
            .arg(tmp.path().join("cache"))
            .arg("--configuration-directory")
            .arg(tmp.path().join("cfg"));
        if let Some(level) = log_level {
            cmd.arg("--log-level").arg(level);
        }
        cmd.args(extra_args)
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

    pub(super) fn send_request_async(
        &mut self,
        method: &str,
        params: Value,
    ) -> u64 {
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

    pub(super) fn read_response(&mut self) -> Value {
        let mut resp_line = String::new();
        let n = self.stdout.read_line(&mut resp_line).expect("read resp");
        assert!(n > 0, "unexpected EOF waiting for JSON-RPC response");
        serde_json::from_str(&resp_line)
            .unwrap_or_else(|e| panic!("non-JSON stdout {resp_line:?}: {e}"))
    }

    pub(super) fn send_request(
        &mut self,
        method: &str,
        params: Value,
    ) -> Value {
        let id = self.send_request_async(method, params);
        let resp = self.read_response();
        assert_eq!(resp["id"], json!(id));
        resp
    }

    pub(super) fn send_notification(&mut self, method: &str, params: Value) {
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

    pub(super) fn initialize(&mut self) -> Value {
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

    pub(super) fn call_tool_async(
        &mut self,
        name: &str,
        arguments: Value,
    ) -> u64 {
        self.send_request_async(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )
    }

    pub(super) fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        self.send_request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )
    }

    pub(super) fn close_and_wait(mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        self.child.wait().expect("wait intuitor exit")
    }

    pub(super) fn close_and_wait_with_stderr(
        mut self,
    ) -> (std::process::ExitStatus, String) {
        drop(self.stdin.take());
        drop(self.stdout);
        let output = self
            .child
            .wait_with_output()
            .expect("wait intuitor exit and capture stderr");
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status, stderr)
    }
}

pub(super) fn parse_tool_error(resp: &Value) -> Value {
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
