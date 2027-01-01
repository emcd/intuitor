//! End-to-end stdio JSON-RPC integration tests verifying pre-build deferred
//! checkout-relative confinement grants across build/clean/rebuild cycles.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::{Value, json};
use tempfile::TempDir;

use crate::mcp_stdio_harness::{StdioClient, parse_tool_error};

fn write_exec_script(path: &std::path::Path, marker: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(path, format!("#!/bin/sh\nprintf '{marker}\\n'\n"))
        .expect("write script");
    let mut perms = fs::metadata(path).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).expect("chmod");
}

#[test]
fn stdio_deferred_checkout_command_starts_before_build_and_enforces_lifecycle()
{
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("mkdir repo");

    // Test both TOML `[[allow-commands]] command = "target/debug/my-tui"` and
    // CLI `--command-constraint target/debug/my-tui` while `target/` does not
    // yet exist.
    let toml_path = tmp.path().join("policy.toml");
    fs::write(
        &toml_path,
        "[[allow-commands]]\ncommand = \"target/debug/my-tui\"\n",
    )
    .expect("write toml");

    let repo_s = repo.to_str().unwrap();
    let toml_s = toml_path.to_str().unwrap();

    for (mode, args) in [
        ("toml", vec!["-C", repo_s, "--config", toml_s]),
        (
            "cli",
            vec!["-C", repo_s, "--command-constraint", "target/debug/my-tui"],
        ),
    ] {
        let built = repo.join("target/debug/my-tui");
        let _ = fs::remove_file(&built);
        let _ = fs::remove_dir_all(repo.join("target"));

        // 1. Server starts and initializes cleanly BEFORE `target/` exists.
        let mut client = StdioClient::spawn(&tmp, &args);
        let _ = client.initialize();

        // 2. Spawning before build fails closed with `confinement_denied`.
        let pre_build = client.call_tool(
            "spawn_session",
            json!({ "command": "./target/debug/my-tui" }),
        );
        let pre_err = parse_tool_error(&pre_build);
        assert_eq!(
            pre_err["code"],
            json!("confinement_denied"),
            "{mode}: pre-build spawn must fail closed"
        );

        // 3. Build binary -> spawn succeeds, renders output, exits cleanly.
        write_exec_script(&built, "DEFERRED_OK");
        let spawned = client.call_tool(
            "spawn_session",
            json!({ "command": "./target/debug/my-tui" }),
        );
        assert_ne!(
            spawned["result"]["isError"],
            json!(true),
            "{mode}: post-build spawn failed: {spawned}"
        );
        let spawn_body: Value = serde_json::from_str(
            spawned["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        let sid = spawn_body["session"]["session_id"]
            .as_str()
            .unwrap()
            .to_string();

        let waited = client.call_tool(
            "wait_for",
            json!({
                "session_id": sid,
                "condition": "text",
                "pattern": "DEFERRED_OK",
                "timeout_ms": 4000
            }),
        );
        assert_ne!(waited["result"]["isError"], json!(true), "{waited}");
        let closed = client.call_tool(
            "close_session",
            json!({ "session_id": sid, "signal": "SIGKILL" }),
        );
        assert_ne!(closed["result"]["isError"], json!(true), "{closed}");

        // 4. Remove binary (`cargo clean`) -> spawning fails closed again.
        fs::remove_file(&built).expect("remove built");
        let post_clean = client.call_tool(
            "spawn_session",
            json!({ "command": "./target/debug/my-tui" }),
        );
        let clean_err = parse_tool_error(&post_clean);
        assert_eq!(
            clean_err["code"],
            json!("confinement_denied"),
            "{mode}: post-clean spawn must fail closed"
        );

        assert!(client.close_and_wait().success());
    }
}
