# Intuitor Maintainer Guide

This guide covers contributor and maintainer workflows specific to developing **Intuitor** itself. For end-user CLI flags, TOML confinement rules, color schemes, and MCP tool usage, see the [Usage Guide](usage.md).

## Live Dogfooding with `mcp-revolver`

When developing Intuitor locally against a live MCP client, wrap `./target/debug/intuitor` behind [`mcp-revolver`](https://github.com/emcd/mcp-revolver) (a restartable stdio MCP proxy). This lets you edit Intuitor's source, rebuild via `cargo build --bin intuitor`, and reload the server through the `restart_server` tool without restarting your MCP client session:

```json
{
  "mcpServers": {
    "intuitor": {
      "command": "mcp-revolver",
      "args": [
        "--build-with", "cargo build --bin intuitor",
        "--allow-arguments",
        "--allow-envvar-assignment",
        "--",
        "./target/debug/intuitor",
        "--allow-command",
        "--allow-arguments",
        "--cd-constraint", ".",
        "--allow-envvar-assignment",
        "--log-level", "info"
      ]
    }
  }
}
```

## Validation Commands

Run both the Zig-free pure-Rust leg and the default `runtime` leg locally before submitting changes:

```sh
cargo clippy --all-targets --no-default-features -- -D warnings
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
linecheck --config .auxiliary/configuration/linecheck.yaml src tests
cargo nextest run --no-default-features --locked --config-file .auxiliary/configuration/nextest.toml
cargo nextest run --locked --config-file .auxiliary/configuration/nextest.toml
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
```

## Packaging and Publishing Notes

Always isolate `cargo package` and `cargo publish --dry-run` builds with a separate `--target-dir` (for example `--target-dir .auxiliary/temporary/pkg-check`) and remove it afterward. Running `cargo publish --dry-run` against the default `target/` directory leaves `target/debug/.fingerprint/` bound to `target/package/intuitor-*/src/`, which can cause subsequent `cargo build --bin intuitor` runs to report `Fresh` after source edits.
