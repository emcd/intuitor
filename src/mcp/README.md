# MCP Subsystem

Implements the MCP stdio server over `rmcp` 3.x (`transport-io`, native
SEP-2575 `server/discover`), preserving native MCP protocol fields while
enforcing strict `snake_case` and dual unknown-field rejection
(`#[serde(deny_unknown_fields)]` and `#[schemars(deny_unknown_fields)]`) on
all Intuitor tools, arguments, and JSON payloads.

Parameter validation, schemas, error envelopes, and the `help` catalog compile
and test Zig-free under `--no-default-features`; full live PTY tool execution
is wired under the `runtime` feature.
