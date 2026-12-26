# MCP Interface Specification

## Purpose

Defines Intuitor's stdio MCP server protocol contract, SEP-2575 discovery,
strict `snake_case` application surface, complete v1 tool inventory, grounded
multimodal response delivery, and typed error taxonomy.

## Requirements

### Requirement: MCP Protocol, Discovery, and Strict Naming
The MCP server SHALL speak MCP over stdio using `rmcp` 3.x (`transport-io`),
including native SEP-2575 `server/discover` support.
- **Protocol envelope preservation:** Native MCP / `rmcp` 3.x JSON-RPC
  protocol fields (`resultType`, `supportedVersions`, `ttlMs`, `cacheScope`,
  `isError`, `structuredContent`, `mimeType`, `inputSchema`, `_meta`, etc.)
  SHALL be preserved verbatim per the MCP specification.
- **Intuitor application naming:** Every registered Intuitor MCP tool name,
  every tool argument field (including nested input objects), and every JSON
  field inside Intuitor's application payloads (success metadata objects and
  structured tool error bodies) SHALL use strict `snake_case` (never
  `camelCase` or `PascalCase`).
- **Dual unknown-field rejection:** Every tool parameter struct and nested
  input struct SHALL enforce **both** runtime deserialization rejection
  (`#[serde(deny_unknown_fields)]`) AND schema emission
  (`#[schemars(deny_unknown_fields)]`, emitting `"additionalProperties": false`)
  independently, mapping any unknown field at runtime to a structured tool
  error (`isError: true`, `code: "validation_invalid_params"` naming the
  rejected field).

#### Scenario: Unknown parameter field is rejected at runtime with typed error
- **WHEN** a client calls `send_input` with `sessionId` (camelCase) instead of
  `session_id`
- **THEN** runtime deserialization rejects the call (even if the client ignored
  the JSON Schema) and returns an MCP `CallToolResult` with `"isError": true`
  and `content[0].text` containing `code = "validation_invalid_params"` naming
  `sessionId`

#### Scenario: Discovery probe succeeds before initialize with native MCP wire fields
- **WHEN** a SEP-2575 MCP client sends `server/discover` before `initialize`
- **THEN** the server responds with native MCP `DiscoverResult` fields
  (`resultType`, `supportedVersions`, `capabilities`, `instructions`, `ttlMs`,
  `cacheScope`), for example:
  ```json
  {
    "jsonrpc": "2.0",
    "id": 1,
    "result": {
      "resultType": "complete",
      "supportedVersions": ["2026-07-28", "2025-11-25"],
      "capabilities": { "tools": {} },
      "instructions": "Intuitor headless terminal MCP server.",
      "ttlMs": 0,
      "cacheScope": "private"
    }
  }
  ```

### Requirement: Complete v1 MCP Tool Inventory
The server SHALL register the following ten first-class MCP tools:
1. `spawn_session` — spawn a PTY session (`command`, optional `args`, `cwd`,
   `env`, `cols`, `rows`, `term`, `color_depth`, `kitty_graphics`,
   `kitty_keyboard`, `wait_quiet_ms`, `wait_timeout_ms`, `image_delivery`).
2. `list_sessions` — enumerate all tracked sessions (live and retained exited)
   and their metadata.
3. `send_input` — send exactly one mutually exclusive payload variant:
   - `text` (literal UTF-8 string; accepts optional modifier `paste: bool`,
     default `false`; providing `paste` without `text` is rejected with
     `validation_invalid_params`),
   - `special_key` (single structured key name),
   - `keys` (non-empty ordered array of structured key names),
   - `raw_bytes_hex` (non-empty even-length hex string), OR
   - `focus` (`"gained"` or `"lost"`, encoded when DEC mode `1004` is active),
   with optional `wait_quiet_ms`, `wait_timeout_ms`, and `include_snapshot`
   (default `true`).
4. `send_mouse` — send a mouse `action` (`press`, `release`, `click`, `move`,
   `scroll_up`, `scroll_down`) at 0-based `col`, `row` with optional `button`,
   `modifiers`, `wait_quiet_ms`, `wait_timeout_ms`, and `include_snapshot`.
5. `wait_for` — wait for `condition` (`quiet`, `text`, `regex`, `change`,
   `exit`) with `timeout_ms` (default `5000`), optional `quiet_ms` (default
   `100` for `quiet`), optional trailing `settle_ms`, `pattern`, and
   `since_frame_hash`.
6. `get_snapshot` — capture current viewport (and optional `include_scrollback`,
   `include_styles`, `crop`, `since_frame_hash`, `skip_if_unchanged`). Defaults
   to `image_delivery = "none"` (text + full metadata only); graphical
   screenshot rendering is opt-in via `image_delivery` (`"file"`, `"inline"`,
   `"both"`) and `format` (`"png"`, `"webp"`).
7. `capture_screenshot` — dedicated visual capture tool. Defaults to
   quiescence wait (`wait_quiet_ms = 100`, `wait_timeout_ms = 5000`),
   `format = "png"`, and `image_delivery = "file"`, with optional `crop`,
   `since_frame_hash`, `skip_if_unchanged`, and `include_styles`. Always
   returns grounded plain text and full viewport metadata alongside any image
   output.
8. `resize_terminal` — resize `cols` and `rows` with optional `wait_quiet_ms`,
   `wait_timeout_ms`, and `include_snapshot`.
9. `close_session` — terminate a session (or release an already-exited retained
   session) with optional `signal` (`SIGTERM`, `SIGKILL`, `SIGHUP`, `SIGINT`;
   default `SIGTERM`) and return orthogonal teardown/exit status
   (`exit_status`, `forced_kill`, `reaped`, `ownership_lost`,
   `group_clearance`, `teardown_timed_out`, `timed_out_components`).
10. `help` — return self-describing tool inventory and JSON schemas for all
    tools or a named `tool`.

#### Scenario: `help` returns complete tool catalog and per-tool schemas
- **WHEN** a client calls `help` with no arguments or `tool = "capture_screenshot"`
- **THEN** the server returns structured JSON documenting the tool names,
  descriptions, defaults, and `additionalProperties: false` parameter schemas

### Requirement: Grounded Multimodal Output and Bounded Inline Image Delivery
Every snapshot or screenshot tool response SHALL include a JSON `ContentBlock::text`
payload containing:
- `session_id`, `alive`, `exit_status`, `output_eof`, `active_buffer`, `title`,
  `quiesced`
- `cols`, `rows`, `cell_width`, `cell_height`, `pixel_width`, `pixel_height`
- `cursor` (`col`, `row`, `visible`, `style`)
- `selection` (optional spans), `crop` (optional applied rect)
- `frame_hash`, `changed`, `baseline_known`, `dirty_rows`
- `text` (plain-text grid for the viewport or crop) and optional `scrollback`
  and `styles`
- `image` metadata when rendered (`format`, `mime_type`, `byte_length`,
  `sha256`, `delivery`, optional `path` for disk-cached files)

When `image_delivery` is `"inline"` or `"both"`:
- If the encoded image byte length is `<= --inline-bytes-max`, the response
  SHALL include a `ContentBlock::image(base64, mime_type)` block alongside the
  JSON `ContentBlock::text` block.
- If the encoded image byte length exceeds `--inline-bytes-max`, the server
  MUST NOT emit an oversized inline block; for `"inline"` it SHALL return a
  typed `capture_inline_limit_exceeded` error reporting `byte_length` and
  `inline_bytes_max` (steering the caller toward `image_delivery = "file"`,
  `format = "webp"`, or a focused `crop`), and for `"both"` it SHALL still write
  the disk artifact and set `image.inline_omitted_reason = "inline_limit_exceeded"`
  in the metadata.

#### Scenario: Default `capture_screenshot` writes disk artifact with grounded text
- **WHEN** a client calls `capture_screenshot` with only `session_id`
- **THEN** the server waits for quiescence, writes a deterministic PNG to the
  managed cache directory, and returns a `ContentBlock::text` JSON payload with
  `image.path`, `image.sha256`, `text`, `cursor`, and viewport metadata (no
  inline base64 image block)

#### Scenario: Inline delivery within limit returns both image and text blocks
- **WHEN** a client calls `capture_screenshot` with `image_delivery = "inline"`
  and the rendered PNG is smaller than `--inline-bytes-max`
- **THEN** the MCP result contains both a `ContentBlock::image` (`image/png`)
  and the grounded JSON `ContentBlock::text` block

#### Scenario: Oversized inline request fails cleanly without truncating output
- **WHEN** a client calls `capture_screenshot` with `image_delivery = "inline"`
  and the rendered PNG exceeds `--inline-bytes-max`
- **THEN** the server returns a typed `capture_inline_limit_exceeded` error
  with `byte_length`, `inline_bytes_max`, and recovery guidance

### Requirement: Structured Typed Error Taxonomy
Tool execution errors SHALL return a standard MCP `CallToolResult` with
protocol field `"isError": true` (preserving native MCP protocol fields such as
`"resultType": "complete"` on `2026-07-28`), carrying a JSON-serialized object
`{ "code": "<snake_case_code>", "message": "<human summary>", "details": { ... } }`
in `content[0].text` (`{ "type": "text", "text": "<json>" }`). JSON-RPC
transport/protocol errors (e.g., malformed JSON or unknown JSON-RPC methods)
SHALL continue using standard JSON-RPC error envelopes.

Standard application error codes SHALL include:
- `validation_invalid_params`
- `confinement_denied`
- `session_not_found`
- `session_limit_reached`
- `session_exited`
- `pty_spawn_failed`
- `pty_io_failed`
- `wait_timeout`
- `capture_inline_limit_exceeded`
- `capture_resource_limit_exceeded`
- `capture_failed`
- `internal_unexpected_failure`

#### Scenario: Operating on unknown session returns pinned MCP tool error envelope
- **WHEN** a client calls `get_snapshot` with an unknown `session_id`
- **THEN** the server returns an MCP `CallToolResult` with `"isError": true`
  and `content[0].text` encoding the structured `snake_case` error payload, for
  example:
  ```json
  {
    "jsonrpc": "2.0",
    "id": 7,
    "result": {
      "resultType": "complete",
      "isError": true,
      "content": [
        {
          "type": "text",
          "text": "{\"code\":\"session_not_found\",\"message\":\"session not found\",\"details\":{\"session_id\":\"00000000-0000-0000-0000-000000000000\"}}"
        }
      ]
    }
  }
  ```
