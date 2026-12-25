# Project Guidance

Project-owned knowledge the generated `AGENTS.md` entrypoint must not own.
Structured tracking stays in `nb`.

## Purpose

**Intuitor** ("a camera obscura for terminals") is a Rust MCP server and
library that replaces `@so2liu/pty-mcp-server`'s PTY control surface and adds
deterministic headless terminal screenshot capture for vision-capable models.
It owns its own PTY sessions, consumes `libghostty-vt`'s VT state machine
(`Terminal`, `RenderState`, `kitty::graphics`, `key::Encoder`), and rasterizes
terminal viewports itself so captures are reproducible by construction.
Capture/rasterization logic stays cleanly isolated internally so it can spin
out into a standalone library (name TBD) if a second consumer materializes.

## Tech Stack

- **Language & Toolchain:** Rust 2024 (`rust-version = "1.98"`), Zig 0.15.x for
  vendored `libghostty-vt-sys` builds (with `GHOSTTY_SOURCE_DIR` /
  `GHOSTTY_ZIG_SYSTEM_DIR` escape hatches).
- **VT Emulation:** `libghostty-vt` (`0.2.x`, with `kitty-graphics`).
- **PTY Management:** `portable-pty` (Unix PTY in v1; designed for Windows
  portability with Job Object teardown).
- **MCP Server:** `rmcp` (`3.x`, stdio transport, SEP-2575 `server/discover`),
  `schemars` (`deny_unknown_fields`), wrapped with `mcp-revolver` in dev.
- **Paths & Configuration:** `approots` for platform-appropriate cache and
  configuration directory discovery, `clap` + `toml` + `serde`.
- **Rasterization:** Pure-Rust deterministic cell-grid rasterizer (pinned
  embedded monospace fallback font + configurable font/theme, geometric
  box-drawing/block/Braille rendering, Kitty graphics compositing, PNG/WebP
  output).

## Notes

- **Authoritative design note:** `home:ideas/projects/1`.
- **Review routing & evidence standard:**
  - Proposals go to the operator for pre-review before formal review.
  - Tier-1 reviewer: Infrastructure Reviewer General (`reviewer@infrastructure`).
  - Tier-2 reviewer: Advisor (`advisor@infrastructure`), explicit triggers only.
  - Governing procedure: `.auxiliary/agents/procedures/reviews.md` and
    `home:procedures/review-evidence/1` (R1–R22).
- **Rolling handoff:** `coordination/general/1` in the `intuitor` notebook.
- **Notebook component taxonomy (`<issue-type>/<component>`):**
  - `general` — cross-cutting coordination, release, and repo-level tasks
  - `pty` — PTY lifecycle, process confinement, input encoding, quiescence/wait
  - `vt` — `libghostty-vt` integration, render-state extraction, Kitty graphics
  - `capture` — deterministic rasterizer, fonts, themes, crops, diffing, artifacts
  - `mcp` — MCP tool surface, schemas, multimodal delivery, CLI/config
- **Naming conventions:**
  - MCP tool and parameter names: `snake_case` (no `camelCase`/`PascalCase`).
  - CLI flags and TOML keys: `kebab-case`, noun-modifier ordering
    (e.g., `--sessions-max`, `--cd-constraint`, `--arguments-regex`).
- **Pre-MVP posture:** Clean design over backwards compatibility; fail fast on
  invalid arguments/configs; reject unknown MCP parameters strictly.
