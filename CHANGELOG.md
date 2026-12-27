# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-27

### Added

- Add `documentation/maintainer.md` covering contributor live-reload workflows with `mcp-revolver`, local validation commands, and packaging hygiene.

### Changed

- Refine the top-level `README.md` framing to focus on headless terminal control, explain the benefits of deterministic software rendering, link the Kitty graphics and keyboard protocol specifications, and show a direct MCP client configuration in `documentation/usage.md`.

## [0.1.0] - 2026-12-27

### Added

- Implement the `intuitor` MCP stdio server (`rmcp` 3.x) exposing ten strict `snake_case` tools (`spawn_session`, `list_sessions`, `send_input`, `send_mouse`, `wait_for`, `get_snapshot`, `capture_screenshot`, `resize_terminal`, `close_session`, `help`) with runtime unknown-field rejection.
- Implement deterministic CPU terminal screenshot rasterization to PNG and lossless WebP with bundled DejaVu Sans Mono fonts, custom font overrides, ten built-in color schemes, custom `[palette]` TOML schemes, pixel-exact geometric box-drawing/block/Braille rendering, and 3-layer Kitty graphics compositing.
- Support grounded multimodal capture pairing disk-cached or bounded inline screenshots with plain-text grids, viewport and cursor metadata, focused cell crops, canonical `frame_hash` diffing, and retained-baseline `dirty_rows`.
- Add `libghostty-vt` terminal state extraction with hardened Kitty ingress and PNG decoding budgets, plus per-server and per-session `color_depth`, `kitty_graphics`, and `kitty_keyboard` capability toggles for degraded-terminal testing.
- Implement mode-aware input encoding (literal text, bracketed paste, DECCKM, Kitty Keyboard Protocol composed keys, DEC 1004 focus events, SGR mouse) and event-driven quiescence, text, regex, frame-change, and child-exit waits.
- Implement fail-closed execution confinement via CLI flags and strict `intuitor.toml` `[[allow-commands]]` / `[[deny-commands]]` rules, `approots` directory discovery, qualified direct Unix launching, and bounded process-group teardown on Linux and macOS.
- Expose the pure-Rust `intuitor::capture` and `intuitor::configuration` modules Zig-free under `--no-default-features`.
- Add `documentation/usage.md` covering CLI flags, TOML confinement rules, color schemes, MCP tools, and platform build notes.
