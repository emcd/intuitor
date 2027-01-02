# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1] - 2027-01-02

### Fixed

- Re-verify child process ownership (`probe_exit_no_reap`) before inspecting or signaling a remembered process group during teardown when the direct child has already exited and remains unreaped, preventing signals to an unowned or recycled PGID after unexpected `ECHILD` ownership loss.
- Eliminate wall-clock scheduling races in macOS late-lifecycle fallback teardown tests and Windows detached-write `CancelIoEx` slot-retention tests while preserving `WindowsFaultHooks` compatibility via an additive `WindowsPtyRuntime::with_hooks_and_pending_write_cancel` constructor.

## [0.3.0] - 2027-01-02

### Changed

- **Breaking:** Remove `command-path`, `command-path-regex`, and `command-regex` from `[[allow-commands]]`/`[[deny-commands]]`, and remove CLI `--command-path-regex` and `--command-regex`. Unify bare and path-bearing command literals under required TOML `command` and repeatable CLI `--command-constraint <CMD_OR_PATH>` (dispatched by path separator, mirroring `--cd-constraint`).
- Allow path-bearing `command` / `--command-constraint` targets and `--cd-constraint` / `cd-constraints` directories to start cleanly before they exist on disk (e.g., fresh checkouts or after `cargo clean`), using forward component-by-component startup validation anchored to `-C` while keeping runtime `spawn_session` checks fail-closed and adding fail-safe deferred `[[deny-commands]]` resolution.
- Revalidate the frozen default startup `-C` working directory when `cwd` is omitted on `spawn_session`, reject directory-only trailing command syntax at startup, reject embedded Windows drive-prefix segments and Windows root-relative paths, and enforce tri-state `FileIdInfo` fail-closed handling on present Windows deny targets.
- Emit a `stderr` startup warning when Intuitor runs in default-deny confinement mode with zero allow grants, enrich the zero-grants `confinement_denied` error with actionable CLI flag and `intuitor.toml` hints, and add single-binary confinement and practical session tips to `README.md` and `documentation/usage.md`.

### Fixed

- Align built-in terminal color schemes (`catppuccin-mocha`, `catppuccin-latte`, `tokyo-night`, `gruvbox-dark`, `solarized-dark`, `solarized-light`, `monokai`) with their authoritative upstream terminal palettes, fixing swapped `catppuccin-mocha` white/bright-white slots, bright ANSI accents, and selection colors.

## [0.2.0] - 2026-12-30

### Added

- Add native Windows support (`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`) with direct ConPTY session launching, atomic non-breakaway Job Object supervision for bounded process-tree teardown, and overlapped cancellable I/O.
- Add Windows execution confinement parity covering native PE executable resolution (`.exe`, `.com`, `.scr`), case-insensitive environment keys, NTFS case-sensitivity-aware path and regex authorization, and verbatim-prefix normalization.
- Add Windows private screenshot cache hardening with NTFS reparse-point rejection, explicit current-user ownership binding, and protected owner-only DACLs for cache directories and artifacts.
- Enable Windows `x86_64` and `aarch64` CI qualification and pre-built Windows release binaries alongside Linux and macOS.

### Changed

- Offload PTY resize operations onto blocking worker tasks so slow terminal resizes do not stall the async MCP event loop.
- Document Windows support and build prerequisites in `README.md` and `documentation/usage.md`, and credit `so2liu/pty-mcp-server` as inspiration in `README.md`.

### Fixed

- Resolve `cache-directory` from `intuitor.toml` before falling back to platform cache defaults so configured cache paths take precedence consistently across operating systems.
- Preserve observed `forced_kill`, `reaped`, and `exit_status` teardown progress when a late lifecycle worker reply arrives after the bounded close deadline.
- Anchor `Cargo.toml` package `include` paths at the repository root and ignore `.zig-cache` so `cargo package` succeeds cleanly with a warm Zig cache.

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
