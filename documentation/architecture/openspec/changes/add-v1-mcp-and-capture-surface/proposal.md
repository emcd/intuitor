## Why

Agents testing and debugging TUI applications (such as Agentmux and LitRPG)
currently rely on text-only PTY dumps from `@so2liu/pty-mcp-server`, which
distort spatial layout under subword tokenization, omit styling/colors/cursor
visuals and Kitty graphics, rely on brittle fixed sleeps, and encode special
keys without awareness of live terminal modes. Intuitor replaces that tool with
a Rust MCP server backed by `libghostty-vt` and an owned, deterministic CPU
rasterizer ("a camera obscura for terminals") so vision-capable models can see
accurate terminal screenshots alongside grounded plain text and metadata.

## What Changes

- Introduce the v1 `intuitor` crate (library + executable) with four cohesive
  capabilities:
  - **CLI & configuration:** `kebab-case` CLI flags (including
    `--sessions-max`, `--capture-bytes-max`, `approots`-resolved cache/config
    directories, font/theme selection, runtime terminal capability toggles, and
    default-deny `mcp-revolver`-style working-directory, command, argument, and
    environment confinement policies) plus strict TOML configuration supporting
    `sudo`-style `[[allow-commands]]` allowlists and optional
    `[[deny-commands]]` overrides with single-complete-grant authorization.
  - **PTY sessions:** Bounded PTY session manager (direct qualified Unix
    `fork`/`setsid`/`TIOCSCTTY`/`execve` launch without implicit shell fallback
    or post-fork unsafe work, plus per-session `libghostty-vt` VT worker thread
    and exclusive single-owner child lifecycle), runtime terminal capability
    toggles (Kitty graphics, Kitty keyboard protocol, color depth emulation for
    TrueColor/256/16 fallback testing), mode-aware keyboard (including Kitty
    Keyboard Protocol composed keys such as `ctrl+enter` and `shift+enter`),
    bracketed paste, mouse, and DEC 1004 focus encoding, quiescence and
    condition-based waiting, and bounded direct-child reaping / owned
    process-group teardown designed for future Windows portability.
  - **Terminal capture (isolated library boundary):** Pure-Rust `TerminalFrame`
    IR, `libghostty-vt` render-state & Kitty graphics extractor (with owned
    `png`-based `DecodePng` enforcing pre-allocation dimension/byte budgets),
    deterministic CPU rasterizer (bundled DejaVu Sans Mono fallback font via
    `include_bytes!` + configurable font/size, configurable terminal color
    schemes with OSC overrides, geometric box-drawing/blocks/Braille, Kitty
    graphics compositing, checked pixel/byte budgets and bounded concurrency),
    focused crops, retained-baseline change-detection/diff mode, PNG and
    lossless WebP encoders, and private managed disk artifact caching.
  - **MCP interface:** `rmcp` 3.x stdio server (native SEP-2575
    `server/discover`, preserving standard MCP protocol field names), pure
    `stdout` / `stderr` separation, strict `snake_case` Intuitor tool names,
    arguments, and JSON application payloads (`#[serde(deny_unknown_fields)]`
    and `#[schemars(deny_unknown_fields)]`), structured tool errors, `help`,
    `spawn_session`, `list_sessions`, `send_input` (text with optional `paste`,
    `special_key`, `keys`, `raw_bytes_hex`, or `focus`), `send_mouse`,
    `wait_for`, `get_snapshot` (text+metadata default, opt-in image),
    `capture_screenshot` (dedicated visual capture defaulting to
    quiescence-wait + disk-cached PNG + grounded text/metadata, with opt-in
    bounded inline MCP image delivery), `resize_terminal`, and `close_session`.
- Keep the pure-Rust capture IR, rasterizer, configuration, and validation
  surface Zig-free under `--no-default-features` while enabling `runtime`
  (`libghostty-vt` + `portable-pty`) in `default` features so `cargo install
  intuitor` delivers the complete executable out of the box, preserving both
  future standalone capture library extraction and Zig-equipped CI gating for
  both feature legs.

## Capabilities

### New Capabilities

- `cli-and-configuration`: CLI flags, strict TOML configuration, `approots`
  directory resolution, logging/stdout purity, and startup-validated execution
  confinement policies.
- `pty-sessions`: Bounded PTY session lifecycle, per-session `libghostty-vt`
  worker isolation, mode-aware keyboard/paste/focus/mouse input, quiescence and
  condition-based waiting, and bounded direct-child reaping and owned
  process-group teardown.
- `terminal-capture`: Spin-out-ready deterministic terminal capture library:
  pure-Rust frame IR, `libghostty-vt` render-state and Kitty graphics
  extraction, deterministic CPU rasterizer, configurable fonts and color
  schemes, crops, diff/change detection, PNG/WebP encoding, and disk cache
  management.
- `mcp-interface`: `rmcp` 3.x stdio MCP server surface with strict `snake_case`
  tools and parameters, multimodal (disk-cached and bounded inline) screenshot
  delivery paired with grounded text and metadata, typed errors, and `help`.

### Modified Capabilities

<!-- None: initial v1 capability specifications for Intuitor. -->

## Impact

- **New crate dependencies:** `libghostty-vt` (`0.2.x`, `kitty-graphics`),
  `portable-pty` (`0.9`), `rmcp` (`3.x`, `transport-io`), `approots` (`0.6`),
  `clap` (`4`), `serde` / `serde_json` / `toml` / `schemars`, `tokio`,
  `thiserror` / `anyhow`, `tracing` / `tracing-subscriber`, `regex`, `sha2`,
  `base64`, `fontdue`, `png`, `image-webp`, `jiff`, `uuid`, and `nix`/`libc`
  (Unix process-group teardown).
- **Bundled assets:** DejaVu Sans Mono fallback font family (Regular, Bold,
  Oblique, Bold-Oblique; Bitstream Vera / DejaVu public-domain license)
  embedded via `include_bytes!`, and built-in terminal color scheme TOML files
  under `data/`.
- **Build & CI:** `default = ["runtime"]` builds the full `libghostty-vt` +
  `portable-pty` binary via Zig 0.15.x (with `GHOSTTY_SOURCE_DIR` /
  `GHOSTTY_ZIG_SYSTEM_DIR` escape hatches). Local `cargo install intuitor`
  therefore requires Zig 0.15.x on `PATH` (pre-built GitHub release binaries
  are provided for Zig-free installation, and `--no-default-features` remains
  Zig-free for pure-Rust `capture`/configuration/validation consumers).
  Project-owned `.github/workflows/tester.yaml` and
  `.github/workflows/releaser.yaml` install Zig (`mlugg/setup-zig@v2`) across
  both QA and release jobs (`release-gates`, `package`, `publish-crates-io`,
  and `build-binaries`) while keeping the Zig-free `--no-default-features` leg
  independently verifiable.
- **No external breaking impact:** Standalone greenfield crate decoupled from
  Agentmux; intended to replace `@so2liu/pty-mcp-server` in fleet MCP configs
  once v1 ships.
