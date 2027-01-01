# intuitor

[![Tests Status](https://github.com/emcd/intuitor/actions/workflows/tester.yaml/badge.svg?branch=master&event=push)](https://github.com/emcd/intuitor/actions/workflows/tester.yaml)
[![Project License](https://img.shields.io/github/license/emcd/intuitor)](https://github.com/emcd/intuitor/blob/master/LICENSE.txt)
[![Package Version](https://img.shields.io/crates/v/intuitor)](https://crates.io/crates/intuitor/)
[![Documentation](https://docs.rs/intuitor/badge.svg)](https://docs.rs/intuitor/)

📷 **A camera obscura for terminals** — an MCP server for interactive headless terminal control and deterministic screenshots.

Intuitor runs interactive terminal programs inside headless pseudo-tty sessions and renders pixel-exact screenshots alongside grounded plain text and viewport metadata. Vision-capable agents can inspect layout, color, borders, cursors, and [Kitty graphics](https://sw.kovidgoyal.net/kitty/graphics-protocol/) without guessing from raw escape streams or relying on host GPU drivers. Inspired by [pty-mcp-server](https://github.com/so2liu/pty-mcp-server).

## Key Features ⭐

* **Deterministic software rendering:** Rasterizes terminal viewports entirely on the CPU to byte-identical PNG or lossless WebP — requiring no GPU, display server, or host font setup — so screenshots stay reproducible across headless servers, containers, and CI runners.
* **Grounded multimodal capture:** Pairs every screenshot (disk-cached by default or bounded inline MCP image blocks) with the plain-text screen grid, cursor position, crop geometry, canonical `frame_hash`, and retained-baseline `dirty_rows`.
* **Rich terminal fidelity:** Renders custom or bundled fallback monospace fonts, 10 built-in or custom TOML color schemes, pixel-exact box-drawing/block/Braille geometry, and 3-layer [Kitty graphics protocol](https://sw.kovidgoyal.net/kitty/graphics-protocol/) compositing.
* **Mode-aware input and waiting:** Sends literal text, bracketed paste, composed [Kitty keyboard protocol](https://sw.kovidgoyal.net/kitty/keyboard-protocol/) keys (`ctrl+enter`, `shift+enter`), DEC 1004 focus events, and SGR mouse events synchronized with live terminal modes, paired with event-driven quiescence and condition waits.
* **Fail-closed confinement and capability testing:** Defaults to deny-all for `spawn_session` until explicit CLI or TOML `[[allow-commands]]` / `[[deny-commands]]` grants are configured, and lets you toggle `kitty_graphics`, `kitty_keyboard`, and `color_depth` (`truecolor`, `color256`, `color16`) per server or per session to visually test degraded-terminal fallbacks.

## Installation 📦

Download a pre-built Linux, macOS, or Windows binary from the [GitHub Releases](https://github.com/emcd/intuitor/releases) page (no local Zig toolchain required).

To build and install the full server from source via Cargo, ensure [Zig 0.15.x](https://ziglang.org/) is available on `PATH` (required by `libghostty-vt-sys`; on macOS, Zig 0.15.2 currently requires Xcode 26.3 or earlier — see the [Usage Guide](https://github.com/emcd/intuitor/blob/master/documentation/usage.md#installation-and-build-notes)):

```sh
cargo install intuitor
```

The crate also exposes its pure-Rust capture engine (`intuitor::capture`) and configuration modules as a Zig-free library via `cargo add intuitor --no-default-features` (see the [API Reference](https://docs.rs/intuitor/)).

## Usage 💡

Starting `intuitor` (or `intuitor serve`) with no confinement flags launches the stdio MCP server in default-deny mode (emitting a startup warning on `stderr`): `help` and `list_sessions` work immediately while every `spawn_session` call is refused with `confinement_denied`.

Grant explicit command, argument, working-directory, and environment boundaries when launching the server for interactive TUI testing. Confinement governs only what Intuitor launches and is not an OS sandbox; any admitted interactive program executes with Intuitor's host user authority. For wiring a single compiled TUI binary:

```sh
intuitor \
  -C /path/to/workspace \
  --cd-constraint /path/to/workspace \
  --command-path-regex '^/path/to/workspace/target/(debug|release)/my-tui$' \
  --allow-arguments \
  --sessions-max 8 \
  --color-scheme tokyo-night
```

For per-command rules, place a strict TOML policy file at your platform configuration directory (`intuitor.toml`, discovered via `approots` or overridden with `--config` / `INTUITOR_CONFIGURATION_DIRECTORY`). Each `[[allow-commands]]` entry is evaluated as a single complete grant and global `[[deny-commands]]` rules always take precedence:

```toml
sessions-max = 8
color-scheme = "tokyo-night"
cache-files-max = 128

[[allow-commands]]
command-path-regex = "^/path/to/workspace/target/(debug|release)/my-tui$"
allow-arguments = true
cd-constraints = ["/path/to/workspace"]

[[allow-commands]]
command = "cargo"
arguments-regex = "^(run|test)( --[a-z0-9-]+)*$"
cd-constraints = ["/path/to/workspace"]

[[deny-commands]]
command = "vim"
argument-regex = "^(-c|--cmd)$"
```

All ten MCP tools (`spawn_session`, `list_sessions`, `send_input`, `send_mouse`, `wait_for`, `get_snapshot`, `capture_screenshot`, `resize_terminal`, `close_session`, `help`) use strict `snake_case` parameters and reject unknown fields at runtime. Call `help` with no arguments (or `{"tool": "capture_screenshot"}`) to inspect the complete tool catalog and JSON Schemas.

## Documentation 📚

* [Usage Guide](https://github.com/emcd/intuitor/blob/master/documentation/usage.md) — full CLI flags, `intuitor.toml` policy rules, custom `[palette]` color schemes, MCP tool catalog, and build notes
* [API Reference on docs.rs](https://docs.rs/intuitor/)
* [Capability Specifications](https://github.com/emcd/intuitor/tree/master/documentation/architecture/openspec/specs)
* [Subsystem Architecture READMEs](https://github.com/emcd/intuitor/tree/master/src)
* [Changelog](https://github.com/emcd/intuitor/blob/master/CHANGELOG.md)

## Contribution 🤝

Contribution to this project is welcome! However, it must follow the [code of
conduct](https://emcd.github.io/documentation-common/v1/sphinx-html/common/conduct.html)
for the project.

Please file bug reports and feature requests in the [issue
tracker](https://github.com/emcd/intuitor/issues) or submit
[pull requests](https://github.com/emcd/intuitor/pulls) to
improve the source code or documentation.

For development guidance and standards, please see the [development
guide](https://emcd.github.io/documentation-common/v1/sphinx-html/common/contribution.html).

## Additional Indicia

[![Last Commit](https://img.shields.io/github/last-commit/emcd/intuitor)](https://github.com/emcd/intuitor/)
[![Copier](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/copier-org/copier/master/img/badge/badge-grayscale-inverted-border-orange.json)](https://github.com/copier-org/copier)
[![pre-commit](https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit)](https://github.com/pre-commit/pre-commit)
[![Rust](https://img.shields.io/badge/language-Rust-orange?logo=rust)](https://www.rust-lang.org/)
[![Downloads](https://img.shields.io/crates/d/intuitor)](https://crates.io/crates/intuitor/)

## Other Projects by This Author 🌟

* [agentmux](https://github.com/emcd/agentmux/) ([agentmux](https://crates.io/crates/agentmux/) on crates.io)

  📡 Provides **relays for inter-agent communication** and a single pane of glass for managing multiple agent harness sessions.

* [cistella](https://github.com/emcd/cistella/) ([cistella](https://crates.io/crates/cistella/) on crates.io)

  🧺 A **sandboxing application** which **isolates agent sessions** via various technologies.

* [nb-mcp-server](https://github.com/emcd/nb-mcp-server/) ([nb-mcp-server](https://crates.io/crates/nb-mcp-server/) on crates.io)

  📓 An MCP server for `nb` notebooks offering **LLM-friendly note-taking**.

* [python-accretive](https://github.com/emcd/python-accretive/) ([accretive](https://pypi.org/project/accretive/) on PyPI)

  🌌 A Python library package which provides **accretive data structures** - collections which can grow but never shrink.

* [python-classcore](https://github.com/emcd/python-classcore/) ([classcore](https://pypi.org/project/classcore/) on PyPI)

  🏭 A Python library package which provides **foundational class factories and decorators** for providing classes with attributes immutability and concealment and other custom behaviors.

* [python-detextive](https://github.com/emcd/python-detextive/) ([detextive](https://pypi.org/project/detextive/) on PyPI)

  🕵️ A Python library which provides consolidated text detection capabilities for reliable content analysis. Offers MIME type detection, character set detection, and line separator processing.

* [python-dynadoc](https://github.com/emcd/python-dynadoc/) ([dynadoc](https://pypi.org/project/dynadoc/) on PyPI)

  📝 A Python library package which bridges the gap between **rich annotations** and **automatic documentation generation** with configurable renderers and support for reusable fragments.

* [python-falsifier](https://github.com/emcd/python-falsifier/) ([falsifier](https://pypi.org/project/falsifier/) on PyPI)

  🎭 A very simple Python library package which provides a **base class for falsey objects** - objects that evaluate to `False` in boolean contexts.

* [python-frigid](https://github.com/emcd/python-frigid/) ([frigid](https://pypi.org/project/frigid/) on PyPI)

  🔒 A Python library package which provides **immutable data structures** - collections which cannot be modified after creation.

* [python-ictr](https://github.com/emcd/python-ictr/) ([ictr](https://pypi.org/project/ictr/) on PyPI)

  🪶 **Non-Intrusive Debugging** - A Python library which provides flavored traces, configuration hierarchies, customized outputs, and ready-made recipes for logging and debug printing.

## License 📄

This project is licensed under the terms of the Apache-2.0 license.
