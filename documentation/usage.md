# Intuitor Usage Guide

This guide covers CLI options, `intuitor.toml` configuration, execution confinement, color schemes and fonts, MCP tool workflows, and platform build notes for **Intuitor**.

## Installation and Build Notes

Pre-built Linux, macOS, and Windows release binaries are published on the [GitHub Releases](https://github.com/emcd/intuitor/releases) page and require no local Zig installation.

Building the default `runtime` feature from source requires Rust 1.98+ and [Zig 0.15.x](https://ziglang.org/) on `PATH` (used by `libghostty-vt-sys` to compile `libghostty-vt`):

```sh
cargo install intuitor
```

On macOS, Zig 0.15.2's internal Mach-O linker fails against Xcode 26.4+ SDKs (`macosx26.4` and newer) where system library stubs moved under `arm64e-macos` (fixed upstream in Zig 0.16). When building from source on macOS with Zig 0.15.2, select Xcode 26.3 or earlier (`macosx26.2` SDK or older) via `DEVELOPER_DIR` or `xcode-select`:

```sh
DEVELOPER_DIR=/Applications/Xcode_26.3.app/Contents/Developer cargo build --release
```

On Windows with Visual Studio 2026 / MSVC `14.52+` toolsets, MSVC's `<yvals_core.h>` requires Clang 22+ (`STL1000`) while Zig 0.15.2 bundles Clang 20. Either install an earlier MSVC `14.4x` toolset or define `_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH` in Zig 0.15.2's `lib/include/yvals_core.h` wrapper before `#include_next <yvals_core.h>` (automated in `.github/actions/setup-build-env/action.yml` for CI).

To embed only the pure-Rust capture engine (`intuitor::capture`) and configuration modules in another Rust crate without requiring Zig, disable default features:

```sh
cargo add intuitor --no-default-features
```

## CLI Reference

Invoke the stdio MCP server with either `intuitor [OPTIONS]` or `intuitor serve [OPTIONS]`. All CLI flags use `kebab-case` with noun-modifier ordering.

### Server, Rendering, and Resource Options

| Flag | Default | Bounds / Values | Purpose |
|---|---|---|---|
| `--sessions-max <N>` | `16` | `>= 1` | Maximum concurrent tracked sessions (live, spawning, exited retained, closing, unresolved teardown). |
| `--cache-directory <PATH>` | `approots` cache dir | Directory path | Root cache directory; managed screenshots are written under `<cache-directory>/captures/`. |
| `--configuration-directory <PATH>` | `approots` config dir | Directory path | Directory searched for default `intuitor.toml`. |
| `--config <PATH>` | `<config-dir>/intuitor.toml` | File path | Explicit TOML configuration file (fails fast if missing). |
| `--font-path <PATH>` | Bundled DejaVu Sans Mono | TTF/OTF file | Custom monospace font overriding the bundled fallback. |
| `--font-size <PX>` | `16.0` | `6.0` .. `96.0` | Rasterized glyph size in pixels. |
| `--color-scheme <NAME_OR_PATH>` | `default` | Built-in name or TOML path | Base terminal color scheme (foreground, background, cursor, ANSI-16 palette). |
| `--color-depth <DEPTH>` | `truecolor` | `truecolor`, `color256`, `color16` | Default emulated color depth (`COLORTERM` / default `TERM` mapping). |
| `--disable-kitty-graphics` | `false` | Flag | Disables Kitty graphics protocol storage and query responses by default. |
| `--disable-kitty-keyboard` | `false` | Flag | Suppresses Kitty keyboard protocol queries and CSI-u encoding by default. |
| `--inline-bytes-max <BYTES>` | `524288` (512 KiB) | `>= 1024` | Maximum encoded byte length for inline MCP image blocks. |
| `--capture-bytes-max <BYTES>` | `67108864` (64 MiB) | `>= 1048576` | Maximum decoded RGBA framebuffer byte budget per capture. |
| `--cache-files-max <N>` | `256` | `>= 1` | Maximum managed capture files retained in `<cache-directory>/captures/`. |
| `--shutdown-timeout-ms <MS>` | `5000` | `>= 100` | Overall deadline in milliseconds for session close and server shutdown. |
| `--log-level <LEVEL>` | `warn` | `error`, `warn`, `info`, `debug`, `trace` | Minimum diagnostic log level written to `stderr`. |
| `--log-file <PATH>` | None | File path | Optional file receiving diagnostic logs alongside `stderr`. |

### Execution Confinement Options

| Flag | Purpose |
|---|---|
| `-C`, `--cd <DIR>` (alias `--cwd`) | Default startup working directory for spawned sessions. |
| `--allow-command` | Permits any executable on the CLI grant (still subject to deny rules). |
| `--command-constraint <CMD_OR_PATH>` | Repeatable exact bare command name or relative/absolute executable path on the CLI grant (mutually exclusive with `--allow-command`). |
| `--allow-arguments` | Permits arbitrary runtime arguments (excluding NUL bytes) on the CLI grant. |
| `--arguments-regex <PATTERN>` | Full-match regex over joined runtime arguments on the CLI grant. |
| `--allow-cd` | Permits arbitrary existing runtime `cwd` overrides on the CLI grant. |
| `--cd-constraint <PATH>` | Repeatable canonical root restricting the effective launch `cwd` (including omitted `cwd`). |
| `--clear-environment` | Starts child baseline environment empty instead of inheriting ambient variables. |
| `--inherit-envvar <NAME>` | Repeatable ambient environment variable retained under `--clear-environment`. |
| `--assign-envvar <NAME=VALUE>` | Repeatable static baseline environment variable assignment. |
| `--allow-envvar-assignment` | Permits arbitrary valid runtime `env` overrides on the CLI grant. |
| `--envvar-regex <PATTERN>` | Full-match regex authorizing runtime `env` override names on the CLI grant. |

### Directory Precedence Environment Variables

Directory discovery uses `approots` with strict precedence `CLI flag > environment variable > platform default`:

- `INTUITOR_CACHE_DIRECTORY`: overrides the cache directory root when `--cache-directory` is not passed.
- `INTUITOR_CONFIGURATION_DIRECTORY`: overrides the configuration directory root when `--configuration-directory` is not passed.

## TOML Configuration (`intuitor.toml`)

Intuitor parses `intuitor.toml` with strict `deny_unknown_fields` (`kebab-case` keys). If `--config <PATH>` is supplied and the file is absent, startup fails immediately. Otherwise, an absent `<configuration-directory>/intuitor.toml` is treated as empty defaults.

CLI flags override scalar values from `intuitor.toml`. The following example defines baseline limits, environment hygiene, two self-contained `[[allow-commands]]` grants, and a global `[[deny-commands]]` rule:

```toml
sessions-max = 8
font-size = 16.0
color-scheme = "tokyo-night"
color-depth = "truecolor"
cache-files-max = 128
shutdown-timeout-ms = 5000
clear-environment = true
inherit-envvars = ["PATH", "HOME"]

[assign-envvars]
LANG = "C.UTF-8"

[[allow-commands]]
command = "cargo"
arguments-regex = "^(run|test)( --[a-z0-9-]+)*$"
cd-constraints = ["/path/to/workspace"]

[[allow-commands]]
command = "target/debug/my-tui"
allow-arguments = true
cd-constraints = ["/path/to/workspace"]
envvar-regex = "^(RUST_LOG|NO_COLOR)$"

[[deny-commands]]
command = "vim"
argument-regex = "^(-c|--cmd)$"
```

### Confinement Evaluation Rules

1. **Fail-closed default:** Starting Intuitor with no CLI allow flags and no `[[allow-commands]]` rules starts the server normally (`help` and `list_sessions` work), while every `spawn_session` call returns `confinement_denied`.
2. **Single complete grant:** A spawn request must satisfy **all** predicates (command, arguments, effective `cwd`, and runtime `env`) of **one** grant (either the CLI grant or a single `[[allow-commands]]` table). Partial grants never combine across entries.
3. **Global deny precedence:** Every `[[deny-commands]]` entry is evaluated across all requests. If all specified predicates on a deny entry match, the request is denied even if an allow grant matched. A bare `command = "vim"` deny rule also binds the startup trusted-`PATH` target so explicit invocations of that canonical path are denied.
4. **Pre-build startup resilience and canonical containment:** Path-bearing `command` / `--command-constraint` literals and `cd-constraints` / `--cd-constraint` roots resolve relative to the startup `-C` directory and do not require the target binary or directory to exist at startup. Existing ancestors are validated component-by-component (rejecting dangling links and traversal over missing or non-directory segments) and missing tails are anchored to the canonicalized longest existing directory prefix. At spawn time, runtime executables and `cwd` values must exist and resolve canonically inside the anchored path; symlinks escaping a granted root are refused.
5. **Trust boundary:** Execution confinement governs only what Intuitor spawns and with what initial arguments, directory, and environment. It is not an OS sandbox; admitted interactive processes execute with Intuitor's host user privileges. For deferred (not-yet-existing) paths, confinement assumes that the canonicalized existing ancestor directory (and any directory along a configured path) is writable only by actors trusted to materialize the granted binary or directory.

### Windows Confinement and Environment Notes

On Windows (Windows 10 1809 / Server 2019 and later, `x86_64` and `arm64`), Intuitor runs sessions inside Win32 ConPTY atomically attached to a non-breakaway Job Object (`PROC_THREAD_ATTRIBUTE_JOB_LIST` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`):

- **Native PE executables only:** Only genuine Windows PE binaries (`.exe` / `.com` with verified `MZ` + `PE\0\0` headers) are eligible for direct `CreateProcessW` launch. Batch and script files (`.bat`, `.cmd`, `.ps1`) are refused fail-closed so `cmd.exe` is never invoked implicitly; operators who intentionally want a shell must grant `cmd.exe` or `pwsh.exe`/`powershell.exe` explicitly.
- **`--clear-environment` on Windows:** Because `--clear-environment` starts truly empty without hidden injections, most Windows console executables require `SystemRoot` (and optionally `ComSpec`) to initialize cleanly. Pass `--inherit-envvar SystemRoot` (and `--inherit-envvar PATH` when resolving bare command names) alongside `--clear-environment`.
- **Paths and environment keys:** Drive-relative paths (`C:foo`), Win32 device paths (`\\.\...`, `\\?\GLOBALROOT\...`), reserved DOS device names, NTFS directory junctions escaping `cd-constraints`, and case-colliding runtime `env` keys (`Path` + `PATH`) are refused fail-closed. Environment variable lookup and deduplication are case-insensitive on Windows.
- **Signals on `close_session`:** `SIGINT` writes `Ctrl+C` (`0x03`) asynchronously, `SIGTERM` and `SIGHUP` close the pseudo-console (`CTRL_CLOSE_EVENT`) asynchronously without blocking deadline escalation, and `SIGKILL` (or grace-window expiry) terminates the entire Job Object (`TerminateJobObject`).

## Color Schemes and Fonts

Intuitor ships with 10 built-in color schemes:

`default`, `tokyo-night`, `catppuccin-mocha`, `catppuccin-latte`, `solarized-dark`, `solarized-light`, `gruvbox-dark`, `gruvbox-light`, `monokai`, `contrast`.

Pass any preset name or the path to a custom TOML scheme file via `--color-scheme` or `color-scheme` in `intuitor.toml`. Custom scheme files require strict lowercase `#rrggbb` hex strings and reject unknown fields:

```toml
name = "custom-dark"
foreground = "#d8dee9"
background = "#1e222a"
cursor = "#88c0d0"
selection-foreground = "#1e222a"
selection-background = "#88c0d0"

[palette]
black = "#2e3440"
red = "#bf616a"
green = "#a3be8c"
yellow = "#ebcb8b"
blue = "#81a1c1"
magenta = "#b48ead"
cyan = "#88c0d0"
white = "#e5e9f0"
bright-black = "#4c566a"
bright-red = "#d08770"
bright-green = "#b5d39b"
bright-yellow = "#f2d694"
bright-blue = "#8fbcbb"
bright-magenta = "#c59fc0"
bright-cyan = "#99d1e0"
bright-white = "#eceff4"
```

Terminal OSC 4, 10, 11, and 12 sequences emitted by the application dynamically override the base scheme colors during rendering.

For fonts, Intuitor embeds DejaVu Sans Mono Regular, Bold, Oblique, and Bold Oblique so screenshots remain deterministic across headless hosts without system fonts. Pass `--font-path` to substitute a custom monospace font (bundled fallback fonts still cover missing styles and glyphs). Box-drawing (`U+2500..=U+257F`), block elements (`U+2580..=U+259F`), and Braille patterns (`U+2800..=U+28FF`) are rasterized geometrically at exact cell pixel boundaries.

## MCP Tools and Workflows

Intuitor exposes 10 tools over MCP stdio (`rmcp` 3.x). All Intuitor tool names, parameter fields, and JSON payloads use `snake_case` and reject unknown fields at runtime.

| Tool | Purpose |
|---|---|
| `spawn_session` | Spawn a confined PTY session (supports per-session `cols`, `rows`, `term`, `color_depth`, `kitty_graphics`, `kitty_keyboard`, `wait_quiet_ms`, `wait_timeout_ms`, and opt-in `image_delivery`). |
| `list_sessions` | List tracked sessions (live and retained exited) with slot counts. |
| `send_input` | Send exactly one of `text` (with optional `paste: true` for bracketed paste), `keys` (mode-aware DECCKM and Kitty Keyboard Protocol sequences such as `ctrl+enter`, `shift+enter`), `raw_bytes_hex`, or `focus` (`gained`/`lost` when DEC 1004 is enabled). |
| `send_mouse` | Send mode-aware mouse `press`, `release`, `click`, `move`, `scroll_up`, or `scroll_down` at 0-based `(col, row)` coordinates. |
| `wait_for` | Event-driven wait for `quiet`, `text`, `regex`, `change` (against `since_frame_hash`), or `exit` (independent of PTY EOF). |
| `get_snapshot` | Return grounded plain text, cursor/viewport metadata, `frame_hash`, and `dirty_rows` (image delivery defaults to `none` and is opt-in). |
| `capture_screenshot` | Wait for quiescence and render a deterministic `png` or lossless `webp` image paired with grounded text and metadata (defaults to `image_delivery: "file"`). |
| `resize_terminal` | Resize both OS PTY (including active cell pixel geometry) and VT state. |
| `close_session` | Terminate a live session (or release a retained exited session) and return orthogonal `exit_status`, `reaped`, `forced_kill`, and `group_clearance` status. |
| `help` | Return the self-describing catalog and strict JSON Schemas for all tools or a single `tool`. |

### Image Delivery and Diffing

- `image_delivery`: `"none"`, `"file"` (default for `capture_screenshot`), `"inline"` (bounded by `--inline-bytes-max`), or `"both"`.
- `crop`: optional `{ "col", "row", "cols", "rows" }` cell rectangle to zoom into a focused UI region without transferring the full screen.
- `since_frame_hash` + `skip_if_unchanged: true`: compares against the canonical full-viewport `frame_hash` (covering text, styles, effective colors, cursor, and Kitty placements). When matched in the 16-entry retained baseline ring, `dirty_rows` reports the exact changed row indices; when unchanged, image encoding and disk writes are skipped.

### Practical Session Tips

- **First-frame readiness:** Calling `get_snapshot` immediately after `spawn_session` can capture a blank pre-render viewport before the TUI draws its initial frame. Pass `wait_quiet_ms` on `spawn_session`, call `capture_screenshot`, or wait causally with `wait_for` (`text`, `regex`, or `change` with `return_snapshot: true`) before inspecting the screen.
- **Clean raw-mode TUI shutdown:** `close_session` sends `SIGTERM` by default and escalates to `SIGKILL` (exit 137) after a 500 ms grace window. For raw-mode TUIs that ignore `SIGTERM` or need graceful cleanup, send the application's quit key via `send_input` followed by `wait_for(condition: "exit")` first, or pass `signal: "SIGINT"` to `close_session`.
- **Nested daemonized processes on Unix:** On Linux and macOS, Intuitor isolates each session in its own process group (`setsid`) and escalates teardown with `killpg(-pgid, SIGKILL)`. Descendants that detach into a new session (such as a standalone `tmux` server or background relay calling `setsid`) outlive the session's process group; isolate them with a scratch socket (for example, `tmux -L <scratch>`) and clean them up in your test fixture.

### MCP Client Configuration

For wiring a single compiled TUI binary (the most common setup for TUI testing), grant that binary path explicitly via `--command-constraint` (or place an `[[allow-commands]]` table with `command = "target/debug/my-tui"` in `$XDG_CONFIG_HOME/intuitor/intuitor.toml` and launch bare `["intuitor", "serve"]`). The server starts cleanly even before `cargo build` creates the binary:

```json
{
  "mcpServers": {
    "intuitor": {
      "command": "intuitor",
      "args": [
        "serve",
        "-C", "/path/to/workspace",
        "--cd-constraint", "/path/to/workspace",
        "--command-constraint", "target/debug/my-tui",
        "--command-constraint", "target/release/my-tui",
        "--allow-arguments"
      ]
    }
  }
}
```

For broader toolchains (such as `cargo` or `pytest`), repeat `--command-constraint` with `--clear-environment` and explicit `--inherit-envvar` entries:

```json
{
  "mcpServers": {
    "intuitor": {
      "command": "intuitor",
      "args": [
        "serve",
        "-C", "/path/to/workspace",
        "--cd-constraint", "/path/to/workspace",
        "--command-constraint", "cargo",
        "--command-constraint", "pytest",
        "--command-constraint", "sh",
        "--allow-arguments",
        "--clear-environment",
        "--inherit-envvar", "PATH",
        "--inherit-envvar", "HOME"
      ]
    }
  }
}
```

For contributors hacking on Intuitor itself, see the [Maintainer Guide](maintainer.md) for local rebuild-and-reload workflows.
