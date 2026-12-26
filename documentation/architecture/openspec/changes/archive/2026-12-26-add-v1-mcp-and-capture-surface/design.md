## Context

Intuitor ("a camera obscura for terminals") replaces `@so2liu/pty-mcp-server`
for fleet TUI debugging and testing (initially Agentmux and LitRPG) by
combining PTY session control with deterministic headless terminal screenshot
capture.

Key inherited constraints from `home:ideas/projects/1` and operator alignment
(2026-12-25):

1. **Owned deterministic rasterizer:** Consume `libghostty-vt` for VT state
   emulation (`Terminal`, `RenderState`, `kitty::graphics`, `key::Encoder`,
   `mouse::Encoder`, `paste`), and rasterize the styled cell grid ourselves on
   CPU with pinned font metrics, geometric box-drawing, and configurable color
   schemes. Ghostty's GPU renderer lives inside the Ghostty desktop application
   (not `libghostty-vt`, which is a headless VT/state library only); even when
   a GPU is present, CPU rasterization is preferred here because it guarantees
   byte-determinism across drivers/OSes, renders an 80x24 grid in single-digit
   milliseconds without GPU readback overhead, and eliminates EGL/Metal/X11/
   font-daemon dependencies in headless containers and CI.
2. **Multimodal, grounded output:** Screenshots are never returned naked; every
   visual capture pairs PNG or lossless WebP output with the plain-text screen
   grid and structured metadata (dimensions, cursor, buffer, selection, title,
   frame hash, dirty rows).
3. **Safe image delivery:** Cache rendered screenshots to disk by default in an
   `approots`-resolved cache directory (with explicit overrides), while
   supporting opt-in inline MCP `Image` content blocks (`rmcp::model::ContentBlock::image`)
   bounded by a configurable byte limit so MCP clients do not hit payload
   truncation.
4. **Clean library/binary isolation:** Isolate the pure-Rust frame IR,
   rasterizer, font/theme system, encoders, and cache manager inside
   `src/capture/` so a standalone capture library crate (name TBD) can be
   extracted mechanically once a second consumer appears.
5. **Execution confinement & Windows-ready boundaries:** Adopt
   `mcp-revolver`-style CLI confinement flags (`--cd-constraint`,
   `--arguments-regex`, `--envvar-regex`, etc.) plus `--sessions-max` and
   `--command-regex` / `--allow-command`. Target Linux and macOS in v1 while
   isolating OS-specific PTY spawning and process-tree teardown behind narrow
   platform traits so Windows ConPTY + Job Object support plugs in cleanly
   later.

### Spike Validation Findings (2026-12-25)

A throw-away spike (`.auxiliary/scribbles/vt-raster-spike`) verified the core
stack on `rustc 1.98.1` + `zig 0.15.2`:

- `libghostty-vt 0.2.2` compiles cleanly (~33s cold build) with `RenderState`,
  `RowIterator`, `CellIterator`, `kitty::graphics`, `key::Encoder`, and
  `mouse::Encoder`.
- **Upstream defect discovered:** `libghostty-vt 0.2.2`'s built-in
  `RustPngDecoder` (under its `png` feature) lacks a public constructor and
  uses `Vec::reserve` without resizing before `next_frame`. Intuitor MUST
  implement `DecodePng` directly using the `png` crate and MUST NOT rely on
  `libghostty-vt/png`.
- `libghostty-vt` handles (`Terminal<'static, 'static>`, `RenderState<'static>`,
  etc.) are `!Send + !Sync` and invariant over `'alloc`.
- `fontdue 0.9.5` + geometric box-drawing + Kitty RGBA compositing + `png 0.18`
  / `image-webp 0.2` produces byte-identical 600x304 screenshots (~23 KB PNG,
  ~20 KB lossless WebP) in single-digit milliseconds.
- `rmcp 3.17.0` exposes `ContentBlock::image`, `ContentBlock::text`, and
  `ContentBlock::resource_link` (renamed from `Content` in earlier versions).
- `approots 0.6.0` resolves platform `Cache` and `Configuration` roots cleanly
  with explicit `Provenance`.
- **Live PTY + Kitty Keyboard Protocol spike (`pty_kitty_spike.rs`):** Verified
  end-to-end against a real `portable-pty` child in raw mode: `on_pty_write`
  automatically answers Kitty protocol queries (`CSI ? u` -> `CSI ? 1 u`), and
  `key::Encoder::set_options_from_terminal` accurately encodes composed keys
  across legacy, `modifyOtherKeys=2`, `DECCKM`, and Kitty modes (`shift+enter`
  -> `ESC[13;2u`, `ctrl+enter` -> `ESC[13;5u`, `alt+enter` -> `ESC[13;3u`,
  `ctrl+shift+enter` -> `ESC[13;6u`). **Important encoder rule caught:**
  character keys (`ctrl+c`, `alt+f`, `ctrl+i`) MUST populate `Event::set_utf8`
  with the *unmodified* base character alongside `set_unshifted_codepoint` and
  `set_mods`; omitting `set_utf8` when modifiers are active causes legacy mode
  to emit empty bytes.
- **Kitty z-layer compositing & SGR mouse spike (`kitty_z_and_mouse_spike.rs`):**
  - Verified `kitty::graphics::Layer` exact z-order boundaries:
    `BelowBg` (`z < i32::MIN / 2`, above terminal default background and
    covered by explicit cell backgrounds), `BelowText`
    (`i32::MIN / 2 <= z < 0`, above cell backgrounds and beneath text glyphs),
    and `AboveText` (`z >= 0`, alpha-blended on top of text glyphs).
  - Verified `libghostty-vt::mouse::Encoder` across `OFF`, Normal+SGR
    (`1000+1006`), Button+SGR (`1002+1006`), Any+SGR (`1003+1006`), and
    SGR-Pixels (`1000+1016`) plus live `portable-pty` child delivery
    (press/release, `Ctrl+click`, wheel `Button::Four`/`Five`, drag, hover).
  - Confirmed `libghostty-vt` does not read environment variables directly;
    runtime capability toggling and media hardening are cleanly controlled via
    `Terminal` setters (`set_kitty_image_storage_limit(0)`,
    `set_kitty_image_from_file_allowed(false)`,
    `set_kitty_image_from_temp_file_allowed(false)`,
    `set_kitty_image_from_shared_mem_allowed(false)`), `on_pty_write`
    filtering, `key::Encoder` overrides, and child `TERM`/`COLORTERM`
    injection.

## Goals / Non-Goals

**Goals:**

- Clean four-module architecture (`configuration`, `capture`, `pty`, `mcp`)
  where `capture` has zero dependency on `pty` or `mcp`.
- Hermetic, Zig-free `--no-default-features` compilation and unit testing for
  `capture` (pure-Rust IR + rasterizer + encoders + cache), `configuration`,
  and `mcp` validation/schemas, paired with full Zig-enabled `libghostty-vt` +
  PTY integration tests under default features and custom CI.
- Deterministic, pixel-exact terminal rendering with bundled fallback font,
  configurable font/size, configurable terminal color schemes (with built-in
  presets + strict TOML loading), and Kitty graphics compositing.
- Reliable quiescence and condition-based synchronization replacing blind
  sleeps.
- Operator-controlled execution confinement with fail-closed startup validation
  and bounded direct-child reaping and owned process-group teardown.

**Non-Goals:**

- Wire compatibility with `@so2liu/pty-mcp-server`'s `camelCase` parameters.
- GPU-accelerated rendering or display-server integration.
- Windows runtime support in v1 (architecture designed for it; ConPTY + Job
  Object runtime implementation deferred to a follow-up change).
- Playwright-style Expect assertion DSL, trace bundles, or golden-image diff
  runners (v2).
- Multi-font CJK/emoji shaping fallback chains (v2).
- HTTP/SSE MCP transports (v1 is stdio-only).

## Decisions

### Decision 1: Module & Feature Boundary (`capture` IR Decoupled from `libghostty-vt`)

- **Choice:** Define a pure-Rust `capture::frame::TerminalFrame` IR (grid
  dimensions, resolved cell metrics, default/effective theme colors, rows of
  styled grapheme cells, cursor state, selection spans, active buffer, title,
  dirty row bitset, and decoded RGBA/RGB Kitty image placements) in
  `src/capture/`. Place `libghostty-vt` extraction in `src/vt/` and live PTY
  runtime in `src/pty/` behind a default-on Cargo feature
  (`default = ["runtime"]`, pulling `libghostty-vt` and `portable-pty`), while
  keeping `capture`, `configuration`, and `mcp` validation/schemas compiling
  and testing Zig-free under `--no-default-features`.
- **Rationale:**
  1. `cargo install intuitor` builds the full `libghostty-vt`-backed executable
     out of the box with zero extra feature flags (local source builds require
     Zig 0.15.x on `PATH`; pre-built release binaries avoid needing Zig
     locally).
  2. `capture` stays independently testable under `--no-default-features` with
     synthetic `TerminalFrame` fixtures (no Zig or live PTYs required), proving
     the future standalone capture crate boundary stays clean and decoupled.
  3. Because `rust-project-common`'s shared `xrepo--tester.yaml` and template
     `releaser.yaml` run default-feature `cargo build`, `cargo package`,
     `cargo publish`, `cargo build --release`, and doctests on Zig-less
     runners, `intuitor` owns Zig-equipped `.github/workflows/tester.yaml` AND
     `.github/workflows/releaser.yaml` (permitted under `rust-project-common`
     Principle 1): `tester.yaml` installs Zig 0.15.x via `mlugg/setup-zig@v2`
     and gates an independently verifiable Zig-free `--no-default-features` leg
     alongside the default-feature runtime leg; `releaser.yaml` delegates
     `release-gates` to Intuitor's Zig-equipped tester workflow and provisions
     Zig 0.15.x in `package`, `publish-crates-io`, and `build-binaries`.

### Decision 2: Per-Session Dedicated VT Worker, Pollable Owned FDs, and Exclusive Single Lifecycle Owner

- **Choice:** Each PTY session coordinates three bounded OS concerns so I/O
  EOF, process exit, and process-group ownership are strictly decoupled, with
  atomic `--sessions-max` slot reservation BEFORE any PTY/process allocation:
  1. **Atomic capacity reservation (`SessionSlotPermit`):** Before allocating
     PTY fds, spawning threads, or calling `fork()`, `SessionManager`
     atomically reserves one capacity permit against
     `live_count + in_flight_spawn_count + exited_retained_count + closing_count + unresolved_teardown_count <= --sessions-max`.
     The RAII permit transfers through spawn -> live -> closing ->
     unresolved-teardown and releases ONLY on verified spawn failure/
     cancellation or verified teardown completion.
  2. **Pollable owned PTY reader/writer fds & cancellable channel sends:**
     Because `portable-pty 0.9.0`'s `try_clone_reader()` and `take_writer()`
     return type-erased `Box<dyn Read>` / `Box<dyn Write>` wrapping duplicated
     fds (closing the original `MasterPty` does NOT unblock a blocking `read()`
     on a cloned fd), Unix session setup MUST obtain owned pollable `OwnedFd`
     handles directly (via native Unix `openpty` or `fcntl(F_DUPFD_CLOEXEC)` on
     the master fd, never using `portable-pty`'s blocking type-erased I/O
     wrappers). The reader sets `O_NONBLOCK` on its owned fd, waits via
     `poll(2)` on `[reader_fd (POLLIN), cancel_pipe_read_fd (POLLIN)]`, and
     forwards chunks to the VT worker using a **cancellable bounded channel
     send** (polling/selecting against the cancel signal so a full VT channel
     cannot stall teardown either). Triggering `cancel_pipe_write_fd` cancels
     BOTH `poll(2)` and any blocked channel send immediately even when an
     escaped descendant holds the PTY slave open, closing the owned fd before
     thread exit.
  3. **Exclusive single lifecycle owner (SIGCHLD discipline, observation,
     group signaling, and reaping):**
     - Process-wide Unix `SIGCHLD` MUST be established as `SIG_DFL` with
       `SA_NOCLDWAIT` cleared before spawning any PTY child, and all competing
       `wait`/`waitpid`/`waitid` calls across the process MUST be excluded
       (including across detached cleanup paths) so the single lifecycle owner
       retains exclusive reaping authority for its `child_pid`.
     - Observes direct-child exit independently of reader EOF via non-blocking
       POSIX `waitid(P_PID, child_pid, ..., WEXITED | WNOWAIT | WNOHANG)`
       driven by an interruptible teardown-command wait with a short bounded
       recheck interval (or OS process-exit readiness via `pidfd_open`/`kqueue`
       multiplexed with the command wakeup pipe), NEVER blocking in `waitid`
       while a live child could receive a `close_session` command. Upon exit,
       it immediately records `alive = false` and `exit_status`, wakes all
       waiters, and triggers VT drain while keeping `pid == pgid` pinned
       (unreaped) until teardown.
     - On `ECHILD` or any authority loss, immediately invalidates the `pgid`
       handle, NEVER signals the remembered numeric PGID afterward, and records
       `ownership_lost = true`, `reaped = false`.
     - Group-membership inspection returns a tri-state `GroupState`
       (`Empty` | `Occupied` | `Unknown(reason)`): inspection failure or
       partial visibility is `Unknown`, NEVER coerced to `Empty`, and
       `killpg == 0` is never treated as proof of clearance.
     - During `close_session` / server shutdown, `SessionManager` wakes the
       lifecycle owner via its command channel; while `pgid` is still pinned,
       the owner runs positive-PGID `killpg(pgid, sig)` / grace / `SIGKILL`
       escalation (escalating whenever direct child is alive, `GroupState` is
       `Occupied`, or `GroupState` is `Unknown`), reaps the direct child via
       `waitpid`, immediately invalidates `pgid` upon reap, reports its
       structured result (including `group_clearance` and `ownership_lost`),
       and exits so `SessionManager` can join it externally under the shared
       deadline. If the direct child remains unreaped past the deadline, the
       detached lifecycle owner retains exclusive child-reaping ownership and
       its `SessionSlotPermit` (`unresolved_teardown_count`) until reap
       succeeds or `ECHILD` invalidates ownership.
  4. **VT worker thread:** Sole owner of `libghostty-vt::Terminal<'static, 'static>`,
     `RenderState<'static>`, `RowIterator<'static>`, `CellIterator<'static>`,
     `key::Encoder<'static>`, `mouse::Encoder<'static>`, and `LocalPngDecoder`
     (configured with `set_png_decoder`, `set_apc_max_bytes_kitty(Some(4 MiB))`,
     `set_kitty_image_from_file_allowed(false)`,
     `set_kitty_image_from_temp_file_allowed(false)`,
     `set_kitty_image_from_shared_mem_allowed(false)`, and
     `set_kitty_image_storage_limit(...)` **before** spawning the child or
     consuming any child bytes). Processes incoming PTY bytes (with pre-write
     Kitty ingress bounds checking for non-PNG / chunked / compressed modes
     unless upstream pre-expansion bounds are verified), routes `on_pty_write`
     replies and caller writes through a `poll(2)` + `O_NONBLOCK` +
     cancel-pipe bounded owned-fd writer path, maintains a bounded 16-entry
     capture baseline ring, and services bounded async MCP requests.
- **Rationale:** `libghostty-vt` handles are `!Send + !Sync`, `portable-pty`
  hides raw reader/writer fds behind blocking traits, and exclusive reaping
  requires process-wide `SIGCHLD` discipline and atomic slot reservation.
- **Alternative considered:** Single global VT thread multiplexing all
  sessions, or inferring child exit from PTY reader EOF. Rejected because one
  noisy session would stall other sessions, and EOF-only detection breaks on
  silent exits and slave-inheriting descendants.

### Decision 3: Quiescence & Condition Wait Semantics

- **Choice:** Track a monotonic `generation: u64`, `last_mutation: Instant`,
  and an independent lifecycle watch/notification channel for `alive` /
  `exit_status` / `output_eof` inside each session. Quiescence wait succeeds
  once `Instant::now() - last_mutation >= quiet_ms` OR immediately upon direct
  child exit (after draining already-accepted reader chunks up to the remaining
  wait budget), bounded by `timeout_ms`. Condition waits (`text`, `regex`,
  `change`, `exit`) re-evaluate on every `generation` advance AND on every
  lifecycle exit notification (event-driven, zero polling waste) and optionally
  require a trailing `settle_ms` quiescence window before returning.
- **Rationale:** Eliminates flaky mid-redraw captures and fixed sleep waste
  without hanging on silent exits or slave-holding descendants.
- **Alternative considered:** Fixed `sleep(wait_ms)` like `@so2liu/pty-mcp-server`.
  Rejected because fast commands waste time and slow TUI redraws tear.

### Decision 4: Dedicated `capture_screenshot` + Opt-In Image on `get_snapshot`

- **Choice:** Provide both:
  - `get_snapshot`: fast text + full structured metadata by default
    (`image_delivery = "none"`), with opt-in `image_delivery` (`"file"`,
    `"inline"`, `"both"`) and optional `crop` / `since_frame_hash` /
    `skip_if_unchanged` / `include_styles` / `include_scrollback`.
  - `capture_screenshot`: dedicated visual-first tool that defaults to
    quiescence wait (`wait_quiet_ms = 100`, `wait_timeout_ms = 5000`),
    `format = "png"`, and `image_delivery = "file"` (writing to the
    `approots`-resolved cache directory), while ALWAYS returning the grounded
    plain-text grid and full metadata alongside the image path / optional
    inline `ContentBlock::image`.
  - **Wire casing boundary:** Native MCP / `rmcp` 3.17.0 protocol fields stay
    exact standard MCP `camelCase` (`resultType`, `supportedVersions`, `ttlMs`,
    `cacheScope`, `isError`, `structuredContent`, `mimeType`, `inputSchema`);
    strict `snake_case` applies to all Intuitor tool names, tool arguments, and
    Intuitor JSON application payloads (including `{code, message, details}`
    error bodies inside `content[0].text` when `isError` is `true`).
- **Rationale:** Matches operator direction: text-only inspection stays fast
  and lightweight, visual capture has an unambiguous dedicated verb, disk
  caching avoids tripping MCP client inline payload limits while keeping
  bounded inline delivery (`--inline-bytes-max`, default 512 KiB) available on
  demand, and preserving MCP protocol fields keeps full wire compatibility with
  standard MCP clients.

### Decision 5: Rasterizer Font, Geometry, and Color Scheme Model

- **Choice:**
  - **Font rasterization:** `fontdue` (pure Rust, fast, deterministic) with a
    bundled **DejaVu Sans Mono** fallback family (Regular, Bold, Oblique,
    Bold-Oblique; Bitstream Vera / DejaVu public-domain license, chosen for
    broad Unicode coverage across Latin, Greek, Cyrillic, Math, Arrows,
    Geometric Shapes, Box Drawing, Blocks, and Braille) stored under
    `data/fonts/` and embedded directly via `std::include_bytes!` (zero extra
    asset-manager dependencies). Built-in color scheme TOMLs are embedded via
    `include_str!` (or `include_dir!` if the catalog grows). Users can override
    fonts via `--font-path` (plus optional bold/italic paths or single face
    with synthetic fallback) and `--font-size` (default `16.0` px).
  - **Cell metrics:** Computed once deterministically from the loaded regular
    face (`cell_width`, `cell_height`, `baseline`) and propagated to
    `Terminal::resize(cols, rows, cell_width, cell_height)` so Kitty graphics
    grid/pixel calculations match rasterizer pixels 1:1.
  - **Geometric drawing:** Render Unicode Box Drawing (`U+2500..=U+257F`),
    Block Elements (`U+2580..=U+259F`), and Braille Patterns (`U+2800..=U+28FF`)
    geometrically in cell pixel coordinates so TUI borders have zero anti-alias
    gaps or font-metric seams.
  - **Color schemes:** Terminal color schemes mirror Agentmux and LitRPG's
    TOML conventions (`data/color-schemes/<kebab-case>.toml`, strict lowercase
    `#rrggbb` sRGB hex, `deny_unknown_fields`, fail-closed validation) while
    modeling terminal-emulator slots rather than app-internal UI roles:
    top-level `name`, `foreground`, `background`, `cursor`,
    `selection-foreground`, `selection-background`, and a named `[palette]`
    table (`black`, `red`, `green`, `yellow`, `blue`, `magenta`, `cyan`,
    `white`, `bright-black`, `bright-red`, `bright-green`, `bright-yellow`,
    `bright-blue`, `bright-magenta`, `bright-cyan`, `bright-white`). Ship
    curated built-in schemes (`default`, `tokyo-night`, `catppuccin-mocha`,
    `catppuccin-latte`, `solarized-dark`, `solarized-light`, `gruvbox-dark`,
    `gruvbox-light`, `monokai`, `contrast`) and support custom scheme files via
    `--color-scheme <name-or-path>`. Always honor live terminal OSC 4/10/11/12
    overrides via `RenderState::colors()`.
  - **Kitty graphics compositing, bounded ingress, shared image identity &
    admission control:**
    - Composite placements in exact `kitty::graphics::Layer` order:
      (1) terminal default background, (2) `BelowBg` (`z < i32::MIN / 2`),
      (3) explicit non-default cell backgrounds, (4) `BelowText`
      (`i32::MIN / 2 <= z < 0`), (5) text glyphs and decorations,
      (6) `AboveText` (`z >= 0`), sorting ascending by `(z, image_id)` within
      each layer with source-rect clamping, direct clipped-destination
      nearest-neighbor sampling (zero full-size per-placement intermediate
      buffer allocation), alpha blending, and viewport clipping.
    - **Pre-output hardening & bounded ingress:** Before spawning or consuming
      any child bytes, configure `set_png_decoder`,
      `set_apc_max_bytes_kitty(Some(4 MiB))`,
      `set_kitty_image_from_file_allowed(false)`,
      `set_kitty_image_from_temp_file_allowed(false)`,
      `set_kitty_image_from_shared_mem_allowed(false)`, and
      `set_kitty_image_storage_limit(limit)`. In `LocalPngDecoder`, enforce
      `png::Decoder::new_with_limits(reader, png::Limits { bytes: 16 MiB })`
      (bounding decoder scratch and ancillary chunk metadata) PLUS checked IHDR
      dimension (`<= 4096 px` per axis) and decoded RGBA byte (`<= 16 MiB`)
      caps. For non-PNG Kitty formats (raw RGB `f=24`, RGBA `f=32`), chunked
      multi-APC streams (`m=1`), and zlib compression (`o=z`), verify upstream
      `libghostty-vt 0.2.2` pre-expansion bounds during implementation and
      reject/drop any unverified or oversized transmission in the VT ingress
      filter before expansion (enforcing `s,v <= 4096`, `s*v*bpp <= 16 MiB`,
      chunked cap `16 MiB`, and rejecting unbounded `o=z` before decompression)
      without losing the session.
    - **Shared image buffers, placement bounds & pre-extraction admission:**
      Store one shared `Arc<KittyImageData>` per unique `image_id` in
      `TerminalFrame` (no per-placement pixel duplication), cap extracted
      placements per frame (`max_placements_per_frame = 256`), and clip
      placements to the effective crop before allocating. Acquire the capture
      concurrency permit (`capture_concurrency_max = 4`, bounded wait queue
      `capture_queue_max = 16`, refusing overflow with
      `capture_resource_limit_exceeded`) **before** extracting heavy frame/
      image payloads from the VT worker, and transfer `OwnedSemaphorePermit`
      into the `spawn_blocking` worker so even if an async caller cancels
      mid-flight, the permit stays held until the worker finishes and drops
      its buffers. Enforce checked pre-allocation raster budgets
      (`max_dimension = 16_384 px`, default `--capture-bytes-max = 67108864` /
      `64 MiB` RGBA).

### Decision 6: Execution Confinement, Qualified Unix Launch, & Platform Teardown

- **Choice:** Borrow `mcp-revolver`'s CLI confinement flags and fail-closed
  validation grammar while replacing `portable-pty`'s Unix `spawn_command`
  with a qualified direct Unix launch path:
  - `-C` / `--cd` / `--cwd <DIR>`: default startup working directory.
  - `--allow-cd` | `--cd-constraint <PATH>` (repeatable, mutually exclusive).
  - `--allow-command` | `--command-regex <PATTERN>` |
    `--command-path-regex <PATTERN>` (mutually exclusive; explicit subject
    selection — never sniffing `/` inside regex syntax).
  - `--allow-arguments` | `--arguments-regex <PATTERN>` (mutually exclusive;
    `mcp-revolver` injective-token joined-argv full-match semantics).
  - `--clear-environment`, `--inherit-envvar <NAME>`,
    `--assign-envvar <NAME>=<VALUE>`, `--allow-envvar-assignment` |
    `--envvar-regex <PATTERN>` (full-matches runtime env variable **names**
    only, per `mcp-revolver`).
  - `--sessions-max <N>` (default `16`, `>= 1`).
  - **Default-deny posture, single-complete-grant authorization, and global
    deny precedence:** Starting with zero allow grants (or only
    `[[deny-commands]]`) is valid at startup and denies every `spawn_session`
    call with `confinement_denied` (no blacklist-only mode). A request succeeds
    **only if** (1) **no** `[[deny-commands]]` rule matches (evaluated globally
    first; supporting `argument-regex` per-token existential full-match or
    `arguments-regex` joined-argv full-match plus optional `cd-constraints` and
    `envvar-regex`), AND (2) **at least one single complete grant** — either
    the CLI grant as a unit OR a single self-contained `[[allow-commands]]`
    entry — simultaneously authorizes `command`, `args`, `cwd`, and runtime
    `env`. Two partial grants MUST NOT combine.
  - **Explicit command subjects, effective launch-root `cwd`, and narrowed
    anti-alias guarantees:**
    - Explicit rule keys eliminate regex-sniffing ambiguity: `command` (exact
      bare name, no separator), `command-path` (explicit path literal,
      canonicalized + UTF-8 validated at startup against `-C`), `command-regex`
      (bare name regex), and `command-path-regex` (canonical UTF-8 path regex).
      Any non-UTF-8 canonical executable path or `cwd` fails closed with
      `confinement_denied`.
    - Bare commands resolve solely against **absolute** existing directory
      entries in trusted baseline `PATH` (ignoring empty/relative entries,
      caller `cwd`, and runtime `env.PATH`). On allow grants, `command` /
      `command-regex` match only bare requests and `command-path` /
      `command-path-regex` match only canonicalized path-bearing requests. On
      `[[deny-commands]]`, exact bare `command` matches the requested bare
      name, the canonical basename, OR the canonical target resolved via
      trusted baseline `PATH` at startup (binding trusted-`PATH` aliases such
      as `PATH/vim -> /opt/editor`); `command-regex` deny matches requested bare
      name or canonical basename (operators needing alias-proof binary denial
      MUST use `command-path` / `command-path-regex`).
    - Every launch has an **effective canonical `cwd`** (canonical runtime
      `cwd` if supplied, else canonical startup `-C`). Under `--cd-constraint`
      or `cd-constraints`, that **effective launch directory** — including
      when `cwd` is omitted — MUST canonicalize at or below at least one
      canonicalized constraint root (effective launch-root restriction, not
      override-only; rejecting startup `-C` outside the root when `cwd` is
      omitted, and rejecting out-of-root symlinks). When neither `allow-cd` nor
      `cd-constraints` is configured on the grant, omitted `cwd` uses canonical
      startup `-C` while explicit runtime `cwd` overrides are rejected.
  - **Qualified direct Unix launch path (eliminating `portable-pty` spawn
    hazards):** Tier-2 live qualification on Linux `rustc 1.98.1` confirmed
    that `portable-pty 0.9.0`'s Unix `CommandBuilder::spawn_command`
    re-injects `SHELL` after `env_clear`, substitutes `$HOME` for invalid
    `cwd`, runs async-signal-unsafe `/dev/fd` enumeration post-fork (closing
    fds `> 2` including Rust's exec-error pipe), and relies on `execvp` whose
    `ENOEXEC` fallback runs `/bin/sh` on shebang-less files. On Unix, Intuitor
    MAY use `openpty` (or `portable-pty` solely for PTY pair allocation), MUST
    NOT call `portable-pty::SlavePty::spawn_command`, and MUST launch children
    via a qualified direct Unix launch path in `src/pty/platform/unix.rs`:
    pre-building exact `CString` `resolved_exec_path`, `argv`, `envp`, and
    `canonical_cwd` before `fork()`, using a `CLOEXEC` fixed-size
    `(phase, errno)` error pipe (where clean `0`-byte EOF establishes only that
    no setup/exec error was reported, NOT positive proof that `execve` ran),
    executing ONLY async-signal-safe syscalls post-fork (checked `setsid()`,
    checked `ioctl(TIOCSCTTY)`, checked `dup2`, checked `chdir` without `$HOME`
    fallback, `O_CLOEXEC` / `close_range` fd hygiene preserving `err_pipe_w`,
    and direct **`execve()`** with zero `ENOEXEC` shell fallback), and
    exhaustively handling handoff outcomes: complete `(phase, errno)` records
    reap and release `SessionSlotPermit` immediately (`pty_spawn_failed`);
    truncated/malformed records and caller cancellation transfer the child and
    permit cleanly to bounded cleanup; clean `0`-byte EOF checks non-blocking
    `waitid(WEXITED | WNOWAIT | WNOHANG)` to admit live children and legitimate
    fast normal exits (`CLD_EXITED`), while rejecting already-signaled
    (`CLD_KILLED`/`CLD_DUMPED`) deaths at handoff as
    `indeterminate_signal_at_launch` (`pty_spawn_failed`, no confirmed-exec
    claim or retained session; bounded owned-group cleanup before reap and
    permit release per the PTY handoff contract, retaining unresolved capacity
    as needed).
  - **Filesystem stability & trust limit:** Path-based `execve` assumes
    trusted `PATH` directories, the executable, its ancestors, and `cwd` are
    not concurrently replaced between resolution and `execve`. Launch-time
    confinement is **not** an OS sandbox: admitted programs run with Intuitor's
    host user authority.
  - **Runtime terminal capability toggles (degraded-terminal testing):**
    Because `libghostty-vt` does not read environment variables directly,
    Intuitor provides explicit server-default CLI/TOML flags and per-session
    `spawn_session` capability overrides to simulate less-capable terminals:
    - `kitty_graphics` (default `true`): `false` sets
      `set_kitty_image_storage_limit(0)` before consuming child output so Kitty
      graphics probes fail and no images are stored.
    - `kitty_keyboard` (default `true`): `false` suppresses Kitty keyboard
      query replies (`CSI ? ... u`) on `on_pty_write` and forces
      `KittyKeyFlags::DISABLED` on `key::Encoder`.
    - `color_depth` (`truecolor` | `color256` | `color16`, default
      `truecolor`): sets matching default `TERM`/`COLORTERM` (`xterm-256color`
      + `COLORTERM=truecolor`, `xterm-256color` with `COLORTERM` stripped, or
      `xterm` with `COLORTERM` stripped) and quantizes rasterized cell colors
      to the emulated depth so TUI fallback ladders (such as Agentmux and
      LitRPG) can be verified visually. The typed `term` spawn parameter is
      validated separately (`^[A-Za-z0-9._+-]{1,64}$`) and does not require an
      `env` grant, whereas `TERM`/`COLORTERM` passed inside `env` remain
      governed by the grant's environment policy.
  - **Process-group teardown scope & single deadline:** On Unix, children start
    in their own process group (`setsid()` in the direct launch path, giving
    positive `pgid = child_pid`). With process-wide `SIGCHLD = SIG_DFL` (no
    `SA_NOCLDWAIT`) and zero competing waits, one exclusive lifecycle owner per
    session performs non-blocking `waitid(..., WEXITED | WNOWAIT | WNOHANG)`,
    owned process-group cleanup, and `waitpid` reaping, while `SessionManager`
    externally enforces **one shared overall deadline**
    (`--shutdown-timeout-ms`, default `5000 ms`) and joins all session threads:
    - `SessionManager` wakes the lifecycle owner immediately. While `pgid` is
      still pinned (unreaped), the owner signals `killpg(pgid, signal)`
      (positive `pgid`, default `SIGTERM`) if the direct child is alive OR
      `GroupState` is `Occupied` or `Unknown`, escalates to
      `killpg(pgid, SIGKILL)` (`forced_kill = true`) if clearance cannot be
      positively confirmed within grace, reaps via `waitpid` (immediately
      invalidating `pgid` on reap or `ECHILD`), and exits. `SessionManager`
      triggers the reader/writer cancel pipe (aborting both `poll(2)` and
      blocked channel sends), closes owned PTY fds, and externally joins the
      lifecycle owner, reader, and VT worker threads within the deadline.
    - **Platform scope & truthful outcomes:** POSIX PGID signaling covers
      owned-group members and `waitpid` reaps the direct child. `GroupState`
      inspection failure/partial visibility is `Unknown` (never `Empty`), and
      `killpg == 0` is not proof of clearance. On any deadline expiry or
      unconfirmed clearance, teardown preserves actual `exit_status`,
      `reaped`, `forced_kill`, `ownership_lost`, `group_clearance`,
      `teardown_timed_out`, and `timed_out_components`; any unreaped child or
      unjoined helper retains exclusive cleanup ownership and its
      `SessionSlotPermit` (`unresolved_teardown_count`) past the deadline until
      verified completion or `ECHILD` invalidation. Isolate behind an internal
      `ProcessGroup` trait so Windows plugs in `CreateJobObjectW` cleanly later.

### Decision 7: Paths & Artifact Cache (`approots`)

- **Choice:** Use `approots 0.6` (`Resolver::new("intuitor")`) with declared
  environment overrides `INTUITOR_CACHE_DIRECTORY` and
  `INTUITOR_CONFIGURATION_DIRECTORY`, plus CLI flags `--cache-directory` and
  `--configuration-directory` (highest precedence).
- **Private tool-owned captures namespace & no-clobber publication:**
  `<cache_dir>/captures/` is a private, stable, tool-owned namespace (noting
  that an admitted same-user child process remains outside the OS sandbox
  guarantee). Before writing or evicting, verify `<cache_dir>/captures/` is
  NOT a symlink (`lstat` / `O_NOFOLLOW`), is owned by `geteuid()`, and has
  strictly private mode (`(mode & 0o077) == 0`, i.e., `0700`), rejecting
  redirected or unsafe pre-existing directories fail-closed. Serialize
  publication and eviction behind one in-process lock, create temp files
  exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600`) as
  `.intuitor-tmp-<uuid>.tmp`, publish with **no-clobber** semantics
  (`renameat2(RENAME_NOREPLACE)` / `link`+`unlink`, failing cleanly without
  overwriting an occupied final target), and confine `--cache-files-max`
  eviction strictly to regular files in `<cache_dir>/captures/` matching
  Intuitor's owned namespace `intuitor-<session_uuid_hex>-<seq>-<sha256_16hex>.<png|webp>`.

## Risks / Trade-offs

- **[Risk] `libghostty-vt-sys` Zig build requirement on CI, release, and local installs**
  -> Mitigation: Keep `default = ["runtime"]` so `cargo install intuitor`
  delivers full `libghostty-vt` support out of the box (documenting the local
  Zig 0.15.x prerequisite and shipping pre-built release binaries), keep
  `capture`, `configuration`, and `mcp` validation independently verifiable and
  Zig-free under `--no-default-features`, and own both
  `.github/workflows/tester.yaml` and `.github/workflows/releaser.yaml` with
  `mlugg/setup-zig@v2` covering QA, `package`, `publish-crates-io`, and
  `build-binaries`.
- **[Risk] Large full-screen screenshots or hostile Kitty PNGs exhaust memory or exceed MCP client payload limits**
  -> Mitigation: Enforce checked pre-allocation budgets in `LocalPngDecoder`
  and the CPU rasterizer (`--capture-bytes-max`, default `64 MiB` RGBA) plus
  bounded concurrent capture work; default `capture_screenshot` to
  `image_delivery = "file"` (private disk cache via `approots`); enforce
  `--inline-bytes-max` (default 512 KiB) on inline image blocks with an
  explicit typed error or fallback guidance; and support focused crops +
  retained-baseline diff short-circuit (`changed: false`).
- **[Risk] Bundled font licensing and binary size**
  -> Mitigation: Bundle DejaVu Sans Mono (Bitstream Vera license + public-domain
  DejaVu additions), preserve its copyright/license notice in
  `data/fonts/LICENSE-DejaVu.txt` and `LICENSE.txt`, and embed the four faces
  via `include_bytes!` (~1.3 MB raw, eliminating host font drift completely).
- **[Risk] Busy/animating TUIs (spinners, clocks) never reach quiescence**
  -> Mitigation: Every quiescence wait is strictly bounded by `timeout_ms` and
  returns the latest snapshot with `quiesced: false` (rather than failing
  hard) unless the caller explicitly calls `wait_for` with `condition = "quiet"`
  (which returns a structured timeout result with the current snapshot).
- **[Risk] Windows ConPTY behavioral differences when Windows support lands**
  -> Mitigation: Isolate PTY spawn, resize, signal, and process-tree teardown
  behind internal platform modules (`src/pty/platform/`); validate paths using
  platform-neutral canonicalization rules borrowed from `mcp-revolver`.

## Open Questions

1. **Color scheme consultation:** Align built-in terminal palette presets with
   Agentmux (`frontend@agentmux!rnd-main`) and LitRPG (`{frontend,tui,web}@litrpg`)
   once they return from holiday break.
