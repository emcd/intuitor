# Terminal Capture Specification

## Purpose

Defines Intuitor's isolated pure-Rust `TerminalFrame` IR, deterministic CPU
cell-grid rasterizer, configurable terminal color schemes, bounded Kitty
graphics extraction and 3-layer compositing, focused crops and retained-baseline
change detection, and private fail-closed disk artifact cache.

## Requirements

### Requirement: Pure-Rust TerminalFrame Intermediate Representation
The `capture` module SHALL define a pure-Rust `TerminalFrame` IR containing
grid dimensions (`cols`, `rows`), cell pixel metrics (`cell_width`,
`cell_height`), resolved viewport palette and default/effective foreground,
background, and cursor RGB colors, row-major cell data (grapheme cluster,
display width, resolved foreground/background/underline colors, style flags for
bold, italic, faint, blink, inverse, invisible, strikethrough, overline, and
underline variant), cursor state (visible, viewport `(x, y)`, visual style),
active selection spans, active buffer (`normal` or `alternate`), window title,
dirty row mask, and decoded Kitty graphics placements. The `capture` module
MUST compile and pass its unit tests under `--no-default-features` without
depending on `libghostty-vt`, `portable-pty`, or `rmcp`.

#### Scenario: Capture module rasterizes synthetic TerminalFrame without Zig
- **WHEN** `cargo nextest run --no-default-features` runs against `capture`
  unit tests using synthetic `TerminalFrame` fixtures
- **THEN** all rasterization, crop, diff, color-scheme, and encoder tests pass
  without building `libghostty-vt`

### Requirement: Deterministic CPU Cell-Grid Rasterization
The rasterizer SHALL render a `TerminalFrame` into an 8-bit RGBA pixel buffer
strictly on CPU with no GPU or display-server dependencies:
- **Bundled fallback font:** Embed the **DejaVu Sans Mono** monospace font
  family (Regular, Bold, Oblique, Bold-Oblique; Bitstream Vera / DejaVu
  public-domain license, chosen for broad Unicode coverage) directly via
  `std::include_bytes!` so screenshots are reproducible even on minimal
  headless systems without installed fonts.
- **Configurable font & size:** Allow overriding font file(s) and pixel size
  at startup; fail fast on unreadable or invalid font files.
- **Pixel-exact geometric primitives:** Render Unicode Box Drawing
  (`U+2500..=U+257F`), Block Elements (`U+2580..=U+259F`), and Braille
  Patterns (`U+2800..=U+28FF`) geometrically to exact cell pixel bounds so
  borders join cleanly without seams.
- **Visual fidelity:** Render bold, italic, faint (attenuated alpha/luminance),
  inverse (swapped fg/bg), invisible (hidden glyph), underline variants
  (single, double, curly, dotted, dashed), strikethrough, overline, wide
  double-column cells, selection highlights, and cursor shapes (block, bar,
  underline, hollow block).
- **Pre-allocation pixel/byte budgets & pre-extraction admission control:**
  - Before extracting heavy `TerminalFrame` image payloads from the VT worker,
    the capture pipeline SHALL acquire an `OwnedSemaphorePermit` from the
    bounded concurrency limiter (`capture_concurrency_max = 4`) with a bounded
    wait queue (`capture_queue_max = 16`, failing closed with
    `capture_resource_limit_exceeded` on queue overflow). The
    `OwnedSemaphorePermit` SHALL be moved into the `tokio::task::spawn_blocking`
    rasterization/encoding worker so even if the async MCP caller cancels or
    drops the request mid-flight, the permit remains held until the blocking
    worker completes and releases its buffers.
  - Before allocating the RGBA framebuffer, the rasterizer SHALL compute
    `pixel_width = crop_cols * cell_width`,
    `pixel_height = crop_rows * cell_height`, and
    `rgba_bytes = pixel_width * pixel_height * 4` using checked arithmetic
    (`checked_mul`). If `pixel_width > 16384`, `pixel_height > 16384`, or
    `rgba_bytes > --capture-bytes-max` (default `67108864` / 64 MiB), the
    rasterizer MUST refuse before allocating with a typed
    `capture_resource_limit_exceeded` error (reporting computed dimensions,
    required bytes, and active limit) without modifying or losing the PTY
    session.
- **Determinism:** Given identical `TerminalFrame`, font configuration, and
  color scheme, repeated rasterization and encoding MUST produce byte-identical
  PNG and lossless WebP outputs.

#### Scenario: Repeated captures of unchanged frame are byte-identical
- **WHEN** the same `TerminalFrame` is rasterized twice to PNG and twice to
  lossless WebP
- **THEN** the two PNG byte vectors are equal and the two WebP byte vectors are
  equal

#### Scenario: Cancelled concurrent captures keep permits held until blocking workers finish
- **WHEN** `capture_concurrency_max` captures are active on blocking workers
  and one async caller cancels mid-flight while additional capture requests
  arrive
- **THEN** the cancelled call's `OwnedSemaphorePermit` remains held inside its
  blocking worker until completion, keeping active extraction/rasterization
  strictly bounded and rejecting queue overflow with
  `capture_resource_limit_exceeded`

#### Scenario: Oversized raster canvas fails before allocation without losing session
- **WHEN** a `500x200` session configured with large font metrics requires more
  RGBA bytes than `--capture-bytes-max` and a caller requests an uncropped
  `capture_screenshot`
- **THEN** the rasterizer rejects the request before allocating the pixel
  buffer with `capture_resource_limit_exceeded`, writes no cache file, leaves
  the PTY session alive, and a subsequent focused `crop` capture on the same
  session succeeds

#### Scenario: Box-drawing border forms continuous pixel-aligned lines
- **WHEN** a frame contains a box-drawing rectangle (`┌──┐`, `│  │`, `└──┘`)
- **THEN** adjacent horizontal and vertical stroke pixels meet continuously at
  cell boundaries with zero 1-pixel gaps

### Requirement: Configurable Terminal Color Schemes with OSC Overrides
The capture subsystem SHALL ship named built-in terminal color schemes
(`default`, `tokyo-night`, `catppuccin-mocha`, `catppuccin-latte`,
`solarized-dark`, `solarized-light`, `gruvbox-dark`, `gruvbox-light`,
`monokai`, `contrast`) as embedded TOML files under `data/color-schemes/` and
SHALL load custom TOML color schemes defining top-level `name`, `foreground`,
`background`, `cursor`, optional `selection-foreground` / `selection-background`,
and a `[palette]` table naming all 16 ANSI color slots (`black`, `red`,
`green`, `yellow`, `blue`, `magenta`, `cyan`, `white`, `bright-black`,
`bright-red`, `bright-green`, `bright-yellow`, `bright-blue`,
`bright-magenta`, `bright-cyan`, `bright-white`) in strict lowercase `#rrggbb`
sRGB hex (`deny_unknown_fields`). Invalid or incomplete scheme files MUST fail
closed at load time. Runtime terminal OSC 4/10/11/12 overrides captured in
`TerminalFrame` SHALL take precedence over the configured default scheme for
the affected slots.

#### Scenario: Incomplete custom color scheme fails closed
- **WHEN** a custom TOML color scheme omits `palette.bright-cyan` or uses an
  invalid hex string
- **THEN** loading returns a typed configuration error without falling back
  silently

#### Scenario: Terminal OSC background override applies on top of scheme
- **WHEN** an application emits OSC 11 setting background to `#102030`
- **THEN** rendered background pixels use `#102030` while unmodified palette
  entries continue using the active color scheme

### Requirement: Kitty Graphics Protocol Extraction, Bounded Ingress, and Compositing
When the `runtime` feature is active, the VT extractor SHALL configure every
`libghostty-vt::Terminal` **before** spawning the child process or feeding any
child output bytes:
- Register an owned `png`-based `DecodePng` implementation via
  `set_png_decoder` (not relying on `libghostty-vt`'s defective
  `RustPngDecoder`). `DecodePng` MUST construct the decoder with
  `png::Decoder::new_with_limits(reader, png::Limits { bytes: 16 * 1024 * 1024 })`
  (bounding decoder scratch, decompression workspace, and ancillary chunk
  metadata) AND inspect the PNG IHDR header using checked arithmetic before
  allocating its output pixel buffer, rejecting images exceeding `4096` pixels
  on either axis or `16 MiB` decoded RGBA bytes (returning a decode rejection
  to `libghostty-vt` without panicking or terminating the session).
- Call `Terminal::set_apc_max_bytes_kitty(Some(4 * 1024 * 1024))` to bound
  per-APC Kitty protocol payload buffering inside `libghostty-vt`.
- Call `Terminal::set_kitty_image_from_file_allowed(false)`,
  `Terminal::set_kitty_image_from_temp_file_allowed(false)`, and
  `Terminal::set_kitty_image_from_shared_mem_allowed(false)` so only direct
  inline transmission (`t=d`) is permitted.
- Call `Terminal::set_kitty_image_storage_limit(limit)` with a bounded memory
  limit (default 64 MiB; `0` when Kitty graphics are disabled for the session).
- **Non-PNG, chunked, and compressed Kitty ingress bounds:** For direct raw
  RGB (`f=24`), raw RGBA (`f=32`), chunked multi-APC transmissions (`m=1`), and
  zlib-compressed payloads (`o=z`), implementation MUST verify upstream
  `libghostty-vt 0.2.2` pre-expansion intermediate bounds; any transmission
  mode lacking verified pre-expansion bounds MUST be guarded/rejected in
  Intuitor's VT ingress filter before forwarding to `vt_write` (enforcing
  `s, v <= 4096`, `s * v * bpp <= 16 MiB`, chunked accumulation cap `16 MiB`,
  and rejecting unbounded `o=z` decompression before expansion) without losing
  the session.

During snapshot extraction (gated behind the pre-extraction capture permit),
the extractor SHALL deduplicate decoded images by `image_id` into one shared
`Arc<KittyImageData>` per unique image (computing one SHA-256 content digest
per image), cap active placements per frame (`max_placements_per_frame = 256`),
clip placements against the effective crop viewport BEFORE any per-placement
work (zero intermediate scaled-image allocation; sampling directly into clipped
destination viewport pixels), and composite them in exact
`kitty::graphics::Layer` z-order:
1. Terminal default background
2. `BelowBg` (`z < i32::MIN / 2`)
3. Explicit non-default cell backgrounds
4. `BelowText` (`i32::MIN / 2 <= z < 0`)
5. Text glyphs and decorations
6. `AboveText` (`z >= 0`)

Within each layer, placements SHALL sort ascending by `(z, image_id)` with
alpha blending and viewport clipping.

#### Scenario: Inline Kitty PNG placement composites onto viewport pixels
- **WHEN** a terminal receives a Kitty graphics `a=T,f=100` PNG placement at
  `(col, row)` with `c=6,r=3`
- **THEN** the rasterized viewport contains the decoded image pixels scaled to
  the placement bounds at the corresponding cell pixel origin

#### Scenario: Repeated placements share one image allocation and clip before work
- **WHEN** a terminal displays 100 placements referencing the same Kitty
  `image_id` (including off-crop placements)
- **THEN** `TerminalFrame` stores one shared `Arc<KittyImageData>` buffer for
  that `image_id`, enforces `max_placements_per_frame`, and skips off-crop
  placements without allocating intermediate scaled buffers

#### Scenario: Oversized Kitty PNG and non-PNG inputs are rejected pre-expansion without losing session
- **WHEN** a child transmits either a Kitty PNG whose IHDR claims
  `20000x20000` pixels (or embeds oversized ancillary metadata) OR an oversized
  raw RGB/RGBA (`f=24`/`f=32`), chunked (`m=1`), or unbounded compressed
  (`o=z`) Kitty payload, and then prints normal text
- **THEN** the oversized input is rejected before unbounded allocation or
  expansion, the session remains alive, and subsequent text snapshots and
  screenshots succeed normally

#### Scenario: Kitty z-layers obey BelowBg, BelowText, and AboveText ordering
- **WHEN** a terminal displays a `z = -2000000000` image behind a cell with an
  explicit background color, a `z = -1` image behind text, and a
  semi-transparent `z = 1` image over text
- **THEN** the explicit cell background covers the `BelowBg` image, text glyphs
  draw cleanly over the `BelowText` image, and the `AboveText` image blends
  over the text glyphs

### Requirement: Focused Crops, Change Detection, and Frame Fingerprinting
The capture subsystem SHALL compute a deterministic SHA-256 `frame_hash` over
the canonical rendered state of the **effective requested region** (normalized
crop rect `{ col, row, width, height }` — or `{ 0, 0, cols, rows }` when
uncropped — plus `cols`, `rows`, `cell_width`, `cell_height`, active buffer,
`color_depth`, effective resolved palette and default/OSC fg/bg/cursor/selection
RGB colors, every in-region cell's grapheme/width/resolved colors/style flags,
in-region cursor/selection state, and every overlapping Kitty placement's
geometry, source rect, z-index, `image_id`, and decoded pixel SHA-256 digest),
as well as per-row canonical hashes (`row_hash`) incorporating the same row
cells, effective colors, cursor/selection overlap, and overlapping Kitty
placement digests.

The capture subsystem SHALL support:
- **Focused crops:** `rect { col, row, width, height }`, `rows { start, end }`,
  or `cursor_neighborhood { cols_radius, rows_radius }`, clamped or validated
  against viewport bounds and rendering only the cropped pixel region with
  exact crop coordinates in metadata. Because the normalized crop rect is part
  of `frame_hash`, changing `crop` always produces a distinct `frame_hash` and
  MUST NEVER suppress a requested new image even when `skip_if_unchanged = true`.
- **Retained-baseline change detection / diff mode:** Each session SHALL retain
  a bounded ring buffer of the most recent `16` captured baselines
  (`frame_hash`, normalized crop rect, viewport dimensions, and `row_hashes`).
  Given `since_frame_hash`:
  - If `since_frame_hash == current_frame_hash`: report `changed = false`,
    `baseline_known = true`, `dirty_rows = []`. When `skip_if_unchanged = true`,
    skip rasterization and image encoding entirely and omit image output while
    preserving full metadata.
  - If `since_frame_hash` matches a retained baseline with matching dimensions
    and normalized crop rect: report `changed = true`, `baseline_known = true`,
    and compute exact `dirty_rows` (viewport row indices where `row_hash`
    differs between the retained baseline and the current frame, accurately
    handling multi-step `A -> B -> C` transitions).
  - If `since_frame_hash` is unknown/evicted (stale) or dimensions/crop differ:
    report `changed = true`, `baseline_known = false`, and conservatively list
    **all** rows in the active viewport/crop in `dirty_rows`.
  - When `since_frame_hash` is omitted: report `changed = true`,
    `baseline_known = false`, and list all rows in the active viewport/crop in
    `dirty_rows`.

#### Scenario: Unchanged frame short-circuits rasterization
- **WHEN** a caller requests a capture with `since_frame_hash` matching the
  current `frame_hash` for the same crop and `skip_if_unchanged = true`
- **THEN** the response reports `changed = false`, `baseline_known = true`,
  `dirty_rows = []`, emits no image file or inline image block, and preserves
  full metadata

#### Scenario: Changing crop never suppresses a requested new image
- **WHEN** a caller captures crop A obtaining `frame_hash = H_A`, then requests
  crop B on the unchanged terminal with `since_frame_hash = H_A` and
  `skip_if_unchanged = true`
- **THEN** crop B yields a distinct `frame_hash != H_A`, reports
  `changed = true`, and renders the requested crop B image

#### Scenario: Retained baseline computes exact multi-step diff and stale baseline falls back safely
- **WHEN** terminal state transitions `A -> B -> C` (changing row 2 in B and
  row 5 in C) and a caller queries C with `since_frame_hash = H_A`
- **THEN** when `H_A` is still in the 16-entry ring, the response reports
  `changed = true`, `baseline_known = true`, and `dirty_rows = [2, 5]`; when an
  evicted/unknown hash is passed, it reports `changed = true`,
  `baseline_known = false`, and all viewport rows in `dirty_rows`

#### Scenario: Same-placement changed Kitty pixels invalidate frame hash and dirty rows
- **WHEN** a child replaces the pixel bytes of an existing Kitty `image_id` at
  the same cell placement covering rows 3..=5
- **THEN** `frame_hash` changes and `dirty_rows` includes rows `[3, 4, 5]`

#### Scenario: Cursor neighborhood crop produces exact sub-image dimensions
- **WHEN** a caller requests `cursor_neighborhood { cols_radius: 10, rows_radius: 3 }`
  on an `80x24` viewport with cell size `10x19` and cursor at `(40, 12)`
- **THEN** the output image covers columns `30..=50` (21 cols = 210 px) and
  rows `9..=15` (7 rows = 133 px) and metadata reports the exact crop rect

### Requirement: Managed Disk Artifact Cache
The cache manager SHALL treat `<cache_dir>/captures/` as a **private, stable,
tool-owned captures namespace** (noting that an admitted same-user child
process remains outside the OS sandbox guarantee) and SHALL enforce the
following safety and retention invariants when writing rendered PNG or WebP
images to disk:
- Serialize all publication and eviction operations behind one in-process
  mutex.
- Before creating or using `<cache_dir>/captures/`, verify directory safety on
  Unix: reject any symlink at `<cache_dir>/captures` (`lstat` / `O_NOFOLLOW`),
  verify ownership (`st_uid == geteuid()`), and verify strictly private mode
  (`(st_mode & 0o077) == 0`, i.e., `0700`); if a pre-existing directory fails
  symlink, ownership, or permission checks, fail closed with `capture_failed`
  without writing or evicting. When absent, create `<cache_dir>/captures/`
  lazily with mode `0700`.
- Create temporary files exclusively inside the verified captures directory
  (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0600`) under managed temp
  name `.intuitor-tmp-<uuid>.tmp`, unlinking the temporary file on any
  write/encode/publish error so no partial files remain.
- Publish the finalized file into Intuitor's managed filename namespace
  `intuitor-<session_uuid_hex>-<seq>-<sha256_16hex>.<png|webp>` using
  **no-clobber publication** (`renameat2(RENAME_NOREPLACE)` / `link`+`unlink`):
  if the final target filename is already occupied, fail closed with
  `capture_failed`, unlink only the temporary file, and leave the pre-existing
  file untouched.
- Return the canonical path, MIME type, byte length, and SHA-256 hash.
- Enforce `--cache-files-max` by evicting only the oldest regular files inside
  the verified `<cache_dir>/captures/` directory matching Intuitor's owned
  managed final filename pattern `intuitor-<session_uuid_hex>-<seq>-<sha256_16hex>.(png|webp)`
  (never following symlinks and never deleting subdirectories or unrelated
  files).

#### Scenario: Cache enforces `--cache-files-max` retention bound without touching foreign files
- **WHEN** `--cache-files-max` is `3`, a foreign file `notes.txt` exists in the
  verified `0700` captures directory, and 4 distinct screenshots are written
- **THEN** the captures directory retains the 3 newest managed screenshots plus
  `notes.txt` untouched, evicts only the oldest managed capture file, and
  stores capture files with mode `0600` on Unix

#### Scenario: Redirected or unsafe pre-existing captures directory is rejected
- **WHEN** `<cache_dir>/captures` is a symlink pointing elsewhere OR is a
  pre-existing directory with mode `0777`
- **THEN** the cache manager fails closed with `capture_failed` without
  following the symlink, writing any file, or evicting any file

#### Scenario: Occupied final filename is never clobbered
- **WHEN** the target managed capture filename already exists on disk when
  publication runs
- **THEN** no-clobber publication refuses to overwrite the existing file,
  unlinks only the exclusive temporary file, and returns `capture_failed`

### Requirement: Windows Managed Disk Artifact Cache Privacy and Reparse-Point Safety
On Windows, `ArtifactCache` SHALL assume stable trusted parent directories
above `<cache_dir>/captures/` (matching Unix cache trust scope) and enforce
explicit owner-bound (`TokenUser`, never silently inheriting a divergent
`TokenOwner` such as `BUILTIN\Administrators`), protected owner-only ACL
privacy on both the captures directory and every created capture file,
reparse-point rejection, exclusive temp-file creation, and no-clobber
publication parity on `<cache_dir>/captures/`:
- Before creating or using `<cache_dir>/captures/`, reject any NTFS reparse
  point (`FILE_ATTRIBUTE_REPARSE_POINT`, covering both symlinks and NTFS
  directory junctions) at `<cache_dir>/captures`, failing closed with
  `capture_failed` without writing or evicting.
- When `<cache_dir>/captures/` does not exist, create it lazily via
  `CreateDirectoryW` with a `SECURITY_ATTRIBUTES` descriptor explicitly binding
  BOTH owner SID (`SetSecurityDescriptorOwner(..., token_user_sid, FALSE)`) AND
  a protected DACL (`SE_DACL_PROTECTED`, blocking inherited parent permissions)
  containing a single `ACCESS_ALLOWED_ACE_TYPE` with
  `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` granting `FILE_ALL_ACCESS`
  strictly to `TokenUser`, and immediately verify the created directory's owner
  SID and protected DACL before first use.
- When `<cache_dir>/captures/` already exists (and immediately after creation),
  query its owner SID, security descriptor control, and DACL
  (`GetNamedSecurityInfoW` and `GetSecurityDescriptorControl`) and fail closed
  with `capture_failed` unless:
  1. Owner SID equals `TokenUser`;
  2. Security descriptor control has `SE_DACL_PROTECTED` set (refusing any
     unprotected pre-existing directory that could inherit later parent grants);
  3. DACL is non-NULL; and
  4. Every ACE in the DACL is an explicitly recognized safe form — ONLY
     `ACCESS_ALLOWED_ACE_TYPE` whose trustee SID equals `TokenUser` (or
     `ACCESS_DENIED_ACE_TYPE`), failing closed on any foreign grant SID or any
     unrecognized/unsupported ACE type (such as
     `ACCESS_ALLOWED_OBJECT_ACE_TYPE`, `ACCESS_ALLOWED_CALLBACK_ACE_TYPE`,
     `ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE`, or
     `ACCESS_ALLOWED_COMPOUND_ACE_TYPE`).
- Create temporary files exclusively via `CreateFileW` with
  `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT` and an explicit
  `SECURITY_ATTRIBUTES` binding BOTH owner SID (`TokenUser`) AND protected
  current-user-only DACL (`SE_DACL_PROTECTED`), verifying the created file
  handle's owner SID and protected DACL via `GetSecurityInfo` before publishing
  into Intuitor's managed filename namespace using atomic no-clobber hard-link
  publication (`fs::hard_link` + unlink temp), and evicting only excess managed
  capture regular files matching Intuitor's owned filename pattern.

#### Scenario: NTFS junction at Windows captures directory is rejected fail-closed
- **WHEN** `<cache_dir>/captures` is an NTFS directory junction pointing to
  another directory on Windows
- **THEN** `ArtifactCache::store` fails closed with `capture_failed` without
  following the junction, writing any file, or evicting any file

#### Scenario: Unprotected, foreign-ACE, or unsupported-grant-ACE pre-existing directory is rejected
- **WHEN** `<cache_dir>/captures` already exists with an unprotected DACL
  (`SE_DACL_PROTECTED` unset), OR grants access to `Everyone`/`BUILTIN\Users`,
  OR contains an unsupported grant ACE type (such as a callback or object ACE)
- **THEN** `ArtifactCache::store` fails closed with `capture_failed` without
  writing or evicting any file

#### Scenario: Published Windows capture files carry protected owner-only ACLs and never clobber
- **WHEN** `ArtifactCache::store` publishes a screenshot in a verified private
  Windows `<cache_dir>/captures/` directory
- **THEN** the published capture file has a protected (`SE_DACL_PROTECTED`)
  owner-only DACL granting access strictly to the current user SID, and a
  subsequent store targeting the same occupied filename fails closed with
  `capture_failed` without modifying the existing file
