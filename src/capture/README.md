# Capture Subsystem

Pure-Rust terminal frame intermediate representation (`TerminalFrame`),
focused crop geometry, canonical SHA-256 frame/row fingerprinting with a
16-entry retained baseline ring, strict `[palette]` TOML color schemes,
embedded DejaVu Sans Mono fonts (`fontdue`), pixel-exact geometric box-drawing
/ block / Braille rendering, 3-layer Kitty graphics compositing, deterministic
PNG / lossless WebP encoding, pre-extraction capture admission control, and
private managed disk caching.

On Unix, `<cache_dir>/captures/` enforces `0700` owner-only directories,
`O_NOFOLLOW` `0600` exclusive temp files, and atomic no-clobber hard-link
publication. On Windows (`src/capture/cache_win.rs`), the cache rejects NTFS
reparse points (symlinks and directory junctions) and enforces explicit
`TokenUser` owner binding, `SE_DACL_PROTECTED`, non-NULL DACLs, and strict
ACE-type allowlisting on both the captures directory and every created capture
file.

**Isolation invariant:** `src/capture` MUST NOT import from `crate::vt`,
`crate::pty`, `crate::mcp`, `libghostty-vt`, `portable-pty`, or `rmcp`. It
always builds and passes its unit suite under `--no-default-features` without
Zig.
