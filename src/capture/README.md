# Capture Subsystem

Pure-Rust terminal frame intermediate representation (`TerminalFrame`),
focused crop geometry, canonical SHA-256 frame/row fingerprinting with a
16-entry retained baseline ring, strict `[palette]` TOML color schemes,
embedded DejaVu Sans Mono fonts (`fontdue`), pixel-exact geometric box-drawing
/ block / Braille rendering, 3-layer Kitty graphics compositing, deterministic
PNG / lossless WebP encoding, pre-extraction capture admission control, and
private managed disk caching.

**Isolation invariant:** `src/capture` MUST NOT import from `crate::vt`,
`crate::pty`, `crate::mcp`, `libghostty-vt`, `portable-pty`, or `rmcp`. It
always builds and passes its unit suite under `--no-default-features` without
Zig.
