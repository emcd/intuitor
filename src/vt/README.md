# VT Subsystem (`runtime` feature)

Adapts `libghostty-vt` (`Terminal`, `RenderState`, `RowIterator`,
`CellIterator`, `kitty::graphics`, `key::Encoder`, `mouse::Encoder`, `focus`)
into Intuitor's pure-Rust `capture::TerminalFrame` IR.

Enforces pre-output hardening (`set_png_decoder` with owned `png::Limits` and
checked IHDR bounds, `set_apc_max_bytes_kitty`, disabling file/temp/shm Kitty
media, bounded storage limit), guards non-PNG / chunked / compressed Kitty
ingress before expansion, and implements runtime capability toggles
(`kitty_graphics`, `kitty_keyboard`, `color_depth`).
