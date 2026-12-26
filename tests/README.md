# Intuitor Test Suite

Tests are organized by capability under public crate contracts:

- `tests/unit/` — Fast, hermetic tests that run under `--no-default-features`
  (no Zig, no live PTY processes) as well as default features: configuration,
  confinement policies, capture IR/rasterizer/diff/cache, and MCP schemas and
  envelope validation.
- `tests/integration/` — `#[cfg(feature = "runtime")]`-gated tests exercising
  real OS PTYs, qualified Unix `execve` launch invariants, process-group
  teardown, `libghostty-vt` Kitty/keyboard/mouse/focus handling, and end-to-end
  stdio JSON-RPC MCP sessions.
- `tests/data/` — Small, reviewable static fixtures when needed.

Run both legs locally with:

```bash
cargo nextest run --no-default-features --locked --config-file .auxiliary/configuration/nextest.toml
cargo nextest run --locked --config-file .auxiliary/configuration/nextest.toml
```
