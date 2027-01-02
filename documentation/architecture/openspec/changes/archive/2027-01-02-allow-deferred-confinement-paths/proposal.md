## Why

In `intuitor 0.2.0`, path-bearing confinement targets (`command-path` on
`[[allow-commands]]`/`[[deny-commands]]` and `--cd-constraint`/`cd-constraints`)
eagerly run `fs::canonicalize` at server startup and exit non-zero whenever a
configured target does not yet exist on disk. In real development workflows
(fresh checkouts or after `cargo clean`), target executables like
`target/debug/my-tui` and scratch working directories churn continuously and do
not exist before MCP initialization.

In addition, v1 exposed four separate command selectors (`command`,
`command-path`, `command-regex`, `command-path-regex`) across TOML and CLI.
Regex-matching on filesystem paths introduces severe cross-platform hazards
(Windows backslash separators, Unicode/NTFS folding pitfalls, and silent
policy widening), which is why Intuitor already uses exact roots rather than
regexes for `--cd-constraint`. Because Intuitor is pre-1.0, this change both
eliminates the startup showstopper and simplifies command confinement to exact
literals/constraints matching the `--cd-constraint` model.

## What Changes

- **BREAKING** Remove `command-path`, `command-path-regex`, and `command-regex`
  from `[[allow-commands]]` and `[[deny-commands]]`, and remove CLI
  `--command-path-regex` and `--command-regex` (rejected cleanly by `clap` and
  TOML `deny_unknown_fields` with no compatibility aliases).
- Unify bare and path-bearing command literals under required `command` (TOML
  `[[allow-commands]]` / `[[deny-commands]]`) and a new repeatable CLI flag
  `--command-constraint <CMD_OR_PATH>` (mutually exclusive with
  `--allow-command`, mirroring `--cd-constraint` / `--allow-cd`), dispatching
  unambiguously on whether the literal contains a path separator (no separator
  = exact bare trusted-`PATH` command; path separator = exact startup-anchored
  path-bearing executable).
- Allow path-bearing `command` / `--command-constraint` targets and
  `--cd-constraint` / `cd-constraints` directories to reference not-yet-existing
  targets at startup instead of failing server initialization: validate
  original path components forward before any collapsing join or whole-path
  canonicalization while preserving native OS `..` resolution, distinguish
  absent entries (`NotFound`) from dangling symlinks/junctions (rejected at
  startup), canonicalize the longest existing directory prefix, and append the
  literal missing tail without following uncreated symlinks.
- Extend deferred deny resolution to both `[[deny-commands]]` `command` and
  `cd-constraints` (with descendants) across both startup-anchored and
  startup-joined configured spellings, verifying absence by prefix and failing
  closed on indeterminate lookup or Windows `FileIdInfo` errors while keeping
  allow anchors frozen.
- Keep startup `-C` (`--cd`/`--cwd`) required to exist and canonicalize as a
  directory at startup, and preserve fail-closed verification at
  `spawn_session` time.

### Non-Goals

- Backwards-compatibility aliases or custom migration parsers for removed
  pre-1.0 `command-path`, `command-path-regex`, `command-regex`,
  `--command-path-regex`, or `--command-regex` options.
- Regex matching on command names or executable paths (regexes remain scoped
  strictly to non-path strings: `arguments-regex`, `argument-regex`, and
  `envvar-regex`).
- Relaxing runtime fail-closed `spawn_session` verification (missing targets,
  non-executable files, non-PE Windows files, symlink/junction escapes, and
  Windows case-sensitive NTFS checks remain enforced).
- Equating independent Unix hardlinks by inode/device during canonical path
  comparison (out of scope on Unix; Windows retains `FileIdInfo` identity
  checks).
- Allowing `..` traversal across non-existent path components or dangling
  symlinks/junctions at startup.

## Capabilities

### New Capabilities

<!-- None: modifies existing execution confinement policy and CLI grammar. -->

### Modified Capabilities

- `cli-and-configuration`: Drop `command-path`, `command-path-regex`, and
  `command-regex` (`--command-path-regex`, `--command-regex`) in favor of
  unified literal `command` and repeatable CLI `--command-constraint`, and
  allow not-yet-existing path-bearing command and directory constraints at
  startup via forward-validated longest-existing-ancestor canonicalization
  with fail-safe deferred deny semantics.

## Impact

- **Code:** `src/configuration/cli.rs`, `src/configuration/file.rs`,
  `src/configuration/confinement.rs`, `src/configuration/confinement_compile.rs`,
  `src/configuration/confinement_win.rs`,
  `src/configuration/confinement_win_regex.rs` (remove unused allow-side
  command regex machinery), `src/mcp/server.rs`,
  `tests/unit/configuration*.rs`, `tests/integration/mcp_stdio.rs`, and
  `tests/integration/pty_windows.rs`.
- **Docs:** `README.md`, `documentation/usage.md`, and `CHANGELOG.md`.
- **Breaking pre-1.0 change:** Removes `command-path`, `command-path-regex`,
  `command-regex`, `--command-path-regex`, and `--command-regex`; configs and
  invocations use `command` / repeatable `--command-constraint` (or
  `--allow-command`) instead.
