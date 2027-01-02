# CLI and Configuration Specification

## Purpose

Defines Intuitor's CLI grammar, `approots`-backed configuration and cache directory
discovery, strict TOML configuration decoding, fail-closed execution confinement
policy evaluation, and pure `stdout`/`stderr` diagnostics isolation.

## Requirements

### Requirement: CLI Invocation, Subcommand, and Option Grammar
The `intuitor` CLI SHALL serve the MCP stdio server via `intuitor [options]` or
the explicit subcommand alias `intuitor serve [options]`, and SHALL use
`kebab-case` option names with noun-modifier ordering:
- `--sessions-max <N>` (default: `16`, minimum: `1`)
- `--cache-directory <PATH>` (optional override for screenshot artifact cache)
- `--configuration-directory <PATH>` (optional override for config root)
- `--config <PATH>` (optional explicit TOML configuration file path)
- `--font-path <PATH>` (optional override for primary monospace font file)
- `--font-size <PX>` (default: `16.0`, finite positive range `[6.0, 96.0]`)
- `--color-scheme <NAME_OR_PATH>` (default: `default`)
- `--color-depth <truecolor|color256|color16>` (default: `truecolor`)
- `--disable-kitty-graphics` (default: `false`; disables Kitty graphics storage
  and responses on spawned terminals)
- `--disable-kitty-keyboard` (default: `false`; suppresses Kitty keyboard
  protocol queries and disables Kitty key encoding)
- `--inline-bytes-max <BYTES>` (default: `524288`, minimum: `1024`)
- `--capture-bytes-max <BYTES>` (default: `67108864` / 64 MiB decoded RGBA raster budget, minimum: `1048576`)
- `--cache-files-max <N>` (default: `256`, minimum: `1`)
- `--shutdown-timeout-ms <MS>` (default: `5000`, minimum: `100`)
- `--log-level <error|warn|info|debug|trace>` (default: `warn`)
- `--log-file <PATH>` (optional log destination alongside `stderr`)

#### Scenario: Default CLI invocation starts stdio MCP server
- **WHEN** the operator invokes `intuitor` or `intuitor serve` with no flags
- **THEN** the server resolves `sessions_max = 16`, `font_size = 16.0`,
  `color_scheme = "default"`, `inline_bytes_max = 524288`,
  `capture_bytes_max = 67108864`, `cache_files_max = 256`,
  `shutdown_timeout_ms = 5000`, and `log_level = warn`

#### Scenario: Invalid numeric bounds rejected at startup
- **WHEN** the operator passes `--sessions-max 0`, `--font-size 0`, or
  `--shutdown-timeout-ms 10`
- **THEN** the CLI exits non-zero at startup with a diagnostic on `stderr`
  without writing to `stdout`

### Requirement: Directory Discovery via approots and Configuration Precedence
The server SHALL resolve its cache and configuration directories using
`approots` (`Resolver::new("intuitor")`) with the following precedence from
highest to lowest:
1. Explicit CLI flag (`--cache-directory`, `--configuration-directory`)
2. Declared environment variable (`INTUITOR_CACHE_DIRECTORY`,
   `INTUITOR_CONFIGURATION_DIRECTORY`)
3. Platform-standard user directory resolved by `approots`
   (`DirectoryClass::Cache`, `DirectoryClass::Configuration`)

Configuration values from a TOML file (`<config-dir>/intuitor.toml` or
`--config <PATH>`) SHALL be decoded strictly (`deny_unknown_fields`), with CLI
flags overriding TOML values. An explicit `--config <PATH>` that does not exist
MUST fail fast at startup; an absent default `<config-dir>/intuitor.toml` SHALL
use defaults cleanly.

#### Scenario: Explicit CLI flag overrides environment and platform defaults
- **WHEN** `INTUITOR_CACHE_DIRECTORY=/env/cache` is set and the operator passes
  `--cache-directory /cli/cache`
- **THEN** the resolved cache directory is `/cli/cache`

#### Scenario: Unknown key in TOML configuration fails fast at startup
- **WHEN** the operator loads a TOML config containing an unrecognized key
  `max_sessions = 8`
- **THEN** the CLI exits non-zero at startup naming the rejected key on `stderr`

### Requirement: Execution Confinement Policies and Startup Validation
The server SHALL operate **fail-closed (default-deny)** for runtime
`spawn_session` requests. Starting the server with zero allow grants (including
bare invocation or a configuration containing only `[[deny-commands]]` entries)
SHALL succeed at startup so read-only tools such as `help` and `list_sessions`
remain callable, and every `spawn_session` request MUST be rejected at runtime
with `confinement_denied` (there is no standalone blacklist-only mode).

**Single-complete-grant authorization and global deny precedence:**
A `spawn_session` request SHALL be authorized **if and only if**:
1. **No** `[[deny-commands]]` entry matches the request (global deny
   precedence, evaluated before all allow grants), **AND**
2. **At least one single complete grant** simultaneously authorizes all four
   request dimensions (`command`, `args`, `cwd`, and runtime `env`):
   - Either the **CLI grant** as a unit (active only when `--allow-command` or
     `--command-constraint` is set, paired exclusively with the CLI's own
     `args`, `cd`, and `env` flags), **OR**
   - A single self-contained **`[[allow-commands]]` entry** whose command,
     argument, working-directory, and environment predicates ALL authorize the
     request (omitted predicates on a TOML allow entry default to disabled and
     MUST NOT inherit permissive CLI flags).

Two partial grants MUST NEVER be combined to authorize a single request.

**Exact matching subjects, quantifiers, and executable binding:**
- **Command matching and executable binding:**
  - Empty `command` or any NUL byte MUST be rejected.
  - A **bare command** (containing no path separator, and on Windows containing
    no drive prefix such as `C:` or `C:foo`) SHALL resolve solely against
    **absolute** existing directory entries in the server's trusted baseline
    `PATH` (ignoring empty entries and all relative entries such as `"."`,
    `"bin"`, or `"../bin"`, ignoring caller `cwd`, and NEVER consulting runtime
    `env.PATH`), canonicalize to an existing executable file, and pass that
    **resolved absolute executable path** to Intuitor's direct launch path
    (Unix `execve` or Windows `CreateProcessW`) so launch is unaffected by
    child `cwd` or runtime `PATH` changes. If no executable is found in any
    absolute entry of trusted baseline `PATH` (or baseline `PATH` is
    absent/empty), the spawn MUST fail before exec without fallback.
  - A **path-bearing command** (containing `/` on Unix, or `/` or `\` on
    Windows) SHALL resolve relative paths against the single canonicalized
    effective `cwd` (below), canonicalize to an existing executable file, and
    fail closed if resolution fails. On Windows, drive-relative paths lacking a
    root separator (`<Drive>:<non-separator>`, e.g., `C:foo`) AND root-relative
    paths lacking a drive or UNC prefix (`\dir`, `/dir`) MUST be rejected
    fail-closed with `confinement_denied` (never treated as bare and never
    resolved against ambient per-drive `cwd` or ambient current drive).
  - **UTF-8 representability:** If any canonicalized executable path or
    canonicalized `cwd` cannot be represented as valid UTF-8 when evaluated
    against policy rules, the request MUST fail closed with
    `confinement_denied` (never lossy conversion).
  - **Exact-only unified command selectors (shell-like literal dispatch):**
    - `command` (required on TOML `[[allow-commands]]` / `[[deny-commands]]`)
      and repeatable CLI `--command-constraint <CMD_OR_PATH>`: accepts either a
      bare command name OR a path-bearing literal, dispatched unambiguously by
      path separator (just like a shell):
      - Without a path separator: validated as a non-empty bare literal
        (rejecting NUL bytes, Windows drive-relative prefixes such as `C:foo`,
        and reserved Win32 device names at startup).
      - With a path separator: validated as valid UTF-8 without NUL bytes and
        rejecting Windows drive-relative (`C:foo`), Windows root-relative
        without drive/UNC prefix (`\dir`, `/dir`), and Win32 device/reserved
        paths; relative literals anchor against canonicalized startup `-C`.
        Startup resolution MUST validate original path components **forward**
        before any collapsing join or whole-path canonicalization while
        retaining the original prefix spelling for native OS `..` resolution
        (so Windows lexical `..` collapsing cannot bypass missing-segment or
        non-directory checks, Windows junctions under `link\..` resolve to the
        native original-prefix parent rather than jumping to another drive, and
        Unix `link/..` preserves native symlink-parent traversal): every
        traversed existing prefix MUST resolve to a directory before accepting
        `..` or descending, `..` in any missing tail MUST fail startup,
        existing dangling symlinks or dangling NTFS junctions at either
        ancestor or leaf MUST be distinguished from absent entries via symlink
        metadata and rejected at startup, indeterminate metadata errors
        (`PermissionDenied`, `ELOOP`, `NotADirectory`) MUST fail closed at
        startup, and genuinely absent (`NotFound`) entries SHALL anchor to the
        canonicalized longest existing directory prefix plus the literal
        missing tail without following uncreated symlinks. At `spawn_session`
        time, the target MUST exist, canonicalize cleanly, and match the
        anchored canonical path (failing closed when missing or redirected by a
        symlink/junction outside the anchored path).
    - CLI `--allow-command` and repeatable `--command-constraint` are mutually
      exclusive (`--allow-command` authorizes both bare requests resolved via
      trusted baseline `PATH` and canonicalized path-bearing requests, subject
      to `[[deny-commands]]`; repeatable `--command-constraint` forms a
      disjunction across the supplied literals).
    - Removed command selectors (`command-path`, `command-path-regex`,
      `command-regex`, `--command-path-regex`, `--command-regex`) MUST NOT be
      accepted; `clap` and TOML `deny_unknown_fields` reject them at startup.
  - **Allow vs. deny command matching & narrowed anti-alias coverage:**
    - On **allow grants**:
      - A bare literal (`command` / `--command-constraint` without a separator)
        matches **only** bare command requests (so bare `command = "vim"` NEVER
        matches `./vim` or `/tmp/vim`).
      - A path-bearing literal (`command` / `--command-constraint` with a
        separator) matches **only** canonicalized path-bearing requests against
        the frozen startup-anchored canonical path.
    - On **`[[deny-commands]]`**:
      - A bare `command` literal matches if (a) the requested bare name equals
        the literal, OR (b) the canonical executable's basename equals the
        literal, OR (c) the literal resolves via trusted baseline `PATH` at
        startup to the same canonical executable path as the request
        (deliberately binding trusted-`PATH` symlink aliases such as
        `PATH/vim -> /opt/editor` even when invoked as `/opt/editor`).
      - A path-bearing `command` literal matches against the canonical resolved
        executable path (covering both path-bearing requests and bare requests
        resolving to that canonical path), checking both the startup-anchored
        canonical target and the current canonicalized target of both the
        anchored path and the startup-joined configured spelling when they
        exist on disk. Runtime lookup MUST verify genuine absence by walking
        prefixes forward with symlink metadata (never treating whole-path
        `symlink_metadata` `NotFound` as absent when an intermediate component
        is a dangling link). If runtime lookup for either spelling fails for
        any indeterminate/non-absent reason (dangling intermediate or leaf
        link, `PermissionDenied`, `ELOOP`, `NotADirectory`, non-UTF-8 canonical
        target, Windows non-round-tripping/device target, or Windows
        present-target `FileIdInfo` error), the deny path predicate MUST fail
        closed as matched rather than silently disabling denial (so a
        command-only deny rule with an indeterminate path denies all requests,
        while a multi-predicate deny rule denies all requests matching its
        remaining predicates). On Unix, canonical path matching resolves
        symlinks only and does NOT equate independent hardlinks by
        inode/device; on Windows, tri-state `FileIdInfo` additionally covers
        NTFS hardlinks.
  - **Qualified launch & filesystem stability assumption:** On Unix, Intuitor
    launches the resolved canonical executable directly via `execve` (zero
    `ENOEXEC` shell fallback, zero implicit `SHELL` injection, zero `$HOME` cwd
    substitution, zero post-fork unsafe `/dev/fd` work); on Windows, Intuitor
    launches verified native PE executables directly via `CreateProcessW`
    (zero implicit `cmd.exe` dispatch). Because launch binds by pathname rather
    than open file descriptor, passing the resolved verified executable path
    and verified `cwd` additionally assumes that the trusted executable, its
    ancestor directories, and the resolved `cwd` are not concurrently replaced
    between policy evaluation and launch, and for deferred missing anchors,
    trusts whoever can create or populate those paths between server startup
    and launch. Operators defending against untrusted local writers MUST ensure
    trusted `PATH` directories, allowed parent directories, and checkout roots
    are not writable by untrusted actors.
- **Working directory (`-C`/`--cd`/`--cwd`, `--allow-cd`, `--cd-constraint`):**
  - Startup `-C` MUST exist, be a directory, and canonicalize at startup.
  - Every spawn has an **effective canonical `cwd`**: if runtime `cwd` is
    supplied on `spawn_session`, it MUST exist, be a directory, and
    canonicalize cleanly (any non-existent path, non-directory, broken symlink,
    NUL byte, non-UTF-8 canonical path, Windows drive-relative or root-relative
    path, or failed canonicalization MUST fail closed with `confinement_denied`
    before exec); if runtime `cwd` is omitted, the effective canonical `cwd` is
    the canonicalized startup `-C` directory.
  - `--allow-cd` and repeatable `--cd-constraint <PATH>` (mutually exclusive;
    and equivalently `allow-cd` / `cd-constraints` on `[[allow-commands]]`)
    govern the effective launch directory; relative constraint paths anchor
    against canonicalized startup `-C` using the same forward component
    validation as path-bearing `command` literals. If a constraint directory
    exists at startup, it MUST be a directory and canonicalize cleanly
    (existing non-directory targets and dangling symlinks/junctions MUST fail
    startup); if a constraint directory is genuinely absent (`NotFound`),
    startup SHALL succeed by canonicalizing its longest existing directory
    prefix (rejecting non-directory ancestors, non-existent roots/drives,
    dangling links, indeterminate metadata errors, or `..` components
    traversing missing segments) and appending the literal missing tail without
    following uncreated symlinks.
  - **Effective launch-root restriction under `--cd-constraint` /
    `cd-constraints` (not override-only):** On **allow grants**, the
    **effective canonical `cwd`** — whether supplied explicitly via runtime
    `cwd` OR defaulted from startup `-C` when `cwd` is omitted — MUST
    canonicalize to an existing directory **at or below** (exact match or
    strict path-component descendant of) at least one frozen startup-anchored
    constraint root. Thus if startup `-C` lies outside the constraint root(s),
    omitting `cwd` MUST be rejected with `confinement_denied`, and any symlink
    (or Windows NTFS junction) inside an allowed root whose canonical target
    resolves outside all granted roots MUST be rejected with
    `confinement_denied`.
  - **Deferred deny `cd-constraints` containment:** On **`[[deny-commands]]`**,
    a `cd-constraints` predicate matches when `effective_cwd` is at or below
    the startup-anchored root OR at or below the current canonicalized target
    (including descendants) of either the anchored root or the startup-joined
    configured spelling when present on disk, preserving conjunction with the
    deny rule's other predicates. Runtime lookup MUST verify genuine absence by
    walking prefixes forward with symlink metadata on both spellings; if
    runtime resolution of either spelling fails for any indeterminate/non-absent
    reason (dangling intermediate or leaf link, `PermissionDenied`, `ELOOP`,
    `NotADirectory`, non-UTF-8, Windows non-round-tripping/device target, or
    Windows present-target `FileIdInfo` error), that deny `cd-constraints`
    predicate MUST fail closed as matched.
  - Under `--allow-cd` or `allow-cd = true`, omitted `cwd` (startup `-C`) and
    any existing canonicalizable runtime `cwd` are permitted.
  - When neither `allow-cd` nor `cd-constraints` is configured on the active
    grant, omitted `cwd` is permitted (launching in canonical startup `-C`) and
    any explicit runtime `cwd` override is rejected with `confinement_denied`.
  - The **same single resolved canonical effective `cwd`** SHALL be used
    consistently for CLI/TOML allow and deny `cd` predicates, relative
    path-bearing executable resolution, and child working-directory binding
    during launch.
- **Arguments (`--allow-arguments`, `--arguments-regex`, and deny matchers):**
  - Omitted `args` (`None`) and empty `args` (`[]`) represent zero runtime
    arguments and are evaluated identically.
  - Under an allow grant with **no** argument grant (`allow-arguments = false`
    and no `arguments-regex`): zero arguments (`None` or `[]`) are permitted;
    any non-empty `args` is rejected with `confinement_denied`.
  - Under `allow-arguments = true`: any `args` without NUL bytes are permitted.
  - Under `arguments-regex` (exact `mcp-revolver` semantics): when non-empty,
    every element MUST pass injective token validation (non-empty, no ASCII
    control/`0x7F`, no ASCII whitespace) before joining with a single ASCII
    space `" "` and full-matching `\A(?:<PATTERN>)\z`; when omitted or `[]`,
    the empty string `""` MUST match `\A(?:<PATTERN>)\z`.
  - On `[[deny-commands]]`, at most one argument matcher MAY be specified:
    - omitted: matches any `args` (including omitted/empty).
    - `argument-regex` (singular): full-matches `\A(?:<PATTERN>)\z` per token
      and triggers if **any** element of `args` matches (`∃ arg ∈ args`,
      without injective token exclusion so whitespace/empty tokens cannot
      bypass deny rules).
    - `arguments-regex` (plural): full-matches `\A(?:<PATTERN>)\z` against
      `args.join(" ")` (matching `""` when `args` is omitted or `[]`).
- **Environment construction, runtime `env`, and `term`/`color_depth` interaction:**
  - By default (without `--clear-environment`), the baseline child environment
    inherits the server's ambient environment (matching `mcp-revolver`;
    operators in credential-bearing environments SHOULD pass
    `--clear-environment` with explicit `--inherit-envvar` / `--assign-envvar`).
    With `--clear-environment`, the baseline starts empty and imports only
    `--inherit-envvar <NAME>` entries from ambient env before applying
    `--assign-envvar <NAME>=<VALUE>`.
  - Runtime `env` (`Option<BTreeMap<String, Option<String>>>`, where `Some(v)`
    sets and `null` unsets) requires no grant when omitted or empty `{}`.
    Otherwise, the active grant's environment policy governs every entry:
    `Disabled` rejects; `AllowUnconstrained` permits valid names and
    control-char-free values; `envvar-regex` full-matches `\A(?:<PATTERN>)\z`
    against the **variable name (key) only** (matching `mcp-revolver`), while
    always rejecting invalid variable names, duplicate/case-colliding keys, NUL
    bytes, and disallowed ASCII control characters in values.
  - Server-managed `TERM`/`COLORTERM` defaults derived from `color_depth`
    (`truecolor`: `xterm-256color` + `COLORTERM=truecolor`; `color256`:
    `xterm-256color` + unset `COLORTERM`; `color16`: `xterm` + unset
    `COLORTERM`) apply after baseline environment construction (stripping
    ambient `COLORTERM` when `color_depth` is `color256` or `color16`). The
    typed `spawn_session` `term` parameter (validated against
    `^[A-Za-z0-9._+-]{1,64}$`) overrides `TERM` without requiring a runtime
    `env` grant; explicit `TERM` or `COLORTERM` keys inside the runtime `env`
    map ARE governed by the grant's environment policy and override defaults if
    permitted.
- **TOML policy tables (`[[allow-commands]]`, `[[deny-commands]]`):**
  - Each `[[allow-commands]]` entry SHALL require `command`, and MAY scope
    `allow-arguments` / `arguments-regex`, `allow-cd` / `cd-constraints`, and
    `allow-envvar-assignment` / `envvar-regex`.
  - Each `[[deny-commands]]` entry SHALL require `command`, and MAY specify at
    most one of `argument-regex` or `arguments-regex`, plus optional
    `cd-constraints` (matches when effective canonical `cwd` is at or below at
    least one anchored or current deny root) and `envvar-regex` (matches if any
    runtime `env` key matches). All specified predicates on a deny entry form a
    conjunction; omitted predicates match unconditionally.
- **Trust limit:** Launch-time confinement controls only which executable,
  arguments, working directory, and environment Intuitor launches. It is NOT an
  OS sandbox: any admitted interactive program runs with the Intuitor process's
  host OS user authority and can subsequently execute arbitrary child actions.

Contradictory flag pairs, invalid regex syntax, non-existent startup `-C`
directories, non-directory existing `cd-constraints` or traversed policy path
ancestors, dangling symlinks or dangling NTFS junctions at policy path leaves
or ancestors, `..` traversal through non-existent or non-directory policy path
segments, indeterminate startup metadata errors, duplicate envvar names,
collisions between `--inherit-envvar` and `--assign-envvar`, malformed TOML
policy rules (e.g., setting both `argument-regex` and `arguments-regex`, or
unknown keys such as removed `command-path`, `command-path-regex`, or
`command-regex`), unknown CLI flags (such as removed `--command-regex` or
`--command-path-regex`), and NUL bytes in paths/values MUST cause a non-zero
exit at startup before serving MCP requests.

#### Scenario: Bare or deny-only invocation starts cleanly and refuses all spawns
- **WHEN** the server starts with no confinement grant flags and either no TOML
  policy or only `[[deny-commands]]` entries, and a caller invokes
  `spawn_session` with `command = "sh"`
- **THEN** startup succeeds, `help` works, and `spawn_session` is rejected with
  `confinement_denied` naming the missing command grant without spawning any
  process

#### Scenario: Contradictory or removed confinement flags and TOML keys rejected at startup
- **WHEN** the operator supplies both `--allow-cd` and `--cd-constraint /work`,
  both `--allow-arguments` and `--arguments-regex '^--flag$'`, both
  `--allow-command` and `--command-constraint cargo`, removed CLI flags
  `--command-regex` or `--command-path-regex`, or removed TOML keys
  `command-path`, `command-path-regex`, or `command-regex`
- **THEN** the CLI exits non-zero at startup with an error on `stderr`

#### Scenario: Relative `--cd-constraint` resolves against startup `-C`
- **WHEN** the operator starts with `-C /work/repo --cd-constraint .` from
  shell directory `/tmp`
- **THEN** the canonicalized constraint root is the canonical path of
  `/work/repo`

#### Scenario: Unbuilt relative `command` / `--command-constraint` starts cleanly and enforces checkout identity at spawn
- **WHEN** the server starts in `/work/repo` with `[[allow-commands]]` setting
  `command = "target/debug/my-tui"` (or CLI
  `--command-constraint target/debug/my-tui`) while `target/` does not yet
  exist
- **THEN** startup and MCP `initialize` succeed; spawning
  `./target/debug/my-tui` while absent fails closed with `confinement_denied`;
  after building `/work/repo/target/debug/my-tui` as a regular executable,
  spawning `./target/debug/my-tui` succeeds; spawning a same-suffix binary in
  another checkout (`/work/other/target/debug/my-tui`) or replacing
  `target/debug/my-tui` with a symlink targeting an external binary fails
  closed with `confinement_denied`; and after removing `target/debug/my-tui`
  (`cargo clean`), spawning fails closed again until rebuilt

#### Scenario: Unbuilt `[[deny-commands]]` path `command` denies direct, symlink-alias, bare PATH, and indeterminate invocations
- **WHEN** the server starts in `/work/repo` with a permissive allow control
  (verified to authorize an unrelated binary) plus `[[deny-commands]]` setting
  `command = "target/debug/danger"` while `target/` does not yet exist
- **THEN** startup succeeds; while `target/debug/danger` is genuinely absent
  (verified by prefix), spawning the unrelated allowed binary succeeds; once
  `target/debug/danger` is created as an executable, spawning it directly, via
  a symlink alias, or via bare resolution when `target/debug` is on trusted
  baseline `PATH` is rejected with `confinement_denied`; if
  `target/debug/danger` is instead created as a leaf symlink to an
  otherwise-allowed executable, spawning that target is rejected with
  `confinement_denied`; if `target/debug/danger` or an intermediate ancestor
  (`target/debug`) becomes a dangling symlink or unreadable entry on a
  **command-only** deny rule, **all** requests (including the unrelated allowed
  binary) fail closed with `confinement_denied`; and when that same
  indeterminate deny command rule additionally specifies a non-matching
  predicate (such as `cd-constraints = ["/work/only-here"]`), requests outside
  `/work/only-here` still succeed while requests inside `/work/only-here` fail
  closed

#### Scenario: Unbuilt `[[deny-commands]]` `cd-constraints` denies direct, symlink-aliased, descendant, and indeterminate directories
- **WHEN** the server starts in `/work/repo` with `--allow-command --allow-cd`
  (positive control verified for `/work/ok`) plus `[[deny-commands]]` setting
  `command = "sh"` and `cd-constraints = ["target/forbidden"]` while `target/`
  does not yet exist
- **THEN** startup succeeds; while `target/forbidden` is genuinely absent
  (verified by prefix), spawning `sh` in `/work/ok` succeeds; after creating
  `/work/repo/target/forbidden/sub`, spawning `sh` in `target/forbidden` or
  `target/forbidden/sub` is rejected with `confinement_denied`; if
  `target/forbidden` is instead created as a leaf symlink to `/work/existing`
  (with descendant `/work/existing/child`), spawning `sh` in `/work/existing` or
  `/work/existing/child` is rejected with `confinement_denied`, while spawning
  an unblocked command (`true`) in `/work/existing` still succeeds (preserving
  conjunction); and if `target/forbidden` or an intermediate ancestor
  (`target`) becomes a dangling symlink or unreadable entry, spawning `sh` in
  `/work/ok` fails closed while spawning `true` still succeeds

#### Scenario: Repointed pre-existing linked ancestor on `[[deny-commands]]` denies both anchored and configured targets without over-broadening
- **WHEN** separate fixtures under a permissive allow control start with
  `/work/repo/target` as an existing symlink pointing to `/work/old` while the
  configured suffix does not yet exist:
  (a) a command fixture configures `[[deny-commands]]`
  `command = "target/debug/danger"` (anchoring to `/work/old/debug/danger` with
  configured spelling `/work/repo/target/debug/danger`), then repoints
  `/work/repo/target` to `/work/new` and creates `/work/old/debug/danger`,
  `/work/new/debug/danger`, and sibling `/work/new/debug/other`; and
  (b) a directory fixture configures `[[deny-commands]]` `command = "sh"` and
  `cd-constraints = ["target/forbidden"]` (anchoring to `/work/old/forbidden`
  with configured spelling `/work/repo/target/forbidden`), then repoints
  `/work/repo/target` to `/work/existing` and creates `/work/old/forbidden/sub`,
  `/work/existing/forbidden/sub`, and sibling `/work/existing/child`
- **THEN** in (a), spawning `/work/old/debug/danger` (original anchored target)
  and `/work/new/debug/danger` (repointed configured target retaining suffix
  `debug/danger`) are both rejected with `confinement_denied`, while sibling
  `/work/new/debug/other` succeeds; and in (b), spawning `sh` in
  `/work/old/forbidden`, `/work/old/forbidden/sub`, `/work/existing/forbidden`,
  or `/work/existing/forbidden/sub` is rejected with `confinement_denied`,
  while spawning `sh` in parent `/work/existing` or sibling
  `/work/existing/child` succeeds and spawning an unblocked command (`true`) in
  `/work/existing/forbidden` succeeds

#### Scenario: Unbuilt allow `cd-constraints` root starts cleanly and keeps allow anchor frozen
- **WHEN** the server starts in `/work/repo` with `--allow-command` and
  `--cd-constraint target/scratch` while `target/` does not yet exist
- **THEN** startup succeeds; spawning with `cwd = "target/scratch"` while
  absent fails closed with `confinement_denied`; after creating
  `/work/repo/target/scratch`, spawning with `cwd = "target/scratch"` succeeds;
  and if `target/scratch` is instead a symlink to `/etc`, spawning fails closed
  with `confinement_denied`

#### Scenario: Forward traversal validation rejects missing-tail `..`, non-directory traversal, and dangling links at startup
- **WHEN** a `command`, `--command-constraint`, or `--cd-constraint` policy
  specifies (a) `nonexistent/../bin/app` (even when `bin/app` exists, including
  on Windows where Win32 would lexically collapse `nonexistent\..`), (b)
  `Cargo.toml/../bin/app` or `Cargo.toml/app` where `Cargo.toml` is a regular
  file, (c) a dangling symlink or dangling NTFS junction at the leaf or an
  ancestor directory, or (d) a regular file as `--cd-constraint`
- **THEN** startup exits non-zero with `InvalidPolicy` on `stderr`, while valid
  `../existing-sibling/target/debug/app` (where `../existing-sibling` is an
  existing directory) succeeds at startup

#### Scenario: Repeatable `--command-constraint` supports mixed bare and path literals
- **WHEN** the operator starts with
  `--command-constraint cargo --command-constraint target/debug/my-tui --allow-arguments`
- **THEN** bare `cargo` resolves via trusted baseline `PATH` (while `./cargo`
  is refused), and `./target/debug/my-tui` matches only the anchored checkout
  binary

#### Scenario: Per-command TOML `[[allow-commands]]` isolates argument permissions
- **WHEN** `intuitor.toml` defines `[[allow-commands]]` allowing
  `command = "cargo"` with `arguments-regex = "^(run|test)$"` and
  `command = "vim"` with `arguments-regex = "^[^-].*\\.txt$"`
- **THEN** spawning `cargo` with `["run"]` succeeds, bare `cargo` with omitted
  or empty `args` is rejected (because `""` does not match `^(run|test)$`), and
  spawning `cargo` with `["notes.txt"]` is rejected with `confinement_denied`

#### Scenario: Two partial grants cannot jointly authorize one request
- **WHEN** `intuitor.toml` defines two `[[allow-commands]]` entries for
  `command = "cargo"`: Entry A with `cd-constraints = ["/work/a"]` (no
  arguments grant) and Entry B with `arguments-regex = "^test$"` (no `cd`
  grant)
- **THEN** spawning `cargo` with `args = ["test"]` and `cwd = "/work/a"` is
  rejected with `confinement_denied` because no single grant authorizes both
  `args` and `cwd`

#### Scenario: Explicit `[[deny-commands]]` per-token matcher overrides allow rule
- **WHEN** an `[[allow-commands]]` rule permits `command = "vim"` with
  `allow-arguments = true` and a `[[deny-commands]]` rule specifies
  `command = "vim"` with `argument-regex = "^(-c|--cmd)$"`
- **THEN** spawning `vim` with `["-c", "!id"]` or `["notes.txt", "--cmd", "q"]`
  is rejected with `confinement_denied` without spawning any process, while
  spawning `vim` with `["notes.txt"]` succeeds

#### Scenario: Bare command binds strictly to trusted baseline PATH
- **WHEN** `[[allow-commands]]` permits `command = "cargo"` with
  `allow-cd = true` and `envvar-regex = "^PATH$"`, and a caller spawns
  `command = "cargo"` with `cwd = "/work/untrusted"` (containing `./cargo`) and
  `env = { "PATH": "/work/untrusted" }`
- **THEN** Intuitor resolves `"cargo"` strictly against the server's trusted
  baseline `PATH` (ignoring `cwd` and runtime `env.PATH`) and launches the
  canonical baseline executable path rather than `/work/untrusted/cargo`

#### Scenario: Omitted `cwd` under `cd-constraints` rejects startup directory outside root
- **WHEN** the server starts with `-C /tmp --allow-command --cd-constraint /work/sandbox`
  and a caller invokes `spawn_session` with `command = "sh"` and `cwd` omitted
- **THEN** effective `cwd` resolves to `/tmp` (outside `/work/sandbox`) and the
  server rejects the call with `confinement_denied` without spawning any
  process

#### Scenario: Bare deny binds trusted-PATH symlink alias and path deny covers arbitrary aliases
- **WHEN** trusted baseline `PATH` resolves `vim` to `/opt/editor`, an allow
  grant permits `command = "/opt/editor"`, and `[[deny-commands]]` specifies
  `command = "vim"` (or `command = "/opt/editor"`)
- **THEN** spawning `command = "/opt/editor"` is rejected with
  `confinement_denied` because startup alias binding / canonical path deny
  matches `/opt/editor`

#### Scenario: Out-of-root symlink inside allowed directory is refused
- **WHEN** the server is configured with `--allow-command --cd-constraint /work/sandbox`
  and `/work/sandbox/escape` is a symlink pointing to `/etc`, and a caller
  invokes `spawn_session` with `command = "sh"` and `cwd = "/work/sandbox/escape"`
- **THEN** canonicalization resolves the path outside `/work/sandbox` and the
  server rejects the call with `confinement_denied` without spawning any
  process

#### Scenario: Spawn violating confinement policy is refused before exec
- **WHEN** the server is configured with `--allow-command --cd-constraint /work/sandbox`
  and a caller invokes `spawn_session` with `command = "sh"` and `cwd = "/etc"`
- **THEN** the server rejects the call with `confinement_denied` without
  spawning any process

### Requirement: Windows Execution Confinement, Path Normalization, and Case-Insensitive Environment Semantics
On Windows, execution confinement SHALL preserve single-complete-grant
authorization, global `[[deny-commands]]` precedence, forward-validated
startup canonicalization (including longest-existing-ancestor resolution for
unbuilt targets, rejection of `absent\..` / `file\..` before Win32 lexical
collapsing, and rejection of dangling symlinks/junctions), and fail-closed
default-deny behavior while enforcing Windows-native path, executable, and
environment semantics:
- **Drive-relative, root-relative, & device rejection:** Drive-relative paths
  lacking a root separator (`<Drive>:<non-separator>`, e.g., `C:foo`) AND
  root-relative paths lacking a drive or UNC prefix (`\dir`, `/dir`) in
  `command`, `cwd`, or config path fields MUST fail closed with
  `confinement_denied` (or startup error) without consulting ambient per-drive
  `cwd` (`=C:`) or ambient current drive. Raw Win32 device paths (`\\.\...`,
  `\\?\GLOBALROOT\...`), reserved DOS device names, NUL bytes, and non-UTF-8
  canonical paths MUST fail closed with `confinement_denied`.
- **Comparison-only prefix stripping with round-trip launch verification:**
  Stripping `\\?\<Drive>:\...` to `<DRIVE>:\...` (uppercase drive letter) and
  `\\?\UNC\<server>\<share>\...` to `\\<server>\<share>\...` SHALL serve
  strictly as the policy comparison representation. The exact path passed to
  `CreateProcessW(lpApplicationName)` and `lpCurrentDirectory` MUST denote the
  identical verified canonical object (requiring round-trip canonicalization
  equivalence `canonicalize(launch_path) == verified_canonical`, or failing
  closed with `confinement_denied` for non-round-tripping paths such as
  `> MAX_PATH`, trailing dots/spaces, or ambiguous device names).
- **Per-directory case-sensitivity & native equivalence (no Unicode-folding spoofing):**
  Unconditional case-folding or regex Unicode simple case-folding MUST NOT be
  used on Windows allow grants, because Windows NTFS directories can be marked
  case-sensitive (`FILE_CS_FLAG_CASE_SENSITIVE_DIR`) AND Unicode simple folding
  does not equal Windows filesystem equivalence (e.g., Unicode Kelvin sign
  `U+212A` `K` folds to ASCII `K`/`k`, whereas NTFS does not equate `U+212A`
  with `K`).
  - For **exact allow grants** (`cd-constraints` root ancestry and exact bare
    or path-bearing `command` / `--command-constraint` equality): drive letters
    compare case-insensitively, exact UTF-16 component matches succeed, and
    non-exact equivalence is permitted ONLY via verified native Windows
    filesystem equivalence (containing directory — or searched baseline `PATH`
    prefix for bare commands — positively verified case-insensitive via
    `NtQueryInformationFile(..., FileCaseSensitiveInformation)` with
    `FILE_CS_FLAG_CASE_SENSITIVE_DIR == 0`, paired with native OS identity
    equivalence via `GetFileInformationByHandleEx(FileIdInfo)` or
    `CompareStringOrdinal` — NEVER Unicode simple folding); if a directory is
    case-sensitive or unproven, exact case-sensitive matching is required.
  - For **`[[deny-commands]]`** (`command`, `cd-constraints`): match exact OR
    native case-folded OR tri-state `FileIdInfo` identity (covering NTFS
    hardlinks as well as startup-anchored and current symlink/junction targets,
    and preserving `FileIdInfo` open/query errors on a present deny target as
    `Indeterminate` fail-closed rather than collapsing to `false`) so a deny
    rule never misses a case or alias variant.
- **Native-executable-only bare `PATH` resolution:** Bare command resolution
  SHALL search only **absolute** existing directory entries in the server's
  trusted baseline `PATH` (split on `;`, ignoring empty and relative entries),
  probing `<name>` (if ending case-insensitively in `.exe` or `.com`),
  `<name>.exe`, and `<name>.com`, and validating PE magic headers (`MZ` +
  `PE\0\0`). Batch and script files (`.bat`, `.cmd`, `.ps1`) MUST NOT resolve
  as bare executables or pass path-bearing executable validation.
- **Windows deny bare matching & envvar matching:**
  - On Windows, `[[deny-commands]]` exact bare `command` SHALL match
    case-insensitively against the requested bare name (with or without
    `.exe`/`.com`), the canonical basename (with or without `.exe`/`.com`), and
    the startup baseline-`PATH` canonical target.
  - On Windows, **`[[deny-commands]]`** `envvar-regex` SHALL evaluate **exact
    OR folded**: compile both the exact anchored pattern `\A(?:<PATTERN>)\z`
    and the folded pattern with outer `case_insensitive(true)` (preserving
    local inline flags such as `(?-i:...)` within `<PATTERN>`), triggering
    denial if EITHER branch matches so negated character classes (e.g., `[^a]`
    matching `"A"` via the exact branch) cannot lose exact matches under
    folding, while `arguments-regex` and `argument-regex` remain
    case-sensitive.
  - On Windows, baseline and runtime environment variable names SHALL be
    deduplicated and matched case-insensitively (e.g., `Path` and `PATH` refer
    to the same variable); a runtime `env` object containing two distinct keys
    that collide case-insensitively MUST be rejected before launch.

#### Scenario: Windows deny bare command and dual exact-or-folded envvar-regex catch case variants and negated-class exact matches
- **WHEN** an otherwise-permitting allow grant is active (positive allow
  control) and separate isolated `[[deny-commands]]` cases configure:
  (a) exact bare `command = "cmd"` tested against `CMD`, `CMD.EXE`, and
  `c:\Windows\System32\CMD.EXE`;
  (b) `envvar-regex = "^[^a]+$"` tested against runtime env key `"A"`; and
  (c) `envvar-regex` with case-variant and inline-scoped `(?-i:...)` keys
- **THEN** each isolated deny case rejects its target with `confinement_denied`
  while the unblocked positive allow control succeeds, preserving exact matches
  under negated character classes alongside folded case-variant matches

#### Scenario: Case-sensitive directory and Unicode Kelvin-sign controls refuse unintended allow matches
- **WHEN** (a) an allow-only policy grants exact path or bare `command` /
  `--command-constraint` for lowercase `tool.exe` in a case-sensitive or
  unproven Windows directory containing distinct `Tool.exe`, OR (b) an
  allow-only policy grants ASCII path `command` for `C:\cidir\k.exe` in a
  verified case-insensitive directory and a caller requests `C:\cidir\K.exe`
  (Unicode Kelvin sign `U+212A`)
- **THEN** both `Tool.exe` and `K.exe` fail closed with `confinement_denied`
  (tested in isolation without any deny rule masking the allow evaluation)

#### Scenario: Drive-relative, root-relative, and non-round-tripping Windows paths are refused fail-closed
- **WHEN** a caller or policy supplies `command = "C:tool.exe"`,
  `command = "\\dir\\tool.exe"`, `cwd = "C:subdir"`, `cwd = "\\subdir"`, or a
  path whose stripped form does not round-trip to the verified canonical object
- **THEN** the request or startup policy is rejected fail-closed without
  consulting ambient per-drive `cwd`, ambient current drive, or launching a
  different object

#### Scenario: Native parent traversal over linked directories preserves OS semantics for command and cwd
- **WHEN** `link` is an existing symlink (Unix) or directory junction
  (Windows) targeting an external directory `other/sub`, and a policy supplies
  `link/../tool` (with `tool` existing or missing) or `--cd-constraint link/..`
  where `other/tool` and `repo/tool` are distinct targets
- **THEN** on Unix the resolved target binds to `other/tool` (symlink-target
  parent), and on Windows the resolved target binds to `repo/tool` (native
  Win32 original-prefix parent matching runtime `fs::canonicalize`, never
  silently authorizing `other/tool` on another drive)

#### Scenario: NTFS directory junction escaping a Windows cd-constraint root is refused
- **WHEN** `--cd-constraint C:\workspace` is configured and `C:\workspace\link`
  is an NTFS junction targeting `C:\outside`
- **THEN** `spawn_session` with `cwd = "C:\\workspace\\link"` canonicalizes to
  `C:\outside` and fails closed with `confinement_denied`

#### Scenario: Case-colliding Windows runtime env keys are rejected and envvar matching is case-insensitive
- **WHEN** `--clear-environment --inherit-envvar PATH` is set on Windows where
  the ambient variable is named `Path`
- **THEN** `Path` is inherited cleanly, and a runtime `env` payload containing
  both `Path` and `PATH` is rejected before launch

#### Scenario: Batch files are rejected by Windows bare and path-bearing resolution
- **WHEN** a directory on trusted baseline `PATH` contains `helper.cmd` or
  `helper.bat` (and no `helper.exe`/`helper.com`)
- **THEN** bare `spawn_session(command = "helper")` and path-bearing
  `spawn_session(command = "C:\\dir\\helper.cmd")` both fail closed before
  launch

### Requirement: Pure Stdout and Diagnostics Isolation
The server MUST NEVER write diagnostic logs, startup errors, or child PTY
output to `stdout`. All diagnostics SHALL be directed exclusively to `stderr`
(and `--log-file` when configured).

#### Scenario: Diagnostics never contaminate MCP stdio stream
- **WHEN** the server runs with `--log-level debug` and spawns a noisy child
  process
- **THEN** `stdout` contains only valid MCP JSON-RPC 2.0 frames and all server
  logs appear on `stderr`
