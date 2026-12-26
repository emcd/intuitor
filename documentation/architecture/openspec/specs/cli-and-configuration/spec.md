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
   - Either the **CLI grant** as a unit (active only when `--allow-command`,
     `--command-regex`, or `--command-path-regex` is set, paired exclusively
     with the CLI's own `args`, `cd`, and `env` flags), **OR**
   - A single self-contained **`[[allow-commands]]` entry** whose command,
     argument, working-directory, and environment predicates ALL authorize the
     request (omitted predicates on a TOML allow entry default to disabled and
     MUST NOT inherit permissive CLI flags).

Two partial grants MUST NEVER be combined to authorize a single request.

**Exact matching subjects, quantifiers, and executable binding:**
- **Command matching and executable binding:**
  - Empty `command` or any NUL byte MUST be rejected.
  - A **bare command** (containing no path separator) SHALL resolve solely
    against **absolute** existing directory entries in the server's trusted
    baseline `PATH` (ignoring empty entries and all relative entries such as
    `"."`, `"bin"`, or `"../bin"`, ignoring caller `cwd`, and NEVER consulting
    runtime `env.PATH`), canonicalize to an existing executable file, and pass
    that **resolved absolute executable path** to Intuitor's direct Unix
    `execve` launch path so launch is unaffected by child `cwd` or runtime
    `PATH` changes. If no executable is found in any absolute entry of trusted
    baseline `PATH` (or baseline `PATH` is absent/empty), the spawn MUST fail
    before exec without fallback.
  - A **path-bearing command** (containing `/` on Unix or `/` / `\` on Windows)
    SHALL resolve relative paths against the single canonicalized effective
    `cwd` (below), canonicalize to an existing executable file, and fail closed
    if resolution fails.
  - **UTF-8 representability:** If any canonicalized executable path or
    canonicalized `cwd` cannot be represented as valid UTF-8 when evaluated
    against policy rules, the request MUST fail closed with
    `confinement_denied` (never lossy conversion).
  - **Explicit command-subject selection (no regex-syntax sniffing):** Rules
    MUST select bare-name vs canonical-path matching via explicit keys rather
    than inspecting whether a regex string contains `/` (so patterns such as
    `^[^/]+$` stay unambiguously bare-name matchers):
    - `command`: exact bare command name (MUST NOT contain path separators;
      rejected at startup if it does).
    - `command-path`: explicit path-bearing literal (MUST contain a path
      separator; relative literals resolve against startup `-C`, canonicalize
      at startup, and MUST be valid UTF-8, failing closed at startup if
      missing, uncanonicalizable, or non-UTF-8).
    - `command-regex` (and CLI `--command-regex`): full-match regex
      (`\A(?:<PATTERN>)\z`, `multi_line(false)`, `dot_matches_new_line(false)`)
      against the bare command subject.
    - `command-path-regex` (and CLI `--command-path-regex`): full-match regex
      against the canonical UTF-8 executable path subject.
    - CLI `--allow-command`, `--command-regex`, and `--command-path-regex` are
      mutually exclusive (`--allow-command` authorizes both bare requests
      resolved via trusted baseline `PATH` and canonicalized path-bearing
      requests, subject to `[[deny-commands]]`).
  - **Allow vs. deny command matching & narrowed anti-alias coverage:**
    - On **allow grants**, `command` and `command-regex` match **only** bare
      command requests, and `command-path` and `command-path-regex` match
      **only** canonicalized path-bearing requests (so bare allow
      `command = "vim"` NEVER matches `./vim` or `/tmp/vim`).
    - On **`[[deny-commands]]`**:
      - Exact bare `command` matches if (a) the requested bare name equals the
        literal, OR (b) the canonical executable's basename equals the literal,
        OR (c) the literal resolves via trusted baseline `PATH` at startup to
        the same canonical executable path as the request (deliberately binding
        trusted-`PATH` symlink aliases such as `PATH/vim -> /opt/editor` even
        when invoked as `/opt/editor`).
      - `command-regex` matches if the requested bare name OR the canonical
        executable's basename matches `\A(?:<PATTERN>)\z` (it does NOT attempt
        to enumerate arbitrary renamed copies or symlink targets outside
        baseline `PATH`; operators requiring alias-proof denial of a specific
        binary MUST use `command-path` or `command-path-regex`).
      - `command-path` and `command-path-regex` match against the canonical
        resolved executable path (covering both path-bearing requests and bare
        requests resolving to that canonical path).
  - **Qualified launch & filesystem stability assumption (v1):** On Unix,
    Intuitor launches the resolved canonical executable directly via `execve`
    (zero `ENOEXEC` shell fallback, zero implicit `SHELL` injection, zero
    `$HOME` cwd substitution, zero post-fork unsafe `/dev/fd` work). Because
    `execve` launches by pathname rather than open file descriptor
    (`fexecve`/`O_PATH`), passing the resolved canonical executable path and
    canonical `cwd` additionally assumes that the trusted executable, its
    ancestor directories, and the resolved `cwd` are not concurrently replaced
    between policy evaluation and `execve`. Operators defending against
    concurrent local path replacement MUST ensure trusted `PATH` directories
    and allowed roots are not writable by untrusted actors.
- **Working directory (`-C`/`--cd`/`--cwd`, `--allow-cd`, `--cd-constraint`):**
  - Startup `-C` MUST exist, be a directory, and canonicalize at startup.
  - Every spawn has an **effective canonical `cwd`**: if runtime `cwd` is
    supplied on `spawn_session`, it MUST exist, be a directory, and
    canonicalize cleanly (any non-existent path, non-directory, broken symlink,
    NUL byte, non-UTF-8 canonical path, or failed canonicalization MUST fail
    closed with `confinement_denied` before exec); if runtime `cwd` is omitted,
    the effective canonical `cwd` is the canonicalized startup `-C` directory.
  - `--allow-cd` and repeatable `--cd-constraint <PATH>` (mutually exclusive;
    and equivalently `allow-cd` / `cd-constraints` on `[[allow-commands]]`)
    govern the effective launch directory; relative constraint paths resolve
    against startup `-C` and canonicalize at startup.
  - **Effective launch-root restriction under `--cd-constraint` /
    `cd-constraints` (not override-only):** The **effective canonical `cwd`**
    — whether supplied explicitly via runtime `cwd` OR defaulted from startup
    `-C` when `cwd` is omitted — MUST canonicalize to an existing directory
    **at or below** (exact match or strict path-component descendant of) at
    least one canonicalized constraint root. Thus if startup `-C` lies outside
    the constraint root(s), omitting `cwd` MUST be rejected with
    `confinement_denied`, and any symlink inside an allowed root whose
    canonical target resolves outside all granted roots MUST be rejected with
    `confinement_denied`.
  - Under `--allow-cd` or `allow-cd = true`, omitted `cwd` (startup `-C`) and
    any existing canonicalizable runtime `cwd` are permitted.
  - When neither `allow-cd` nor `cd-constraints` is configured on the active
    grant, omitted `cwd` is permitted (launching in canonical startup `-C`) and
    any explicit runtime `cwd` override is rejected with `confinement_denied`.
  - The **same single resolved canonical effective `cwd`** SHALL be used
    consistently for CLI/TOML allow and deny `cd` predicates, relative
    path-bearing executable resolution, and child `chdir` during launch.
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
  - Each `[[allow-commands]]` entry SHALL require exactly one of `command`,
    `command-path`, `command-regex`, or `command-path-regex`, and MAY scope
    `allow-arguments` / `arguments-regex`, `allow-cd` / `cd-constraints`, and
    `allow-envvar-assignment` / `envvar-regex`.
  - Each `[[deny-commands]]` entry SHALL require exactly one of `command`,
    `command-path`, `command-regex`, or `command-path-regex`, and MAY specify
    at most one of `argument-regex` or `arguments-regex`, plus optional
    `cd-constraints` (matches when effective canonical `cwd` is at or below at
    least one root) and `envvar-regex` (matches if any runtime `env` key
    matches). All specified predicates on a deny entry form a conjunction;
    omitted predicates match unconditionally.
- **Trust limit:** Launch-time confinement controls only which executable,
  arguments, working directory, and environment Intuitor launches. It is NOT an
  OS sandbox: any admitted interactive program runs with the Intuitor process's
  host OS user authority and can subsequently execute arbitrary child actions.

Contradictory flag pairs, invalid regex syntax, non-existent directories,
duplicate envvar names, collisions between `--inherit-envvar` and
`--assign-envvar`, malformed TOML policy rules (e.g., setting both `command`
and `command-regex`, or both `argument-regex` and `arguments-regex`), and NUL
bytes in paths/values MUST cause a non-zero exit at startup before serving MCP
requests.

#### Scenario: Bare or deny-only invocation starts cleanly and refuses all spawns
- **WHEN** the server starts with no confinement grant flags and either no TOML
  policy or only `[[deny-commands]]` entries, and a caller invokes
  `spawn_session` with `command = "sh"`
- **THEN** startup succeeds, `help` works, and `spawn_session` is rejected with
  `confinement_denied` naming the missing command grant without spawning any
  process

#### Scenario: Contradictory confinement flags rejected at startup
- **WHEN** the operator supplies both `--allow-cd` and `--cd-constraint /work`,
  or both `--allow-arguments` and `--arguments-regex '^--flag$'`
- **THEN** the CLI exits non-zero at startup with an error on `stderr`

#### Scenario: Relative `--cd-constraint` resolves against startup `-C`
- **WHEN** the operator starts with `-C /work/repo --cd-constraint .` from
  shell directory `/tmp`
- **THEN** the canonicalized constraint root is the canonical path of
  `/work/repo`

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

#### Scenario: Explicit `command-regex` subject is never misclassified by `/` in pattern
- **WHEN** `[[allow-commands]]` specifies `command-regex = "^[^/]+$"`
- **THEN** it evaluates strictly as a bare-command regex (matching bare
  `"cargo"` via trusted baseline `PATH`, and rejecting path-bearing
  `"/usr/bin/cargo"`), whereas `command-path-regex` evaluates strictly against
  canonical executable paths

#### Scenario: Bare deny binds trusted-PATH symlink alias and canonical deny covers arbitrary aliases
- **WHEN** trusted baseline `PATH` resolves `vim` to `/opt/editor`, an allow
  grant permits `command-path = "/opt/editor"`, and `[[deny-commands]]`
  specifies `command = "vim"` (or `command-path = "/opt/editor"`)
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

### Requirement: Pure Stdout and Diagnostics Isolation
The server MUST NEVER write diagnostic logs, startup errors, or child PTY
output to `stdout`. All diagnostics SHALL be directed exclusively to `stderr`
(and `--log-file` when configured).

#### Scenario: Diagnostics never contaminate MCP stdio stream
- **WHEN** the server runs with `--log-level debug` and spawns a noisy child
  process
- **THEN** `stdout` contains only valid MCP JSON-RPC 2.0 frames and all server
  logs appear on `stderr`
