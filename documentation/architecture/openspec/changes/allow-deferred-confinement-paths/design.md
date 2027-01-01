## Context

In `intuitor 0.2.0`, `src/configuration/confinement_compile.rs` eagerly calls
`fs::canonicalize` at server startup on every `command-path` literal and every
`--cd-constraint` / `cd-constraints` root. Whenever a configured binary (such
as `target/debug/my-tui` in a fresh checkout or after `cargo clean`) or scratch
directory does not yet exist on disk, `intuitor` exits 1 before MCP
`initialize`.

At the same time, v1 exposed four separate command selectors (`command`,
`command-path`, `command-regex`, `command-path-regex`) across TOML and CLI.
Regex matching on filesystem paths is notoriously error-prone across Unix and
Windows (backslash separators, NTFS per-directory case sensitivity, Unicode
Kelvin-sign folding, and silent broadening of patterns like `.*`), which is
why Intuitor never allowed regexes for `--cd-constraint`. Because Intuitor is
pre-1.0, dropping command regexes alongside `command-path` yields a clean,
uniform rule: **filesystem paths (`command` and `cd`) use exact literals/roots
only; non-path strings (`arguments` and `envvar` names) use regexes.**

## Goals / Non-Goals

**Goals:**

- Allow `intuitor` to start cleanly when path-bearing `command` /
  `--command-constraint` literals or `--cd-constraint` / `cd-constraints` roots
  do not yet exist on disk.
- Collapse the four v1 command selectors down to a clean, symmetric CLI/TOML
  surface with no `-path` or command-regex variants:
  - CLI:
    - Command: `--allow-command` | `--command-constraint <CMD_OR_PATH>`
      (repeatable, mutually exclusive with `--allow-command`).
    - Directory: `--allow-cd` | `--cd-constraint <PATH>` (repeatable).
    - Arguments: `--allow-arguments` | `--arguments-regex <PATTERN>`.
    - Environment: `--allow-envvar-assignment` | `--envvar-regex <PATTERN>`.
  - TOML (`[[allow-commands]]` and `[[deny-commands]]`): required
    `command = "<CMD_OR_PATH>"`.
- Validate original path components **forward** before any collapsing join or
  whole-path canonicalization while retaining original `raw_prefix` for native
  OS `..` resolution, and explicitly distinguish absent entries from dangling
  symlinks/junctions (rejecting dangling links at startup).
- Preserve strict checkout-anchored canonical path identity on allow grants so
  unbuilt relative paths like `target/debug/my-tui` bind strictly to startup
  `-C` without admitting same-suffix binaries in other checkouts or
  post-startup symlinks escaping the anchored path.
- Keep `[[deny-commands]]` fail-safe for both `command` and `cd-constraints`
  (including descendants) when denied paths or symlinks are created after
  startup, failing closed on indeterminate lookup or Windows `FileIdInfo`
  errors.
- Preserve all Unix and Windows confinement invariants (UTF-8, NUL rejection,
  Windows drive-relative, root-relative, and device-path rejection, NTFS
  case-sensitivity and component correspondence, and startup `-C` directory
  existence).

**Non-Goals:**

- Retaining backwards-compatibility aliases or custom migration errors for
  `command-path`, `command-path-regex`, `command-regex`,
  `--command-path-regex`, or `--command-regex`.
- Regex matching on command names or executable paths.
- Relaxing startup existence/directory checks for `-C` (`--cd`/`--cwd`).
- Relaxing runtime fail-closed checks on `spawn_session`.
- Allowing `..` traversal through non-existent path components or accepting
  dangling symlinks/junctions at startup.
- Equating independent Unix hardlinks by inode/device (Unix canonicalization
  resolves symlinks only; Windows retains `FileIdInfo` identity checks).

## Decisions

### Decision 1: Exact-only unified `command` / repeatable `--command-constraint`

- Drop `command-path`, `command-path-regex`, `command-regex`,
  `--command-path-regex`, and `--command-regex` completely. Strict `clap` flag
  parsing and TOML `#[serde(deny_unknown_fields)]` automatically reject removed
  flags/keys at startup with zero compatibility code.
- **Literals (`command` in TOML `[[allow-commands]]` and `[[deny-commands]]`,
  repeatable `--command-constraint <CMD_OR_PATH>` on CLI):**
  - If the literal contains a path separator (`/` on Unix; `/` or `\` on
    Windows): classify as a **path-bearing literal** and resolve via
    forward-validated startup path resolution anchored to startup `-C`. On
    allow grants, it matches only canonicalized path-bearing spawn requests. On
    deny rules, it matches both path-bearing and bare requests resolving to
    that canonical target.
  - If the literal contains no path separator: reject empty strings, NUL bytes,
    Windows drive-relative prefixes (`C:foo`), and reserved Win32 device names
    at startup, and classify as a **bare command literal**. On allow grants, it
    matches only bare requests resolved via trusted baseline `PATH` (never
    `./foo`). On deny rules, it matches bare name, canonical basename, or
    startup trusted-`PATH` canonical target.
  - On the CLI, `--command-constraint <CMD_OR_PATH>` is repeatable (disjunction
    across supplied literals, mirroring `--cd-constraint`), and mutually
    exclusive with `--allow-command`.
- Removing command regexes eliminates `AllowRegex` (`confinement_win_regex.rs`)
  entirely; `DualRegex` remains only for `envvar-regex` on `[[deny-commands]]`
  on Windows (exact-or-folded matching on environment variable names).

### Decision 2: Forward component-by-component startup path resolution

Do **not** perform a whole-path `fs::canonicalize` fast path or collapsing join
before validating original components: on Windows, Win32 path normalization
lexically collapses `absent\..\bin\app.exe` and `regular_file\..\bin\app.exe`
before probing `absent` or `regular_file`, allowing whole-path canonicalization
to succeed even when a traversed component does not exist or is not a
directory.

Instead, resolve every path-bearing `command` / `--command-constraint` literal
and `--cd-constraint` / `cd-constraints` root by walking the **original
components** of `raw` forward while maintaining the un-canonicalized
`raw_prefix` so native OS `..` resolution is preserved without cross-drive
disagreement:

1. **Syntax validation:** Reject empty strings, NUL bytes, non-UTF-8, Windows
   drive-relative paths (`C:foo`), Windows root-relative paths lacking a drive
   or UNC prefix (`\dir`, `/dir`), and Win32 device/reserved names
   (`\\.\...`, `\\?\GLOBALROOT\...`, `CON`, etc.).
2. **Initial anchor:**
   - Relative `raw` (no `Prefix`, no `RootDir`): start `raw_prefix` at
     canonicalized `startup_cwd` (already verified existing directory at
     startup), `in_missing_tail = false`.
   - Absolute `raw`: extract the leading root/prefix (`/` on Unix; `<Drive>:\`
     or `\\server\share\` on Windows), verify `fs::canonicalize` succeeds and
     `fs::metadata` `is_dir()`, normalize via `normalize_canonical_path`
     (failing startup if the root/drive/share does not exist or is
     inaccessible), and start `raw_prefix` at that verified root.
3. **Forward component walk** over remaining components of `raw`:
   - `Component::CurDir` (`.`): no-op (confirming `raw_prefix` resolves to a
     directory if `!in_missing_tail`).
   - `Component::ParentDir` (`..`):
     - If `in_missing_tail`: **reject at startup (`InvalidPolicy`)** — never
       traverse `..` across a missing segment.
     - If `!in_missing_tail`: verify `fs::metadata(&raw_prefix)` `is_dir()`
       (rejecting `regular_file/..` on all platforms BEFORE Win32 can
       lexically collapse it), set `next_raw = raw_prefix.join("..")`, verify
       `fs::canonicalize(&next_raw)` succeeds, resolves to a directory, and
       normalizes via `normalize_canonical_path`, then update
       `raw_prefix = next_raw`. Because `next_raw` keeps the original prefix
       spelling rather than pre-replacing each component with its canonical
       target:
       - On **Unix**, `fs::canonicalize("/repo/link/..")` follows `link` first
         and takes the symlink target's parent (preserving native Unix
         semantics).
       - On **Windows**, `fs::canonicalize("C:\\repo\\link\\..")` resolves to
         `C:\repo` (matching native Win32 original-prefix semantics and runtime
         `confinement_env.rs` resolution verbatim, rather than jumping to a
         junction target's parent on another drive).
   - `Component::Normal(name)`:
     - If `in_missing_tail`: push `name` literally onto `final_path` (no
       filesystem probe or symlink follow).
     - If `!in_missing_tail`:
       - Verify `fs::metadata(&raw_prefix)` `is_dir()` before descending
         (rejecting `regular_file/child` on both Unix and Windows).
       - Compute `next_raw = raw_prefix.join(name)` and probe with
         **`fs::symlink_metadata(&next_raw)`** first to distinguish genuinely
         absent entries from dangling links:
         - `Err(e)` with `e.kind() == io::ErrorKind::NotFound`: entry is
           genuinely absent; canonicalize `raw_prefix` via
           `normalize_canonical_path(fs::canonicalize(&raw_prefix)?)?`, set
           `in_missing_tail = true`, and set
           `final_path = canon_prefix.join(name)`.
         - `Err(e)` with any other kind (`PermissionDenied`, `NotADirectory`,
           etc.): **fail closed at startup (`InvalidPolicy`)** — indeterminate
           metadata must not be treated as absent.
         - `Ok(_)`: an entry exists at `next_raw` (regular file, directory,
           symlink, or Windows reparse point/junction). Verify
           `fs::canonicalize(&next_raw)` succeeds and normalizes via
           `normalize_canonical_path` (immediately rejecting dangling symlinks
           or dangling NTFS junctions at ancestor or leaf, `ELOOP`,
           `PermissionDenied`, or non-round-tripping Windows targets), then
           update `raw_prefix = next_raw`.
   - Any unexpected `RootDir` / `Prefix` in the middle of components: reject.
4. **Final checks:**
   - If `!in_missing_tail`: compute
     `final_path = normalize_canonical_path(fs::canonicalize(&raw_prefix)?)?`.
     For `cd-constraints`, verify `fs::metadata(&final_path)` `is_dir()`
     (existing non-directory file fails startup).
   - Validate `final_path` is valid UTF-8 and (on Windows) passes
     reserved/device path checks.

### Decision 3: Deferred deny semantics, indeterminate failure handling, and identity scope

- **Allow grants stay strictly frozen:** At `spawn_session` time, allow-side
  path `command` / `--command-constraint` and `cd-constraints` compare ONLY
  against the startup-anchored canonical path (exact equality/`starts_with` on
  Unix; `windows_allow_path_eq` / `windows_allow_path_at_or_below` on Windows).
  Post-startup symlinks or junctions pointing outside the anchored path always
  fail closed.
- **Deny rules (`[[deny-commands]]` `command` AND `cd-constraints`):**
  Each compiled deny path stores BOTH:
  1. `anchored`: the startup-resolved canonical anchor (from Decision 2), AND
  2. `configured`: the startup-joined raw path (`raw` if absolute, else
     `startup_cwd.join(raw)`) so that even if a pre-existing linked ancestor is
     repointed after startup, runtime deny lookup checks both `anchored` and
     `configured` (when distinct).
  At runtime, evaluating a deny `command` path predicate or a deny
  `cd-constraints` root predicate checks:
  1. Match against `anchored` (exact/`at_or_below` on Unix; exact or native
     ordinal case-insensitive match on Windows — covering descendants for
     `cd-constraints`).
  2. Current-target resolution on `anchored` (and `configured` when distinct):
     - Walk prefixes forward from the root/prefix downward using
       `fs::symlink_metadata` and `fs::canonicalize` at each prefix step (never
       relying on whole-path `fs::symlink_metadata` alone, because whole-path
       `symlink_metadata` returns `NotFound` when an intermediate component is
       a dangling symlink/junction, which would otherwise conceal a broken
       ancestor as absent):
       - **Verified absent (`Absent`):** Every existing ancestor resolves
         cleanly to a directory and the first missing component returns
         `NotFound` from `fs::symlink_metadata` -> no current target exists; do
         not match on current target.
       - **Resolved (`Present(current_canon)`):** All components exist and
         resolve cleanly to `current_canon` (normalized via
         `normalize_canonical_path`) -> match `canonical_exec` against
         `current_canon` (for deny `command`) or `effective_cwd` at or below
         `current_canon` including descendants (for deny `cd-constraints`). On
         Windows, also compare `FileIdInfo` via a tri-state helper
         (`Same` / `Different` / `Indeterminate`) — a `FileIdInfo` open or
         query failure on a **present** deny target MUST remain `Indeterminate`
         (fail-closed as matched) rather than collapsing to `false`!
       - **Indeterminate (`Indeterminate`):** Any component along either
         spelling has `symlink_metadata` succeeding (`Ok`) while `canonicalize`
         fails (dangling intermediate or leaf symlink/junction, `ELOOP`), OR
         any prefix hits `PermissionDenied`, `NotADirectory`, non-UTF-8
         canonical target, Windows non-round-tripping/device target, or
         present-target `FileIdInfo` lookup failure -> **fail closed: treat
         that deny predicate as matched (`true`)** inside the deny rule's
         conjunction so broken or hostile filesystem state can never silently
         disable denial.
  - Conjunction across all predicates on a `[[deny-commands]]` entry is
    preserved:
    - For a **command-only** deny rule whose command path probe is
      `Indeterminate`, all omitted predicates (`args`, `cd-constraints`,
      `envvar-regex`) are unconditional (`true`), so **every** spawn request
      fails closed with `confinement_denied`.
    - For a **multi-predicate** deny rule (for example, `command` plus
      `cd-constraints` or `argument-regex`), requests that definitively fail
      another non-matching predicate still succeed, while requests matching the
      remaining predicates fail closed.
- **Identity and trust boundary (Unix vs Windows):**
  - On **Unix**, canonical path comparison resolves symlinks (both startup and
    post-startup on deny) and does **not** equate independent Unix hardlinks by
    inode/device.
  - On **Windows**, deny matching additionally compares `FileIdInfo` with
    tri-state indeterminate preservation, covering NTFS hardlinks alongside
    symlinks/junctions (while `windows_allow_path_eq` requires component
    correspondence so cross-directory/renamed hardlinks never bypass allow
    grants).
  - **Deferred-name materialization trust boundary:** Frozen missing anchors
    trust whoever can create or populate those deferred paths (and their parent
    directories) between server startup and launch — not only the final
    check-to-exec TOCTOU interval. Operators defending against untrusted local
    writers MUST ensure allowed parent directories and checkout roots are
    writable only by trusted actors.

## Risks / Trade-offs

- **[Breaking pre-1.0 TOML/CLI removals]** → Removed `command-path`,
  `command-path-regex`, `command-regex`, `--command-path-regex`, and
  `--command-regex` fail fast via strict `clap` and TOML `deny_unknown_fields`
  (zero silent policy widening possible); both downstream pilot teams (LitRPG
  and Agentmux) will be notified when the release ships.
- **[Typo in path constraint no longer fails at startup]** → Runtime
  authorization still fails closed with `confinement_denied` on every spawn
  targeting the typoed path; no unintended executable or directory is admitted.
- **[Indeterminate runtime deny probe triggers fail-closed denial]** → If a
  denied path or its parent becomes unreadable (`EACCES`), a symlink loop
  (`ELOOP`), or fails Windows `FileIdInfo` lookup while present, spawns
  matching the rule's other predicates are conservatively denied rather than
  silently bypassing the deny rule.
- **[Pre-existing vs post-startup symlinked `target/` on allow grants]** → If
  `target/` already exists as a resolved symlink at startup, forward resolution
  canonicalizes it; if `target/` is created as a symlink after startup, runtime
  canonicalization resolves outside the frozen allow anchor and fails closed
  until restarted or configured with the canonical target path.
