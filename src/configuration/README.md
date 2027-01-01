# Configuration Subsystem

Owns CLI grammar (`kebab-case`, noun-modifier ordering), strict TOML
configuration loading (`deny_unknown_fields`), `approots` cache and
configuration directory discovery, and fail-closed execution confinement
policy evaluation (`[[allow-commands]]`, `[[deny-commands]]`, unified
exact-only `command` / `--command-constraint` selectors, single complete
grant evaluation, forward component-by-component startup path validation
with deferred missing-tail anchoring in `src/configuration/confinement_path.rs`,
absolute-only baseline `PATH` binding, and effective launch-root `cwd`
containment).

On Windows (`src/configuration/confinement_win.rs`), confinement enforces
drive-relative (`C:foo`), root-relative (`\dir`, `/dir`), and Win32
device/reserved-name rejection, comparison-only `\\?\` verbatim prefix
normalization with round-trip canonicalization verification, native PE-only
executable validation (`.exe`/`.com` plus `MZ`/`PE\0\0` headers, rejecting
`.bat`/`.cmd` scripts), NTFS per-directory `FileCaseSensitiveInformation` and
native `FileIdInfo` equivalence (with tri-state fail-closed indeterminate
handling on present deny targets), dual exact-OR-folded deny regexes for
environment variable names, and case-insensitive environment variable
deduplication and collision rejection.

Compiles and tests cleanly under `--no-default-features` without Zig.
