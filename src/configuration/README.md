# Configuration Subsystem

Owns CLI grammar (`kebab-case`, noun-modifier ordering), strict TOML
configuration loading (`deny_unknown_fields`), `approots` cache and
configuration directory discovery, and fail-closed execution confinement
policy evaluation (`[[allow-commands]]`, `[[deny-commands]]`, single complete
grant evaluation, startup canonicalization, absolute-only baseline `PATH`
binding, and effective launch-root `cwd` containment).

On Windows (`src/configuration/confinement_win.rs`), confinement enforces
drive-relative (`C:foo`) and Win32 device/reserved-name rejection,
comparison-only `\\?\` verbatim prefix normalization with round-trip
canonicalization verification, native PE-only executable validation (`.exe`/`.com`
plus `MZ`/`PE\0\0` headers, rejecting `.bat`/`.cmd` scripts), NTFS
per-directory `FileCaseSensitiveInformation` and native `FileIdInfo`
equivalence (never regex Unicode simple folding), conservative ASCII-only allow
regexes, dual exact-OR-folded deny regexes, and case-insensitive environment
variable deduplication and collision rejection.

Compiles and tests cleanly under `--no-default-features` without Zig.
