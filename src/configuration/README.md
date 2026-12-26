# Configuration Subsystem

Owns CLI grammar (`kebab-case`, noun-modifier ordering), strict TOML
configuration loading (`deny_unknown_fields`), `approots` cache and
configuration directory discovery, and fail-closed execution confinement
policy evaluation (`[[allow-commands]]`, `[[deny-commands]]`, single complete
grant evaluation, startup canonicalization, absolute-only baseline `PATH`
binding, and effective launch-root `cwd` containment).

Compiles and tests cleanly under `--no-default-features` without Zig.
