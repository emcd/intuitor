## Why

Intuitor v1 ships full PTY session control and deterministic headless terminal screenshot capture on Linux (`x86_64`, `arm64`) and macOS (`arm64`), while leaving Windows unsupported. Although `libghostty-vt` already builds natively on Windows MSVC (`x86_64` and `aarch64`), interactive console and TUI applications on Windows still require an OS pseudo-terminal (ConPTY) and Windows-native process, confinement, and cache security semantics so Intuitor delivers the same fail-closed launch authority, bounded teardown, and reproducible screenshots on Windows hosts and CI.

## What Changes

- **OS-agnostic PTY platform seam & Windows ConPTY runtime (`src/pty/platform/windows.rs`):** Refactor `src/pty/platform.rs`, `manager*.rs`, `worker.rs`, and `lifecycle.rs` to eliminate Unix-only `OwnedFd`/`CancelPipe`/`libc` assumptions outside `src/pty/platform/unix*`, and implement a qualified direct Windows runtime using Win32 ConPTY (`CreatePseudoConsole`, `ResizePseudoConsole`, `ClosePseudoConsole`), cancellable overlapped I/O (`CancelIoEx` / event-signaled overlapped pipes), direct `CreateProcessW` launch, and Win32 Job Objects (`CreateJobObjectW`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `QueryInformationJobObject`, `TerminateJobObject`).
- **Fail-closed Windows launch & process-tree supervision:** Launch only native PE executables (`.exe`, `.com`) directly via `CreateProcessW` with explicit `lpApplicationName`, `bInheritHandles = FALSE`, `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`, `PROC_THREAD_ATTRIBUTE_JOB_LIST` (atomic non-breakaway Job Object attachment at process creation), `CREATE_UNICODE_ENVIRONMENT`, and `CREATE_SUSPENDED`, followed by a serialized pre-resume cancellation check and `ResumeThread` (retaining process-handle confirmation and slot accounting if termination/cleanup is delayed). Map `close_session` signals on Windows (`SIGINT` -> Ctrl+C `0x03`, `SIGTERM`/`SIGHUP` -> asynchronous `ClosePseudoConsole` delivering `CTRL_CLOSE_EVENT`, escalation and `SIGKILL` -> `TerminateJobObject`) under the same single teardown deadline and orthogonal outcome contract.
- **Windows execution confinement parity (`src/configuration/`):** Add Windows-aware path and environment semantics: case-insensitive environment variable key handling (`PATH`/`Path` deduplication and matching), Windows `\\?\` verbatim-prefix and case-insensitive path canonicalization/containment, drive-prefix (`C:foo`) and backslash separator detection, native-executable-only `PATHEXT` resolution (`.exe`, `.com` — rejecting implicit `.bat`/`.cmd` `cmd.exe` dispatch unless explicitly launched through a granted shell), and case-insensitive bare/basename deny matching.
- **Windows private cache parity (`src/capture/cache.rs`):** Enforce NTFS reparse-point rejection (symlinks and directory junctions), private current-user-only DACL creation and verification on `<cache_dir>/captures/`, exclusive temp-file creation, and atomic no-clobber publication on Windows.
- **Windows CI and release matrix (`x86_64` and `arm64`):** Update `.auxiliary/configuration/copier-answers.yaml` / Copier-generated `common-initializer.yaml` and project-owned `common-tester.yaml` / `setup-build-env` to qualify and ship pre-built binaries for both `x86_64-pc-windows-msvc` (`windows-2025`) and `aarch64-pc-windows-msvc` (`windows-11-arm`).

## Capabilities

### New Capabilities

None — Windows support extends three existing capabilities while preserving the identical v1 MCP wire contract (`mcp-interface` remains unchanged).

### Modified Capabilities

- `pty-sessions`: Add qualified direct Windows ConPTY + Job Object launch, cancellable Windows pipe I/O, Windows resize semantics (`COORD` grid dimensions with computed pixel metadata), Windows signal-to-teardown mapping, and Job Object tri-state process-tree clearance while preserving all Unix invariants.
- `cli-and-configuration`: Add Windows execution confinement semantics — case-insensitive environment variable handling, case-insensitive and `\\?\`-normalized canonical path matching and `cwd` containment, drive-prefix/backslash path detection, native-executable-only (`.exe`/`.com`) bare-command resolution without implicit `.bat`/`.cmd` shell fallback, and Windows case-insensitive bare-name deny matching.
- `terminal-capture`: Extend managed disk artifact cache verification on Windows to reject NTFS reparse points (symlinks and junctions), enforce private current-user DACLs on `<cache_dir>/captures/`, and preserve exclusive temp creation and no-clobber publication on Windows filesystems.

## Impact

- **Dependencies:** Add `windows-sys` under `[target.'cfg(windows)'.dependencies]` (no new Unix dependencies; `--no-default-features` Zig-free library isolation preserved).
- **Affected code:** `src/pty/platform.rs`, new `src/pty/platform/windows*`, `src/pty/manager*.rs`, `src/pty/worker.rs`, `src/pty/lifecycle.rs`, `src/configuration/confinement*.rs`, `src/capture/cache.rs`, integration/unit tests, and `.github/workflows/{common-initializer,common-tester,releaser}.yaml` + `.github/actions/setup-build-env/action.yml`.
- **Compatibility:** Zero breaking changes to Unix behavior or the v1 MCP wire schema; `libghostty-vt-sys 0.2.2` already supports both `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`.
