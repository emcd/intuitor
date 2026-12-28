## Context

Intuitor v1 ships on Linux (`x86_64`, `arm64`) and macOS (`arm64`) using a
qualified direct Unix launch path (`openpty` + `fork` + `execve`), pollable
owned file descriptors (`poll(2)` + cancel pipe), and exclusive single-owner
`waitid`/`waitpid` + positive-PGID `killpg` supervision.

`libghostty-vt 0.2.2` already compiles and links natively on Windows MSVC
(`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` via
`ghostty-vt-static.lib`), and Intuitor's pure-Rust capture engine
(`src/capture`), CLI/config loader (`src/configuration`), and MCP stdio wire
surface (`src/mcp`) have no Unix-only architecture dependencies. However:

1. `libghostty-vt` is purely an in-memory VT parser and screen-grid state
   machine; running interactive Windows console/TUI applications still
   requires Windows' **ConPTY** pseudo-console API.
2. `src/pty/manager*.rs`, `src/pty/worker.rs`, and `src/pty/platform.rs`
   currently reference `std::os::fd::OwnedFd`, `CancelPipe`, and `libc::ECHILD`
   directly.
3. Application directory discovery (`cache_directory` and
   `configuration_directory`) already runs cross-platform via `approots` in
   `src/configuration/file.rs`. However, runtime spawn-confinement matching in
   `src/configuration/confinement*.rs` and cache verification in
   `src/capture/cache.rs` currently contain Unix-oriented path, environment,
   executable-bit, and POSIX permission assumptions that must be hardened for
   Windows case-insensitivity, `\\?\` verbatim canonical paths, `PATHEXT` /
   script-dispatch hazards, and NTFS DACLs / reparse points.

## Goals / Non-Goals

**Goals:**
- Deliver full v1 MCP parity (all 10 tools, strict `snake_case` wire schema,
  deterministic CPU screenshots, mode-aware input, event-driven waiting,
  bounded teardown) natively on Windows (`x86_64-pc-windows-msvc` and
  `aarch64-pc-windows-msvc`).
- Preserve every Unix launch, supervision, confinement, and cache security
  invariant with zero behavioral regression on Linux and macOS.
- Keep `src/capture/` 100% isolated and `--no-default-features` Zig-free on all
  platforms (including Windows).
- Qualify both `windows-2025` (`x86_64`) and `windows-11-arm` (`arm64`) in CI
  and ship pre-built Windows binaries from `releaser.yaml`.

**Non-Goals:**
- Supporting Windows versions older than Windows 10 1809 / Windows Server 2019
  (first releases with ConPTY `CreatePseudoConsole`).
- Implicit execution of Windows batch/script interpreters (`.bat`, `.cmd`,
  `.ps1`, `.vbs`); operators wanting shells/interpreters grant `cmd.exe` or
  `pwsh.exe`/`powershell.exe` explicitly.
- OS-level sandboxing (AppContainer / Restricted Tokens); as on Unix,
  execution confinement governs launch authorization and initial parameters,
  while admitted processes run with Intuitor's host user authority.

## Decisions

### Decision 1: OS-Agnostic PTY Platform Seam (`src/pty/platform.rs`)

Generalize the narrow internal runtime seam so `manager.rs`, `manager_spawn.rs`,
`manager_ops.rs`, `manager_teardown.rs`, `worker.rs`, and `lifecycle.rs` hold
zero `std::os::fd::OwnedFd` or `libc` types directly:

- `PlatformCancel`: wraps Unix `CancelPipe` on `#[cfg(unix)]` and a
  manual-reset Win32 `Event` handle (`CreateEventW`) on `#[cfg(windows)]`.
- `PlatformPty`: wraps owned master/reader/writer handles and exposes
  `resize(PtySize)`, `read_cancellable(&mut [u8], &PlatformCancel) -> PollRead`,
  and `write_cancellable(&[u8], &PlatformCancel, Instant) -> PollWrite`.
- `LaunchSpec<'a>` & `SpawnOutcome`: OS-agnostic launch descriptor and outcome
  (`Live { pid, handle }`, `ExitedFast { pid, exit_status, verified_group }`,
  `ExecFailed { phase, os_error }`, `IndeterminateSignal`, `OwnershipLost`,
  `Cancelled`), replacing `libc::ECHILD` literals in `manager_spawn.rs`.
- `ProcessSupervisor`: unchanged tri-state contract (`probe_exit_no_reap`,
  `try_reap`, `signal_group`, `signal_child`, `inspect_group`) implemented by
  `UnixProcessSupervisor` on Unix and `WindowsProcessSupervisor` on Windows.

**Alternative considered:** Using `portable-pty`'s Windows ConPTY wrapper.
Rejected for the same reason we bypassed `portable-pty` Unix spawning:
`portable-pty` exposes erased blocking `Read`/`Write` (blocking teardown when
a descendant retains console pipes), lacks atomic `CREATE_SUSPENDED` Job Object
attachment before `ResumeThread`, and lacks handle-list / explicit
`lpApplicationName` launch hardening. Direct `windows-sys` bindings keep full
control over launch, cancellation, and Job Object ownership with minimal code.

### Decision 2: Direct Win32 ConPTY Launch & Overlapped Cancellable Pipes

1. **Overlapped named pipes for parent-side ConPTY I/O:**
   Create two single-instance local named pipes
   (`\\.\pipe\intuitor-<uuid>-in` and `\\.\pipe\intuitor-<uuid>-out`) with
   `PIPE_REJECT_REMOTE_CLIENTS`, `nMaxInstances = 1`, and a private
   current-user-only `SECURITY_ATTRIBUTES` DACL:
   - Parent end opened with `FILE_FLAG_OVERLAPPED` and `bInheritHandle = FALSE`.
   - Client/ConPTY end opened synchronously with `bInheritHandle = FALSE`,
     passed to `CreatePseudoConsole(COORD { X: cols, Y: rows }, in_r, out_w, 0, &mut hpc)`,
     and immediately closed in the parent after `CreatePseudoConsole` returns.
   - Parent reads (`ReadFile`) and writes (`WriteFile`) pass a heap-owned
     `OVERLAPPED` + manual-reset event + buffer and wait in
     `WaitForMultipleObjects(&[io_event, cancel_event], FALSE, timeout_ms)`.
   - On cancellation, write-deadline expiry, or wait error (`WAIT_FAILED`),
     issue `CancelIoEx(pipe_handle, overlapped)` and wait bounded by the
     remaining deadline (`WaitForSingleObject(io_event, rem_ms)`). Because
     `CancelIoEx` does NOT guarantee immediate kernel completion, if the I/O
     does not complete before the deadline (or wait fails), the caller/escalation
     owner MUST return promptly while transferring ownership of the in-flight
     worker, `OVERLAPPED`, event, heap buffer, pipe handle, and the single
     `SessionSlotPermit` (charged to `unresolved_teardown_count`) to a detached
     completion owner that awaits `GetOverlappedResult(..., TRUE)` terminal
     completion before freeing the buffer and closing handles (guaranteeing
     both bounded caller/escalation latency and zero dangling kernel pointers).
2. **Direct `CreateProcessW` launch with atomic Job Object creation and zero handle inheritance:**
   - Validate the canonical executable is a genuine Windows PE binary
     (case-insensitive `.exe` or `.com` extension plus verified `MZ` DOS header
     and `PE\0\0` NT signature), failing closed on `.bat`/`.cmd`/scripts or
     non-PE files so `CreateProcessW` never implicitly dispatches `cmd.exe`.
   - Serialize `argv` deterministically per Microsoft CRT / `CommandLineToArgvW`
     quoting rules (rejecting NUL bytes).
   - Build a case-insensitively deduplicated, sorted UTF-16 `KEY=VALUE\0...\0\0`
     environment block passed via `CREATE_UNICODE_ENVIRONMENT` (with
     `--clear-environment` truly starting empty — zero implicit injections).
   - Create a private, non-inheritable (`bInheritHandle = FALSE`) anonymous
     Win32 Job Object (`CreateJobObjectW`) with
     `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and explicitly without breakaway
     flags (`JOB_OBJECT_LIMIT_BREAKAWAY_OK` / `SILENT_BREAKAWAY_OK` unset).
   - Configure `STARTUPINFOEXW` with a two-attribute list carrying BOTH
     `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` AND
     `PROC_THREAD_ATTRIBUTE_JOB_LIST` (supported on Windows 10 / Server 2016+,
     matching our ConPTY floor) and call `CreateProcessW` with
     `lpApplicationName = canonical_exe`, `bInheritHandles = FALSE`, and
     `EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED`.
   - Using `PROC_THREAD_ATTRIBUTE_JOB_LIST` at creation time makes process
     creation and Job Object membership **truly atomic** (eliminating the
     post-`CreateProcessW` gap where server death before
     `AssignProcessToJobObject` would strand an unowned suspended process). If
     `UpdateProcThreadAttribute` or `CreateProcessW` rejects the attribute list
     (e.g., nested-job conflict), fail closed immediately with
     `pty_spawn_failed` (`phase = "create_process"`), initiate guarded single
     `ClosePseudoConsole`, and NEVER fall back to uncontained creation.
   - Because `bInheritHandles = FALSE` and ConPTY attaches via
     `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`, zero parent handles leak into the
     child even across parallel launches.
3. **Serialized pre-resume handoff and confirmed cleanup:**
   - Serialize the pre-resume decision (`cancel`/`shutting_down` check +
     `ResumeThread(pi.hThread)`) under the launch-delivery lock so cancellation
     either wins strictly before `ResumeThread` (child never executes a single
     instruction) or arrives strictly after `ResumeThread` (handing off to
     normal Job Object teardown).
   - If cancellation wins before `ResumeThread` or `ResumeThread` fails
     (`(DWORD)-1`):
     1. Immediately close `pi.hThread`, issue `TerminateProcess(pi.hProcess, 1)`
        and `TerminateJobObject(job, 1)`, initiate guarded single independent
        `ClosePseudoConsole`, and wait bounded by the single cleanup deadline
        (`WaitForSingleObject(pi.hProcess, rem_ms)`) to **confirm** direct-child
        termination (`WAIT_OBJECT_0`) before closing `pi.hProcess` and releasing
        `SessionSlotPermit`.
     2. Because `TerminateProcess` is asynchronous and can fail, if
        `TerminateProcess`/`TerminateJobObject` returns an error or
        `WaitForSingleObject` times out at the deadline, return the bounded
        launch failure (`pty_spawn_failed` with `phase = "resume"`, or
        `cancelled`) while **retaining** `pi.hProcess`, `job`, and the single
        `SessionSlotPermit` charged to `unresolved_teardown_count` in a
        detached cleanup owner until kernel process termination and `HPCON`
        close are confirmed — never closing `pi.hProcess` or releasing the slot
        while the child may still exist.
   - On verified `ResumeThread` success, immediately close `pi.hThread`.

### Decision 3: Windows Job Object Supervision, Non-Blocking `ClosePseudoConsole`, and Signal Mapping

`WindowsProcessSupervisor` tracks live sessions by kernel `HANDLE` ownership
(`process_handle`, `job_handle`, and synchronized `HPCON` state), eliminating
numeric PID reuse hazards entirely while handles remain open:

- **Exit observation (`probe_exit_no_reap`):** Non-blocking
  `WaitForSingleObject(process_handle, 0)` -> `WAIT_OBJECT_0` reads
  `GetExitCodeProcess` into `ChildExitStatus { code: Some(code as i32), signal: None }`
  (independent of ConPTY pipe EOF); `WAIT_TIMEOUT` -> `WaitProbe::Running`;
  `WAIT_FAILED` -> `WaitProbe::Error(GetLastError())`.
- **Tri-state process-tree inspection (`inspect_group`):** Call
  `QueryInformationJobObject(job_handle, JobObjectBasicProcessIdList)` with
  buffer-growth retry (up to 3 attempts on `ERROR_MORE_DATA`, returning
  `GroupState::Unknown` on saturation or API failure). Confirm zero live
  processes (`NumberOfAssignedProcesses == 0` / zero remaining active PIDs
  excluding a verified-exited leader) -> `GroupState::Empty`; any remaining
  active process -> `GroupState::Occupied`.
- **Asynchronous `ClosePseudoConsole`, saturation-immune drain, and signal mapping:**
  - Before Windows 11 24H2, `ClosePseudoConsole(hpc)` can block indefinitely
    waiting for attached console processes to exit (not only on unread output).
    Therefore `ClosePseudoConsole` MUST NEVER execute synchronously inside the
    lifecycle/escalation owner thread.
  - Guard `HPCON` with an atomic `closing` flag plus a per-session state mutex
    (`Open(hpc)` / `Closing` / `Closed`). Setting `closing` rejects new
    `resize_terminal` calls immediately without acquiring the `HPCON` mutex,
    and the lifecycle/deadline owner MUST NEVER block waiting for the `HPCON`
    mutex (so a stalled `ResizePseudoConsole` holding the mutex can delay the
    independent `ClosePseudoConsole` helper, NEVER the deadline owner's
    escalation to `TerminateJobObject`).
  - During `closing`, switch the PTY reader thread to a saturation-immune drain
    mode (continuing to read and discard bytes once the bounded VT mailbox is
    full or cancelled) so a saturated mailbox never stalls ConPTY pipe reads.
  - `SIGINT`: launch a bounded overlapped `0x03` (`Ctrl+C`) write using an
    owned heap buffer + overlapped event on a helper so a stalled write or
    delayed `CancelIoEx`/`GetOverlappedResult` completion NEVER blocks the
    escalation owner past the grace deadline.
  - `SIGTERM` / `SIGHUP`: set atomic `closing` and spawn/wake the independent
    `ClosePseudoConsole` helper (which acquires the `HPCON` guard, transitions
    `Open(hpc)` -> `Closing`, and invokes `ClosePseudoConsole(hpc)`),
    delivering `CTRL_CLOSE_EVENT` without ever blocking the lifecycle/deadline
    owner even if `ResizePseudoConsole` is stalled.
  - `SIGKILL` (or grace-window escalation when direct child is alive or
    `GroupState` is `Occupied`/`Unknown`): the lifecycle owner MUST escalate to
    `TerminateJobObject(job, 1)` on schedule **even while `ResizePseudoConsole`,
    `ClosePseudoConsole`, or a `Ctrl+C` write cancellation is still pending**
    (reporting `forced_kill = true` iff `TerminateJobObject` succeeds).
  - Retain all in-flight I/O buffers, kernel handles, and the single
    `SessionSlotPermit` (charged to `unresolved_teardown_count` on deadline
    expiry) until EVERY helper (`ResizePseudoConsole` helper,
    `ClosePseudoConsole` helper, `Ctrl+C` writer helper, PTY reader, VT worker,
    and lifecycle owner) completes.
  - **Guaranteed single independent `HPCON` close on ALL terminal paths:**
    Terminating the Job Object does NOT release the pseudoconsole, and
    awaiting the draining reader before initiating `ClosePseudoConsole` risks
    waiting for EOF indefinitely. Therefore EVERY acquired `HPCON` MUST be
    closed **exactly once** via the guarded `Open(hpc)` -> `Closing` ->
    `Closed` independent close helper across ALL terminal paths —
    `SIGTERM`/`SIGHUP`, direct `SIGKILL`, natural child exit / `SIGINT`-triggered
    exit on `close_session`, `shutdown_all`, AND every pre-publication failure
    or cancellation after `CreatePseudoConsole` succeeds — initiating the
    independent close helper BEFORE awaiting reader EOF/join, reusing the same
    late-helper `SessionSlotPermit` / `unresolved_teardown_count` retention
    rules.
- **Reaping (`try_reap`):** When `WaitForSingleObject(process_handle, 0)`
  returns `WAIT_OBJECT_0`, read `GetExitCodeProcess`, record `Reaped(status)`,
  initiate the guarded `ClosePseudoConsole` helper if `HPCON` is still `Open`
  (without blocking on reader EOF first), and release `process_handle` /
  `job_handle` only after final clearance is captured and all teardown helpers
  have completed.
- **Resize (`ResizePseudoConsole`):** Acquire the `HPCON` guard; if still
  `Open(hpc)`, resize ConPTY with `COORD { X: cols as i16, Y: rows as i16 }`,
  and update `libghostty-vt` with active pixel metrics (`cols * cell_width`,
  `rows * cell_height`).

### Decision 4: Windows Execution Confinement Parity (`src/configuration/`)

- **Path separation, drive-relative refusal, & device rejection:** Treat `/`
  and `\` as path separators. Classify drive-prefixed tokens (`C:foo`,
  `C:\foo`, `\\server\share`) as non-bare (reconciling the base bare-command
  rule so `C:foo` is never treated as bare). **Refuse drive-relative paths**
  (`<Drive>:<non-separator>`, e.g., `C:foo`) fail-closed with
  `confinement_denied` rather than consulting ambient per-drive `cwd` (`=C:`).
  Reject NUL bytes, non-UTF-8 canonical paths, and Win32 device paths
  (`\\.\...`, `\\?\GLOBALROOT\...`, reserved DOS device names).
- **Prefix stripping as comparison-only + round-trip verification:** Strip
  `\\?\` verbatim prefixes (`\\?\C:\foo` -> `C:\foo` with uppercase drive
  letter, `\\?\UNC\server\share` -> `\\server\share`) strictly as the **policy
  comparison representation**. Verify that the exact path supplied to
  `CreateProcessW(lpApplicationName)` and `lpCurrentDirectory` round-trips
  under `fs::canonicalize` to the identical verified canonical object (or fail
  closed with `confinement_denied` for non-round-tripping paths such as
  `> MAX_PATH`, trailing dots/spaces, or ambiguous device names).
- **Per-directory case-sensitivity & native equivalence (no Unicode-folding spoofing):**
  Windows NTFS directories can be marked case-sensitive
  (`FILE_CS_FLAG_CASE_SENSITIVE_DIR`), AND even in a verified case-insensitive
  NTFS directory, regex Unicode simple case-folding does NOT equal Windows
  filesystem case equivalence (for example, Unicode Kelvin sign `U+212A` `K`
  folds to ASCII `K`/`k` under regex Unicode folding, whereas NTFS does not
  equate `U+212A` with `K`).
  - For **exact allow grants** (`cd-constraints` ancestry and exact
    `command-path` equality): drive letters compare case-insensitively, exact
    component match always succeeds, and non-exact equivalence is permitted ONLY
    via native Windows filesystem equivalence (verified case-insensitive parent
    directory `FILE_CS_FLAG_CASE_SENSITIVE_DIR == 0` plus native OS identity /
    `GetFileInformationByHandleEx(FileIdInfo)` or `CompareStringOrdinal`
    equivalence — NEVER regex Unicode simple folding). If a directory is
    case-sensitive or its case-sensitivity cannot be proven insensitive, exact
    UTF-16 component equality is required (fail closed).
  - For **`[[deny-commands]]`** (`command`, `command-path`, `cd-constraints`):
    match exact OR native case-folded so a deny rule never misses a case
    variant (fail-safe).
- **Bare command resolution (`PATH`) & conservative allow / dual-branch deny regexes:**
  Split trusted baseline `PATH` on `;`, strip optional surrounding quotes on
  absolute directory entries, ignore empty and relative entries, and resolve
  `<name>` (when already ending in `.exe` or `.com`, case-insensitively) or
  `<name>.exe` then `<name>.com`, verifying PE magic headers.
  - On **allow grants** (`command-regex` and `command-path-regex`): default to
    **exact (case-sensitive)** regex matching. Permit automatic **ASCII-only**
    case-insensitive matching (`unicode(false)` / ASCII case-folding so
    non-ASCII characters like `U+212A` NEVER fold to ASCII) ONLY when BOTH (a)
    the matched baseline `PATH` directory (for `command-regex`) or full
    canonical ancestry excluding drive letter (for `command-path-regex`) is
    positively verified case-insensitive (`FILE_CS_FLAG_CASE_SENSITIVE_DIR == 0`),
    AND (b) the subject is pure ASCII; for any non-ASCII subject or any
    case-sensitive/unproven directory, require exact case-sensitive regex
    matching.
  - On **`[[deny-commands]]`** (`command-regex`, `command-path-regex`, and
    `envvar-regex`): evaluate **exact OR folded** (compile the exact anchored
    pattern `\A(?:<PATTERN>)\z` AND the folded pattern with `case_insensitive(true)`
    wrapping `<PATTERN>` so inline flags like `(?-i:...)` apply within their
    local scope while negated classes like `[^a]` still match `"A"` via the
    exact branch and `"CMD"` matches `^cmd$` via the folded branch). A deny
    triggers if EITHER branch matches.
- **Case-insensitive environment variables:** Deduplicate and look up baseline
  and runtime environment keys case-insensitively on Windows (rejecting runtime
  `env` maps containing conflicting case-variant keys such as `Path` and
  `PATH`), compile `envvar-regex` with `case_insensitive(true)` on Windows, and
  preserve exact case-sensitive behavior on Unix.

### Decision 5: Windows Private Disk Artifact Cache (`src/capture/cache.rs`)

- Assumes stable trusted parent directories above `<cache_dir>/captures/` (same
  trust scope as Unix; an admitted same-user child remains outside OS sandbox
  guarantees).
- Reject any NTFS reparse point (`FILE_ATTRIBUTE_REPARSE_POINT`, catching both
  symlinks and NTFS directory junctions) on `<cache_dir>/captures`.
- Because a Windows process token's default `TokenOwner` (e.g.,
  `BUILTIN\Administrators` under elevation) can differ from `TokenUser`,
  explicitly bind the owner SID (`SetSecurityDescriptorOwner(..., user_sid, FALSE)`)
  AND protected DACL (`SE_DACL_PROTECTED`, blocking inherited parent
  permissions, single `ACCESS_ALLOWED_ACE` with
  `OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` granting `FILE_ALL_ACCESS`
  strictly to `TokenUser`) on `CreateDirectoryW`, and immediately verify the
  created directory's owner SID + protected DACL before first use.
- When verifying a pre-existing (or newly created) `<cache_dir>/captures/`,
  query `GetNamedSecurityInfoW(OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)`
  plus `GetSecurityDescriptorControl` and fail closed with `capture_failed`
  unless ALL of the following hold:
  1. Owner SID equals `TokenUser` (the current user SID).
  2. Security descriptor control has `SE_DACL_PROTECTED` set (rejecting any
     unprotected directory that could inherit later parent grants).
  3. DACL is non-NULL (a NULL DACL grants Everyone full access).
  4. Every ACE in the DACL is an explicitly recognized safe form: accept ONLY
     `ACCESS_ALLOWED_ACE_TYPE` whose trustee SID equals `TokenUser` (or
     `ACCESS_DENIED_ACE_TYPE`); **fail closed on any foreign grant SID or any
     unrecognized/unsupported ACE type** (including
     `ACCESS_ALLOWED_OBJECT_ACE_TYPE`, `ACCESS_ALLOWED_CALLBACK_ACE_TYPE`,
     `ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE`, and
     `ACCESS_ALLOWED_COMPOUND_ACE_TYPE`).
- Create exclusive temp files directly via `CreateFileW` with
  `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT` and an explicit `SECURITY_ATTRIBUTES`
  binding BOTH owner SID (`TokenUser`) AND protected current-user-only DACL
  (`SE_DACL_PROTECTED`), and verify the file handle's owner SID + protected
  DACL via `GetSecurityInfo` before publishing via atomic no-clobber
  `fs::hard_link` + `fs::remove_file`.

### Decision 6: Windows CI and Release Qualification (`x86_64` and `arm64`)

- Enable `windows` in `.auxiliary/configuration/copier-answers.yaml` (keeping
  both `x86_64` -> `windows-2025` / `x86_64-pc-windows-msvc` and `arm64` ->
  `windows-11-arm` / `aarch64-pc-windows-msvc`) via Copier update per the
  template runbook, updating `common-initializer.yaml` cleanly without manual
  template edits.
- Extend `allowed_platforms` in project-owned `.github/workflows/common-tester.yaml`
  to accept both Windows tuples and confirm `.github/actions/setup-build-env/action.yml`
  provisions Zig `0.15.2` cleanly on both `windows-2025` and `windows-11-arm`.
- Verify `releaser.yaml` produces signed/attested `.exe` artifacts for both
  Windows architectures alongside Linux and macOS.

## Risks / Trade-offs

- **[`windows-11-arm` Zig 0.15.2 availability or runner queue contention]** →
  `mlugg/setup-zig@v2` may install native `windows-aarch64` or x86_64 Zig under
  Windows Prism emulation; verify on an implementation PR/branch early. If
  `windows-11-arm` proves unavailable or broken upstream, surface the evidence
  to the operator before excluding `windows:arm64`.
- **[ConPTY `ClosePseudoConsole` blocking indefinitely before Windows 11 24H2 or on full output pipes]** →
  Microsoft documents that `ClosePseudoConsole` can block waiting for attached
  console processes to exit and/or waiting for unread output to drain.
  Mitigation: invoke `ClosePseudoConsole` asynchronously on an independently
  progressing helper thread (never inside the lifecycle/escalation owner),
  switch the PTY reader into saturation-immune teardown drain mode, keep the
  deadline owner able to call `TerminateJobObject` on schedule while close is
  pending, and retain the single slot permit until the helper completes.
- **[Windows `--clear-environment` breaking Win32 binaries lacking `SystemRoot`]** →
  Some Windows system binaries fail initialization if `SystemRoot` is absent.
  Mitigation: remain faithful to explicit `--clear-environment` (zero hidden
  injection) and document `--inherit-envvar SystemRoot` clearly in
  `documentation/usage.md` and Windows integration test helpers.
- **[`CreateProcessW` on granted `cmd.exe` remains subject to `cmd.exe` parsing]** →
  Document explicitly alongside Unix `/bin/sh` that granting a shell executable
  delegates subsequent command parsing to that shell; native PE-only default
  prevents *unintended* `cmd.exe` dispatch via `.bat`/`.cmd`.
- **[Filesystem stability between canonicalization and `CreateProcessW`]** →
  Same TOCTOU scope as Unix `execve`: assumes trusted `PATH` directories and
  allowed roots are not writable by untrusted local actors between policy check
  and `CreateProcessW`.
