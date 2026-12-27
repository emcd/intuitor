## ADDED Requirements

### Requirement: Qualified Direct Windows ConPTY Launch and Job Object Supervision
On Windows (`x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`), Intuitor SHALL
provide full PTY session management behind the same platform-neutral
`SessionManager`, `SessionSlotPermit`, and `VtWorker` boundaries as Unix,
launching admitted programs directly via Win32 ConPTY and `CreateProcessW`
atomically attached at creation time to an owned Win32 Job Object:
- **Native PE launch with zero implicit shell:** Launch ONLY verified native
  Windows PE executables (case-insensitive `.exe` or `.com` extension with
  verified `MZ` + `PE\0\0` header) directly via `CreateProcessW` with explicit
  `lpApplicationName` set to the policy-resolved verified executable path,
  deterministic CRT-escaped `lpCommandLine`, explicit `lpCurrentDirectory` set
  to the verified effective `cwd`, and explicit UTF-16 `lpEnvironment` under
  `CREATE_UNICODE_ENVIRONMENT`. Intuitor MUST NEVER invoke `cmd.exe`
  implicitly or fall back to script handlers (`.bat`, `.cmd`, `.ps1`).
- **Zero parent handle leakage & atomic Job Object attachment at creation:**
  Allocate ConPTY pipes and the anonymous Job Object (`CreateJobObjectW`,
  configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and without breakaway
  permissions) with `bInheritHandle = FALSE` on every handle, close ConPTY's
  child-side pipe ends in the parent immediately after `CreatePseudoConsole`
  returns, and call `CreateProcessW` with `bInheritHandles = FALSE`,
  `EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED`,
  and a two-attribute `PROC_THREAD_ATTRIBUTE_LIST` containing BOTH
  `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` AND `PROC_THREAD_ATTRIBUTE_JOB_LIST`
  (never `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`). Because job attachment occurs
  atomically inside `CreateProcessW`, supervisor death even at the pre-resume
  barrier closes the last job handle and terminates the suspended child without
  stranding an unowned process. If `UpdateProcThreadAttribute` or
  `CreateProcessW` rejects the attribute list, Intuitor MUST fail closed with
  `pty_spawn_failed` (`phase = "create_process"`), initiate guarded single
  `ClosePseudoConsole`, and NEVER fall back to uncontained process creation.
- **Serialized pre-resume handoff and confirmed cleanup:** Serialize the
  pre-resume decision (`cancel`/`shutting_down` check and `ResumeThread`)
  behind the launch-delivery lock so cancellation resolves strictly before
  `ResumeThread` (never resuming the child) or strictly after `ResumeThread`
  (handing off to normal Job Object teardown). Because `TerminateProcess` is
  asynchronous and can fail, on `ResumeThread` failure (`(DWORD)-1`) or
  pre-resume cancellation Intuitor MUST:
  1. Close `pi.hThread`, issue `TerminateProcess(pi.hProcess, 1)` and
     `TerminateJobObject(job, 1)`, initiate the guarded single independent
     `ClosePseudoConsole` helper, and wait bounded by the cleanup deadline
     (`WaitForSingleObject(pi.hProcess, rem_ms)`) for kernel confirmation
     (`WAIT_OBJECT_0`) BEFORE closing `pi.hProcess` and releasing
     `SessionSlotPermit`.
  2. If `TerminateProcess`/`TerminateJobObject` fails or `WaitForSingleObject`
     times out at the cleanup deadline, return the bounded launch failure
     (`pty_spawn_failed` with `phase = "resume"`, or `cancelled`) while
     retaining `pi.hProcess`, `job_handle`, and the single `SessionSlotPermit`
     charged to `unresolved_teardown_count` in a detached cleanup owner until
     kernel process termination and `HPCON` close are confirmed (never closing
     `pi.hProcess` or releasing capacity early).
- **No PID-reuse hazard:** The exclusive lifecycle owner SHALL retain kernel
  `HANDLE` ownership (`process_handle`, `job_handle`, and synchronized `HPCON`
  state) throughout observation and teardown, releasing handles only after
  direct-child termination, final process-tree clearance, and all teardown
  helpers complete.

#### Scenario: Native PE launches inside ConPTY with atomic Job Object and zero leaked handles
- **WHEN** `spawn_session` launches a permitted Windows PE executable under
  `--clear-environment` with `--inherit-envvar SystemRoot` and an explicit
  runtime `cwd` using `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` +
  `PROC_THREAD_ATTRIBUTE_JOB_LIST`
- **THEN** the child is atomically born inside the Job Object, observes the
  exact granted environment (with ungranted ambient variables absent), runs in
  the granted `cwd`, inherits no unrelated parent handles, and streams VT
  output into `libghostty-vt`

#### Scenario: Batch script is refused without invoking cmd.exe
- **WHEN** a caller requests spawning a `.bat` or `.cmd` file directly
- **THEN** launch fails closed before `CreateProcessW` and no marker file is
  created by an implicit `cmd.exe` invocation

#### Scenario: Job-list creation rejection fails closed and supervisor death before resume strands no child
- **WHEN** `CreateProcessW` rejects `PROC_THREAD_ATTRIBUTE_JOB_LIST` OR an
  isolated supervisor process terminates while the child is paused at the
  pre-resume barrier
- **THEN** creation rejection fails closed with `pty_spawn_failed`
  (`phase = "create_process"`), closes `HPCON` once, and releases capacity to
  zero; on supervisor death before resume, last-close `KILL_ON_JOB_CLOSE`
  terminates the suspended child automatically with zero stranded process

#### Scenario: ResumeThread failure or delayed termination retains handle and slot charge
- **WHEN** `ResumeThread` fails (or pre-resume cancellation wins) and
  `TerminateProcess` confirmation is delayed past the cleanup deadline or fails
- **THEN** `spawn_session` returns `pty_spawn_failed` (`phase = "resume"`) or
  `cancelled` promptly at the deadline, the detached cleanup owner retains
  `pi.hProcess`, `job_handle`, and the single slot charged to
  `unresolved_teardown_count` until kernel termination and `HPCON` close are
  confirmed, and capacity returns to zero only after confirmation

#### Scenario: Cancellation racing ResumeThread resolves strictly before or after resume
- **WHEN** caller cancellation or `shutdown_all` arrives while a suspended
  Windows child is at the pre-resume decision barrier
- **THEN** either cancellation wins before `ResumeThread` (terminating and
  confirming death of the unresumed child with zero user instructions executed)
  or `ResumeThread` completes first and teardown immediately cleans up the
  assigned Job Object under the shared deadline without leaking a session or
  slot

### Requirement: Cancellable Windows ConPTY Pipe I/O and Resize
On Windows, Intuitor SHALL use overlapped local named pipes (with
`PIPE_REJECT_REMOTE_CLIENTS`, `nMaxInstances = 1`, and a private current-user
DACL) paired with a manual-reset Win32 cancel event so both the PTY reader
thread and VT worker writes stay bounded on teardown or write-timeout:
- Any cancelled, timed-out, or wait-errored (`WAIT_FAILED`) overlapped
  `ReadFile` / `WriteFile` MUST call `CancelIoEx` and bound caller/escalation
  waiting by the remaining deadline. Because `CancelIoEx` does NOT guarantee
  immediate kernel completion, if completion does not arrive within the bound
  (or the wait fails), the caller/escalation owner MUST return promptly while
  transferring ownership of the in-flight worker, `OVERLAPPED`, event, heap
  buffer, pipe handle, and the single `SessionSlotPermit` (charged to
  `unresolved_teardown_count`) to a detached completion owner that waits until
  `GetOverlappedResult(..., TRUE)` terminal completion before freeing memory or
  closing handles.
- During session teardown (`closing`), the PTY reader thread SHALL continue
  draining the ConPTY output pipe even if the bounded VT worker mailbox is
  saturated or cancelled (discarding post-cancel bytes), preventing mailbox
  backpressure from stalling ConPTY output drain or `ClosePseudoConsole`.
- `resize_terminal` SHALL check the atomic `closing` flag and serialize against
  `ClosePseudoConsole` via the per-session `HPCON` guard (calling
  `ResizePseudoConsole` with validated `COORD { X: cols, Y: rows }` only while
  `HPCON` is open) and update `libghostty-vt` with computed active cell pixel
  metrics (`cols * cell_width`, `rows * cell_height`). The lifecycle/escalation
  deadline owner MUST NEVER block waiting for the `HPCON` guard held by an
  in-flight `ResizePseudoConsole`.

#### Scenario: Delayed CancelIoEx completion bounds caller and retains buffer and slot through terminal completion
- **WHEN** an overlapped ConPTY read or write is cancelled (or hits a write
  timeout / wait error) and kernel `CancelIoEx` completion is delayed past the
  caller/teardown deadline
- **THEN** the caller/teardown returns promptly at the deadline while retaining
  the worker, `OVERLAPPED`, event, heap buffer, handle, and single slot charge
  in `unresolved_teardown_count` until terminal `GetOverlappedResult`
  completion finishes, with zero use-after-free

#### Scenario: Windows resize serializes with teardown and updates ConPTY grid and VT pixel geometry
- **WHEN** a caller resizes a live Windows session from `80x24` to `120x40`
- **THEN** `ResizePseudoConsole` updates the ConPTY viewport to `120x40`
  without racing with `ClosePseudoConsole`, and subsequent snapshots report
  `cols = 120`, `rows = 40`, and matching `pixel_width` / `pixel_height`

### Requirement: Windows Job Object Process-Tree Teardown and Signal Mapping
On Windows, `close_session` and `shutdown_all` SHALL enforce the exact same
single overall deadline, orthogonal timeout outcome, and bounded unresolved
capacity accounting as Unix, backed by the session's Win32 Job Object:
- **Direct-child observation independent of pipe EOF:** Observe direct-child
  exit via non-blocking `WaitForSingleObject(process_handle, 0)` and
  `GetExitCodeProcess`, independent of ConPTY pipe EOF.
- **Tri-state Job Object clearance (`GroupState`):** Inspect live process-tree
  membership via `QueryInformationJobObject(JobObjectBasicProcessIdList)` with
  bounded buffer-growth retries on `ERROR_MORE_DATA`. Report
  `GroupState::Empty` only when zero active processes remain in a confirmed
  non-truncated list, `GroupState::Occupied` when any active process remains,
  and `GroupState::Unknown` on any API error or retry saturation.
- **Non-blocking graceful phase and guaranteed deadline escalation:**
  - `SIGINT`: issue an overlapped `0x03` (`Ctrl+C`) write using an owned heap
    buffer + overlapped event on an independent helper so a blocked write or
    delayed `CancelIoEx`/`GetOverlappedResult` completion NEVER stalls the
    escalation owner past the grace deadline.
  - `SIGTERM` (default) and `SIGHUP`: set the atomic `closing` flag and invoke
    `ClosePseudoConsole` on an independently progressing helper thread (which
    acquires the `HPCON` guard, transitions `Open` -> `Closing`, and closes
    `HPCON` — NEVER synchronously on the lifecycle/escalation owner, so neither
    a stalled `ResizePseudoConsole` nor a pre-Windows 11 24H2 blocking
    `ClosePseudoConsole` can stall escalation), delivering `CTRL_CLOSE_EVENT`
    while the reader continues saturation-immune output draining.
  - `SIGKILL` (or grace-expiry escalation when direct child is alive or
    `GroupState` is `Occupied` or `Unknown`): the lifecycle owner MUST escalate
    to `TerminateJobObject(job_handle, 1)` on schedule **even while
    `ResizePseudoConsole`, `ClosePseudoConsole`, or a `Ctrl+C` write
    cancellation is still pending**, recording `forced_kill = true` iff
    `TerminateJobObject` succeeds, and wait within the remaining single
    deadline for direct-child termination and `GroupState::Empty`.
  - **Guaranteed single independent `HPCON` close on ALL terminal paths:**
    Every acquired `HPCON` MUST be closed **exactly once** via the guarded
    `Open` -> `Closing` -> `Closed` independent close helper across ALL
    terminal paths — including `SIGTERM`/`SIGHUP`, direct `SIGKILL`, natural
    exit or `SIGINT`-triggered exit followed by `close_session`, `shutdown_all`,
    and every pre-publication launch failure or cancellation occurring after
    `CreatePseudoConsole` succeeds — initiating the close helper **before**
    awaiting reader EOF/join (never waiting for reader EOF before calling
    `ClosePseudoConsole`).
  - Retain all in-flight buffers, kernel handles, and the single
    `SessionSlotPermit` (charged to `unresolved_teardown_count` if any helper
    or termination outlasts the single deadline) until EVERY helper
    (`ResizePseudoConsole` helper, `ClosePseudoConsole` helper, `Ctrl+C` writer
    helper, PTY reader, VT worker, and lifecycle owner) completes.

#### Scenario: Windows child and spawned grandchild tree terminate under Job Object escalation
- **WHEN** a Windows session spawns a grandchild process that ignores
  `CTRL_CLOSE_EVENT` and `close_session` is called with `SIGTERM` and a
  500 ms deadline
- **THEN** `ClosePseudoConsole` initiates graceful close asynchronously,
  escalation calls `TerminateJobObject` on schedule, both direct child and
  grandchild terminate, `close_session` reports `forced_kill = true`,
  `reaped = true`, `group_clearance = "cleared"`, and tracked slot count
  returns to zero

#### Scenario: Blocked ClosePseudoConsole or stalled ResizePseudoConsole across grace still escalates
- **WHEN** an injected `ClosePseudoConsole` OR an injected in-flight
  `ResizePseudoConsole` holding the `HPCON` guard blocks past the grace window
  (and optionally past the overall deadline) on a live Windows session
- **THEN** the lifecycle owner still invokes `TerminateJobObject` when grace
  expires without blocking on the `HPCON` guard or `ClosePseudoConsole`,
  preserves orthogonal timeout fields if a helper outlasts the overall
  deadline, and retains handles and the single slot permit in
  `unresolved_teardown_count` until both resize and close helpers finish

#### Scenario: Direct SIGKILL and pre-publication launch failure each close HPCON once and finish reader cleanly
- **WHEN** a live Windows session is closed directly with `signal = "SIGKILL"`
  OR a launch fails after `CreatePseudoConsole` (e.g., `CreateProcessW`
  rejection)
- **THEN** the guarded independent close helper invokes `ClosePseudoConsole`
  exactly once without waiting for reader EOF first, the draining reader thread
  exits cleanly within the single deadline, and tracked slot counts return to
  zero (or remain charged under `unresolved_teardown_count` if cleanup
  outlasts the deadline)

#### Scenario: Windows exit wait matches independently of descendant-held console pipe
- **WHEN** a Windows direct child exits normally while a spawned descendant
  keeps running in the Job Object
- **THEN** `wait_for(condition = "exit")` matches promptly with the direct
  child's exit code without waiting for ConPTY pipe EOF
