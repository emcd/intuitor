# PTY Subsystem (`runtime` feature)

Owns bounded PTY session management (`SessionManager`), atomic pre-allocation
`SessionSlotPermit` accounting, platform-neutral launch/cancellation/supervision
seams, and dedicated per-session `!Send` VT workers across Unix and Windows:

- **Unix (`src/pty/platform/unix*`):** Qualified direct `openpty` + `fork` +
  `execve` launching, pollable owned PTY FDs with cancel-pipe unblocking for
  both `poll(2)` and full bounded channels, and exclusive single-owner
  non-blocking `waitid`/`waitpid` supervision with positive-PGID `killpg`
  escalation and tri-state `GroupState` inspection.
- **Windows (`src/pty/platform/windows*`):** Overlapped private local named
  pipes (`PIPE_REJECT_REMOTE_CLIENTS`) with manual-reset cancel events and
  bounded `CancelIoEx` transferring delayed IRPs to detached completion owners,
  saturation-immune teardown draining, direct `CreateProcessW` launch
  (`bInheritHandles = FALSE`, `CREATE_SUSPENDED`, `CREATE_UNICODE_ENVIRONMENT`,
  `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` + `PROC_THREAD_ATTRIBUTE_JOB_LIST`
  atomic non-breakaway `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object),
  serialized pre-resume cancellation barriers with confirmed termination
  cleanup, and handle-backed `WindowsProcessSupervisor` with guaranteed single
  asynchronous `ClosePseudoConsole` across all terminal paths.

All OS-specific handles and FFI live strictly under `src/pty/platform/unix*`
and `src/pty/platform/windows*`.
