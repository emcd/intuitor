# PTY Subsystem (`runtime` feature)

Owns bounded PTY session management (`SessionManager`), atomic pre-allocation
`SessionSlotPermit` accounting, qualified direct Unix `execve` launching
(eliminating `portable-pty` Unix spawn hazards), pollable owned PTY FDs with
cancel-pipe unblocking for both `poll(2)` and full bounded channels, exclusive
single-owner non-blocking `waitid`/`waitpid` supervision with positive-PGID
`killpg` escalation and tri-state `GroupState` inspection, and dedicated
per-session `!Send` VT workers.

OS-specific launch, PTY allocation, and process-group supervision live under
`src/pty/platform/` behind narrow internal traits designed for future Windows
ConPTY + Job Object support.
