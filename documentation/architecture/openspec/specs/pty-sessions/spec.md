# PTY Sessions Specification

## Purpose

Defines bounded PTY session lifecycle management, qualified direct Unix launch,
pollable owned FDs, exclusive single-owner process-group supervision, mode-aware
input encoding, runtime terminal capability toggles, quiescence/condition
waiting, synchronized resize, and single-deadline teardown semantics.

## Requirements

### Requirement: Bounded PTY Session Lifecycle and Qualified Unix Launch
The session manager SHALL allocate a unique `session_id` (UUID v4) for each
spawned session and SHALL enforce `--sessions-max` strictly via an **atomic
pre-allocation capacity reservation** (`SessionSlotPermit`) acquired **before**
allocating PTY fds, spawning threads, or calling `fork()`, accounting for
`live_count + in_flight_spawn_count + exited_retained_count + closing_count + unresolved_teardown_count <= --sessions-max`.
The permit SHALL transfer through spawn -> live -> closing ->
unresolved-teardown and release ONLY on verified spawn failure/cancellation or
verified teardown completion.

On Unix, Intuitor SHALL NOT delegate child spawning to
`portable-pty::SlavePty::spawn_command` (which injects `SHELL` after
`env_clear`, substitutes `$HOME` for invalid `cwd`, runs async-signal-unsafe
`/dev/fd` enumeration post-fork, and invokes `execvp` with `ENOEXEC` shell
fallback). Instead, `src/pty/platform/unix.rs` SHALL establish process-wide
`SIGCHLD = SIG_DFL` (with `SA_NOCLDWAIT` cleared) before spawning and execute a
**qualified direct Unix launch path**:
- Pre-allocate exact `CString` `resolved_exec_path`, `argv`, policy-filtered
  `envp` (never adding `SHELL`), and canonical `cwd` before `fork()`.
- Open a `CLOEXEC` fixed-size exec-error pipe (`(phase: u32, errno: i32)`) so
  any post-fork setup or `execve` error writes a fixed-size record to the
  parent, while clean `0`-byte EOF establishes **only** that no setup or
  `execve` error was reported (it is NOT positive proof that `execve` ran,
  since an external fatal signal such as `SIGKILL` killing the child before
  `execve` produces the same `0`-byte EOF and signal wait status as immediate
  post-exec signal death).
- Post-fork, invoke ONLY async-signal-safe syscalls: reset signal dispositions
  and mask, checked `setsid()`, checked `ioctl(slave_fd, TIOCSCTTY, 0)`,
  checked `dup2` to stdio `0/1/2`, `O_CLOEXEC` / `close_range` hygiene closing
  fds `> 2` except the error pipe write end (zero post-fork allocation or
  `/dev/fd` reads), checked `chdir(canonical_cwd)` (never substituting
  `$HOME`), and direct **`execve()`** (zero `ENOEXEC` shell fallback).
- Classify the parent-side error-pipe handoff exhaustively without leaking the
  child or `SessionSlotPermit`:
  1. **Complete `(phase, errno)` error record:** Definite launch failure —
     reap the failed child via `waitpid`, close PTY fds, release
     `SessionSlotPermit`, and return `pty_spawn_failed` naming `phase` and OS
     `errno` (`ENOEXEC`, `ENOENT`, `EACCES`, etc.).
  2. **Truncated/malformed record or pipe read error:** Fail closed as
     indeterminate launch failure — transfer the child and `SessionSlotPermit`
     into bounded teardown/cleanup (signaling if still alive while pinned,
     reaping via `waitpid`, closing PTY fds, releasing the permit only on
     verified completion or retaining in `unresolved_teardown_count`), and
     return `pty_spawn_failed`.
  3. **Caller cancellation while awaiting error pipe:** Transfer ownership of
     the forked child and `SessionSlotPermit` cleanly into bounded teardown/
     cleanup (never abandoning the child or leaking the permit).
  4. **Clean `0`-byte EOF (no reported setup/exec error):** Perform a
     non-blocking handoff check via `waitid(P_PID, child_pid, ..., WEXITED | WNOWAIT | WNOHANG)`:
     - Child still alive -> hand off normally as a live session (`alive = true`).
     - Child already exited normally (`CLD_EXITED`) -> preserve legitimate fast
       exits (e.g., `true`, `echo`) as a retained exited session (`alive = false`,
       recorded `exit_status`, accepted PTY output drained, `pgid` pinned until
       `close_session`).
     - Child already terminated by signal (`CLD_KILLED` / `CLD_DUMPED`) at
       handoff -> return `pty_spawn_failed` with
       `reason = "indeterminate_signal_at_launch"` and the observed signal.
       Make no confirmed-exec claim and publish no session ID. Before reaping,
       transfer the unreaped child, PTY fds and `SessionSlotPermit` to the
       exclusive bounded cleanup owner. While identity is pinned, apply the
       existing owned-group inspection, escalation, reap, invalidation and
       timeout rules to any verified owned group, even if the leader is already
       dead. Never signal an unverified group; death before `setsid` does not
       establish one. If no group was established, reap the direct child and
       close fds. Release capacity only on verified cleanup; charge outstanding
       cleanup to `unresolved_teardown_count`, never `exited_retained_count`.

Sessions SHALL be initialized with configured `cols` (bounds `[10, 500]`,
default `80`), `rows` (bounds `[5, 200]`, default `24`), effective `TERM` /
`COLORTERM`, canonical `cwd`, and policy-filtered environment, tracking
`session_id`, `command`, `args`, `pid`, `cols`, `rows`, `created_at`, `alive`,
`exit_status`, `output_eof`, `active_buffer`, and `title`. Exited sessions
SHALL remain inspectable via `list_sessions`, `get_snapshot`, and
`capture_screenshot` until `close_session` completes teardown, reaps the direct
child, releases VT resources, and reclaims the capacity slot.

#### Scenario: Spawning within capacity succeeds and initializes VT state
- **WHEN** a caller spawns a session with `command = "sh"`, `cols = 80`,
  `rows = 24` while accounted sessions are below `--sessions-max`
- **THEN** the session manager atomically reserves a slot, allocates owned
  pollable PTY fds, launches via direct `execve` observing clean `0`-byte
  error-pipe EOF (no reported setup/exec error) and a live or fast-`CLD_EXITED`
  child at handoff, starts the exclusive lifecycle owner, cancellable reader,
  and dedicated VT worker, and returns the new `session_id` and session
  metadata

#### Scenario: Pre-exec fatal signal or truncated error record fails closed without leaking slot
- **WHEN** a forked child is killed by `SIGKILL` before `execve` (producing
  `0`-byte error-pipe EOF and `CLD_KILLED` at handoff) OR the error pipe yields
  a truncated record
- **THEN** the launcher does NOT claim confirmed `execve` or consume a retained
  session slot; it transfers/completes bounded child cleanup, reaps the child,
  releases `SessionSlotPermit`, and returns `pty_spawn_failed` (reporting
  `reason = "indeterminate_signal_at_launch"` and `signal` on signal death at
  handoff). For clean EOF with an already-signaled leader and a surviving
  verified in-group member at handoff, verify group cleanup precedes leader
  reap and capacity release; for death before `setsid` verify no unverified
  group signal.

#### Scenario: Concurrent last-slot spawns admit at most one session atomically
- **WHEN** active sessions are at `--sessions-max - 1` and two `spawn_session`
  calls arrive concurrently
- **THEN** atomic pre-allocation reservation admits exactly one spawn and
  rejects the other with `session_limit_reached` (reporting `live_count`,
  `in_flight_spawn_count`, `exited_retained_count`, `closing_count`,
  `unresolved_teardown_count`, and `sessions_max`) without spawning a second
  process

#### Scenario: Shebang-less executable fails with ENOEXEC without running a shell
- **WHEN** a policy grants an executable text file lacking a `#!` shebang (that
  would write a marker file if interpreted by `/bin/sh`) and a caller invokes
  `spawn_session`
- **THEN** direct `execve` fails with `ENOEXEC`, the server reaps the failed
  child, releases the reserved slot, returns `pty_spawn_failed`, and the marker
  file is absent

#### Scenario: Missing interpreter fails at spawn without leaking session or slot
- **WHEN** a policy grants a script whose `#!` interpreter does not exist and a
  caller invokes `spawn_session`
- **THEN** the `CLOEXEC` exec-error pipe reports `ENOENT`, the parent reaps the
  failed child immediately, releases the reserved slot, and returns
  `pty_spawn_failed` (not an `Aborted` running session)

#### Scenario: Cleared or unset SHELL is absent in child environment
- **WHEN** the server runs with `--clear-environment` (without inheriting or
  assigning `SHELL`) or a runtime `env` unsets `SHELL = null`, and launches a
  native env probe
- **THEN** the child observes `SHELL` absent from its environment

#### Scenario: Closing an already-exited session releases its slot idempotently
- **WHEN** a child exits naturally with no surviving group members and the
  caller later invokes `close_session`
- **THEN** `close_session` drains any accepted output, reaps the pinned direct
  child without unnecessary `SIGKILL` (`forced_kill = false`, `reaped = true`,
  `ownership_lost = false`, `group_clearance = "cleared"`,
  `teardown_timed_out = false`), frees the VT resources and `--sessions-max`
  slot, and returns the recorded `exit_status`

### Requirement: Dedicated Per-Session VT Worker, Pollable Owned FDs, and Exclusive Single Lifecycle Owner
Each session SHALL separate cancellable PTY I/O, exclusive single-owner child
supervision, and VT state ownership:
- **Owned pollable reader/writer fds & cancellable channel sends:** Because
  `portable-pty 0.9.0`'s `try_clone_reader()` and `take_writer()` return
  type-erased blocking traits over duplicated fds, Unix session setup SHALL
  obtain owned pollable `OwnedFd` handles directly (via native `openpty` or
  `fcntl(F_DUPFD_CLOEXEC)` on the master fd). The PTY reader thread SHALL set
  `O_NONBLOCK` on its owned fd, wait via `poll(2)` on
  `[reader_fd (POLLIN), cancel_pipe_read_fd (POLLIN)]`, and forward chunks over
  a **cancellable bounded channel send** (selecting/waking on the cancel signal
  so a full channel to the VT worker cannot stall teardown either), recording
  `output_eof = true` on EOF/EIO. Triggering the cancel pipe during teardown
  MUST wake and exit the actual reader thread (whether blocked in `poll(2)` or
  on a full channel send) and close its owned fd promptly even if an escaped
  descendant holds the slave open.
- **Exclusive single lifecycle owner:** One single lifecycle owner per session
  SHALL hold exclusive reaping authority for its `child_pid` (with process-wide
  `SIGCHLD = SIG_DFL`, `SA_NOCLDWAIT` cleared, and zero competing `wait*` calls
  anywhere in the process, including detached cleanup paths). On Unix, it MUST
  remain responsive to both direct-child exit and incoming `close_session` /
  shutdown requests at all times — NEVER entering a blocking `waitid` call. It
  SHALL observe direct-child exit independently of reader EOF via non-blocking,
  non-reaping `waitid(P_PID, child_pid, ..., WEXITED | WNOWAIT | WNOHANG)`
  driven by an interruptible teardown-command wait with a short bounded recheck
  interval (or OS `pidfd_open`/`kqueue` readiness multiplexed with the command
  wakeup pipe): upon exit it immediately sets `alive = false`, records
  `exit_status`, and wakes all subscribers while keeping the direct child
  pinned (unreaped) so `pid == pgid` cannot be recycled while retained. On
  `ECHILD` or any ownership loss, it MUST immediately invalidate `pgid`, NEVER
  signal the remembered numeric PGID afterward, and record
  `ownership_lost = true`, `reaped = false`.
- **Dedicated VT worker thread:** Owns the `!Send + !Sync`
  `libghostty-vt::Terminal`, `RenderState`, `RowIterator`, `CellIterator`,
  `key::Encoder`, `mouse::Encoder`, and owned `png`-based `DecodePng`
  (configured with `set_apc_max_bytes_kitty`, Kitty media hardening, and
  storage limit before spawning or consuming any child bytes).
- Terminal `on_pty_write` responses (e.g., DSR or Kitty queries) and caller
  input writes SHALL use a `poll(2)` + `O_NONBLOCK` + cancel-pipe bounded,
  deadline-enforced write path on an owned fd so a stalled child whose PTY
  input buffer is full cannot deadlock the VT worker, reader, or teardown.
- Before serving a final snapshot or returning from `wait_for(exit)` or
  `close_session`, the VT worker SHALL drain already-accepted chunks from the
  reader channel up to the remaining wait/drain budget without blocking
  indefinitely on an open slave fd.

#### Scenario: Concurrent sessions do not block each other
- **WHEN** session A produces a continuous stream of VT output while a caller
  snapshots session B
- **THEN** session B's VT worker services the snapshot without waiting on
  session A's output stream

#### Scenario: Terminal query sequence receives PTY reply
- **WHEN** a child process writes a cursor-position query (`ESC[6n`) to the PTY
- **THEN** the VT worker invokes `on_pty_write` and writes the CPR reply back
  to the child's PTY master

### Requirement: Runtime Terminal Capability Toggles
Each session SHALL inherit server-default terminal capability settings and
SHALL allow per-session overrides on `spawn_session` to test degraded terminal
environments:
- `kitty_graphics` (`bool`, default `true`): when `false`, configure
  `set_kitty_image_storage_limit(0)` so Kitty graphics queries and image
  transmissions are rejected/ignored.
- `kitty_keyboard` (`bool`, default `true`): when `false`, suppress Kitty
  keyboard protocol query responses (`CSI ? ... u`) on `on_pty_write` and force
  `KittyKeyFlags::DISABLED` on `key::Encoder`.
- `color_depth` (`truecolor` | `color256` | `color16`, default `truecolor`):
  configure matching default `TERM` and `COLORTERM` environment variables
  (unless explicitly overridden) and quantize rasterized colors to the emulated
  depth when lower than `truecolor`.

#### Scenario: Disabling Kitty keyboard suppresses protocol queries and encoding
- **WHEN** a session is spawned with `kitty_keyboard = false` and the child
  sends `ESC[>1u` and `ESC[?u`
- **THEN** no `ESC[?...u` reply is written back to the PTY and subsequent
  composed keys encode with `KittyKeyFlags::DISABLED`

#### Scenario: Disabling Kitty graphics prevents image storage
- **WHEN** a session is spawned with `kitty_graphics = false` and the child
  transmits an inline Kitty PNG placement
- **THEN** the terminal stores zero placements and renders no Kitty overlay

### Requirement: Mode-Aware Keyboard, Paste, Focus, and Mouse Input
The session input pipeline SHALL synchronize `libghostty-vt::key::Encoder` and
`libghostty-vt::mouse::Encoder` from the live `Terminal` state before encoding:
- Literal UTF-8 `text` writes bytes directly (or wrapped in bracketed paste
  `ESC[200~...ESC[201~` when optional modifier `paste = true` is set and the
  terminal has bracketed paste mode `DECSET 2004` enabled).
- Structured special keys (e.g., `enter`, `tab`, `shift+tab`, `escape`,
  `backspace`, `delete`, arrows, `home`/`end`/`pageup`/`pagedown`, `f1`–`f12`,
  `ctrl+<key>`, `alt+<key>`, `shift+<key>`, `super+<key>`) SHALL encode
  according to live terminal modes (DECCKM application cursor keys, Kitty
  keyboard protocol, modifyOtherKeys, alt-esc prefix).
- Focus events (`focus = "gained"` or `"lost"`) SHALL encode via
  `libghostty_vt::focus::Event` (`ESC[I` / `ESC[O`) when focus reporting mode
  (`DECSET 1004` / `modes::FOCUS_EVENT`) is active on the terminal, and SHALL
  be a documented no-op (`bytes_written = 0`) when focus reporting is inactive.
- Mouse events (`press`, `release`, `click`, `move`, `scroll_up`,
  `scroll_down`) at 0-based cell `(col, row)` with button and modifiers SHALL
  encode according to the terminal's active mouse tracking and format modes.
- Unknown key names, invalid modifiers, out-of-bounds cell coordinates, `paste`
  supplied without `text`, or ambiguous mutually exclusive input fields MUST be
  rejected with a typed validation error before writing to the PTY.

#### Scenario: Application cursor key mode changes arrow encoding
- **WHEN** a child enables DECCKM (`ESC[?1h`) and a caller sends special key
  `up`
- **THEN** the encoded bytes written to the PTY are `ESC O A` rather than
  `ESC [ A`

#### Scenario: Composed Enter keys encode via Kitty Keyboard Protocol
- **WHEN** a child enables Kitty Keyboard Protocol disambiguation (`ESC[>1u`)
  and a caller sends `ctrl+enter` or `shift+enter`
- **THEN** the encoded bytes written to the PTY are `ESC[13;5u` for
  `ctrl+enter` and `ESC[13;2u` for `shift+enter`

#### Scenario: Bracketed paste wraps payload only when terminal enables mode
- **WHEN** a child enables bracketed paste (`ESC[?2004h`) and a caller sends
  `text` with `paste = true`
- **THEN** the PTY receives `ESC[200~<text>ESC[201~`

#### Scenario: Focus event encodes only when DEC mode 1004 is enabled
- **WHEN** a child enables focus reporting (`ESC[?1004h`) and a caller sends
  `focus = "gained"` then `focus = "lost"`
- **THEN** the PTY receives `ESC[I` followed by `ESC[O`; when mode 1004 is
  disabled, `focus` writes 0 bytes cleanly

#### Scenario: Invalid special key name rejected before write
- **WHEN** a caller sends `special_key = "ctrl+notakey"`
- **THEN** no bytes are written to the PTY and a typed `validation_invalid_params`
  error is returned

### Requirement: Quiescence and Condition-Based Waiting
Each session SHALL maintain a monotonic mutation generation counter and
timestamp updated on every non-empty VT write or resize, PLUS an independent
child-exit notification channel so exit events wake waiters even when no VT
output occurred and even when reader EOF has not arrived. Waiting operations
SHALL support:
- `quiet`: succeeds once no VT mutations occur for `quiet_ms` (default `100`)
  OR immediately after direct child exit (once already-accepted reader chunks
  are drained), bounded by `timeout_ms` (default `5000`).
- `text`: succeeds when the current plain-text viewport contains the given
  literal substring.
- `regex`: succeeds when the current plain-text viewport matches a validated
  regular expression (invalid regex syntax or compiled-size overflow MUST fail
  immediately with a typed error).
- `change`: succeeds when the full-viewport `frame_hash` differs from a
  caller-supplied `since_frame_hash`.
- `exit`: succeeds immediately when the direct child process exits (after
  draining already-accepted reader chunks up to the remaining wait budget),
  regardless of whether any VT output was emitted or whether a descendant still
  holds the PTY slave fd open.

Condition waits MAY specify a trailing `settle_ms` quiescence window. Every
wait MUST enforce `timeout_ms` strictly (bounds `[0, 60000]`).

#### Scenario: Quiescence wait settles after burst output
- **WHEN** a child prints a multi-chunk redraw over 80 ms and then stops, and
  a caller waits with `quiet_ms = 100`, `timeout_ms = 2000`
- **THEN** the wait completes shortly after 180 ms with `matched = true` and
  `quiesced = true` rather than capturing mid-redraw

#### Scenario: Silent child exit wakes exit and quiescence waits promptly
- **WHEN** a child exits with status 0 without writing any bytes to stdout or
  stderr while a caller is waiting on `condition = "exit"` with
  `timeout_ms = 5000`
- **THEN** the wait wakes promptly upon child exit (well before 5000 ms) with
  `matched = true`, `alive = false`, and `exit_status = 0`

#### Scenario: Leader-first exit wakes exit wait even while descendant holds PTY slave
- **WHEN** a session leader spawns a background descendant that retains the PTY
  slave fd open, then the leader exits immediately
- **THEN** `wait_for(condition = "exit")` wakes promptly upon leader exit
  reporting `alive = false` and the leader's `exit_status` without waiting for
  reader EOF, and drains any already-accepted output before returning

#### Scenario: Continuous animation hits bounded timeout cleanly
- **WHEN** a child emits a frame every 20 ms continuously and a caller waits
  for `quiet_ms = 100` with `timeout_ms = 300`
- **THEN** the wait returns after ~300 ms with `quiesced = false` and does not
  hang

### Requirement: Synchronized Terminal Resize
Resizing a session SHALL validate `cols` in `[10, 500]` and `rows` in
`[5, 200]`, resize both the OS PTY (`SIGWINCH` / window size ioctl) and the
`libghostty-vt::Terminal` using the active rasterizer cell pixel dimensions,
and optionally wait for quiescence.

#### Scenario: Resize updates both PTY and VT pixel geometry
- **WHEN** a caller resizes a session from `80x24` to `120x40` with cell
  metrics `10x19`
- **THEN** the child receives `SIGWINCH` with `120x40` (`1200x760` px) and
  subsequent snapshots report `cols = 120`, `rows = 40`, `pixel_width = 1200`,
  `pixel_height = 760`

### Requirement: Bounded Owned Process-Group Teardown and Shutdown Cleanup
Closing a session (and server shutdown) SHALL be orchestrated externally by
`SessionManager` under **one shared overall teardown deadline**
(`--shutdown-timeout-ms`, default `5000 ms`, or a smaller per-call budget),
delegating child/group signaling and reaping exclusively to the session's
single lifecycle owner:
- **Secured positive-PGID signaling and exclusive reaping (no reuse hazard):**
  On Unix, the direct child is launched via checked `setsid()` into its own
  process group with positive `pgid = child_pid`. With process-wide
  `SIGCHLD = SIG_DFL` (no `SA_NOCLDWAIT`) and zero competing waits, the single
  lifecycle owner observes natural exits via non-blocking
  `WEXITED | WNOWAIT | WNOHANG` without reaping until teardown, keeping `pgid`
  pinned and owned until `waitpid` runs. Once `waitpid` reaps the direct child
  OR `ECHILD` indicates lost ownership, the `pgid` handle MUST be invalidated
  immediately; Intuitor MUST NEVER send a delayed signal to an unverified,
  post-reap, or ownership-lost numeric PGID.
- **Tri-state group visibility & responsive owned-group escalation:**
  Group membership inspection SHALL return a tri-state `GroupState` (`Empty`,
  `Occupied`, or `Unknown(reason)`). Inspection failure or partial visibility
  MUST be treated as `Unknown`, NEVER as `Empty`, and `killpg` returning `0`
  is NEVER proof of group clearance.
  1. `SessionManager` transitions the session to `closing` and sends the
     teardown command (carrying the requested signal — default `SIGTERM` — and
     the single overall deadline) to the lifecycle owner, immediately waking it
     from its interruptible wait even while a long-running silent child is
     still alive.
  2. While `pgid` is still pinned (unreaped), if the direct child is still
     alive OR `GroupState` is `Occupied` or `Unknown`:
     - The lifecycle owner sends **`killpg(pgid, signal)`** (positive `pgid`)
       and waits up to the grace fraction of the single deadline for BOTH
       direct-child exit AND `GroupState::Empty`.
     - If the direct child remains alive, `GroupState` remains `Occupied`, or
       `GroupState` is `Unknown` when grace expires, it escalates with
       **`killpg(pgid, SIGKILL)`** (`forced_kill = true`) and waits (within the
       remaining single deadline) for direct-child exit and group clearance.
  3. The lifecycle owner reaps the direct child via `waitpid`, immediately
     invalidates `pgid` upon reap (or upon `ECHILD` ownership loss), reports
     its structured child/group result (`exit_status`, `reaped`, `forced_kill`,
     `ownership_lost`, `group_clearance`: `"cleared"` | `"unknown"` |
     `"occupied_at_deadline"`), and exits. If the direct child remains unreaped
     at the deadline, the detached lifecycle owner retains exclusive reaping
     ownership (and its `SessionSlotPermit`) past the deadline until `waitpid`
     succeeds or `ECHILD` invalidates ownership.
  4. `SessionManager` triggers the reader/writer cancel pipe to unblock BOTH
     `poll(2)` loops on owned fds AND any blocked bounded channel sends, closes
     owned PTY fds, cancels bounded channels, and **externally joins** the
     lifecycle owner, PTY reader, and VT worker threads — all bounded by the
     same single overall deadline (no thread joins itself).
- **Platform scope:** POSIX PGID signaling covers processes remaining in the
  session's owned process group and `waitpid` reaps the direct child;
  descendants that move to another process group/session (e.g., via `setsid`)
  or grandchildren reparented to init cannot be guaranteed reaped by PGID
  signaling alone. Platform-specific teardown MUST live behind an internal
  platform boundary ready for stronger supervision (such as Windows Job Objects
  or Unix subreapers/cgroups).
- **Orthogonal timeout outcome & bounded unresolved accounting:** If any phase
  fails to finish or group clearance cannot be confirmed before the single
  deadline expires:
  - Preserve the actual observed facts: `exit_status` (observed exit status if
    known, `null` only if never observed), `reaped` (`true` if `waitpid`
    actually reaped the direct child, `false` otherwise), `forced_kill` (`true`
    if and only if `SIGKILL` was actually sent), `ownership_lost` (`true` on
    `ECHILD`/lost child authority), `group_clearance` (`"cleared"`,
    `"unknown"`, or `"occupied_at_deadline"`), `teardown_timed_out = true`, and
    `timed_out_components` naming each unfinished/unconfirmed component (e.g.,
    `["child_reap"]`, `["group_clearance"]`, `["lifecycle_owner"]`,
    `["reader_thread"]`, `["vt_worker"]`).
  - Remove the session ID from callable sessions (so subsequent calls return
    `session_not_found`). Whenever an unreaped child or unjoined helper thread
    remains live past the deadline, detach the handle with a warning on
    `stderr` and **retain its `SessionSlotPermit` in `unresolved_teardown_count`**
    until that detached owner/helper actually terminates or `ECHILD` releases
    it (refusing new spawns via `session_limit_reached` once `--sessions-max`
    is reached, preventing unbounded resource leaks).

#### Scenario: Child ignoring SIGTERM is forcibly terminated within single deadline
- **WHEN** a long-running silent child traps `SIGTERM` (and spawns an in-group
  child), exit observation has already started while the child remains alive,
  and `close_session` arrives with default signal and a 500 ms teardown budget
- **THEN** the lifecycle owner wakes immediately from its interruptible wait,
  signals `killpg(pgid, SIGTERM)`, escalates to `killpg(pgid, SIGKILL)` within
  the single 500 ms deadline, reaps the direct child, invalidates `pgid`, and
  exits; `SessionManager` cancels the reader via its cancel pipe, externally
  joins the lifecycle owner, reader, and VT worker threads within the same
  500 ms deadline, frees the session slot, and reports `forced_kill = true`,
  `reaped = true`, `ownership_lost = false`, `group_clearance = "cleared"`,
  `teardown_timed_out = false`, and `timed_out_components = []`

#### Scenario: Leader-first exit followed by close escalates against surviving in-group member
- **WHEN** a session leader spawns an in-group child that traps `SIGTERM` and
  retains the PTY slave, the leader exits with status `0` (observed via
  `WNOWAIT`, keeping `pgid` pinned), and the caller later calls `close_session`
- **THEN** `close_session` observes `GroupState::Occupied` in the pinned
  `pgid`, sends `killpg(pgid, SIGTERM)`, escalates to `killpg(pgid, SIGKILL)`
  (`forced_kill = true`), reaps the leader (`reaped = true`, preserving the
  leader's `exit_status = 0`), invalidates `pgid`, cancels the reader, and
  frees the slot

#### Scenario: Lost child ownership invalidates PGID immediately without delayed signaling
- **WHEN** `waitid` or `waitpid` returns `ECHILD` indicating child ownership
  was lost unexpectedly
- **THEN** the lifecycle owner immediately invalidates `pgid`, sends zero
  subsequent `killpg` calls against the remembered numeric ID, and reports
  `reaped = false` and `ownership_lost = true`

#### Scenario: Unknown group visibility escalates cleanly and reports unconfirmed clearance
- **WHEN** platform group-member inspection fails (`GroupState::Unknown`)
  during teardown
- **THEN** the lifecycle owner treats group clearance as unknown (not empty),
  escalates with `killpg(pgid, SIGKILL)` while `pgid` is still pinned before
  reaping, invalidates `pgid` upon `waitpid` reap, and reports
  `group_clearance = "unknown"`, `forced_kill = true`, and
  `teardown_timed_out = true` with `"group_clearance"` in
  `timed_out_components`

#### Scenario: Escaped slave holder and full reader channel do not block cancellation
- **WHEN** a child spawns a descendant in a new session (`setsid`) holding the
  PTY slave open indefinitely while the reader-to-VT channel is full, and
  `close_session` runs
- **THEN** signaling the cancel pipe wakes BOTH `poll(2)` on the owned reader
  fd AND the blocked bounded channel send immediately, closes the owned fd, and
  joins the reader thread cleanly within the teardown deadline

#### Scenario: Helper-only timeout after normal reap preserves actual outcome and bounds slot
- **WHEN** a direct child exits normally with status `0` and is reaped without
  `SIGKILL`, while a helper thread exceeds the single teardown deadline
- **THEN** `close_session` returns `exit_status = 0`, `reaped = true`,
  `forced_kill = false`, `ownership_lost = false`, `teardown_timed_out = true`,
  and `timed_out_components` naming the stalled helper, removes the session ID
  from callable sessions, and retains its `SessionSlotPermit` in
  `unresolved_teardown_count` until the detached helper terminates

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
