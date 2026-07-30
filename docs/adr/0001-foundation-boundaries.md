# ADR-0001: Foundation and dependency boundaries

- Status: Superseded by ADR-0006
- Date: 2026-07-23

## Context

Lokalyn must be able to replace OS-specific discovery code without moving
process policy into React or the Tauri composition layer. The initial repository
contains no application code, so the first implementation needs a small,
testable boundary that can grow into the planned process-control and storage
use cases.

## Decision

- The lokalyn-core crate owns normalized endpoint/process models, redaction,
  discovery assembly, versioning, and adapter traits.
- The lokalyn-platform crate owns deterministic fakes used by contract tests.
- The lokalyn-platform-windows and lokalyn-platform-macos crates own native
  discovery implementations.
- The desktop Tauri crate only composes an adapter and exposes the narrow
  get_dashboard_snapshot command.
- The React app renders the typed snapshot and does not inspect sockets, select
  targets, or execute commands.
- The Tauri capability grants the discovery window no filesystem, shell,
  process-control, or network permissions.

netstat2 is the first structured socket adapter and sysinfo is the first
process metadata adapter. Their field completeness is an explicit discovery
spike question; native Win32/libproc fallbacks will be recorded separately if
measurements show gaps.

## Consequences

The current desktop command can return useful partial snapshots when a process
exits or metadata is denied. The platform crates are intentionally thin and
can be replaced without changing the frontend contract. The app is not yet a
full dashboard: attribution, conflict policy, health probes, storage, and
guarded actions remain later milestones.
