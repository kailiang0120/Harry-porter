# ADR-0007: Direct Windows force confirmation

- Status: Accepted
- Date: 2026-07-30

## Context

Windows does not provide a safe general SIGTERM equivalent for an arbitrary
external console server. The original tray flow still made the user confirm a
graceful action, returned an unsupported message, and then required another
force review. That first confirmed action could never stop the process, making
“Stop server…” appear broken.

Automatically escalating from that action would hide the destructive
consequence and violate the stable-identity and explicit-force guarantees.

## Decision

- On Windows, the initial “Stop server…” action creates a force-stop preview
  directly.
- The preview clearly warns that the process ends immediately, all of its
  listeners may close, and unsaved work may be lost.
- The initial click never signals a process. A short-lived, single-use force
  confirmation is required.
- Confirmation rescans the exact endpoint, PID, start marker, owner scope, and
  classification before force termination.
- The tray remains in a working state while the endpoint is polled.
- A success message is emitted only after the endpoint disappears. Port reuse,
  continued ownership, denial, and stale identity remain non-success outcomes.
- Platforms with safe graceful signaling retain graceful-first behavior and a
  separate force review if graceful termination does not remove the listener.

## Consequences

Windows users reach the action that can actually stop their development server
without confirming a known no-op first. Force remains explicit and guarded, and
the application never turns signal acceptance into an unverified success
message.
