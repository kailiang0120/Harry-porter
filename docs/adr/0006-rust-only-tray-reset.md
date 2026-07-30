# ADR-0006: Reset to a Rust-only tray utility

- Status: Accepted
- Date: 2026-07-29

## Context

The previous Lokalyn plan combined project registration, attribution, conflict
recommendations, a Tauri webview, and a React dashboard. The product direction
changed to a smaller task: show active listening ports from the system tray,
filter protected services, and stop verified development processes.

A drive or Git-repository scan is not needed to discover active listeners and
would create unnecessary latency and privacy exposure.

## Decision

- Rename the product to **Harry Porter**.
- Remove the React, TypeScript, Vite, npm, Node fixture, Tauri composition,
  webview assets, and normal application window.
- Use `tray-icon`/`muda` with a `winit` event loop and native menu only.
- Retain the Rust domain and platform adapter boundaries.
- Use `netstat2` for structured TCP listener records.
- Replace `System::new_all()` periodic process refreshes with targeted
  `refresh_processes_specifics` calls for listener PIDs and the current process.
- Classify listeners as development, unknown, or protected. Hide protected
  listeners by default while leaving unknown listeners visible.
- Permit stop actions only for stable, current-user development classifications.
- Require a short-lived platform-aware stop confirmation. Windows previews force
  directly; graceful-capable platforms use a separate force-preview and
  confirmation path only when needed.
- On Windows, report arbitrary-console graceful stop as unsupported rather than
  broadcasting a potentially wider console control event.

## Consequences

- Runtime and distribution no longer require Node.js or WebView2.
- There is no large dashboard; information must fit native hierarchical menus.
- The application no longer attributes listeners to projects.
- Windows external development servers normally require the separately
  confirmed force path.
- macOS code remains, but its native behavior is not release-verified from the
  Windows development environment.
- Crate directories, Cargo packages, the binary, and the user-facing product
  name are all Harry Porter.
