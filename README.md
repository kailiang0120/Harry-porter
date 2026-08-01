# Harry Porter

![Harry Porter connecting local development ports](docs/assets/harry-porter-banner.png)

Harry Porter is a minimal, local-first system-tray utility that shows listening
development ports and lets you stop their verified owning processes.

It is Windows-first and written entirely in Rust. There is no application
window, React frontend, webview, Node.js runtime, drive crawl, account, cloud
service, telemetry, or local HTTP control server.

Created by **Kai Liang**.

## What it does

- reads structured listening TCP records from the operating system;
- inspects only the unique processes that own those listeners;
- groups ports as Development, Other/unknown, or System/protected;
- hides system/protected and uncertain “Other” ports by default behind separate
  inspection toggles;
- excludes Harry Porter's own process from the displayed listener list;
- marks listeners that accept connections from other devices;
- refreshes every ten seconds, on demand, and when the tray is clicked;
- verifies PID, start time, endpoint ownership, user scope, and classification
  immediately before any stop action;
- attempts graceful stop where the platform safely supports it;
- requires a separate review and confirmation before force stop;
- rescans the endpoint and reports the observed result.

Harry Porter does not scan Git projects or the `C:` drive. Filesystem crawling
would add latency and privacy exposure without proving which projects are
actually listening.

![Harry Porter observes, verifies, and asks before stopping a server](docs/assets/safe-stop-workflow.png)

## Build and run

Prerequisites:

- Rust stable;
- on Windows, the MSVC Rust toolchain, Microsoft C++ Build Tools, and a Windows
  SDK.

Run the debug tray process:

```text
cargo run -p harry-porter
```

Build the optimized executable:

```text
cargo build --release -p harry-porter
```

The Windows executable is:

```text
target/release/harry-porter.exe
```

Create a Windows release archive:

```powershell
.\scripts\package-windows.ps1 -Version 0.1.1
```

The packager builds with the lockfile, places the user manual (not this README)
in the archive, checks the ZIP contents, and writes `SHA256SUMS.txt` beside it
under `target/package-v0.1.1/`.

Click the tray icon with either mouse button to open the native menu. No normal
application window is created.

## Download v0.1.1

The latest release is a portable, unsigned Windows x86_64 build:

- [Harry Porter v0.1.1](https://github.com/kailiang0120/Harry-porter/releases/tag/v0.1.1)

Extract the ZIP and run `harry-porter.exe`. Compare the archive against the
published SHA-256 checksum before running it. Windows may warn about the
unsigned executable. macOS is not included in v0.1.1 because its native tray and
process-control path has not yet been verified on macOS hardware.

For everyday use, see the [user manual](docs/USER-MANUAL.md). Release ZIPs
include that manual and do not include this contributor-facing README.

## Verify

```text
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The Windows integration suite creates a Rust-only fixture listener on a dynamic
port. Its force-stop test records the exact child PID and start marker,
terminates only that child, and verifies that its endpoint disappears.

## Safety boundary

A process name such as `node.exe` is classification evidence, never an action
target. Stop confirmations are short-lived and single-use. A confirmation is
cancelled if the port owner, PID start marker, owner scope, or protection state
changes.

Windows does not provide a safe general SIGTERM equivalent for arbitrary
external console servers. Selecting a development server therefore opens a
native **Confirm FORCE STOP** dialog on Windows. Choosing **No** sends no signal;
choosing **Yes** revalidates the process and endpoint before acting. Harry Porter
reports success only after rescanning the exact endpoint and observing that the
port is no longer owned by that process.

See the [threat model](docs/threat-model.md).

## Name

“Harry Porter” is the working product name. Before public distribution, perform
normal trademark and store-listing clearance; this repository does not imply an
affiliation with any similarly named franchise.

## License

Harry Porter is distributed under the Apache License 2.0.

— **Kai Liang**
