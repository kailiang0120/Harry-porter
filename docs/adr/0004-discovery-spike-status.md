# ADR-0004: Discovery spike dependency status

- Status: Superseded by ADR-0006
- Date: 2026-07-23

## Decisions

| Dependency or boundary | Decision | Evidence and follow-up |
| --- | --- | --- |
| netstat2 0.11.2 | Windows go for the initial adapter; macOS conditional | The Windows fixture passed IPv4, IPv6 loopback, wildcard, multiple-endpoint, and process-exit scenarios using structured records with exact address, port, and associated PID. The adapter normalizer keeps IPv4, IPv6, and bind-address identities distinct. Equivalent macOS evidence remains required. |
| sysinfo 0.39.6 | Windows metadata and batched refresh go; macOS conditional | The Windows fixture returned a nonzero start marker plus executable, display name, command, working directory, parent, and current-user scope. A zero marker remains unavailable and missing optional fields remain explicit. The adapters now construct one `System` per requested PID set, and the RP1-08 release measurement stayed within the documented CPU and memory budget for small, normal, and large synthetic sets. Equivalent macOS evidence remains required. |
| Owner scope | Windows current-user fixture validated; protected cases conditional | The Windows fixture correctly returned current-user scope. Missing identifiers remain `unknown`; system, elevated, protected, other-user, and permission-limited classification still require measured platform-specific rules on both targets. |
| Direct Win32/libproc fallbacks | No-go until a measured gap is recorded | Add only for a field or permission behavior that the fixture report demonstrates is missing. Do not parse localized shell output as a production fallback. |
| Tauri command boundary | Go | The desktop exposes one typed snapshot command; the capability has no filesystem, shell, process-control, or network permissions. |

## Limitation

The contributor environment now has Rustup, Cargo, the stable MSVC Rust
toolchain, Visual Studio C++ Build Tools, and a Windows SDK. Rust formatting,
workspace tests, Clippy, the optimized Tauri build, five Windows fixture tests,
and a live Windows desktop fixture flow pass locally. The evidence report stores
only counts, timings, and boolean field completeness values, never local paths,
commands, dynamic ports, PIDs, process names, or user names.

The process start marker is serialized as an optional value. `sysinfo` documents
its `start_time` as a UNIX timestamp; Lokalyn accepts only a nonzero value and
does not claim stable identity when it is absent. See the
[`sysinfo Process API`](https://docs.rs/sysinfo/latest/sysinfo/struct.Process.html)
for the adapter source semantics.

The native integration tests launch only the repository-owned Node fixture on a
dynamic port. Their cleanup guard targets that child handle only. The focused
Windows socket-table lookup completed in 0–1 ms, but the live application used
approximately 32% of one CPU core while polling 38 endpoints and 19 processes.
The likely cause was one full sysinfo System refresh per PID. The adapters now
use one batch refresh per discovery snapshot, and the service coalesces
overlapping scan calls. The RP1-08 Windows release measurement also stayed
within the documented CPU and memory budget for small, normal, and large
synthetic listener sets. This acceptance evidence is Windows-specific; hosted
and macOS reproducibility remain open.

macOS native evidence, hosted matrix reproducibility, and permission-limited
measurements remain open. This ADR
cannot move to accepted until those results are reviewed.

The listener display-ID policy is recorded in
[ADR-0005](0005-listener-display-identity.md). The read-only permission
measurement procedure is recorded in
[docs/permission-metadata-measurement.md](../permission-metadata-measurement.md).
