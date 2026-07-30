# Native discovery completeness report (Historical)

> This report measured the superseded Lokalyn Tauri spike. The structured
> Windows adapter evidence remains useful, but resource figures and frontend
> references do not describe the current Harry Porter tray binary.

The Windows and macOS integration tests launch only
`fixtures/projects/node-listener` and print a redacted boolean report for each
metadata field:

~~~text
fixture completeness: executable=true, display=true, command=true, cwd=true,
parent=true, owner_scope=unknown, start_time=true
~~~

The report intentionally contains no executable path, working directory,
command-line contents, PID, or user name. A platform run is considered
complete only when the listener is found by its exact protocol, address family,
bind address, and dynamic port, and the returned process metadata has a
nonzero, validated start-time marker. Missing fields remain visible as partial
data and do not become an inferred permission denial.

The tests also cover one process owning two endpoints, wildcard exposure, IPv6
loopback where supported, process churn during inspection, and endpoint
normalization. If a refreshed process table omits a PID, the native adapter
returns metadata-unavailable rather than claiming that the process definitely
exited. Each exact endpoint lookup also prints an elapsed scan time and the
number of native rows observed. Hosted runs should append their measurements
to this report; no native result is claimed from fake adapters alone.

## Windows local measurement — 2026-07-23

Environment:

- Windows, `x86_64-pc-windows-msvc`
- Rust 1.97.1 stable
- Node.js 22.18.0
- Visual Studio 2022 C++ tools 17.14

The real Windows adapter passed all five repository-owned fixture integration
tests. Exact endpoint lookups observed 42–44 structured listener rows and the
socket-table call completed in 0–1 ms in the focused test. The fixture metadata
report was:

~~~text
fixture completeness: executable=true, display=true, command=true, cwd=true,
parent=true, owner_scope=current_user, start_time=true
~~~

The optimized Tauri application also passed a live smoke test. A fixture on a
dynamic loopback port appeared in the rendered listener list as local-only with
a validated stable identity, then disappeared from a subsequent snapshot after
the test-owned child stopped. The smoke test did not stop or modify any
unrelated process.

### Full-snapshot resource measurement

The live desktop application observed 38 endpoints and inspected 19 unique
processes. During a 12.01-second sample with the current two-second polling
interval it consumed 3.844 CPU-seconds, approximately 32% of one CPU core, and
held about 42.9 MiB of working memory.

Socket enumeration itself is fast, so the likely cost was the pre-batching
per-process boundary: every `inspect(pid)` call constructed and refreshed a
full `sysinfo::System`. That result blocked general background polling until
one process-table snapshot was shared across all unique PIDs and the full
desktop measurement was repeated against an explicit resource budget. The
RP1-08 result below records that follow-up after batching.

### RP1-08 Windows release resource-budget measurement — 2026-07-23

The optimized desktop application was measured with the repository-owned
fixture in three dynamic-port sets. Each run warmed the application for four
seconds, then sampled for approximately twelve seconds at the two-second scan
interval. CPU is the delta of total processor time divided by elapsed wall
time, expressed as a share of one CPU core. Working memory is resident working
set. The [repeatable measurement script](../scripts/measure-release-resources.ps1)
reports both the release process tree (including its WebView child processes)
and the Tauri root process.

The idle budget for this discovery slice is no more than 10% of one CPU core,
512 MiB for the release process tree's working set, and 50 MiB for the Tauri
root process's working set in this sample. The budget is intended to keep the
two-second diagnostic refresh usable while accounting for the fixed desktop
webview baseline; it is not a reservation for future Milestone 2 polling.

| Synthetic set | Fixture processes | Fixture endpoints | Sample seconds | Tree CPU | Tree working set | Root CPU | Root working set | Result |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| small | 1 | 1 | 12.17 | 4.0% | 402.9 MiB | 2.3% | 30.7 MiB | pass |
| normal | 3 | 6 | 12.14 | 5.9% | 405.5 MiB | 3.2% | 33.3 MiB | pass |
| large | 8 | 32 | 12.13 | 4.5% | 410.3 MiB | 2.6% | 33.5 MiB | pass |

The release application stayed within the documented Windows budget for all
three sets. The process-tree measurement is the acceptance result; the root
measurement keeps the native core's own footprint visible separately from the
webview baseline. These are redacted counts, timings, and resource values only;
no fixture paths, ports, process IDs, commands, or user information are
recorded.

### Remaining evidence

- macOS native fixture, build, and live desktop results;
- hosted Windows/macOS CI reproducibility;
- safe read-only measurements for other-user, elevated, system, protected, and
  permission-limited processes; and
- macOS and hosted large/rapidly changing listener-set reproducibility after
  batched inspection.

## RP1-06 and RP1-07 implementation status

The discovery service now calls a batch inspection boundary once per snapshot.
The Windows and macOS adapters refresh one sysinfo System for the requested PID
set and preserve one result per requested PID, including individual errors.
Overlapping backend scan callers receive the same completed snapshot, and
callers arriving during an initialized refresh receive the last verified
snapshot without adding a blocking waiter. The RP1-08 Windows release sample
above satisfies the documented CPU and memory budget without replacing the
historical 32%-of-one-core observation.

The desktop warning panel now groups by warning code, message, and unavailable
fields, reports the affected-process count, and keeps raw PIDs under technical
details. Non-complete empty snapshots use the outcome notice as their single
primary explanation. Command-line redaction covers generic header flags and
credential-shaped URL fragments, and fails closed for malformed generic header
arguments.

Permission-limited measurement is documented in
[permission-metadata-measurement.md](permission-metadata-measurement.md).
No privileged or protected-process result is claimed until that procedure has
been run on the applicable Windows and macOS hosts.
