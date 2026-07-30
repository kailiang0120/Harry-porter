# Harry Porter Threat Model

- Last reviewed: 2026-07-30
- Capability: local TCP discovery, native tray display, platform-aware stop
  preview, and explicitly confirmed force stop
- Primary platform: Windows
- macOS termination status: implemented but awaiting native verification

## 1. Assets and trust boundaries

Harry Porter must protect:

- unrelated user and operating-system processes;
- development-server availability and unsaved work;
- database, container, tunnel, VPN, and other infrastructure processes;
- local process metadata, commands, paths, owners, and dynamic ports;
- confirmation integrity; and
- event-loop availability and scan performance.

Trust boundaries:

- Native socket/process tables are untrusted and may change between every read.
- Process metadata is untrusted text and may contain control characters,
  mnemonic markers, credentials, or misleading names.
- Native menu clicks identify a Rust-owned action ID, not a PID.
- Domain policy owns classification, token state, revalidation, and force
  gating.
- Platform adapters are the only code allowed to signal a process.

There is no webview, frontend IPC, HTTP server, account, telemetry channel, or
database.

## 2. Process-control transaction

### 2.1 Initial stop review

The latest verified snapshot supplies a listener ID. The domain finds that ID
inside the snapshot and requires:

- one process owner;
- a supported platform;
- a nonzero process start-time marker;
- current-user ownership;
- accessible enough metadata; and
- development classification after protected rules have run.

The domain selects the previewed action from the verified process platform:

- Windows previews force stop directly and warns that unsaved work may be lost;
- macOS previews graceful stop.

It then issues a short-lived, single-use token bound to:

- exact endpoint identity;
- PID, process start marker, and platform;
- action kind; and
- expiry.

### 2.2 Confirmation and revalidation

Confirmation consumes the token before doing native work. It then:

1. re-enumerates listening TCP endpoints;
2. verifies the exact endpoint still exists;
3. verifies the same PID still owns it;
4. reinspects the PID;
5. compares start marker and platform;
6. reruns development/protected eligibility;
7. asks the platform controller to compare the start marker again;
8. sends only the confirmed action kind; and
9. polls the structured listener table for a bounded interval.

Changed evidence cancels the action. If the endpoint disappeared before the
signal, the result is “already stopped,” not success attributed to Harry Porter.

### 2.3 Force stop

On Windows, “Stop server…” opens a force-stop preview immediately because the
platform has no safe general graceful action for an arbitrary external console
process. This first click sends no signal. The user must select the explicit
force confirmation, after which revalidation runs and only that confirmed force
action is sent.

On a platform with safe graceful signaling, force remains unavailable until the
confirmed graceful request leaves the verified listener running. That result
creates a separate short-lived context, preview, and confirmation.

Force is never automatic, and success is never displayed merely because the
operating system accepted a signal. The exact endpoint must disappear.

## 3. Windows graceful-stop limitation

Windows does not expose a general SIGTERM equivalent for an arbitrary external
console process. Attaching to a console and generating a control event can
affect a process group wider than the selected listener, and a PID is not
guaranteed to be the console process-group identifier.

Harry Porter therefore does not send or simulate a graceful action for
arbitrary Windows processes. It previews force stop directly, requires explicit
confirmation, uses the platform process handle only after start-time
comparison, and then verifies the endpoint state.

## 4. Threats and controls

| Threat | Control |
| --- | --- |
| PID reuse targets an unrelated process | PID + nonzero start marker + platform are checked during preview, domain revalidation, and platform signaling. |
| Port owner changes after display | Exact endpoint ownership is rescanned at confirmation; changed owner cancels. |
| Stale native menu click | Dynamic IDs map to Rust-owned actions; confirmation tokens expire and are single-use. |
| Process name is treated as authorization | Names and commands are classification evidence only; they never select a target. |
| System process looks like a runtime | Protected owner/infrastructure rules run before development rules. |
| Unknown process is hidden or assumed safe | Unknown listeners remain visible and are not stop-eligible. |
| Database/container/tunnel is killed | Allowlisted infrastructure names/commands are protected and hidden by default. |
| Graceful stop widens to a Windows console group | No console control event is generated for arbitrary external servers. |
| Force happens automatically | The initial click only creates a warning preview. Windows force requires its confirmation; graceful-capable platforms require a later force preview and confirmation. |
| Force signal is assumed successful | Socket table is polled; free, reused, and still-owned states remain distinct. |
| Another process immediately reuses the port | Result says the original owner left but another process now occupies the port. |
| Elevated or other-user process is targeted | Non-current-user and permission-limited metadata are ineligible; app does not request blanket elevation. |
| Malicious process text changes menu behavior | Control characters are stripped, `&` mnemonic markers are escaped, and labels are length-limited. |
| Command contains a credential | Existing command redaction runs before domain/menu exposure; production logs omit commands. |
| Local metadata leaves the device | No telemetry, remote API, HTTP control server, or crash upload exists. |
| Background scan consumes excess CPU | Socket scan is coalesced; only unique owning PIDs are refreshed; work runs off the event loop; interval is ten seconds and pausable. |
| Test kills unrelated work | Integration fixtures are child processes created by the test on dynamic ports and retained through cleanup guards. |

## 5. Residual risk

- Development classification is deterministic but imperfect. A current-user
  `node` or `python` listener may still contain important work. Preview and
  separate force confirmation reduce but do not remove that risk.
- `sysinfo` may not expose user or command metadata for every Windows process.
  Missing evidence degrades to unknown/protected behavior rather than elevation.
- A final time-of-check/time-of-use interval remains between the platform
  start-marker comparison and the operating-system signal. The platform process
  object/refresh narrows this interval, and post-action verification prevents a
  false claim, but OS scheduling cannot make it mathematically zero.
- A force-stopped process can lose unsaved state or leave its own files in an
  application-specific state. Harry Porter cannot make force termination
  reversible.
- Protected-name lists require maintenance. Unknown services remain visible,
  not automatically stoppable.
- macOS signaling and native tray behavior need testing on supported macOS
  versions before release claims.

## 6. Release gates

Before public distribution:

1. Run a signed-package Windows notification-area click-through on a clean
   machine. Optimized tray initialization, native menu rendering, live scan
   latency, and five-minute idle-resource measurements are complete.
2. Run native macOS discovery, graceful, force, menu, signing, and notarization
   tests or remove macOS from the release claim. v0.1.0 is Windows-only.
3. Review the protected-process allowlist against supported OS versions.
4. Add signed packaging without permanent elevation.
5. Perform product-name/trademark and store-listing clearance.
6. Review optimized dependencies with `cargo deny` and a secret scanner. The
   v0.1.0 dependency graph passes advisory, license, and source policy checks;
   the repository secret-pattern and private-local-path scan found no matches.
