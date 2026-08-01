# Harry Porter User Manual

Harry Porter is a small Windows system-tray utility that shows which TCP ports
are listening on your computer. It helps you identify development servers and
stop a verified development process when you no longer need it.

## Install and start

1. Download the Windows ZIP from the Harry Porter release page.
2. Compare the ZIP with the published SHA-256 checksum.
3. Extract the entire ZIP to a folder you control.
4. Run `harry-porter.exe`.

Harry Porter is portable and does not have an installer. It does not open a
normal application window. Look for its icon in the Windows notification area;
you may need to open the hidden-icons menu.

The current Windows build is unsigned, so Windows may show a reputation warning.
Only continue when you downloaded the archive from the official release page
and its checksum matches.

## Open the menu

Click the Harry Porter tray icon with either mouse button. The menu refreshes
when it opens and shows listening TCP ports grouped by confidence:

- **Development servers**: Harry Porter groups ports owned by the same verified
  development process into one direct stop action. When available, **Project**
  is the process working-folder name and **Process** is the executable—not a
  port opened by Harry Porter itself.
- **Other / unknown**: The listener is visible, but there is not enough evidence
  to safely call it a development server. These ports are hidden by default;
  Harry Porter will show but not stop them when explicitly enabled.
- **System / protected**: Operating-system services, infrastructure, databases,
  container tools, tunnels, permission-limited processes, and other-user
  processes. These are hidden by default and cannot be stopped through the
  ordinary development-server flow.

A listener marked as network exposed can accept connections beyond this
computer, depending on firewall and network settings.

## Refresh, pause, and protected ports

- Choose **Refresh** to scan immediately.
- Choose **Pause monitoring** to stop timer-based scans. Manual and tray-click
  controls remain available.
- Turn on **Show other / unknown ports** to inspect unclassified listeners.
- Turn on **Show system and protected ports** when you need to inspect listeners
  hidden by the default filter.
- Choose **Quit** to close Harry Porter.

While monitoring is active, Harry Porter refreshes about every ten seconds.
After a visibility or pause checkbox is changed, Harry Porter immediately
reopens the refreshed tray menu so you can continue without clicking the tray
icon again.

## Stop a development server

1. Open **Development servers** and select the process and ports you want to
   stop.
2. Read the native confirmation dialog. Choose **Yes** only if the process and
   port are correct and you accept that unsaved work may be lost.
3. Wait for Harry Porter to rescan the endpoint and report what it observed.

Opening the confirmation dialog does not terminate anything. Before a confirmed
action, Harry Porter rechecks the exact protocol, address family, address, port,
process ID, process start time, user scope, and safety classification. It
cancels the action if that evidence changed.

Windows does not provide a safe general graceful-stop signal for an arbitrary
external console process. Harry Porter therefore shows the force-stop warning
directly on Windows. It reports success only after the selected process no
longer owns the endpoint.

## Understand common results

- **Stopped / port free**: The original process no longer owns the endpoint and
  nothing else replaced it.
- **Stopped / port reused**: The original process left, but another process now
  uses the endpoint.
- **Still running**: The operating system accepted the action or returned
  control, but the original process still owns the endpoint.
- **Cancelled or stale**: The confirmation expired, was already used, or the
  process or endpoint changed. Refresh and review the current entry again.
- **Unavailable**: Harry Porter could not obtain enough trustworthy information
  or the listener is unknown/protected.

## Privacy and safety

Harry Porter reads the local socket table and targeted process metadata. It does
not scan your projects or drives, create an account, send telemetry, upload
process details, or run a local HTTP control server.

It never targets every process with a shared executable name such as `node.exe`
or `python.exe`. A process name is evidence, not an action target.

## Troubleshooting

**The tray icon is missing**

Check the Windows hidden-icons menu. If it is not there, start
`harry-porter.exe` again.

**A server is listed as Other / unknown**

Harry Porter does not have enough evidence to safely enable stopping. Stop the
server from the terminal or development tool that started it.

**A system service is missing**

Enable **Show system and protected ports**. Protected entries remain
non-stoppable.

**The port remains after confirmation**

Read the latest result and refresh. The process may still be shutting down, may
have resisted termination, or another process may have reused the endpoint.

**I need macOS**

The current public release is Windows x86_64 only. The macOS path is not claimed
as release-ready until it has been verified on macOS hardware.

## Remove Harry Porter

Quit Harry Porter from the tray menu, then delete the extracted folder. The
portable build does not install a service, account, or database.

Harry Porter is distributed under the Apache License 2.0.

— Kai Liang
