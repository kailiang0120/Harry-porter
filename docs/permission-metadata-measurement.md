# Permission-limited metadata measurement

> This procedure originated under the Lokalyn name. Apply it to the current
> Harry Porter adapter; no webview or frontend step is required.

This procedure measures native discovery without elevating Harry Porter and
without terminating, restarting, or modifying an observed process. It is
intentionally an observation procedure, not a production fallback based on
shell output.

## Procedure

1. Run the desktop application as the normal logged-in user.
2. Start the repository-owned listener fixture on a dynamic loopback port and
   confirm that the app reports a nonzero start-time marker and current-user
   scope.
3. Review existing listeners owned by another user, a system account, or an
   elevated process if the test machine already has suitable examples. Do not
   create a privileged process solely for this measurement.
4. Record only boolean field availability and the structured enum values shown
   by the app. Do not record PIDs, paths, commands, account names, ports, or
   environment values.
5. If the operating system presents a permission prompt, record whether the
   unprivileged read returned partial data, an explicit denial, or no record.
   Do not approve blanket elevation. Stop the observation after the read.
6. Repeat the same observation on an unprivileged macOS account. Keep System
   Settings or security prompts out of the production discovery path.

The fixture cleanup guard may stop only the fixture child that the test started.
The permission observations themselves must not call a stop API.

## Expected interpretation

| Observation | Structured result |
| --- | --- |
| A process record exists but optional fields are absent | ProcessAccess::Partial; list every missing ProcessField. |
| The process cannot be found and the platform cannot prove why | ProcessInspectionError::MetadataUnavailable; retain the listener and mark the snapshot partial. |
| The owner identifier cannot be read or compared | OwnerScope::Unknown; do not infer system or elevated status. |
| The owner identifier differs from the current user | OwnerScope::OtherUser; this is not permission to act on the process. |
| The platform does not expose a requested field | ProcessAccess::Unsupported only when the adapter has evidence of unsupported capability. |

sysinfo exposes field absence and user identifiers, but it does not provide a
portable reason for every missing field or a complete protected/elevated
classification. The adapters therefore do not convert missing fields into
ProcessAccess::Denied, do not convert an absent process record into
ProcessInspectionError::ProcessGone, do not manufacture OwnerScope::System,
and do not use localized PowerShell, ps, lsof, or other human-formatted command
output as a fallback. A future native liveness fallback must be added only for
a measured, reproducible gap and must preserve the same explicit
partial/unknown semantics.

## Redacted evidence template

Use one row per observed process and fill only the allowed values:

~~~text
platform=<windows|macos>
process_access=<complete|partial|denied|unsupported>
owner_scope=<current_user|other_user|system|unknown>
stable_start_marker=<true|false>
executable_available=<true|false>
display_name_available=<true|false>
command_line_available=<true|false>
working_directory_available=<true|false>
parent_identity_available=<true|false>
listener_retained_when_metadata_limited=<true|false>
~~~

No real machine output belongs in this document or in fixtures.
