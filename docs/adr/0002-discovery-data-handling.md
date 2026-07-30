# ADR-0002: Discovery data handling during the spike

- Status: Superseded by ADR-0006; applicable safety rules were carried forward
- Date: 2026-07-23

## Decision

- Enumerate only listening TCP records. UDP and remote-machine discovery are
  out of scope.
- Preserve protocol, address family, bind address, port, and owning PID list as
  separate fields. IPv4 and IPv6 records are never merged merely because their
  ports match. Duplicate rows with the same complete endpoint key are
  normalized centrally and their sorted PID candidates are unioned.
- Represent process identity as PID, an optional validated start-time marker, and
  platform. A zero or missing marker is serialized as unavailable, and a PID is
  not treated as a stable target by itself.
- Redact common secret-bearing command-line arguments, credential-bearing URLs,
  authorization headers, aliases, and environment-style assignments before
  they cross the adapter boundary. Complete environment blocks are never read
  or persisted. Non-Unicode command lines are omitted.
- Preserve partial, denied, unsupported, and unavailable metadata as explicit
  access states, field lists, scan outcomes, and user-safe warnings. Missing
  values are not turned into authoritative empty strings.
- Keep snapshots in memory only in this slice. SQLite persistence starts with
  the project-registry milestone.

## Rationale

Discovery needs enough technical detail to validate the adapter on Windows and
macOS, but the default UI should remain understandable to a beginner. Keeping
raw identifiers in an expandable technical section and emitting safe warning
messages provides diagnostics without making process metadata the product's
primary language.
