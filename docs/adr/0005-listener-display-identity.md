# ADR-0005: Listener display identity

- Status: Superseded by ADR-0006; stable identity rules were carried forward
- Date: 2026-07-23

## Decision

Listener IDs are presentation identities scoped to the discovery snapshot. They
are never process-control credentials.

- A listener with a validated process start marker uses the endpoint identity
  plus {platform, pid, start_time}. The ID remains stable while that exact
  process owns that endpoint, so an expanded technical-details panel can remain
  open across refreshes.
- A listener without a validated start marker uses the endpoint identity plus
  the snapshot version and sorted owning PID observations. The ID changes on a
  later snapshot, preventing PID reuse from carrying disclosure state to a
  different process.
- IPv4, IPv6, bind address, and port remain part of the endpoint identity.
  Multiple endpoints owned by one process therefore retain separate display
  IDs.
- The frontend keeps technical-disclosure continuity under a separate key made
  from endpoint fields, sorted PID candidates, and an explicit owner-evidence
  fingerprint. It may preserve an expanded panel across different
  snapshot-scoped IDs only when that observation evidence is unchanged.

The fallback does not make an unstable PID actionable. Future process-control
commands must accept a separately validated stable process target and must
revalidate endpoint ownership immediately before acting.

## Consequences

The frontend can preserve non-sensitive expansion state for stable observations
and unchanged unstable observations without treating a display ID as
authorization. A changed endpoint, PID candidate set, or owner-evidence
fingerprint intentionally closes the technical panel. Missing start markers
never make the observation actionable.
