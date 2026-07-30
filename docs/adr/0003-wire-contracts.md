# ADR-0003: Wire contract strategy for the discovery spike

- Status: Superseded by ADR-0006
- Date: 2026-07-23

## Decision

Rust domain structs are the source of truth for the initial wire contract.
Serde uses explicit camelCase field names and snake_case enum values. The
frontend keeps a matching strict TypeScript contract in
apps/desktop/src/lib/contracts.ts. A full discovery snapshot fixture under
crates/harry-porter-core/tests/fixtures locks field, enum, optional-value, warning,
and nested-list spelling at the boundary.

The command surface is intentionally small while discovery is being measured.
When the dashboard, project, and action contracts stabilize, CI will generate
the TypeScript file from the Rust schema rather than adding handwritten types
to each feature. Generated output will be reviewed as source and will not
become an excuse to expose arbitrary Tauri commands.

## Consequences

The current repository has a visible, reviewable contract with no extra code
generation dependency in the domain core. A future generator can replace only
the frontend type file because policy remains in Rust. A contract-breaking
change must update both the serialization test and the frontend types in the
same change.
