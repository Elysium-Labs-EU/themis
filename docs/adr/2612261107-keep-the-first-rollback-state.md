# 2612261107. Keep the first rollback state across applies

Date: 2026-12-26
Status: Accepted

## Context

- A fix records revert data when it applies, and `themis rollback` restores from it.
- A later apply replaced that record, so rollback restored what themis itself had set up.
- A later apply can still change something new, such as another allowed port or sysctl key.

## Decision

- Rollback restores the state from before themis first applied a fix, not from before the last apply.
- Every registered fix sets `Fix.Merge`. It keeps the recorded original and adds only what the later apply changed.
- A fix whose first record already holds the whole original uses `keepRecorded`.

## Rejected

- Replacing the record on each apply: the original state is lost.

## Consequences

- A new fix must define how its revert data merges. A registry test fails without it.
- A field that a later apply can add to the revert data needs merge logic and a test that applies twice.
- This covers only data that reaches the record. An apply that is killed, or that returns no revert data when it fails, still leaves nothing to restore.
