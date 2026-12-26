# 2612261304. Record revert data before changing the host

Date: 2026-12-26
Status: Accepted

## Context

- Revert data was saved only after a fix returned.
- A kill during a fix left the host changed with nothing for rollback to use.
- Saving first means a record can describe a change that was never made.

## Decision

- A fix records its revert data before every change it makes to the host, and stops if the record cannot be saved.
- A fix replaces a file in one step, so a killed or failed write leaves the old content or the new.
- A fix that fails and leaves nothing to undo drops what it recorded in that run. What earlier runs recorded stays.
- Rollback of a record from a killed apply accepts both the content from before the write and the content written.
- That leniency applies only while a write is pending. A record of a finished apply stays strict about edits that are gone.
- This adds to the ADR on fixes reverting only their own edits: an edit of a pending write is skipped when the file is as it was before, or holds neither the edit nor its mark.

## Rejected

- Catch signals and save on the way out: a kill signal cannot be caught.
- Have each fix describe its changes in a separate planning step: it duplicates the reads and decisions that apply makes, and the two can disagree.
- Mark the whole entry as unconfirmed and skip drift checks for it: a later edit by hand would be discarded without a warning.

## Consequences

- Every new fix needs a test that kills it at each step and rolls back.
- A file edited by hand after a kill keeps those edits where the fix records single edits. A fix that restores a whole file reports it as changed.
- A replaced file is a new one. It keeps its mode and owner, but not hard links, ACLs or extended attributes.
