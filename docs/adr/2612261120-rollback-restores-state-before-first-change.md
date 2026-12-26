# 2612261120. Roll back to the state before the first change

Date: 2026-12-26
Status: Accepted

## Context

- `rollback` can only undo what `apply` recorded.
- A fix may change the host in several steps: install a package, write a config file, enable a service. Any step can fail and leave the earlier ones in place.
- Installing a package can create the config file the fix is about to edit. A read after the install then records that file as the operator's own.
- A second `apply` sees themis's own changes as the current state.

## Decision

- Revert data describes the host as it was before themis first changed it.
- A fix reads the files it will restore before it changes anything, package installs included.
- Once a step has changed the host, a later failure returns revert data with the error. A fix that undoes its own change before returning needs none.
- A later `apply` keeps the first recorded original. Its `Merge` only adds what the first record lacks, such as a newly allowed port.
- Content that rollback compares against to detect operator edits is separate from the content it restores. A fix records it when it cannot be derived from the original.
- A file that a failed write left unchanged is not an operator edit.

## Rejected

- Read the config after the install and record the file as absent if the package was absent: a removed package can leave its config behind, so package state says nothing about the file.
- Discard revert data when `apply` fails: completed steps stay on the host, and a retry records them as the original state.
- Undo completed steps inside `apply` on every failure: the undo can fail too, and the record is still needed then. A fix may still do this where the undo is only restoring files.

## Consequences

- Every new fix needs tests for a failure after each step that changes the host, and for a second `apply`.
- Rollback state written before this decision can hold a package's own config as the original. It is not repaired.
- Packages are removed, not purged, so their other config files stay on the host.
- A failed `apt-get install` does not record revert data in every fix, so a half-installed package can remain.
