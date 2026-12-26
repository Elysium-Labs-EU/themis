# 2612261120. Fixes revert only their own edits

Date: 2026-12-26
Status: Accepted

## Context

- More than one fix can edit the same file. The nginx TLS and redirect fixes share config files, and the two SSH fixes share `sshd_config`.
- These fixes record the whole file as it was before they ran, and rollback writes it back.
- Rolling back one fix therefore also undoes a fix applied after it. Rolling that second fix back next can bring the first one's change back.
- Running rollback in reverse order is not enough. A fix that is applied again after another one can leave neither able to roll back without force.
- Writing back the whole file also discards edits made by hand since apply.

## Decision

- A fix that edits a file it does not own records each edit it makes: the text it replaced and the text it wrote.
- Rollback reverses only those edits and keeps everything else in the file.
- If a recorded edit can no longer be found exactly once, rollback warns and leaves the file unchanged. Force does not guess where the edit was.
- A later apply adds its edits to the record. It does not replace the earlier ones.
- A fix that owns its whole file may still restore or remove that file.
- State files that hold a whole original file must still roll back, with the existing drift warning.

## Rejected

- Whole-file restore with a forced reverse order: it blocks rolling back a single fix and still fails after a second apply.
- Whole-file restore with a clearer warning: forcing it still loses the other fix's change.
- One combined record per file: a single fix could no longer be rolled back.

## Consequences

- Fixes that touch separate lines can be applied and rolled back in any order.
- Hand edits elsewhere in the file survive rollback.
- The nginx TLS, nginx redirect and SSH fixes have to change. They do not follow this record yet.
- Each fix that shares a file needs a test that rolls it back alone and in both orders.
- A fix must write text distinctive enough to be found again.
