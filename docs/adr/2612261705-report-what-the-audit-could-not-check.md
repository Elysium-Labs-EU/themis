# 2612261705. Report what the audit could not check and continue

Date: 2026-12-26
Status: Accepted

## Context

- `check` and `api check` stopped at the first audit source that failed, and every finding of the other sources was lost.
- The osquery source, on by default, failed as a whole when one query failed. Its two SSH queries used a table that current stable osquery (5.24) does not have, so one applied SSH fix broke the whole check.
- osquery's `augeas` table can parse `sshd_config`, but it does not see the files that `sshd_config` includes. sshd uses the first value it reads, and Debian includes a drop-in directory near the top.
- osquery returns no rows for fail2ban's `jail.local`.

## Decision

- Every enabled source runs. A source that fails is listed with its error, the findings of the others are reported, and the command exits 1.
- `api check` writes the report to stdout in that case too, with the failures in `source_failures`, and an error to stderr.
- A drift check that cannot be answered is reported as unverified for that fix, with the reason. It is never counted as satisfied or as drift. It does not fail the source, so on its own it leaves the exit code at 0.
- The SSH drift checks read sshd's effective config with `sshd -T`. They stay in the osquery source and, like the rest of it, run only when osquery is installed. `Match` blocks are not covered, as in the SSH fixes, which manage the global value only.
- Drift detection for fail2ban covers the service only. A disabled jail or a changed `banaction` is reported neither as drift nor as unverified. The native source reports it as a normal finding.

## Rejected

- Turning only osquery failures into a note and stopping on any other source: one missing tool would still hide everything else.
- Exiting 0 when a source failed: a script would take a partial audit for a clean one.
- The `augeas` table for SSH: on a stock Debian config nearly every result would be unverified.
- Always reporting the SSH fixes as unverified: it drops drift detection that sshd itself can answer.
- Running the SSH checks without osquery: drift detection is documented as optional and off without it.
- Reporting the fail2ban jail as unverified: it would appear in every check on every host with that fix applied.
- Parsing `jail.local` in the osquery source: a second parser for settings the native source already reports.

## Consequences

- A script that reads stdout of `api check` gets a report on exit 1 when only sources failed. It must check the exit code or `source_failures`.
- Exit 0 does not mean that every applied fix was verified. A script that needs that must read `unverified`.
- `check` prints a report for a user without root, headed by the failed Lynis audit, instead of only an error.
- The SSH fixes read only `sshd_config`. Until they also ask sshd, a drop-in can be reported as drift while the fix counts as satisfied and `apply` changes nothing. The drift is the correct answer, and its message says where to look.
- Tests with hand-written rows cannot show a missing table, so an integration test runs every query on a real osquery, and CI installs it and runs that test as root.
