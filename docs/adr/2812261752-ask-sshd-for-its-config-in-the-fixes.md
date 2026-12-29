# 2812261752. Ask sshd for its config in the fixes

Date: 2026-12-28
Status: Accepted

## Context

- The SSH fixes and the firewall fix read `sshd_config` themselves and did not follow `Include`.
- sshd uses the first value it reads, and Debian includes a drop-in directory near the top of `sshd_config`. A drop-in could turn password or root login back on while themis reported the fix as satisfied.
- A port set in a drop-in was missed, so enabling the firewall could lock the operator out.
- The SSH drift checks already ask sshd with `sshd -T`. That command needs root, host keys, `/run/sshd` and a config sshd accepts.
- One fix whose check failed stopped `plan`, `check` and `apply` as a whole.

## Decision

- This builds on 2612261705, which left the SSH fixes reading only `sshd_config`. All its clauses stand. Its SSH drift checks stay in the osquery source and now use the shared reader.
- The SSH and firewall fixes decide on the output of `sshd -T`. The runner and the parser live in `internal/sshd`, and the fixes and the drift checks share them.
- An SSH fix edits only `sshd_config`. It writes its line at the top of the file, above every `Include`, and comments out other global values in that file. Included files are not edited.
- After the write the fix asks sshd again. If the value is not in effect, it puts the file back, does not reload sshd, and fails.
- The lockout guards of the SSH fixes use the same effective config.
- The firewall fix allows every port in the `listenaddress` lines of `sshd -T`. A `ListenAddress` with its own port overrides `Port`, so the `port` lines are not enough. The address itself is ignored: a rule for a port that only listens on loopback exposes nothing while sshd listens there, and leaving out a port by mistake locks the operator out.
- A fix whose check fails is unverified: shown with the reason, not satisfied, and not applied. The other fixes continue. This holds for every fix, not only those that ask sshd.
- `plan` and `check` exit 0 with an unverified fix. `apply` counts it as failed and exits 1, because it was asked to bring the fix about and did not.
- On a host with neither sshd nor `sshd_config` the firewall fix allows port 22, as before. With a config but no sshd in the trusted directories it is unverified, because sshd may be installed elsewhere with another port. The SSH fixes are unverified in both cases.
- `Match` blocks keep their treatment: the fixes manage the global value, and warn about an override in `sshd_config`. `sshd -T` applies one kind, `Match all`, which beats the global value. Such a host is not satisfied, and `apply` undoes its edit and fails with a message that names `Match all`.

## Rejected

- Editing the drop-in that holds the value: themis would have to follow `Include` itself and record edits in several files, and a tool such as cloud-init can write the drop-in again.
- A drop-in of our own that sorts first: it works only when `sshd_config` includes that directory, above any global value. A line at the top of `sshd_config` works on every host.
- Only warning about the drop-in: themis could not harden such a host.
- Reading `sshd_config` when sshd cannot answer: it can report a wrong value as satisfied.
- Stopping the command when sshd cannot answer: `plan` and `check` without root would always fail.
- A separate reader for the drift checks: two parsers for one question can disagree.

## Consequences

- The drift checks for SSH no longer have their own reader. A bug in `internal/sshd` affects a fix and its drift check alike. An integration test runs the fixes against a real sshd for that reason.
- `plan` and `check` without root show these fixes as unverified, also where `sshd_config` is readable.
- On a host without sshd every `apply` exits 1, because its SSH fixes stay unverified.
- A script that relied on `plan` or `check` failing when a fix could not be checked must read `unverified_reason` in `api check`.
- Rollback data written before this decision still rolls back, because it records the text and not its place.
- `sshd -T` reports the config on disk. Not covered: a port set in `ssh.socket`, options on the sshd command line, a running sshd that has not been restarted since its port was changed, and other `Match` overrides in included files.
