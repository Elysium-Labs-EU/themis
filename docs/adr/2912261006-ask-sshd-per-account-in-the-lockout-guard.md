# 2912261006. Ask sshd per account in the lockout guard

Date: 2026-12-29
Status: Accepted

## Context

- The SSH fixes turn off root or password login only if an account can still log in with a key. A guard decides that.
- The guard read the global output of `sshd -T`. That output leaves out `Match User` and `Match Group` blocks, so the guard could count a key that sshd refuses for that account. It could also refuse although a block lets the account in.
- `sshd -T -C user=<name>` prints the settings for one account. sshd looks up the groups itself.
- `sshd -T` skips a `Match Address`, `Match Host` or `Match LocalAddress` block that does not apply, and says nothing about it. With a `Match LocalPort` block it fails unless it is given a port, also without `-C`.

## Decision

- This builds on 2812261752. Its statement that the guards use the same effective config is narrowed: the global output decides whether the other login is off, and the answer per account decides whether that account is a way in. Its other clauses stand. The fixes themselves still manage the global value only.
- An account is a way in when, by its own answer, `PubkeyAuthentication` and `AuthenticationMethods` let it in with a key alone and one of the files in `AuthorizedKeysFile` holds an unrestricted key. An account with user id 0 or the home directory `/root` also needs `PermitRootLogin` to be other than `no`.
- An account for which this is false or unclear does not count. The fix applies if another account is a way in. Otherwise it refuses. If a setting or an error ruled out an account, the message names the first such account and the reason.
- The guard asks as a client with the address 192.0.2.1, which is reserved for documentation. A block for a known network or for the host itself does not apply to it, and a block for everyone outside a known network does.
- Not covered: blocks that depend on the connection, such as `Match Address`, `Match Host` and `Match LocalAddress`. If such a block turns keys off for the operator's own network, the guard does not see it.
- Not covered: `PasswordAuthentication no` in a block for one account. The guard for root login still takes the global value for the password fallback.
- Not covered, as before: `AllowUsers`, `DenyUsers`, `AllowGroups` and `DenyGroups`, the owner and permissions of key files, and accounts without a login shell.

## Rejected

- Asking as a client on 127.0.0.1: an exception for the host itself would count for every operator.
- Refusing when a `Match Address` or `Match Host` block exists: themis would have to search `sshd_config` and every included file itself, and would refuse on hosts where the block is harmless.
- Asking with the address in `SSH_CONNECTION`: `sudo` normally removes that variable, so the answer would depend on how themis is started.
- Parsing `Match User` and `Match Group` blocks: sshd already answers for them, and knows the groups.
- Passing a local address and port as well: the global `sshd -T` already fails on a `Match LocalPort` block, so the guard is never reached on such a host.

## Consequences

- `apply` runs sshd once for root and for each account with a home directory in `/etc/passwd`, until it finds a way in.
- On a host with a `Match LocalPort` block the SSH and firewall fixes stay unverified.
- A key file that cannot be read rules out that account only. It used to stop the fix.
- An operator who relies on a `Match Address` block to log in with a key is refused, also when that login works.
- The tests use a fake sshd that knows `Match User` only. An integration test runs the same cases, and `Match Group`, against a real sshd.
