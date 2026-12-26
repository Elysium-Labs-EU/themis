# 2612261237. Enable HSTS only for sites that already redirect HTTP

Date: 2026-12-26
Status: Accepted

## Context

- A browser that has received `Strict-Transport-Security` refuses plain HTTP and certificate errors for that host until `max-age` passes.
- `rollback` restores the config but cannot clear what browsers have cached.
- The operator may not have checked that every site works over HTTPS.

## Decision

- Send the header only for a name that is served over HTTPS on port 443. Every TLS server block that can answer for it, by exact or wildcard name, on any port or address, must have a good certificate.
- Plain HTTP must be redirected on every socket that other hosts can reach, port 80 being one of them. On each socket the blocks naming the site must redirect, or every block there when none names it. A redirect of some paths only, or one behind a `return` that answers first, does not count, but ACME challenges may stay on HTTP.
- The redirect fix and HSTS read one result for each server block and name: all requests redirected, only some, or none. The redirect fix adds its redirect only for none. It does not edit a block that redirects only some, and names it for the operator to fix. This also applies to a `return` or `rewrite` that can answer before the redirect, an error `return` for every plain request included.
- Never turn HSTS on unasked: `apply` enables it only with `--hsts`, so a plain or scheduled run does not.
- Stay strict, and name each site that cannot get the header with what blocks it, in `plan`, `apply` and `check`.
- Do not track a site after enabling it. A later loss of its redirect or certificate is outside this fix.
- Rolling back the redirect leaves HSTS on.
- Use `max-age=300`, without `includeSubDomains` or `preload`.
- Never copy an operator's `Strict-Transport-Security` value into a block that dropped it. This narrows the copy rule of the record on adding nginx response headers, for this header only. Its other clauses stand.
- Choose the sites with a `map` on scheme, host and the application's header, so that header placement follows the rules for other nginx response headers.
- A fix whose effect `rollback` cannot fully undo sets `Notice`. `plan` shows it and `apply` prints it before writing. It does not stop `apply`.

## Rejected

- Every HTTPS server block: a site that still needs HTTP would be cut off in browsers.
- Copying an operator's value as that record says: it can last a year and cover subdomains, while themis tells the operator 300 seconds.
- Enabling HSTS in a plain `apply`: browsers keep the policy after `rollback`, and common tools leave HSTS off until asked.
- Ignoring a default site that serves IPv6 without a redirect: its IPv6 visitors could be locked out.
- A long `max-age`: a mistake would lock visitors out for as long.
- A warning that needs `--force`: that flag also overrides the warnings of every other fix.

## Consequences

- The redirect and HSTS are not enabled in one `apply` run, because fixes are assessed before any of them runs.
- A new site does not get the header until `apply --hsts` is run again.
- A redirect written in a form the fix does not recognize leaves that site without HSTS. The redirect fix reports it when the block holds a literal `https://` target, and otherwise treats the block as not redirected.
- An unrelated plain listener on another port or address, such as a default site on IPv6, keeps every site it could answer for without HSTS.
- A site that loses its redirect or certificate keeps the header. This is deliberate.
- A TLS socket where no block names the site is not checked for a certificate, and regex server names are not matched.
- A location that dropped an operator's own value keeps sending none.
- Raising `max-age`, or adding subdomains or preload, needs a new decision.
