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
- Use `max-age=300`, without `includeSubDomains` or `preload`.
- Never copy an operator's `Strict-Transport-Security` value into a block that dropped it. This narrows the copy rule of the record on adding nginx response headers, for this header only. Its other clauses stand.
- Choose the sites with a `map` on scheme, host and the application's header, so that header placement follows the rules for other nginx response headers.
- A fix whose effect `rollback` cannot fully undo sets `Notice`. `plan` shows it and `apply` prints it before writing. It does not stop `apply`.

## Rejected

- Every HTTPS server block: a site that still needs HTTP would be cut off in browsers.
- Copying an operator's value as that record says: it can last a year and cover subdomains, while themis tells the operator 300 seconds.
- A long `max-age`: a mistake would lock visitors out for as long.
- A warning that needs `--force`: that flag also overrides the warnings of every other fix.

## Consequences

- The redirect and HSTS are not enabled in one `apply` run, because fixes are assessed before any of them runs.
- Rolling back the redirect alone leaves the header in place.
- A redirect written in a form the fix does not recognize leaves that site without HSTS.
- An unrelated plain listener on another port or address, such as a default site on IPv6, keeps every site it could answer for without HSTS. Nothing says why.
- Sites are checked only when they are added. A site that later loses its redirect or certificate keeps the header, and no finding reports it.
- A TLS socket where no block names the site is not checked for a certificate, and regex server names are not matched.
- A location that dropped an operator's own value keeps sending none.
- Raising `max-age`, or adding subdomains or preload, needs a new decision.
