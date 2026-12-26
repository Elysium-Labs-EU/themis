# 2612261237. Enable HSTS only for sites that already redirect HTTP

Date: 2026-12-26
Status: Accepted

## Context

- A browser that has received `Strict-Transport-Security` refuses plain HTTP and certificate errors for that host until `max-age` passes.
- `rollback` restores the config but cannot clear what browsers have cached.
- The operator may not have checked that every site works over HTTPS.

## Decision

- Send the header only for a name that is served over HTTPS on port 443 with a good certificate, and whose plain HTTP requests are already redirected to HTTPS. A redirect of one path does not count.
- Use `max-age=300`, without `includeSubDomains` or `preload`.
- Choose the sites with a `map` on scheme, host and the application's header, so that header placement follows the rules for other nginx response headers.
- A fix whose effect `rollback` cannot fully undo sets `Notice`. `plan` shows it and `apply` prints it before writing. It does not stop `apply`.

## Rejected

- Every HTTPS server block: a site that still needs HTTP would be cut off in browsers.
- A long `max-age`: a mistake would lock visitors out for as long.
- A warning that needs `--force`: that flag also overrides the warnings of every other fix.

## Consequences

- The redirect and HSTS are not enabled in one `apply` run, because fixes are assessed before any of them runs.
- Rolling back the redirect alone leaves the header in place.
- A redirect written in a form the fix does not recognize leaves that site without HSTS.
- Raising `max-age`, or adding subdomains or preload, needs a new decision.
