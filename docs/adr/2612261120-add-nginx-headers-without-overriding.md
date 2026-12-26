# 2612261120. Add nginx response headers without overriding existing values

Date: 2026-12-26
Status: Accepted

## Context

- Themis adds `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy` to a config that an operator wrote and still maintains.
- An nginx block with any `add_header` of its own inherits none from the enclosing blocks.
- A proxied or FastCGI application can send these headers itself. nginx does not see that in its config, and `add_header` appends a second value.
- The last valid `Referrer-Policy` wins, so an appended default replaces a stricter policy from the application.

## Decision

- A header set by any `add_header`, with any value, counts as set. Themis does not change it.
- Add missing headers in the `http` block when a server inherits from it, and in every `server`, `location` and `if` block that has its own `add_header`.
- When an enclosing block sets a value that a block dropped, copy that statement into the block.
- Otherwise, send the default through a `map` on `$upstream_http_*`. The value is empty when the application already sent the header, and nginx then adds nothing.

## Rejected

- A literal default in every `add_header`: it duplicates the application's headers and can weaken its `Referrer-Policy`.
- Adding the headers in the `http` block only: every block with its own `add_header` would still send none.

## Consequences

- The fix edits several blocks and can add `map` blocks to `http`, so its diff is larger than one line per header.
- A new block with its own `add_header` makes the check fail until the fix is applied again.
- A copied literal value can still be sent next to the application's header on a proxied location.
- A header hidden with `proxy_hide_header` is not sent, but the check counts it as set.
- A block that left out a header on purpose gets it anyway, for example a page meant to be framed by other sites.
- `add_header_inherit` is not recognized and can lead to duplicate headers.
- A later fix that adds response headers has to handle the same inheritance and application cases.
