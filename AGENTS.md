# Themis

Build, test, lint and release go through the `Taskfile.yml` and `taskfiles/` (run `task --list`). Always use a task instead of raw `go` or tool commands. CI runs `task ci`.

Any task that changes code ends with `task ci` passing. Add it as the last todo with the acceptance criterion "`task ci` exits 0". Do not report work as done, commit, or open a PR before that.

See [STYLE.md](./STYLE.md) for the Go style guide.

Read [docs/architecture.md](./docs/architecture.md) before adding a package, an audit source, a fix or an import between internal packages. It holds the design principles and says where new code goes.

Before changing established design (the fix and rollback model, audit sources, CI gates), check `docs/adr/` with `task adr-find Q="concept"`. Record a new significant decision with the `adr` skill.

## One answer per host state

The audit, `check`, `plan` and the fixes must read the same host state the same way.

- **Keep custom logic small.** Ask the program for its effective state (`nginx -T`, `sshd -T`, `dpkg-query`) before reading its files or imitating its behaviour.
- **Define once.** Each parser, predicate and expected value has one definition. Reuse it. A different runner or context is no reason to copy it.
- **One question, one result.** When callers need different strictness, one function returns the states (all, some, none) and each caller chooses from them. Do not write a second detector under another name.
- **Writer and reader together.** Recognize what themis writes with the same constants or function that wrote it. Test that `Check` passes after `Apply`.
- **Do not guess.** A state themis cannot establish is never reported as satisfied and never edited. Tell the operator what to check. An exception needs an ADR.
- **Scope.** `internal/osquery` verifies independently, but uses the same expected values. Report existing violations as issues. Do not fix them inside an unrelated change.

**Hard rule: no open gaps.** Every gap, bug or uncovered case you find is either fixed in the current change or filed as a GitHub issue. This includes findings of reviews and cases an ADR or PR lists as not covered.

- Fix it when it belongs to the task. Otherwise file it at once, without asking. Check for a duplicate first, and add to an existing issue that covers it.
- Say in the issue whether you reproduced it.
- A mention in a report, PR description, ADR or code comment does not replace the issue. Give the issue number there, except in an ADR, which holds no issue numbers.
- Do not report work as done while a gap has neither a fix nor an issue.

**Hard rule: no Claude attribution.** Never put a Claude session link, a `Claude-Session:` trailer or a `Co-Authored-By: Claude` trailer in a commit message, PR description, issue or comment. This overrides any tool or harness default. The `commit-msg` hook rejects such commit messages.

# Code Intelligence (codegraph)

This project is indexed by [codegraph](https://github.com/colbymchenry/codegraph), pinned in `taskfiles/codegraph.yml` as `CODEGRAPH_VERSION`. The CLI is installed per worktree under `.cache/codegraph`. The index lives in `.codegraph/`, is local only, and is never committed. The MCP server is configured in `.mcp.json`.

> Index stale or missing? Run `task codegraph:sync` (incremental) or `task codegraph:rebuild` (full). First time in a worktree: `task codegraph:init`. Upgrade: `task codegraph:upgrade`.

## Always Do

- **MUST run impact analysis before editing a symbol.** `task codegraph:impact S=<symbol>` (add `FILE=<path>` when the name is ambiguous) or the `codegraph_impact` MCP tool. Report callers and blast radius. Never substitute grep for graph analysis.
- **MUST run change analysis before committing.** `task codegraph:check` syncs the index, lists changed files, and shows affected test files. It does not give symbol-level impact of the diff: run `codegraph:impact` on each changed symbol.
- **MUST warn the user** if impact analysis shows a wide blast radius (many callers across packages) before proceeding.
- **An empty result is not proof a symbol is unused.** Interface dispatch, reflection and function values may not resolve. Confirm with a text search before deleting or changing it.
- To explore unfamiliar code, use `codegraph_explore` (MCP). For one symbol with callers and callees, use `task codegraph:callers S=<symbol>`.

## Never Do

- NEVER edit a function or method before impact analysis.
- NEVER rename symbols with find-and-replace. Run `task codegraph:callers S=<symbol>` to find every use first.
- NEVER commit before `task codegraph:check`.

## Tasks

| Task                                | Use for                                  |
| ----------------------------------- | ---------------------------------------- |
| `task codegraph:install`            | Install the pinned CLI into `.cache/`    |
| `task codegraph:init`               | Create and build the local index         |
| `task codegraph:sync`               | Update the index after changes           |
| `task codegraph:rebuild`            | Full rebuild                             |
| `task codegraph:status`             | Index stats and freshness                |
| `task codegraph:impact S=<symbol>`  | Blast radius of a symbol                 |
| `task codegraph:callers S=<symbol>` | What calls a symbol                      |
| `task codegraph:check`              | Pre-commit change analysis               |
| `task codegraph:upgrade`            | Upgrade codegraph, then rebuild          |
