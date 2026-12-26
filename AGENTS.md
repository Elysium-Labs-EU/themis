# Themis

Build, test, lint and release go through the `Taskfile.yml` and `taskfiles/` (run `task --list`). Always use a task instead of raw `go` or tool commands. CI runs `task ci`.

Any task that changes code ends with `task ci` passing. Add it as the last todo with the acceptance criterion "`task ci` exits 0". Do not report work as done, commit, or open a PR before that.

See [STYLE.md](./STYLE.md) for the Go style guide.

Before changing established design (the fix and rollback model, audit sources, CI gates), check `docs/adr/` with `task adr-find Q="concept"`. Record a new significant decision with the `adr` skill.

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
