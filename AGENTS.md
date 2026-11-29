# Themis

Build, test and lint go through the `Makefile` (run `make help`). CI runs `make ci`. Developer tooling that is not part of the CI gate lives in the `Taskfile.yml` (run `task --list`).

See [STYLE.md](./STYLE.md) for the Go style guide.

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
