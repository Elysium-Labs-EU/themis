# Architecture

The design principles behind themis, and how the code applies them today. Read this before adding a package, an audit source or a fix.

[STYLE.md](../STYLE.md) covers how to write Go here. [docs/adr/](./adr/) records why a decision was made. For symbols and callers, use codegraph.

## The shape

themis follows the dependency rule of clean architecture: code that decides does not depend on code that talks to the outside world. It has few layers and no framework.

```
 entry     cmd           commands, wiring, output (with internal/ui)
            |
            v
 adapters  lynis  openscap  osquery  native      find problems
           fix                                   change the host
           state  config                         files themis owns
            |
            v
 readers   sshd                                  the config sshd uses
            |
            v
 core      audit         Finding, Source, source registry
           checkreport   merges findings with fixes
           nginx         parses, assesses and rewrites config text
           securitytxt   schedule
```

Imports point down, with one accepted sideways step: `internal/osquery` reads what `internal/state` recorded. `internal/sshd` runs `sshd -T` and parses the result, for the fixes and the drift checks. `internal/binpath` and `internal/tlscert` are helpers with I/O that adapters use.

## Principles

### Dependencies point inward

A core package imports no adapter, no `cmd` and no `internal/ui`. An audit source does not import the code that changes the host.

Today `internal/native` imports `internal/fix` for shared predicates, and `internal/lynis` and `internal/openscap` import `internal/ui` for an error type. Do not add more of these. See [#222](https://github.com/Elysium-Labs-EU/themis/issues/222) and [#223](https://github.com/Elysium-Labs-EU/themis/issues/223).

### Pure core, effects at the edges

Decide on plain data, and leave I/O to the caller. `internal/nginx` is the model to copy: it takes config text and returns a report or new text. It never runs nginx or opens a file. `internal/fix` does both around it.

Effects are passed in as functions, such as a command runner, so tests use a fake.

### Small ports

`audit.Source` has two methods, `Name` and `Run`. A source registers itself by name in its own `init`, so a new one needs no change in the check commands beyond its import and configuration.

`fix.Fix` is a struct of functions, not an interface. Every fix is listed in `fix.Registry`.

### Read once, decide on data

A command should read a piece of host state once and give every decision the same data. Two reads can disagree.

The native source does this for nginx: one read feeds all its nginx findings. The fixes do not. Each `Check`, `Warn`, `Skipped` and `Apply` reads for itself, and [#222](https://github.com/Elysium-Labs-EU/themis/issues/222) tracks that. `apply` has to read again after a write, because the write changed the state.

### One answer per host state

Each parser, predicate and expected value has one definition. The rules are in [AGENTS.md](../AGENTS.md).

### Every change can be undone

A fix records the data that `Revert` needs before every change it makes to the host, and stops if the record cannot be saved. A killed `apply` can then still be rolled back. A new fix needs a test that kills it at each step and rolls back. See [the ADR](./adr/2612261304-record-revert-data-before-changing-the-host.md).

A fix undoes only its own edits, and rollback returns to the state before the first change. When something cannot be fully undone, the fix says so in `Notice`.

### Verify by another route

`internal/osquery` checks applied fixes without using the code that applied them. A shared bug would otherwise hide itself. It may share expected values and the reader of a program's own config, such as `internal/sshd`, because two parsers for one question can disagree. It does not call the fixes. A shared reader needs an integration test against the real program. See [the ADR](./adr/2812261752-ask-sshd-for-its-config-in-the-fixes.md).

### Outside input is not trusted

themis runs as root. Commands come from fixed directories (`internal/binpath`), not from `$PATH`. `internal/checkreport` validates findings before they count. `internal/state` refuses a rollback file that another user could have written.

## The flows

```
 check     sources --> findings --+
                                  +--> checkreport --> output
           fixes: Check ----------+

 plan      fixes: Check, Skipped, Warn --> output

 apply     plan --> for each fix: Warn --> Apply
                                           (save state, then change)
 rollback  state, newest first: RevertWarn --> Revert
```

- `check` and `plan` do not apply fixes.
- An audit source that fails does not stop the others. The report lists the failure, and the command exits 1.
- A fix whose `Check` fails is unverified: reported with the reason, not satisfied and not applied. The others continue. `plan` and `check` still exit 0, and `apply` exits 1.
- A drift check that cannot be answered is reported as unverified, never as satisfied. See [the ADR](./adr/2612261705-report-what-the-audit-could-not-check.md).
- A fix that fails does not stop the others. A failure to save state does.
- `apply` assesses every fix before it runs any of them. A fix that needs the result of another one takes a second run.

## Where new code goes

| You are adding | Put it in |
|---|---|
| A parser or a decision about config text | A core package, like `internal/nginx` |
| A reader of a program's own config that more than one package needs | Its own package, like `internal/sshd` |
| An external audit tool | A new package that implements `audit.Source` |
| A check that needs no external audit tool | `internal/native` |
| A change to the host | `internal/fix`, listed in `fix.Registry` |
| A drift check for a fix | `internal/osquery` |
| Terminal or JSON output | `cmd`, with styles from `internal/ui` |

When a change alters one of these principles, write an ADR and update this page in the same pull request.
