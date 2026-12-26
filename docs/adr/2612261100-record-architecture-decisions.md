# 2612261100. Record architecture decisions

Date: 2026-12-26
Status: Accepted

## Context

- Design decisions and their tradeoffs live only in commit messages, issues and chat history. Issues close and get buried, chat is not durable project state, and a commit message is easy to miss.

## Decision

- Record significant, hard-to-reverse architecture and infrastructure decisions under `docs/adr/`, one file per decision.
- Name each file `DDMMYYHHMM-slug.md`, after the time it is written.
- `Status:` is an inline line under `Date:`, either `Proposed` or `Accepted`.
- An accepted record is never edited. A new record supersedes it and says which clauses still stand.
- There is no index file. The directory listing and `task adr-find` are the index.
- Sections: Context, Decision, Rejected (when relevant) and Consequences, in bullets. No issue numbers in the body.
- The full format is in `.claude/skills/adr/SKILL.md`.

## Rejected

- Sequential numbers: two branches can claim the same number.
- A shared index file: concurrent branches conflict on it.

## Consequences

- One hand-maintained file per real decision, with no CI enforcement.
- A superseded record still reads `Accepted`, so a reader has to check newer records.
