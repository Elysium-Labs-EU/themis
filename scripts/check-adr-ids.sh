#!/usr/bin/env bash
# Fails when two decision records under docs/adr share an id (the digits before
# the first "-" in the file name), or when a file name is not <digits>-<slug>.md.
# An accepted record is immutable and is never renamed, so one known old pair
# that shares an id is named in ALLOWED_DUPLICATES. The exception covers those
# files only: any other file with that id still fails.
#
#   ADR_DIR   directory to scan (default: docs/adr)
set -euo pipefail

ADR_DIR="${ADR_DIR:-docs/adr}"

# Do not add to this list: give a new record a free id (bump it by one minute)
# before it is committed.
ALLOWED_DUPLICATES="
2612261120-fixes-revert-only-their-own-edits.md
2612261120-rollback-restores-state-before-first-change.md
"

fail=0
ids=""
for f in "$ADR_DIR"/*.md; do
  [ -e "$f" ] || continue
  name="$(basename "$f")"
  if ! [[ "$name" =~ ^([0-9]+)-.+\.md$ ]]; then
    echo "check-adr-ids: $f is not named <id>-<slug>.md with a numeric id" >&2
    fail=1
    continue
  fi
  ids="$ids${BASH_REMATCH[1]}"$'\n'
done

for id in $(printf '%s' "$ids" | sort | uniq -d); do
  group_failed=0
  for f in "$ADR_DIR/$id"-*.md; do
    case "$ALLOWED_DUPLICATES" in
      *$'\n'"$(basename "$f")"$'\n'*) ;;
      *) group_failed=1 ;;
    esac
  done
  if [ "$group_failed" -ne 0 ]; then
    echo "check-adr-ids: id $id is shared by:" >&2
    for f in "$ADR_DIR/$id"-*.md; do
      echo "  $f" >&2
    done
    fail=1
  fi
done

if [ "$fail" -ne 0 ]; then
  echo "check-adr-ids: give the uncommitted or newer record a free id (see .claude/skills/adr/SKILL.md)." >&2
  exit 1
fi

echo "check-adr-ids: no duplicate decision record ids in $ADR_DIR"
