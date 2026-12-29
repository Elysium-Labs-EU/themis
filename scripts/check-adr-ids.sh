#!/usr/bin/env bash
# Fails when two decision records under docs/adr share an id (the part of the
# file name before the first "-"). An accepted record is immutable and is never
# renamed, so a known old collision is listed in ALLOWED_DUPLICATES instead.
#
#   ADR_DIR   directory to scan (default: docs/adr)
set -euo pipefail

ADR_DIR="${ADR_DIR:-docs/adr}"

# Ids that two accepted records already share. Do not add to this list: give a
# new record a different id (bump it by one minute) before it is committed.
ALLOWED_DUPLICATES="2612261120"

fail=0
dups="$(
  for f in "$ADR_DIR"/*.md; do
    [ -e "$f" ] || continue
    name="$(basename "$f")"
    echo "${name%%-*}"
  done | sort | uniq -d
)"

for id in $dups; do
  case " $ALLOWED_DUPLICATES " in
    *" $id "*) continue ;;
  esac
  echo "check-adr-ids: id $id is shared by:" >&2
  for f in "$ADR_DIR/$id"-*.md; do
    echo "  $f" >&2
  done
  fail=1
done

if [ "$fail" -ne 0 ]; then
  echo "check-adr-ids: rename the uncommitted or newer record to a free id (see .claude/skills/adr/SKILL.md)." >&2
  exit 1
fi

echo "check-adr-ids: no duplicate decision record ids in $ADR_DIR"
