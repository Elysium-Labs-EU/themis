#!/usr/bin/env bash
# Rejects a commit message that carries Claude attribution (see AGENTS.md).
# Usage: check-no-attribution.sh <commit-message-file>
set -euo pipefail

if grep -niE '^(claude-session:|co-authored-by:.*(claude|anthropic))|claude\.ai/code/session_' "$1" >&2; then
  echo "check-no-attribution: remove the Claude attribution lines above from the commit message." >&2
  exit 1
fi
