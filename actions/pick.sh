#!/usr/bin/env bash
# Example tty action: choose one path with yazi, print what was chosen.
#
# The chooser writes to a file rather than stdout: a pty merges stdout and
# stderr, so reading the choice back through /dev/stdout would mix it into the
# TUI stream. Real actions (an rsync pull, say) use the path locally and never
# need it back on the remote side at all.
set -euo pipefail

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

yazi --chooser-file "$tmp" "${1:-$HOME}" || true

if [ -s "$tmp" ]; then
  printf 'chosen: %s\n' "$(head -n1 "$tmp")"
else
  printf 'nothing chosen\n'
fi
