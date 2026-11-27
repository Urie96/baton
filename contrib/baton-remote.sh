#!/usr/bin/env bash
# Put this on the *remote* machine as ~/.local/bin/baton-remote.
#
# It exists only to find the tunnel socket; `baton run` does the rest.
# Order of discovery inside baton:
#   1. --socket
#   2. $BATON_SOCKET
#   3. newest /tmp/baton-*.sock (what `RemoteForward .../baton-%C.sock` creates)
set -euo pipefail

if [ -z "${BATON_SOCKET:-}" ]; then
  # shellcheck disable=SC2012
  sock=$(ls -t "${TMPDIR:-/tmp}"/baton-*.sock 2>/dev/null | head -n1 || true)
  if [ -z "$sock" ]; then
    echo "baton: no tunnel socket in ${TMPDIR:-/tmp}; is this an ssh session with RemoteForward?" >&2
    echo "baton: hint: ssh -R ${TMPDIR:-/tmp}/baton-manual.sock:/run/user/\$UID/baton.sock ..." >&2
    exit 66
  fi
  export BATON_SOCKET="$sock"
fi

exec baton run "$@"
