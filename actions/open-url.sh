#!/usr/bin/env bash
# Example action: open a URL in the local browser.
#
# Actions are ordinary programs. baton runs them with argv = the arguments the
# remote side passed, stdin = /dev/null, and the local environment plus BATON_*.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: open-url <http(s)-url>" >&2
  exit 64
fi
url=$1
case $url in
http://* | https://*) ;;
*)
  echo "open-url: only http(s) urls" >&2
  exit 64
  ;;
esac

# Useful while trying the project out: proves the identity made it through.
if [ -n "${BATON_TARGET:-}" ]; then
  echo "opening $url (requested from ${BATON_TARGET} ${BATON_HOST:-?}:${BATON_PORT:-?})" >&2
fi

case $(uname -s) in
Darwin) exec open "$url" ;;
*) exec xdg-open "$url" ;;
esac
