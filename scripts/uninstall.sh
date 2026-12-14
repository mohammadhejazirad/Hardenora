#!/bin/sh
# Remove the Hardenora binary. State, reports, and sysctl drop-ins are kept
# unless HARDENORA_PURGE=yes is set. This script does not revert host settings.
set -eu

DEST="${DEST:-/usr/local/bin/hardenora}"
if [ -e "$DEST" ]; then
  rm -f "$DEST"
  echo "removed $DEST"
else
  echo "binary not present: $DEST"
fi

if [ "${HARDENORA_PURGE:-}" != "yes" ]; then
  echo "kept state under /var/lib/hardenora and the user state directory"
  echo "kept /etc/sysctl.d/99-hardenora.conf if it exists; this script does not revert it"
  exit 0
fi

echo "HARDENORA_PURGE=yes removes local Hardenora state only."
echo "It still does not revert sysctl or other host settings."
rm -rf /var/lib/hardenora
if [ -n "${XDG_STATE_HOME:-}" ]; then
  rm -rf "$XDG_STATE_HOME/hardenora"
elif [ -n "${HOME:-}" ]; then
  rm -rf "$HOME/.local/state/hardenora"
fi
echo "state removed"
