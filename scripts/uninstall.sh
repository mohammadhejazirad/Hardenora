#!/bin/sh
# Remove the Hardenora binary. Reports, journals, backups, policies, and
# applied host settings are kept. HARDENORA_PURGE=yes removes only Hardenora
# state, and it refuses while a transaction is unfinished.
set -eu

DEST="${DEST:-/usr/local/bin/hardenora}"

state_dirs() {
  printf '%s\n' /var/lib/hardenora
  if [ -n "${XDG_STATE_HOME:-}" ]; then
    printf '%s\n' "$XDG_STATE_HOME/hardenora"
  fi
  if [ -n "${HOME:-}" ]; then
    printf '%s\n' "$HOME/.local/state/hardenora"
  fi
}

blocking=0
for dir in $(state_dirs); do
  [ -d "$dir/transactions" ] || continue
  if grep -R -E -q '"status": "(applying|verifying|rolling_back|prepared|recovery_required)"' "$dir/transactions" 2>/dev/null; then
    echo "warning: $dir has a transaction that still needs this binary for recovery" >&2
    blocking=1
  fi
done

if [ "$blocking" -eq 1 ] && [ "${HARDENORA_PURGE:-}" = "yes" ]; then
  echo "refusing to purge while a transaction is applying or needs recovery" >&2
  echo "the binary and the recovery state were kept" >&2
  exit 6
fi

if [ -e "$DEST" ]; then
  rm -f "$DEST"
  echo "removed $DEST"
else
  echo "binary not present: $DEST"
fi
if [ "$blocking" -eq 1 ]; then
  echo "warning: recovery state was kept because a transaction still needs it" >&2
fi

echo "kept reports, journals, backups, policies, and applied settings"
echo "this command does not revert /etc/sysctl.d/99-hardenora.conf"

if [ "${HARDENORA_PURGE:-}" != "yes" ]; then
  exit 0
fi

echo "HARDENORA_PURGE=yes removes Hardenora state only. Host settings stay."
for dir in $(state_dirs); do
  if [ -d "$dir" ]; then
    rm -rf "$dir"
    echo "removed $dir"
  fi
done
