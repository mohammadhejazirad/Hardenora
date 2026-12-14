#!/bin/sh
# Fail when a direct module is missing from THIRD_PARTY_NOTICES.md.
set -eu
missing=0
mods=$(go list -m -f '{{if not .Indirect}}{{.Path}}{{end}}' all)
for mod in $mods; do
  [ "$mod" = "hardenora" ] && continue
  if ! grep -F -q "$mod" THIRD_PARTY_NOTICES.md; then
    echo "direct module is not listed in THIRD_PARTY_NOTICES.md: $mod" >&2
    missing=1
  fi
done
[ "$missing" -eq 0 ]
echo "direct module notices checked"
