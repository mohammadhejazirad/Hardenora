#!/bin/sh
# Write a module list for the release bundle. This is not a signed SBOM.
set -eu
out="${1:-dist/sbom.json}"
mkdir -p "$(dirname "$out")"
go list -m all > "$out.lines"
python3 - "$out" <<'PY'
import json, sys
out = sys.argv[1]
mods = []
with open(out + ".lines", encoding="utf-8") as fh:
    for line in fh:
        parts = line.split()
        if not parts:
            continue
        version = parts[1] if len(parts) > 1 else ""
        mods.append({"path": parts[0], "version": version})
doc = {
    "schema_version": "1",
    "name": "hardenora",
    "generator": "go list -m all",
    "modules": mods,
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PY
rm -f "$out.lines"
echo "wrote $out"
