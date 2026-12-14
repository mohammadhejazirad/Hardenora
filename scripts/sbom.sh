#!/bin/sh
# Write a CycloneDX 1.5 SBOM from `go list -m all`.
# Licenses are omitted when this script has not read them.
set -eu
out="${1:-dist/sbom.cdx.json}"
version=$(tr -d '[:space:]' < VERSION)
mkdir -p "$(dirname "$out")"
go list -m all > "$out.lines"
python3 - "$out" "$version" <<'PY'
import json, sys, uuid
out, version = sys.argv[1], sys.argv[2]
components = []
with open(out + ".lines", encoding="utf-8") as fh:
    for line in fh:
        parts = line.split()
        if not parts or parts[0] == "hardenora":
            continue
        components.append({
            "type": "library",
            "name": parts[0],
            "version": parts[1] if len(parts) > 1 else "",
        })
doc = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
    "version": 1,
    "metadata": {
        "component": {
            "type": "application",
            "name": "hardenora",
            "version": version,
        }
    },
    "components": components,
}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PY
rm -f "$out.lines"
echo "wrote $out"
