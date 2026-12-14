#!/bin/sh
# Build release notes from the changelog section for VERSION.
# Unverified distributions are not described as verified.
set -eu
version=$(tr -d '[:space:]' < VERSION)
channel=$(sh scripts/semver.sh channel "$version")
out=${1:-dist/release-notes.md}
mkdir -p "$(dirname "$out")"
python3 - "$version" "$channel" "$out" <<'PY'
import pathlib, sys
version, channel, out = sys.argv[1:]
text = pathlib.Path("CHANGELOG.md").read_text(encoding="utf-8")
section = []
on = False
for line in text.splitlines():
    if line.startswith("## "):
        if on:
            break
        title = line[3:].strip()
        on = title == version or title.startswith(version + " ")
        continue
    if on:
        section.append(line)
body = "\n".join(section).strip() or "No changelog notes were recorded for this version."
stable = channel == "stable"
pre = "false" if stable else "true"
note = f"""# Hardenora {version}

- Release channel: {channel}
- Pre-release: {pre}
- Architectures packaged: linux/amd64, linux/arm64
- Verified distributions: none
- ARM64 execution: not claimed by packaging. The ELF machine type is checked. A native run is recorded only when a runner executes the binary.

{body}

## Installation

A stable release is installed only when one has been published and the trusted public key is in the repository. An alpha or beta is not installed unless `--channel prerelease` or `--version` is set.

```sh
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh -o install.sh
shasum -a 256 install.sh
sh install.sh
```

Review the script before running it. Piping curl into a shell trusts the current master copy of the bootstrap script. The release signature is checked only after that script is running, and only if `scripts/trust/release-public-key.pem` is present in that copy.

## Not included

Installing or upgrading does not apply hardening, restart services, or change SSH or firewall configuration. No distribution is Verified.
"""
pathlib.Path(out).write_text(note, encoding="utf-8")
print("wrote", out)
PY
