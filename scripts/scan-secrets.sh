#!/bin/sh
# Fail when git history contains a private-key body or a long token prefix.
# The redaction fixture uses a three-letter stand-in and is not a key.
set -eu
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "not a git repository; secret scan skipped" >&2
  exit 1
fi
python3 - <<'PY'
import re, subprocess, sys
log = subprocess.check_output(["git", "log", "--all", "-p", "--pretty=format:commit %H"], text=True, errors="replace")
key = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\n([A-Za-z0-9+/=\n]{40,})")
if key.search(log):
    print("private key body found in git history", file=sys.stderr)
    sys.exit(1)
prefixes = ["".join(parts) for parts in (("gh", "p_"), ("github_pat_",), ("AK", "IA"))]
for prefix in prefixes:
    if re.search(re.escape(prefix) + r"[A-Za-z0-9]{16,}", log):
        print("token marker found in git history", file=sys.stderr)
        sys.exit(1)
print("secret scan found no private key or token marker")
PY
