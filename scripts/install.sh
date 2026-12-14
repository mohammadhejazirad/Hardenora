#!/bin/sh
# Install a prebuilt Hardenora binary. This script does not audit or harden the host.
set -eu

BIN_NAME="hardenora"
DEST="${DEST:-/usr/local/bin/hardenora}"
SRC="${1:-./bin/hardenora}"

if [ ! -f "$SRC" ]; then
  echo "binary not found: $SRC" >&2
  echo "Build it with: CGO_ENABLED=0 go build -buildvcs=false -o bin/hardenora ./cmd/hardenora" >&2
  exit 1
fi

arch=$(uname -m)
case "$arch" in
  x86_64|aarch64|arm64) ;;
  *)
    echo "unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

os=$(uname -s)
if [ "$os" != "Linux" ]; then
  echo "unsupported operating system: $os" >&2
  exit 1
fi

magic=$(od -An -t x1 -N 4 "$SRC" | tr -d ' \n')
if [ "$magic" != "7f454c46" ]; then
  echo "file is not an ELF executable: $SRC" >&2
  exit 1
fi

if [ -f SHA256SUMS ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    sum=$(sha256sum "$SRC" | awk '{print $1}')
    base=$(basename "$SRC")
    if ! grep -q "$sum" SHA256SUMS; then
      echo "checksum not listed in SHA256SUMS for $base" >&2
      exit 1
    fi
  fi
fi

dir=$(dirname "$DEST")
if [ ! -w "$dir" ]; then
  echo "cannot write $DEST; re-run with permission to install" >&2
  exit 1
fi

tmp="$DEST.tmp.$$"
cp "$SRC" "$tmp"
chmod 0755 "$tmp"
mv "$tmp" "$DEST"
echo "installed $DEST"
echo "Hardenora was not executed. Run: hardenora doctor"
