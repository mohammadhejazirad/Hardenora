#!/bin/sh
# Verify SHA256SUMS.sig and the listed files. Public key is a PEM file.
# A missing key or a bad signature is a failure. Nothing is installed.
set -eu

if [ "${2:-}" = "" ]; then
  echo "usage: verify-release.sh DIRECTORY PUBLIC_KEY.pem" >&2
  exit 2
fi
dir=$1
pub=$2
sums="$dir/SHA256SUMS"
sig="$dir/SHA256SUMS.sig"

if [ ! -f "$pub" ] || ! grep -q "BEGIN PUBLIC KEY" "$pub"; then
  echo "trusted release public key is not configured" >&2
  exit 2
fi
if [ ! -f "$sums" ] || [ ! -f "$sig" ]; then
  echo "SHA256SUMS and SHA256SUMS.sig are both required" >&2
  exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required to verify a release" >&2
  exit 1
fi

openssl pkeyutl -verify -pubin -inkey "$pub" -rawin -in "$sums" -sigfile "$sig" >/dev/null

cd "$dir"
while IFS= read -r line; do
  case "$line" in
    ''|'#'*) continue ;;
  esac
  sum=$(printf '%s\n' "$line" | awk '{print $1}')
  name=$(printf '%s\n' "$line" | awk '{print $2}')
  case "$name" in
    *..*|/*|*' '*)
      echo "refusing checksum path: $name" >&2
      exit 1
      ;;
  esac
  if ! printf '%s\n' "$sum" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "checksum line is not a sha256 sum: $line" >&2
    exit 1
  fi
  if [ ! -f "$name" ]; then
    echo "listed file is missing: $name" >&2
    exit 1
  fi
  got=$(sha256sum "$name" | awk '{print $1}')
  if [ "$got" != "$sum" ]; then
    echo "checksum mismatch: $name" >&2
    exit 1
  fi
done < SHA256SUMS
echo "release signature and checksums verified"
