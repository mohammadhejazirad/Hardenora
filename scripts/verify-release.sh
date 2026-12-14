#!/bin/sh
# Verify SHA256SUMS.sig and the listed files. Public key is a PEM file.
# A missing key or a bad signature is a failure. Nothing is installed.
# Extra arguments name the files that must be present. With no extra
# arguments every file in SHA256SUMS must be present.
set -eu

if [ "${2:-}" = "" ]; then
  echo "usage: verify-release.sh DIRECTORY PUBLIC_KEY.pem [FILE ...]" >&2
  exit 2
fi
dir=$1
pub=$2
shift 2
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
check_name() {
  case "$1" in
    *..*|/*|*' '*|'')
      echo "refusing checksum path: $1" >&2
      exit 1
      ;;
  esac
}

match_line() {
  sum=$(printf '%s\n' "$1" | awk '{print $1}')
  name=$(printf '%s\n' "$1" | awk '{print $2}')
  check_name "$name"
  if ! printf '%s\n' "$sum" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "checksum line is not a sha256 sum: $1" >&2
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
}

if [ "$#" -eq 0 ]; then
  while IFS= read -r line; do
    case "$line" in
      ''|'#'*) continue ;;
    esac
    match_line "$line"
  done < SHA256SUMS
else
  for wanted in "$@"; do
    check_name "$wanted"
    found=0
    while IFS= read -r line; do
      case "$line" in
        ''|'#'*) continue ;;
      esac
      name=$(printf '%s\n' "$line" | awk '{print $2}')
      if [ "$name" = "$wanted" ]; then
        match_line "$line"
        found=1
      fi
    done < SHA256SUMS
    if [ "$found" -ne 1 ]; then
      echo "checksum does not list $wanted" >&2
      exit 1
    fi
  done
fi
echo "release signature and checksums verified"
