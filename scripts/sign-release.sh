#!/bin/sh
# Sign SHA256SUMS with an Ed25519 private key.
# HARDENORA_SIGNING_KEY is either a PEM file path or the PEM text.
# This script refuses to invent a signature when the key is missing.
set -eu

sums=${1:-SHA256SUMS}
if [ ! -f "$sums" ]; then
  echo "SHA256SUMS is missing: $sums" >&2
  exit 1
fi
if [ "${HARDENORA_SIGNING_KEY:-}" = "" ]; then
  echo "signing key not configured; refusing to create a signature" >&2
  exit 2
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required to sign a release" >&2
  exit 1
fi

umask 077
tmp=$(mktemp)
cleanup() {
  rm -f "$tmp"
}
trap cleanup EXIT INT TERM

case "$HARDENORA_SIGNING_KEY" in
  *"BEGIN PRIVATE KEY"*|*"BEGIN OPENSSH PRIVATE KEY"*)
    printf '%s\n' "$HARDENORA_SIGNING_KEY" > "$tmp"
    ;;
  *)
    if [ ! -f "$HARDENORA_SIGNING_KEY" ]; then
      echo "HARDENORA_SIGNING_KEY is not a PEM file or PEM text" >&2
      exit 2
    fi
    cp "$HARDENORA_SIGNING_KEY" "$tmp"
    ;;
esac
chmod 600 "$tmp"

openssl pkeyutl -sign -inkey "$tmp" -rawin -in "$sums" -out "${sums}.sig"
echo "wrote ${sums}.sig"
