#!/bin/sh
# Sign SHA256SUMS with an Ed25519 private key file (raw 64 bytes or hex).
# Refuses to invent a signature when no key is available.
set -eu
if [ "${HARDENORA_SIGNING_KEY:-}" = "" ]; then
  echo "signing key not configured; refusing to create a signature" >&2
  exit 2
fi
if [ ! -f SHA256SUMS ]; then
  echo "SHA256SUMS is missing" >&2
  exit 1
fi
echo "external signing helper is not bundled; use openssl or age with the configured key" >&2
exit 2
