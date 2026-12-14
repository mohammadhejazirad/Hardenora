#!/bin/sh
# Install a Hardenora binary. This script does not audit or harden the host.
# A release install verifies SHA256SUMS with the trusted public key next to
# this script. A missing key, checksum, or signature leaves the previous
# binary untouched.
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
REPO="mohammadhejazirad/Hardenora"
API_BASE=${HARDENORA_RELEASE_API:-https://api.github.com/repos/$REPO/releases}
PUB="$SCRIPT_DIR/trust/release-public-key.pem"
CHANNEL="stable"
REQ_VERSION=""
USER_INSTALL=0
OFFLINE=0
BUNDLE=""
ALLOW_DOWNGRADE=0
SRC=""

usage() {
  cat <<'EOF' >&2
usage: install.sh [options] [local-binary]

  --channel stable|prerelease   stable is the default and never installs an alpha
  --version VERSION             install one release, for example v0.5.0-alpha
  --user                        install to ~/.local/bin/hardenora
  --offline --bundle FILE.tar.gz
  --allow-downgrade             replace a newer binary on purpose
  local-binary                  development install; signature is not checked

Official installs need scripts/trust/release-public-key.pem in this tree.
EOF
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --channel)
      [ "${2:-}" != "" ] || usage
      CHANNEL=$2
      shift 2
      ;;
    --version)
      [ "${2:-}" != "" ] || usage
      REQ_VERSION=$2
      shift 2
      ;;
    --user) USER_INSTALL=1; shift ;;
    --offline) OFFLINE=1; shift ;;
    --bundle)
      [ "${2:-}" != "" ] || usage
      BUNDLE=$2
      shift 2
      ;;
    --allow-downgrade) ALLOW_DOWNGRADE=1; shift ;;
    --help|-h) usage ;;
    --)
      shift
      break
      ;;
    -*)
      echo "unknown option: $1" >&2
      exit 2
      ;;
    *)
      SRC=$1
      shift
      ;;
  esac
done

case "$CHANNEL" in
  stable|prerelease) ;;
  *)
    echo "unknown channel: $CHANNEL" >&2
    exit 2
    ;;
esac

if [ "$USER_INSTALL" -eq 1 ]; then
  if [ "${HOME:-}" = "" ]; then
    echo "HOME is not set" >&2
    exit 1
  fi
  DEST="$HOME/.local/bin/hardenora"
  mkdir -p "$(dirname "$DEST")"
elif [ -z "${DEST:-}" ]; then
  DEST=/usr/local/bin/hardenora
fi

os=$(uname -s)
if [ "$os" != "Linux" ]; then
  echo "unsupported operating system: $os" >&2
  exit 3
fi
case "$(uname -m)" in
  x86_64) ARCH=amd64; MACHINE=62 ;;
  aarch64|arm64) ARCH=arm64; MACHINE=183 ;;
  *)
    echo "unsupported architecture: $(uname -m)" >&2
    exit 3
    ;;
esac

state_dir() {
  if [ "$(id -u)" -eq 0 ]; then
    printf '%s\n' /var/lib/hardenora
    return
  fi
  if [ -n "${XDG_STATE_HOME:-}" ]; then
    printf '%s\n' "$XDG_STATE_HOME/hardenora"
    return
  fi
  if [ -n "${HOME:-}" ]; then
    printf '%s\n' "$HOME/.local/state/hardenora"
  fi
}

transactions_block() {
  root=$(state_dir || true)
  [ -n "$root" ] || return 1
  [ -d "$root/transactions" ] || return 1
  if grep -R -E -q '"status": "(applying|verifying|rolling_back|prepared|recovery_required)"' "$root/transactions" 2>/dev/null; then
    echo "refusing to replace the binary while a transaction is applying or needs recovery" >&2
    echo "state kept at $root" >&2
    exit 6
  fi
}

allow_url() {
  case "$1" in
    https://*) return 0 ;;
    http://127.0.0.1:*|http://localhost:*)
      [ "${HARDENORA_INSTALL_TEST:-}" = "1" ] || return 1
      return 0
      ;;
    *) return 1 ;;
  esac
}

fetch() {
  url=$1
  dest=$2
  allow_url "$url" || {
    echo "refusing non-https download: $url" >&2
    exit 1
  }
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required for an online install; use --offline --bundle" >&2
    exit 1
  fi
  if printf '%s\n' "$url" | grep -q '^https://'; then
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --retry 3 --retry-delay 2 --retry-connrefused \
      --connect-timeout 15 --max-time 180 \
      -C - -o "$dest" "$url" || return 1
    return 0
  fi
  curl -fsSL --retry 3 --retry-delay 2 --retry-connrefused \
    --connect-timeout 15 --max-time 180 \
    -C - -o "$dest" "$url" || return 1
}

trust_ready() {
  [ -f "$PUB" ] && grep -q "BEGIN PUBLIC KEY" "$PUB"
}

verify_sums() {
  dir=$1
  if ! trust_ready; then
    echo "trusted release public key is not configured; refusing to install a release" >&2
    echo "scripts/trust/release-public-key.pem is missing. An alpha release is not installed by default." >&2
    exit 2
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl is required to verify the release signature" >&2
    exit 1
  fi
  wanted=${2:-}
  if [ -n "$wanted" ]; then
    sh "$SCRIPT_DIR/verify-release.sh" "$dir" "$PUB" "$wanted"
  else
    sh "$SCRIPT_DIR/verify-release.sh" "$dir" "$PUB"
  fi
}

elf_machine() {
  file=$1
  magic=$(od -An -t x1 -N 4 "$file" | tr -d ' \n')
  if [ "$magic" != "7f454c46" ]; then
    echo "file is not an ELF executable: $file" >&2
    exit 1
  fi
  if [ "$2" = "dev" ]; then
    return 0
  fi
  bytes=$(od -An -t u1 -N 20 -w20 "$file")
  class=$(printf '%s\n' "$bytes" | awk '{print $5}')
  data=$(printf '%s\n' "$bytes" | awk '{print $6}')
  lo=$(printf '%s\n' "$bytes" | awk '{print $19}')
  hi=$(printf '%s\n' "$bytes" | awk '{print $20}')
  if [ "$class" != "2" ] || [ "$data" != "1" ]; then
    echo "ELF is not a 64-bit little-endian binary" >&2
    exit 1
  fi
  mach=$((lo + hi * 256))
  if [ "$mach" != "$MACHINE" ]; then
    echo "ELF architecture does not match this machine (got $mach, want $MACHINE)" >&2
    exit 1
  fi
}

install_file() {
  src=$1
  mode=$2
  if [ -e "$DEST" ]; then
    transactions_block
  fi
  elf_machine "$src" "$mode"
  if [ -e "$DEST" ]; then
    line=$("$DEST" version 2>/dev/null | head -n 1 || true)
    case "$line" in
      hardenora\ *) current=${line#hardenora } ;;
      *) current="" ;;
    esac
    if [ -z "$current" ] && [ "$ALLOW_DOWNGRADE" -ne 1 ]; then
      echo "cannot read the installed version; the existing binary was kept" >&2
      echo "pass --allow-downgrade to replace it" >&2
      exit 1
    fi
    if [ -n "$current" ] && [ "$mode" != "dev" ]; then
      want=${REQ_VERSION#v}
      if [ -n "$want" ]; then
        cmp=$(sh "$SCRIPT_DIR/semver.sh" compare "$want" "$current" || true)
        if [ "$cmp" = "-1" ] && [ "$ALLOW_DOWNGRADE" -ne 1 ]; then
          echo "refusing downgrade from $current to $want; the existing binary was kept" >&2
          exit 1
        fi
      fi
    fi
  fi
  dest_dir=$(dirname "$DEST")
  if [ ! -d "$dest_dir" ] || [ ! -w "$dest_dir" ]; then
    echo "cannot write $DEST; the existing binary was not changed" >&2
    echo "re-run with permission, or use --user" >&2
    exit 1
  fi
  lock="$dest_dir/.hardenora-install.lock"
  if command -v flock >/dev/null 2>&1; then
    exec 9>"$lock"
    if ! flock -n 9; then
      echo "another installation holds $lock" >&2
      exit 1
    fi
  fi
  tmp="$DEST.tmp.$$"
  cp "$src" "$tmp"
  chmod 0755 "$tmp"
  mv "$tmp" "$DEST"
  echo "installed $DEST"
  echo "Hardenora was not executed and no host settings were changed."
}

if [ -n "$SRC" ]; then
  if [ ! -f "$SRC" ]; then
    echo "binary not found: $SRC" >&2
    exit 1
  fi
  echo "development install: release signature was not checked" >&2
  install_file "$SRC" dev
  exit 0
fi

if [ "$OFFLINE" -eq 1 ] && [ -z "$BUNDLE" ]; then
  echo "--offline requires --bundle FILE.tar.gz" >&2
  exit 2
fi

work=$(mktemp -d)
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT INT TERM

# A reviewed install.sh keeps its trust root beside the file. A copy piped
# into a shell has no neighbor files, so the helpers and the public key are
# loaded from the same git tree as this script. They are not taken from the
# release archive.
prepare_trust() {
  if [ -f "$PUB" ] && [ -f "$SCRIPT_DIR/verify-release.sh" ] && [ -f "$SCRIPT_DIR/semver.sh" ]; then
    return 0
  fi
  case "$(basename "$0")" in
    install.sh) return 0 ;;
  esac
  if [ "$OFFLINE" -eq 1 ]; then
    echo "offline install needs the public key, verify-release.sh, and semver.sh next to install.sh" >&2
    exit 2
  fi
  raw=${HARDENORA_SCRIPT_BASE:-https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts}
  helper="$work/helpers"
  mkdir -p "$helper"
  echo "loading the trust root from the git tree, not from the release archive" >&2
  fetch "$raw/trust/release-public-key.pem" "$helper/release-public-key.pem" || {
    echo "could not download the trusted public key" >&2
    exit 2
  }
  fetch "$raw/verify-release.sh" "$helper/verify-release.sh" || exit 1
  fetch "$raw/semver.sh" "$helper/semver.sh" || exit 1
  if ! grep -q "BEGIN PUBLIC KEY" "$helper/release-public-key.pem"; then
    echo "downloaded file is not a public key" >&2
    exit 2
  fi
  chmod 755 "$helper/verify-release.sh" "$helper/semver.sh"
  SCRIPT_DIR=$helper
  PUB=$helper/release-public-key.pem
}
prepare_trust

if [ -n "$BUNDLE" ]; then
  if [ ! -f "$BUNDLE" ]; then
    echo "bundle not found: $BUNDLE" >&2
    exit 1
  fi
  bundle_dir=$(CDPATH='' cd -- "$(dirname "$BUNDLE")" && pwd)
  cp "$BUNDLE" "$work/$(basename "$BUNDLE")"
  if [ ! -f "$bundle_dir/SHA256SUMS" ] || [ ! -f "$bundle_dir/SHA256SUMS.sig" ]; then
    echo "SHA256SUMS and SHA256SUMS.sig must sit next to the bundle" >&2
    exit 1
  fi
  cp "$bundle_dir/SHA256SUMS" "$work/SHA256SUMS"
  cp "$bundle_dir/SHA256SUMS.sig" "$work/SHA256SUMS.sig"
  name=$(basename "$BUNDLE")
  verify_sums "$work" "$name"
  want_sum=$(awk -v n="$name" '$2 == n { print $1 }' "$work/SHA256SUMS")
  got_sum=$(sha256sum "$work/$name" | awk '{print $1}')
  if [ -z "$want_sum" ] || [ "$want_sum" != "$got_sum" ]; then
    echo "bundle checksum is not listed or does not match" >&2
    exit 1
  fi
  archive="$work/$name"
else
  if [ "$OFFLINE" -eq 1 ]; then
    echo "offline mode does not contact the network" >&2
    exit 1
  fi
  if ! trust_ready; then
    echo "No trusted release public key is configured." >&2
    echo "No stable or pre-release build will be installed." >&2
    echo "Review scripts/trust/README.md, then install a signed release." >&2
    exit 2
  fi
  asset="hardenora-linux-${ARCH}.tar.gz"
  if [ -n "$REQ_VERSION" ]; then
    tag=$REQ_VERSION
    case "$tag" in
      v*) ;;
      *) tag="v$tag" ;;
    esac
    plain=${tag#v}
    sh "$SCRIPT_DIR/semver.sh" valid "$plain" || {
      echo "version is not a semantic version: $REQ_VERSION" >&2
      exit 2
    }
    base="https://github.com/${REPO}/releases/download/${tag}"
    if [ -n "${HARDENORA_DOWNLOAD_BASE:-}" ]; then
      base="${HARDENORA_DOWNLOAD_BASE%/}/$tag"
    fi
    fetch "$base/$asset" "$work/$asset"
    fetch "$base/SHA256SUMS" "$work/SHA256SUMS"
    fetch "$base/SHA256SUMS.sig" "$work/SHA256SUMS.sig"
    REQ_VERSION=$plain
  else
    meta="$work/releases.json"
    if [ "$CHANNEL" = "stable" ]; then
      if ! fetch "$API_BASE/latest" "$meta"; then
        echo "No stable Hardenora release is published." >&2
        echo "Pre-releases are not installed unless you choose them:" >&2
        echo "  sh install.sh --channel prerelease" >&2
        echo "  sh install.sh --version v0.5.0-alpha" >&2
        echo "This installer does not install an alpha or beta release by default." >&2
        exit 3
      fi
    else
      fetch "${API_BASE}?per_page=20" "$meta"
    fi
    parsed=$(awk '
      /"tag_name"/ { tag=$0; sub(/.*"tag_name"[ \t]*:[ \t]*"/, "", tag); sub(/".*/, "", tag) }
      /"draft"/ { draft = ($0 ~ /true/) ? "true" : "false" }
      /"prerelease"/ { pre = ($0 ~ /true/) ? "true" : "false" }
      /"name"/ { name=$0; sub(/.*"name"[ \t]*:[ \t]*"/, "", name); sub(/".*/, "", name) }
      /"browser_download_url"/ {
        url=$0; sub(/.*"browser_download_url"[ \t]*:[ \t]*"/, "", url); sub(/".*/, "", url)
        if (name ~ /^(hardenora-|SHA256SUMS)/) print tag "\t" pre "\t" draft "\t" name "\t" url
      }
    ' "$meta")
    pick=""
    oldifs=$IFS
    IFS='
'
    for row in $parsed; do
      IFS='	'
      # shellcheck disable=SC2086
      set -- $row
      IFS=$oldifs
      t=$1
      pre=$2
      draft=$3
      fname=$4
      url=$5
      [ "$draft" = "false" ] || continue
      if [ "$CHANNEL" = "stable" ] && [ "$pre" != "false" ]; then
        continue
      fi
      if [ "$CHANNEL" = "prerelease" ] && [ "$pre" != "true" ]; then
        continue
      fi
      if [ "$fname" = "$asset" ] || [ "$fname" = "SHA256SUMS" ] || [ "$fname" = "SHA256SUMS.sig" ]; then
        if [ -z "$pick" ]; then
          pick=$t
        fi
        if [ "$t" = "$pick" ]; then
          fetch "$url" "$work/$fname"
        fi
      fi
    done
    IFS=$oldifs
    if [ -z "$pick" ]; then
      if [ "$CHANNEL" = "stable" ]; then
        echo "No stable Hardenora release is published." >&2
        echo "Pre-releases are not installed unless you choose them:" >&2
        echo "  sh install.sh --channel prerelease" >&2
        echo "This installer does not install an alpha or beta release by default." >&2
      else
        echo "no pre-release with $asset was found" >&2
      fi
      exit 3
    fi
    REQ_VERSION=${pick#v}
  fi
  verify_sums "$work" "$asset"
  archive="$work/$asset"
fi

listing=$(tar -tvf "$archive" hardenora)
kind=$(printf '%s\n' "$listing" | awk '{print substr($0, 1, 1)}')
if [ "$kind" != "-" ]; then
  echo "archive member hardenora is not a regular file" >&2
  exit 1
fi
tar -xOf "$archive" hardenora > "$work/hardenora"
if tar -tf "$archive" VERSION >/dev/null 2>&1; then
  REQ_VERSION=$(tar -xOf "$archive" VERSION | tr -d '[:space:]')
fi
install_file "$work/hardenora" release
