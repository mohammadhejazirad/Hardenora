#!/bin/sh
# Build release archives, deb packages, and rpm packages when rpmbuild exists.
# Does not sign unless HARDENORA_SIGNING_KEY is set. Does not publish.
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$root"
version=$(tr -d '[:space:]' < VERSION)
sh scripts/semver.sh valid "$version"
deb=$(sh scripts/semver.sh deb "$version")
rpmver=$(sh scripts/semver.sh rpm "$version")
channel=$(sh scripts/semver.sh channel "$version")
dist=${DIST_DIR:-$root/dist}
commit=${SOURCE_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo unknown)}
epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || true)}
if [ -n "$epoch" ]; then
  date=$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
else
  date=unknown
fi
ldflags="-X hardenora/internal/version.Version=${version} -X hardenora/internal/version.Commit=${commit} -X hardenora/internal/version.Date=${date} -X hardenora/internal/version.Channel=${channel}"

rm -rf "$dist"
mkdir -p "$dist/stage"
notice="$dist/stage/SECURITY.txt"
cat > "$notice" <<'EOF'
Hardenora installation does not audit or harden the host.
No distribution is Verified by the act of packaging this archive.
SSH, firewall, package, and service changes are not applied by the installer.
Verify SHA256SUMS with the trusted public key from the git tree you reviewed
before extracting or installing. The copy of the public key inside a downloaded
archive is not the trust root.
EOF

elf_machine() {
  python3 - "$1" "$2" <<'PY'
import struct, sys
path, want = sys.argv[1], int(sys.argv[2])
data = open(path, "rb").read(20)
if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
    raise SystemExit("not a 64-bit little-endian ELF: " + path)
machine = struct.unpack_from("<H", data, 18)[0]
if machine != want:
    raise SystemExit("ELF machine %s != %s for %s" % (machine, want, path))
PY
}

build_one() {
  goarch=$1
  debarch=$2
  rpmarch=$3
  machine=$4
  name="hardenora-linux-${goarch}"
  bin="$dist/$name"
  CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -buildvcs=false -trimpath -ldflags "$ldflags" -o "$bin" ./cmd/hardenora
  elf_machine "$bin" "$machine"
  stage=$(mktemp -d)
  cp "$bin" "$stage/hardenora"
  chmod 0755 "$stage/hardenora"
  cp LICENSE README.md "$stage/"
  cp docs/INSTALLATION.md docs/INSTALLATION_FA.md "$stage/"
  cp scripts/install.sh scripts/uninstall.sh scripts/semver.sh "$stage/"
  cp "$notice" "$stage/SECURITY.txt"
  printf '%s\n' "$version" > "$stage/VERSION"
  tar -C "$stage" -czf "$dist/${name}.tar.gz" hardenora LICENSE README.md INSTALLATION.md INSTALLATION_FA.md install.sh uninstall.sh semver.sh SECURITY.txt VERSION
  rm -rf "$stage"

  debstage=$(mktemp -d)
  mkdir -p "$debstage/usr/local/bin" "$debstage/usr/share/doc/hardenora" "$debstage/DEBIAN"
  cp "$bin" "$debstage/usr/local/bin/hardenora"
  chmod 0755 "$debstage/usr/local/bin/hardenora"
  cp LICENSE README.md "$debstage/usr/share/doc/hardenora/"
  cat > "$debstage/DEBIAN/control" <<EOF
Package: hardenora
Version: ${deb}
Architecture: ${debarch}
Maintainer: Hardenora contributors <noreply@example.com>
Description: Linux server audit and defensive hardening
 Installs the binary only. Does not change SSH, firewall, packages, or services.
EOF
  chmod 0755 "$debstage/DEBIAN"
  dpkg-deb --root-owner-group --build "$debstage" "$dist/hardenora_${deb}_${debarch}.deb"
  rm -rf "$debstage"

  if command -v rpmbuild >/dev/null 2>&1; then
    top=$(mktemp -d)
    mkdir -p "$top/BUILD" "$top/RPMS" "$top/SOURCES" "$top/SPECS" "$top/BUILDROOT"
    cat > "$top/SPECS/hardenora.spec" <<EOF
Name: hardenora
Version: ${rpmver}
Release: 1
Summary: Linux server audit and defensive hardening
License: Apache-2.0
%global debug_package %{nil}
%global _enable_debug_package 0
%global __os_install_post %{nil}

%description
Installs the binary only. Does not change SSH, firewall, packages, or services.

%install
mkdir -p %{buildroot}/usr/local/bin
install -m 0755 ${bin} %{buildroot}/usr/local/bin/hardenora

%files
/usr/local/bin/hardenora
EOF
    # An amd64 runner does not list aarch64 as a build target. The extra
    # rpmrc only lets rpmbuild pack the already-built binary.
    rc=$(mktemp)
    cat > "$rc" <<'EOF'
arch_canon: aarch64: aarch64 19
archcolor: aarch64 2
optflags: aarch64 -O2 -g
arch_compat: aarch64: aarch64 noarch
buildarchtranslate: aarch64: aarch64
buildarch_compat: aarch64: aarch64 noarch
buildarch_compat: x86_64: aarch64
EOF
    if ! rpmbuild --rcfile "/usr/lib/rpm/rpmrc:${rc}" --target "${rpmarch}-linux" --define "_topdir $top" -bb "$top/SPECS/hardenora.spec"; then
      rm -f "$rc"
      rm -rf "$top"
      if [ "$rpmarch" = "x86_64" ]; then
        echo "rpmbuild failed for x86_64" >&2
        exit 1
      fi
      echo "rpmbuild could not package ${rpmarch}; the tar.gz and deb are still published" >&2
      return 0
    fi
    rm -f "$rc"
    find "$top/RPMS" -name '*.rpm' -exec cp {} "$dist/" \;
    rm -rf "$top"
  elif [ "${HARDENORA_REQUIRE_RPM:-}" = "1" ]; then
    echo "rpmbuild is required" >&2
    exit 1
  else
    echo "rpmbuild is not installed; rpm packages were not built" >&2
  fi
}

build_one amd64 amd64 x86_64 62
build_one arm64 arm64 aarch64 183

if [ "$(uname -m)" = "x86_64" ]; then
  "$dist/hardenora-linux-amd64" version > "$dist/amd64-version.txt"
  echo "linux/amd64: executed version command" > "$dist/execution.txt"
else
  echo "linux/amd64: not executed on this runner" > "$dist/execution.txt"
fi
echo "linux/arm64: ELF machine checked, binary not executed here" >> "$dist/execution.txt"
rm -rf "$dist/stage"

sh scripts/sbom.sh "$dist/sbom.cdx.json"
sh scripts/release-notes.sh "$dist/release-notes.md"
cat > "$dist/release-metadata.json" <<EOF
{
  "name": "hardenora",
  "version": "${version}",
  "channel": "${channel}",
  "commit": "${commit}",
  "build_date": "${date}",
  "go": "$(go env GOVERSION)",
  "cgo": "0",
  "trimpath": true,
  "verified_distributions": [],
  "arm64_executed": false,
  "stable_approved": false
}
EOF

(
  cd "$dist"
  files=$(find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name 'SHA256SUMS.sig' | sed 's|^\./||' | sort)
  # shellcheck disable=SC2086
  sha256sum $files > SHA256SUMS
)
if [ -n "${HARDENORA_SIGNING_KEY:-}" ]; then
  HARDENORA_SIGNING_KEY="$HARDENORA_SIGNING_KEY" sh scripts/sign-release.sh "$dist/SHA256SUMS"
  if [ -f scripts/trust/release-public-key.pem ] && grep -q "BEGIN PUBLIC KEY" scripts/trust/release-public-key.pem; then
    sh scripts/verify-release.sh "$dist" scripts/trust/release-public-key.pem
  fi
else
  echo "signing key not configured; dist/ is unsigned and must not be published" >&2
  exit 2
fi
echo "packaged $version in $dist"
