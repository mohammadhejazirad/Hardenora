# Installation

Hardenora is a single Linux binary. Installing it does not change SSH,
firewall, sysctl, or packages.

## Release install

The default installer looks for a stable GitHub Release and verifies
`SHA256SUMS` with `scripts/trust/release-public-key.pem`. There is no stable
release, so the default command stops. The published build is the signed
pre-release from `master`:

```bash
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh | bash -s -- --channel prerelease
```

It does not install `0.5.0-alpha` unless `--channel prerelease` or
`--version` is set, and it still refuses when the signature cannot be checked.

Offline install does not use the network:

```bash
sh scripts/install.sh --offline --bundle ./hardenora-linux-amd64.tar.gz
```

`SHA256SUMS` and `SHA256SUMS.sig` must be in the same directory as the archive.
The public key is the one next to the `install.sh` you reviewed.

## From a local build

```bash
CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/hardenora ./cmd/hardenora
sh scripts/install.sh ./bin/hardenora
```

`scripts/install.sh` checks that the file is a Linux ELF for x86_64 or
aarch64, and if `SHA256SUMS` is present it requires the file's checksum to
be listed. It does not run Hardenora.

## Offline

Copy `bin/hardenora` and, when you have them, `SHA256SUMS` to the server.
Run the install script there. No network call is required.

## Upgrade and removal

Replace the binary. State under `/var/lib/hardenora` or the user state
directory is not deleted by an upgrade.

```bash
sh scripts/uninstall.sh
```

Uninstall removes the binary only. It does not revert
`/etc/sysctl.d/99-hardenora.conf`. Set `HARDENORA_PURGE=yes` only when you
also want local Hardenora state removed.

There is no online updater and no default telemetry.
