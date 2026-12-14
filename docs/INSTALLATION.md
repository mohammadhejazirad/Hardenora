# Installation

Hardenora is a single Linux binary. Installing it does not change SSH,
firewall, sysctl, or packages.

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
