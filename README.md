# Hardenora

Hardenora audits a Linux server and can apply one narrow, reversible sysctl
drop-in. Version **0.5.0-alpha**. It is not a certified compliance tool and
no distribution is Verified.

Audit and plan are read-only. Installation does not harden the host.

CI: [test workflow](https://github.com/mohammadhejazirad/Hardenora/actions/workflows/ci.yml).
Releases: [GitHub Releases](https://github.com/mohammadhejazirad/Hardenora/releases).
Working license: Apache-2.0. The owner has not confirmed that text as the final public-release license.
Architectures packaged: linux/amd64 and linux/arm64. No distribution is Verified.

## Install

Copy this on a Linux server. It downloads the latest signed pre-release from
GitHub Releases, checks the Ed25519 signature, and installs the binary. It
does not harden the server. `curl` and `openssl` are required.

```bash
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh | bash -s -- --channel prerelease
```

That line trusts the current `master` copy of the installer and the public
key in that same git tree. The signature is still checked before the binary
is installed. There is no stable release, so the same command without
`--channel prerelease` stops instead of installing `0.5.0-alpha`.

Review the script, then run it:

```bash
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh -o install.sh
sha256sum install.sh
sh install.sh
```

The pipe form trusts whatever `master` serves at that moment. The signature check happens only after that script starts, and only with the public key inside that copy:

```bash
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh | bash
```

Pre-release and one version:

```bash
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh | bash -s -- --channel prerelease
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh | bash -s -- --version v0.5.0-alpha
```

A user-owned binary, without root:

```bash
sh install.sh --user --version v0.5.0-alpha
```

Offline, after copying the archive, `SHA256SUMS`, and `SHA256SUMS.sig` to the server. This does not open a network connection. The public key must already be next to the reviewed `install.sh`; it is not taken from the archive.

```bash
sh install.sh --offline --bundle ./hardenora-linux-amd64.tar.gz
```

Debian and RPM packages are produced by the release workflow. Installing either package copies the binary only. It does not change SSH, firewall rules, or services.

```bash
sudo dpkg -i hardenora_*_amd64.deb
sudo rpm -i hardenora-*.x86_64.rpm
```

Check for a release without replacing the binary:

```bash
hardenora update --check --offline=false
```

Remove the binary and keep journals, reports, and host settings:

```bash
sh scripts/uninstall.sh
```

`HARDENORA_PURGE=yes` is refused while a transaction still needs recovery. A development build from this tree is separate and prints that the signature was not checked:

```bash
sh scripts/install.sh ./bin/hardenora
```

## Build

```bash
CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/hardenora ./cmd/hardenora
```

Go 1.26.10 is the toolchain (`go.mod`). The language version is 1.26.8.
`CGO_ENABLED=0` produces a static Linux binary. ARM64:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -o bin/hardenora-linux-arm64 ./cmd/hardenora
```

## Use

```bash
./bin/hardenora version
./bin/hardenora doctor
./bin/hardenora audit
./bin/hardenora plan --output /tmp/hardenora-plan.json
```

Apply on a live root is refused. On a disposable root, an unverified
distribution also needs `--experimental`. `--yes` does not grant that, and it
does not enable SSH or firewall changes.

```bash
./bin/hardenora apply --plan /tmp/hardenora-plan.json --dry-run
./bin/hardenora rollback TRANSACTION_ID
```

`--yes` does not bypass SSH or firewall guards, because those changes are
not applied. With no arguments on a terminal, Hardenora opens the menu.
Without a terminal it prints help.

## State

Unprivileged state is `$XDG_STATE_HOME/hardenora` or
`~/.local/state/hardenora`. Root state is `/var/lib/hardenora`.

## More

- English usage: `docs/USAGE.md`
- Persian overview: `README.fa.md`
- Limits: `docs/KNOWN_LIMITATIONS.md`
- Current status: `docs/IMPLEMENTATION_STATUS.md`
