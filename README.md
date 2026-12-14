# Hardenora

Hardenora audits a Linux server and can apply one narrow, reversible sysctl
drop-in. Version **0.5.0-alpha**. It is not a certified compliance tool and
no distribution is Verified.

Audit and plan are read-only. Installation does not harden the host.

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

Apply is root-only on the live host and only for a fresh balanced plan whose
actions are the allowlisted sysctl file:

```bash
sudo ./bin/hardenora apply --plan /tmp/hardenora-plan.json --yes
sudo ./bin/hardenora rollback TRANSACTION_ID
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
