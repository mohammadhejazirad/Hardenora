# Implementation status

Updated 2026-12-14 after the commands listed below. Version `0.5.0-alpha`.
This is not a stable or production-ready release. No distribution is Verified.

## Current phase

Phase 20 is partially tested. Phase 21 (VM) is blocked. Phases 22–26 have
local evidence only. Phase 27 has not started.

## What runs

- `hardenora version` prints `hardenora 0.5.0-alpha`.
- `doctor` and `audit` ran read-only on this developer workstation.
- `plan`, dry-run, apply, and rollback of the sysctl drop-in were tested on
  a temporary directory, not on `/`.
- Apply on an unverified distribution requires `--experimental` as well as
  `--yes`. `--experimental` is refused when the filesystem root is `/`.
- Rollback restores the recorded runtime sysctl values. `rolled_back` is not
  stored when that restore cannot be checked.
- A later plan keeps allowlisted keys already present in
  `99-hardenora.conf` instead of dropping the ones that now pass.
- CLI help, rules list, policy checksum verification, and a no-color TUI
  render are covered by tests.

## Workstation audit (not a server verification)

Command: `XDG_STATE_HOME=/tmp/hardenora-dev-state ./bin/hardenora audit`
on Ubuntu 26.04.1 LTS, kernel 7.0.0-48-generic, amd64, unprivileged.

```text
Support: Experimental
Score: 96.4
Pass: 41  Fail: 1  Warning: 10  Unknown: 5  Excepted: 0  Not applicable: 18
[Fail] FS-002 World-writable files directly under /etc (High)
```

Apply was not executed against this machine. The score is not a certification.
The host identified itself as a laptop (`Victus by HP Laptop 16-d1xxx`).

## Rules

`hardenora rules list --format json` on the rebuilt amd64 binary returned 79 rules:

| Remediation field | Count |
|---|---|
| unset (audit or default manual plan, no host change) | 66 |
| low_risk (allowlisted sysctl) | 7 |
| manual | 4 |
| guarded (SSH, not applied) | 2 |

One executor handler can change the host: `sysctl_dropin` for
`/etc/sysctl.d/99-hardenora.conf`. Rollback was tested for a new file, for
restoring the previous bytes, for an external edit (refused), and for a
failed post-apply validation. None of those tests used `/`.

## Last successful build

Toolchain `go1.26.10` (`toolchain` in `go.mod`; language line `go 1.26.8`).
`CGO_ENABLED=0`, `-buildvcs=false`, `-trimpath`.

- `bin/hardenora`: ELF amd64, statically linked, `go version -m` reports `go1.26.10`
- `bin/hardenora-linux-arm64`: ELF arm64, statically linked, not executed
- Checksums in `dist/SHA256SUMS` after the rule increment:
  - amd64 `32d780a4c3acb6294c9c173da1a9727b17208251d4fb0b908058e021a80a1600`
  - arm64 `ab4dcf7a9c3eee5a0752bd216779788a9e2a256a111d0901eb124ee00782bf32`

## Last tests

On `go1.26.10`:

- `go test ./...` passed.
- `go test -count=1 -race ./...` passed.
- `go vet ./...` passed on go1.26.10.
- Coverage from `go test -count=1 -coverpkg=./... -coverprofile=coverage.out ./...`
  on go1.26.8, before the toolchain pin: **44.4%** of statements.
- Benchmark `BenchmarkAuditFixture` on that same go1.26.8 run, 12th Gen
  Intel i7-12700H: `354` iterations, `643468 ns/op`, `169441 B/op`,
  `1870 allocs/op`.
- `go test ./...` and `go vet ./...` passed again on go1.26.10 after the
  2026-12-14 continuation: PAM, SSH key exchange, logrotate, and fail2ban
  audit rules; rollback restore and external-drift tests; validation
  rollback; report redaction; symlink write refusal; install/uninstall
  script tests. `scripts/sbom.sh` wrote `dist/sbom.json` with 38 modules.
- Short fuzz, each limited to 3 seconds of fuzzing, then all exited 0. Workers
  sat idle for several seconds while shutting down; that was not a crash.
  - `FuzzParseOSRelease`: 529908 executions, pass
  - `FuzzParseSSHDConfig`: 219165 executions, pass
  - `FuzzParseProcNet`: 229530 executions, pass

## Security scan

`govulncheck` v1.11.0 (`golang.org/x/vuln v1.11.0`) against the go1.26.10
build list:

```text
No vulnerabilities found.
Your code is affected by 0 vulnerabilities.
This scan also found 0 vulnerabilities in packages you import and 6
vulnerabilities in modules you require, but your code doesn't appear to call
these vulnerabilities.
```

OpenVEX from that scan marked these as `not_affected`: GO-2026-6859,
GO-2026-7037, GO-2026-7039, GO-2026-7049, GO-2026-7051, GO-2026-7052.

An earlier scan on go1.26.8 reported called standard-library issues
GO-2026-6809 (`crypto/x509`, fixed in 1.26.10) and GO-2026-6607
(`crypto/tls`, fixed in 1.26.9) via `netcheck.Dial`. The toolchain pin is
the reason those two are gone from the later scan. golangci-lint is not
installed and was not run.

## Blockers

- No disposable VM, so SSH, firewall, systemd, AppArmor, SELinux, mount,
  reboot, and live rollback are not verified.
- No SSH watchdog. Those changes stay manual.
- arm64 binary was not executed.
- GitHub Actions file exists and was not executed.
- Signing script exits 2 without a key. No signature was created.
- Deb/RPM packages were not produced. `rpmbuild` is absent. `dpkg-deb`
  refused the build because this filesystem keeps mode 777.
- Public license release is waiting on the owner. Working license is
  Apache-2.0.
- The workspace is not a git repository.

## Exact next actions

1. Execute the workflow on GitHub only after the owner asks to push.
2. Run the Ubuntu 22.04/24.04/26.04 VM matrix before any Verified label.
3. Add a watchdog only together with a tested out-of-session rollback.
   Until then, do not apply SSH or firewall changes.
