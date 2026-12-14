# Testing strategy

Unit tests cover parsers, policy rejection, scoring, path checks, the
command allowlist, catalog uniqueness, CLI version/help/rules, TUI layout,
TLS verification behavior, bundle checksums, and sysctl apply/rollback on a
temporary root.

Not done here:

- Disposable VM tests for SSH, firewall, systemd, AppArmor, SELinux, mounts,
  reboot, or rollback.
- A full failure-injection suite for disk-full apply on a real host.
- golangci-lint (not installed).
- An executed GitHub Actions run.

Fuzz targets exist for os-release, sshd config, and `/proc/net` parsers.
A 3-second run of each finished with exit 0. Counts are in
`docs/IMPLEMENTATION_STATUS.md`. The workers paused while shutting down;
that pause was not a parser crash.

Apply tests must keep using a temporary filesystem. Do not point them at `/`.
