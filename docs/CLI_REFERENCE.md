# CLI reference

The commands in `docs/USAGE.md` match `internal/cli/cli.go`.

`plan` requires `--output`. It writes mode 0600 JSON and does not change
the host.

`apply` re-audits the host and continues only when the plan's action hash
and host fingerprint match that fresh evaluation. On `/` it requires root.
`--yes` confirms the low-risk sysctl plan only. `--dry-run` writes nothing.

`policy verify FILE` checks `SHA256SUMS` lines (`checksum  relative/path`).
Paths containing `..` are rejected. Without `--public-key`, checksums can
pass and the command says the signature was not checked. With a 32-byte
Ed25519 key, `FILE.sig` must contain the hex signature of the manifest.

`confirm TRANSACTION` only moves a journal that is already
`awaiting_confirmation`. The current sysctl apply commits directly and does
not enter that state. SSH apply is not implemented, so there is no watchdog
confirmation flow yet.
