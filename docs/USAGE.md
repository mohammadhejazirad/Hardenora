# Usage

```bash
hardenora                       # menu on a TTY, help otherwise
hardenora version
hardenora doctor
hardenora audit --profile balanced --role general
hardenora audit --format json
hardenora rules list
hardenora rules show SSH-001
hardenora profiles list
hardenora plan --output plan.json
hardenora apply --plan plan.json --dry-run
hardenora apply --plan plan.json --yes
hardenora rollback TRANSACTION
hardenora rollback TRANSACTION --dry-run
hardenora history list
hardenora report export AUDIT_ID
hardenora report compare BEFORE AFTER
hardenora config validate --file policies/profiles/balanced.yaml
hardenora policy verify SHA256SUMS
```

Global flags: `--no-color`, `--timeout`, `--offline` (default true),
`--network-check`, `--network-endpoint`, `--format text|json`.

A network check dials TLS 1.2+ with verification left on. It sends no host
inventory. It runs only when both `--network-check` and `--offline=false`
are set. A failed check is a warning; doctor still reports the inventory.

Exit codes: 0 ok, 2 usage, 3 unsupported, 4 incomplete, 5 threshold, 6
preflight, 7 apply failed and rollback verified, 8 recovery required, 9
busy or expired, 130 interrupted.

`audit` exits 0 even when findings exist, unless `--fail-on critical` or
`--fail-on high` matches an open finding of that severity.
