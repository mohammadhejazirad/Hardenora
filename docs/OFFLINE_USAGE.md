# Offline usage

The default is `--offline`. Audit, plan, policy parsing, and the sysctl
apply path do not need GitHub or a package mirror.

Optional TLS check:

```bash
hardenora doctor --offline=false --network-check
```

Certificate verification stays on. The command does not use `curl -k`,
`trusted=yes`, or `--allow-unauthenticated`, and it does not edit APT or DNF.

Policy bundles are local files. `policy verify` hashes the listed files. A
signature is checked only when you pass an Ed25519 public key.
