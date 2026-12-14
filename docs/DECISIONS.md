# Decisions

- Module path `hardenora` because there is no remote. See `docs/adr/0001-module-and-stack.md`.
- Implement the audit, plan, and one reversible apply path now, and keep the
  version at 0.5.0-alpha until VM gates pass. The spec's first slice was
  0.1.0-dev; the owner's mission asked for the rest of the product as far as
  this machine allows, without calling it stable.
- Bubble Tea v2 rather than go-tui. Text input was not used, so the TUI does
  not link the clipboard helper on purpose. The bubbles module still lists
  that helper because it lives in the same module.
- YAML parser is `go.yaml.in/yaml/v3` with known fields.
- Audit does not run `nginx -t` or `apachectl`.
- Low-risk apply is one file. SSH and firewall stay manual because a
  watchdog is not implemented and a failed recovery would lock out the
  operator.
- Apply rebuilds a full audit. A plan built with `--category` will not match
  and will be refused. That is safer than applying a partial view.
- Map iteration in policy hashes is only over the remediate set. Builtin
  profiles have an empty set, so the hash is stable.
- License file names Apache-2.0 and points at the Apache Software Foundation
  text. The owner has not approved publication.
