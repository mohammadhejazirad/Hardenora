# Contributing

Hardenora is early. Changes that weaken a guard, skip a test, or mark an
untested distribution as Verified will not be accepted.

- Code, comments, CLI, and TUI text stay in English.
- Run `gofmt`, `go vet`, and `go test ./...` before sending a change.
- Do not add a dependency without recording its source, version, and license
  in `docs/DECISIONS.md`.
- Rules must not execute a shell string from YAML.
- Apply handlers must be allowlisted in the executor.
- Do not run Apply against a developer workstation or a production server.

See `docs/DEVELOPMENT.md`.
