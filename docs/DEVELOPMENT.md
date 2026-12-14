# Development

```bash
gofmt -w ./cmd ./internal
go vet ./...
go test ./...
go test -race ./...
CGO_ENABLED=0 go build -buildvcs=false -o bin/hardenora ./cmd/hardenora
```

Do not run `hardenora apply` against `/` on a developer machine. Executor
tests use `t.TempDir()`.

Layout: `cmd/hardenora` calls `internal/cli`, which calls `internal/app`.
The TUI uses the same service. Engines live under `internal/engine`.
Platform, inventory, rules, and adapters sit below that.

`docs/PROJECT_SPEC.md` is a symlink to the root spec. The root file is
canonical.

The workspace was not a git repository when this tree was written. Do not
push or tag a release without the owner's request.
