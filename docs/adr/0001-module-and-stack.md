# ADR 0001 — Module path, license, and interface stack

Date: 2026-12-14

## Context

The workspace has no git remote, so a GitHub module path would invent an
owner. The product needs a CLI, a TUI, and strict YAML. The owner has not
yet confirmed a public license.

## Decision

- Module path is `hardenora`.
- Working license is Apache-2.0, pending the owner's confirmation before
  any public release.
- CLI is Cobra v1.10.2. TUI is Bubble Tea v2.3.0, Bubbles v2.2.2, and
  Lip Gloss v2.1.1. go-tui is not used.
- YAML is `go.yaml.in/yaml/v3` v3.0.6 with known fields and duplicate-key
  rejection. `gopkg.in/yaml.v3` is not used.
- `CGO_ENABLED=0`. The built binaries are statically linked Go executables.
- Go toolchain used here is 1.26.10 (`toolchain` in `go.mod`). The language line stays `go 1.26.8`. 1.26.8's `crypto/tls` and `crypto/x509` were reported by govulncheck; 1.26.10 is the local fix.

## Consequences

Imports stay short until a real remote exists. A later module move will
touch every import. The license file does not by itself authorize a release.
