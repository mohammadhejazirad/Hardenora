# Architecture

CLI and TUI are adapters. Both call `internal/app.Service`.

The service collects a `platform` classification and an inventory snapshot,
then runs the audit engine. The planner turns Fail results into typed
actions. The executor accepts only `manual` actions that do not change the
host and one `sysctl_dropin` action aimed at
`/etc/sysctl.d/99-hardenora.conf`. The body is rendered again from the
allowlist; it is not copied from the plan file.

Filesystem access goes through `internal/adapters/fsys`. Writes refuse
symlink parents, use `O_NOFOLLOW`, and rename over the destination.
Commands go through `internal/adapters/runner` with a fixed PATH and an
argument allowlist. There is no `sh -c`.

State is a journal under the state directory. Apply holds `flock` on
`host.lock`. Audit concurrency is one rule at a time so results stay
ordered.

Reports are JSON, text, or a single HTML file with escaped text and no
remote assets. Secrets that match the redaction patterns are removed from
text reports. `.env` parsing keeps only `APP_DEBUG` and `APP_ENV`.

See `docs/adr/0001-module-and-stack.md`.
