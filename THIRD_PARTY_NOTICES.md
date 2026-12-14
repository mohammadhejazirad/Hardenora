# Third-party notices

Hardenora is built as an independent program. It does not copy or translate
Lynis. Direct modules pinned in `go.mod` on 2026-12-14:

| Module | Version | License used for this decision |
|---|---|---|
| github.com/spf13/cobra | v1.10.2 | Apache-2.0 |
| charm.land/bubbletea/v2 | v2.3.0 | MIT |
| charm.land/bubbles/v2 | v2.2.2 | MIT |
| charm.land/lipgloss/v2 | v2.1.1 | MIT |
| go.yaml.in/yaml/v3 | v3.0.6 | Apache-2.0 and MIT |
| golang.org/x/sys | v0.47.0 | BSD-3-Clause |

Indirect modules are recorded in `go.mod` and `go.sum`. Their license files
were not each re-opened in this workspace after `go mod tidy`. Re-check them
before a public release. The text-input clipboard package is not imported;
Bubble Tea components in use are spinner and viewport.

Reference projects (Lynis, DevSec, ComplianceAsCode, OpenSCAP, CIS, vendor
docs) were used as design input. Their text and code are not vendored.
