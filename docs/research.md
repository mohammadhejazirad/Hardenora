# Research notes

Accessed 2026-12-14. These projects were not copied.

| Source | What was taken | What was not taken |
|---|---|---|
| CISOfy/lynis (GPLv3) | The idea of separate audit tests, a profile, and explicit unknown results | No code, no translated tests |
| dev-sec/ansible-collection-hardening | Topics: SSH, sysctl, nginx, MySQL, and the habit of gating risky changes | No Ansible tasks |
| dev-sec/linux-baseline | Control ideas that can be checked with evidence | No InSpec code |
| ComplianceAsCode/content | Catalog shape: id, rationale, reference | No XCCDF/OVAL content |
| OpenSCAP | Separation of evaluation and report | No scanner integration |
| Canonical and kernel docs | URLs stored on individual rules | No claim of USG certification |
| CIS and DISA | Reminder not to claim certification or redistribute benchmark text | No benchmark text |
| charmbracelet Bubble Tea v2.3.0, Bubbles v2.2.2, Lip Gloss v2.1.1 | The TUI stack, MIT | No application logic |
| spf13/cobra v1.10.2 | CLI, Apache-2.0 | |
| grindlemire/go-tui | Reviewed as an alternative and not used | |

Go 1.26.8 was the local toolchain. Bubble Tea v2 requires a current Go 1.26
line. `golang.org/x/sys` v0.47.0 is the version those modules require.
