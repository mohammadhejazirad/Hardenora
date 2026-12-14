# TUI guide

Run `hardenora` with no arguments on a terminal. The menu is English.

Keys: `j`/`k` or arrows move, Enter opens, Tab cycles, `/` filters findings,
Esc returns, `?` opens help, `q` quits. During an audit, `q` drops the
result if it arrives later. The worker may still finish; the status line
says so.

Apply in the TUI explains that host changes are done with the root CLI. The
TUI does not execute them.

`--no-color` or `NO_COLOR` skips styled output. Narrow terminals stack the
menu above the body.

Screens: Overview, Security Audit, Findings, Profiles & Roles, Hardening
Plan, Apply & Verify, Recovery, Reports & History, SSH, Firewall, Web,
Database, Containers, Settings & Help.
