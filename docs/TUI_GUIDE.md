# TUI guide

Run `hardenora` with no arguments on a terminal. The menu is English.

Keys: `j`/`k` or arrows move, Enter opens, Tab cycles, `/` filters findings,
Esc returns, `?` opens help, `q` quits. During an audit, `q` drops the
result if it arrives later. The worker may still finish; the status line
says so.

Apply in the TUI explains that host changes are done with the root CLI. The
TUI does not execute them.

The interactive theme uses a dark panel, a gold accent, and one icon on
every menu row and screen title. The English label stays next to the icon.
`--no-color` or `NO_COLOR` prints the same screens as ASCII, without icons
or ANSI color. Narrow terminals stack the menu above the body.

Screens: Live Dashboard, Overview, Security Audit, Findings, Profiles &
Roles, Hardening Plan, Apply & Verify, Recovery, Reports & History, SSH,
Firewall, Web, Database, Containers, Settings & Help.

Live Dashboard is the first screen. It refreshes every second while it is
open and stops when you leave it. The numbers come from local host counters
(CPU, memory, swap, disks, uptime, load, and local addresses). It does not
probe the network and it does not change the host.
