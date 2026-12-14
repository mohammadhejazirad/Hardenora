# Development plan

The phases below match the owner's mission. Status is for 0.5.0-alpha on
2026-12-14.

| Phase | State |
|---|---|
| 01 Repository inspection and requirements | Done for this workspace. Root spec is canonical. |
| 02 Architecture and foundation | Done in code and `docs/ARCHITECTURE.md` |
| 03 Inventory | Implemented and used by doctor |
| 04 CLI and TUI | Implemented. TUI does not apply. |
| 05 Audit engine | Implemented |
| 06 Policy and rules | 79 rules, typed policy |
| 07 Findings and reporting | JSON, text, HTML |
| 08 Planner | Implemented. Full re-audit required at apply |
| 09 Executor | One allowlisted handler |
| 10 Backup and transactions | Implemented for that handler |
| 11 Rollback | Tested on a temp filesystem |
| 12 Core Linux hardening | Audit plus the sysctl subset |
| 13 SSH and firewall | Audit and manual records only |
| 14 Web and Laravel | Audit only |
| 15 Databases | Audit only |
| 16 Containers | Audit only |
| 17 Offline | Default offline. Opt-in TLS dial |
| 18 Multi-distro adapters | Classification only. No Verified adapter |
| 19 TUI/CLI integration | Shared service |
| 20 Automated tests | Unit, race, fuzz, rollback/drift/reporting/install script. See status file |
| 21 VM tests | Blocked. No disposable VM in this session |
| 22 Performance | One fixture benchmark recorded in the status file |
| 23 Supply chain | `go.sum` present. govulncheck result is in the status file |
| 24 Docs and install scripts | Written. Install does not harden |
| 25 CI | Workflow file written. Not executed here |
| 26 Requirements audit | Matrix written. Unverified rows stay unverified |
| 27 Stable release | Not started. Gates are not met |
