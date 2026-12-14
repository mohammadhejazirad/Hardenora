# Security rules

The catalog is Go code in `internal/rules`. `hardenora rules list` prints
every ID. YAML cannot add a rule that runs a command. The tree currently
has 79 rules. Each rule has a title, rationale, severity, and at least one
reference. Unknown is never stored as Pass.

Seven kernel rules can plan the managed sysctl file:
`KRN-001`, `KRN-002`, `KRN-003`, `KRN-005`, `KRN-006`, `KRN-007`, `KRN-008`.
Desired values are ASLR 2, kptr_restrict 1, dmesg_restrict 1, protected
symlinks 1, hardlinks 1, fifos 1, and regular files 2.

`KRN-004` (ptrace), ICMP redirects, source routing, SSH, PAM, firewall,
logrotate, and fail2ban checks are manual or guarded. SSH-009 reads
`sshd -T` and does not edit SSH. ACC-008 reports `nullok` and does not edit
PAM. SVC-003 does not install fail2ban or ban any address. The executor
rejects every handler other than `manual` (no host change) and
`sysctl_dropin` (the one managed path).

Adding a rule means implementing the `rules.Rule` interface, giving it a
unique ID, a public reference, and tests for the pass, fail, and missing-tool
paths. Adding a distribution means extending `internal/platform` and not
marking it Verified until a VM run is recorded.
