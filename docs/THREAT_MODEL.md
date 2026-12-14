# Threat model

## Assets

Administrator SSH access, firewall policy, service availability, credentials
on disk, and the integrity of Hardenora's own binary and plan files.

## Adversaries

A remote attacker using a weak SSH or exposed service. A local user abusing
a world-writable path or a symlink. A person who edits a plan or policy
before Apply. A compromised dependency or a tampered binary.

## What the tool resists

Command injection through rule files, path escape in the sysctl writer,
symlink replacement of the managed file, replay of a stale plan, and
treating an unreadable check as Pass. Bundle verification rejects `..` in
manifest paths. Unsigned manifests are not described as signed.

## What it does not resist

A root user who ignores manual findings. Malware already running as root.
A stolen signing key. Network attacks against package mirrors the operator
configures outside Hardenora. Lockout from an SSH change, because that
change is not applied and no watchdog is installed. Full CIS coverage.

## Residual risk

The low-risk sysctl set can still surprise a workload that depended on a
weaker ASLR or symlink policy. That is why Apply needs a plan and `--yes`,
and why rollback exists for that one file. It has not been proven on a
disposable VM.
