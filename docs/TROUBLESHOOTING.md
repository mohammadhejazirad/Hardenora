# Troubleshooting

- `operating system identity is unavailable`: `/etc/os-release` could not be
  read inside the filesystem root Hardenora is using.
- `plan does not match a fresh evaluation`: the host or the policy changed
  after `plan`. Create a new plan. A category-filtered plan will not match
  a full re-audit.
- `applying host changes requires root`: live `/` apply needs euid 0.
- `another transaction holds the host lock`: a previous process still holds
  `host.lock`, or it crashed. Inspect the journal before deleting a lock.
- `managed file no longer matches this transaction`: someone edited the
  drop-in. Rollback stops. Restore by hand from the backup named in the
  journal.
- TUI `q` during an audit: the result is ignored. The read-only worker may
  still finish.
- Score `N/A`: no Pass or Fail had a non-zero weight. Info-only passes do
  not create a percentage.
