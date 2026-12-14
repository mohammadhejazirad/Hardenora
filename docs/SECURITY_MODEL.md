# Security model

Hardenora is often run with root. The design assumes plan files, policy
files, and terminal output are untrusted.

- Rule YAML cannot select an executable.
- The runner rejects names and arguments outside the allowlist.
- Paths must be absolute, must not contain NUL, and writes do not follow
  the final symlink.
- Apply re-evaluates the live host and compares hashes before writing.
- The managed file is mode 0644 unless the previous file was already tighter
  than group/other writable.
- Backups and journals are mode 0600 in a 0700 directory.
- Text output is redacted and stripped of ANSI controls.
- The process does not install a sudoers file, a SUID bit, or a daemon.
- `--yes` is not a general override. Handlers that are not allowlisted
  cannot be forced on.
- Optional TLS checks use the system roots and TLS 1.2 as a minimum.
  `InsecureSkipVerify` is not a configuration.

Least privilege for audit is the caller's uid. Apply on `/` requires euid 0
because it writes `/etc`.
