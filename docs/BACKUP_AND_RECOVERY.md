# Backup and recovery

Apply of the sysctl drop-in:

1. Rebuild the plan and refuse it if the host drifted.
2. Take an exclusive lock under the state directory.
3. Copy the previous managed file, or record that it was absent.
4. Atomically replace `/etc/sysctl.d/99-hardenora.conf` without following a
   symlink.
5. Run `sysctl -p` on that file when `sysctl` exists.
6. Re-read the planned keys. A mismatch rolls the file back.
7. Commit only after that check.

Rollback refuses if the live file hash is neither the before nor the after
hash. "Rolled back" is recorded only when the restored bytes match the
backup. If the file did not exist before, rollback removes it.

There is no out-of-session SSH watchdog. Access-sensitive apply is refused
instead of applied and hoped for. Crash recovery marks an interrupted
transaction `recovery_required` and does not replay it blindly.

This path was tested on a temporary filesystem, not on a VM and not on `/`.
