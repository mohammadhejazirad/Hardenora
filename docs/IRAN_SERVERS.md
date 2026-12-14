# Servers in Iran

Hardenora does not require a foreign repository to audit a host. Copy the
binary and install with `scripts/install.sh`. Do not disable TLS or package
signatures because a mirror is slow or blocked.

If `example.com:443` is unreachable, the optional network check warns and
the audit still runs. Timeouts are `--timeout` for the operation and 10
seconds for that dial.

The tool does not change repository URLs, install a mirror manager, or send
inventory off the machine. There is no telemetry.

Package freshness checks that need the network are reported as Unknown or
skipped evidence when the data is not already on disk. Unknown is not Pass.
