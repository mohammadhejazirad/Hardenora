# Security profiles

Intensity and server role are separate. Balanced plus the detected role is
the suggested start. The operator still confirms any host change.

Balanced does not disable IPv6, IP forwarding, swap, SSH passwords, root
login, or firewall policies. It does not change DNS, mounts, packages,
database accounts, SELinux, Docker networking, or reboot the machine.

When Docker is present, or the role is `container-host` or `vpn-gateway`,
IP forwarding set to 1 is reported as informational. The tool does not turn
forwarding off.

Strict is an audit posture. It does not mean every failing check is applied.
