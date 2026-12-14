# Security policy

Hardenora 0.5.0-alpha is a local audit and low-risk hardening tool. It is
not a certified scanner and it is not production-verified.

## Supported use

- Read-only `doctor` and `audit` on a Linux host you administer.
- `plan` review, then `apply` only for the allowlisted sysctl drop-in, with
  root, a fresh plan, and `--yes`.
- SSH, firewall, package, service, mount, and authentication changes stay
  manual. The tool will not apply them.

## Reporting a vulnerability

There is no public security contact yet. Until the owner publishes one,
report issues privately to the repository owner. Do not include live
passwords, private keys, or unredacted `.env` files.

## What this project will not do

- Disable TLS or package signature checks.
- Flush a firewall or change Docker chains.
- Claim CIS or DISA certification.
- Run hardening as part of installation.
