# Compatibility matrix

Updated 2026-12-14 from code and one developer-workstation doctor. No VM
column is Pass.

| Target | Arch tested | Audit | Low-risk sysctl apply | Verdict |
|---|---|---|---|---|
| Ubuntu 26.04.1 developer workstation, kernel 7.0.0-48-generic | amd64 | doctor and audit ran read-only | not run on `/` | Experimental, not Verified |
| Ubuntu 22.04 / 24.04 Server | none | classified in unit tests | not run; apply policy is audit_only until a disposable root passes `--experimental` | Experimental, not Verified |
| Debian, RHEL-family, SUSE, Fedora, Amazon Linux, Arch | none | classification unit tests only | not run | Experimental classification only. Apply stays audit_only |
| Alpine, Gentoo, Void | none | classification only | refused | Audit only |
| NixOS and image-based hosts | none | classification only | denied | Audit only |
| EOL releases in the embedded table | none | classified EOL | denied | EOL |
| linux/arm64 binary | not executed | build only | not run | Build produced, not tested |

Container and WSL detection exists in inventory. A container is not treated
as a full server. This matrix must be replaced with VM logs before any
Verified claim.
