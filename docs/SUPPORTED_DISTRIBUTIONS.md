# Supported distributions

Recognition is not support. No row is Verified. The lifecycle table embedded
in `internal/platform/lifecycle.go` was reviewed on 2026-12-14 and is not a
live vendor feed.

| Family | Apply in this tree | Support label until a VM run exists |
|---|---|---|
| Ubuntu 22.04, 24.04, 26.04 | experimental low-risk sysctl only | Experimental |
| Debian current non-EOL | same, when classified supported or extended | Experimental |
| RHEL, Rocky, Alma, Oracle, CentOS Stream, Fedora, Amazon Linux non-EOL | same | Experimental |
| SUSE and openSUSE Leap non-EOL, Tumbleweed | same | Experimental |
| Alpine, Gentoo, Void | audit only | Audit only |
| Arch | experimental low-risk sysctl | Experimental |
| NixOS, Flatcar, CoreOS, Talos, Bottlerocket, Photon | changes disabled | Audit only, immutable |
| Unknown or EOL | changes denied | Unsupported or EOL |

A developer Ubuntu 26.04 workstation can run doctor and audit. That run is
not a Server VM matrix.
