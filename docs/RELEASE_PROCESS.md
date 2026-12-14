# Release process

0.5.0-alpha is not a release. A stable tag needs the VM matrix, a reviewed
rollback on those VMs, and the owner's license confirmation.

When a release is authorized:

1. `CGO_ENABLED=0` build `linux/amd64` and `linux/arm64` with `-trimpath`.
2. Write `SHA256SUMS` from those files.
3. Generate an SBOM with `go list -m all`.
4. Run `scripts/sign-release.sh` only when `HARDENORA_SIGNING_KEY` is set.
   The script exits 2 otherwise. Do not publish an empty signature.
5. GitHub Actions in `.github/workflows/ci.yml` builds the same two
   architectures. It has `contents: read` and pins actions by commit SHA.
   This workspace has not executed that workflow.
6. `dpkg-deb` is installed, but this workspace is on a filesystem that keeps
   directories at mode 777, so `dpkg-deb` refused to build a package.
   `rpmbuild` is not installed. No deb or rpm was produced.
7. Do not create a GitHub Release from this tree unless the owner asks.
