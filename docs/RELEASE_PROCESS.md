# Release process

0.5.0-alpha is not a stable release. `.github/workflows/release.yml` can
publish a pre-release only after the signing secret and
`scripts/trust/release-public-key.pem` both exist. A version without a
pre-release suffix is refused unless the repository variable
`HARDENORA_STABLE_APPROVED` is `true`. That variable is not a substitute for
the VM gates; do not set it while those gates are open.

The private key is the GitHub Actions secret `HARDENORA_SIGNING_KEY`. It is
not stored in the repository. An existing release tag is not rebuilt.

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
