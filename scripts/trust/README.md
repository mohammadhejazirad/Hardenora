# Release trust root

Official installs verify `SHA256SUMS` with an Ed25519 public key stored at
`scripts/trust/release-public-key.pem`.

That file is not in the repository yet. Until the project owner generates a
key, commits the public half, and stores the private half as the GitHub
Actions secret `HARDENORA_SIGNING_KEY`, the release workflow does not publish
and `scripts/install.sh` refuses a release install.

Do not commit the private key. Do not download a public key from a release
asset and treat that download as the trust root. The key users verify with
is the one in this directory of the git commit they reviewed.

Generate the key on a machine you control:

```sh
umask 077
openssl genpkey -algorithm ED25519 -out hardenora-release-private.pem
openssl pkey -in hardenora-release-private.pem -pubout -out release-public-key.pem
```

Commit only `release-public-key.pem`. Put the private PEM in the GitHub
secret. Keep a copy of the private key outside the repository.
