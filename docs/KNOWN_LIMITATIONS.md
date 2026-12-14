# Known limitations

- Version 0.5.0-alpha. Not stable and not production-ready.
- No distribution is Verified. The lifecycle table is dated 2026-12-14.
- Only the allowlisted sysctl drop-in can be applied. SSH, firewall, PAM,
  sudo, packages, services, mounts, MAC, and Docker are not changed.
- No SSH watchdog unit is installed. Uncertain recovery stays manual.
- `--yes` cannot force those manual actions and does not enable apply on an
  unverified distribution. `--experimental` is also refused on the live root.
- Rollback records mode, owner, and content hashes. It does not record ACLs,
  extended attributes, or security labels. Reboot persistence was not tested.
- GitHub Actions run 49338680822 was reported as a successful build and test.
  That workflow was not re-executed from this workspace.
- No stable GitHub Release exists. The release workflow refuses to publish
  until `HARDENORA_SIGNING_KEY` and `scripts/trust/release-public-key.pem`
  are both present. rpmbuild is not installed on this machine.
- TUI cancellation does not abort the in-flight read. It discards a late result.
- `nginx -t` and `apachectl` are not run, because they can write logs.
- SUID discovery is capped. Laravel discovery does not walk `/home` by default
  and skips `vendor` and `node_modules`.
- Doctor's network check is one TLS dial, not a mirror health survey.
- Package and DNS freshness are best-effort reads of local files.
- RPM packaging is blocked because `rpmbuild` is not installed. `dpkg-deb`
  is installed, but this workspace filesystem reports directory mode 777 and
  `dpkg-deb` refused to build. No deb was produced.
- govulncheck v1.11.0 against toolchain go1.26.10 called four
  standard-library issues fixed in go1.26.12. The toolchain pin is now
  go1.26.12. A scan on that toolchain reported no vulnerabilities.
- The score is a weighted pass/fail heuristic. It is not a certification.
- Apache-2.0 is the working license and still needs the owner's confirmation
  before a public release.
- This directory was not a git repository, so release builds use
  `-buildvcs=false`.
