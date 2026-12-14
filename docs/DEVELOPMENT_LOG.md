# Development log

## 2026-12-14

The workspace started with `AGENTS.md`, `PROJECT_SPEC.md`, and
`.vscode/settings.json`. There was no git repository and no module.

Built the application as `hardenora` 0.5.0-alpha: inventory, 75 audit rules,
policy, planner, a single sysctl apply path, rollback on a temporary root,
CLI, and TUI. SSH and firewall stay manual because no watchdog exists.

Pinned the Go toolchain to 1.26.10 after govulncheck on 1.26.8 reported two
called standard-library issues. The later scan reports no called
vulnerabilities. Tests and `go test -race` passed on 1.26.10. Statement
coverage with `-coverpkg=./...` was 44.4% on the previous toolchain.
amd64 and arm64 static binaries were built. The arm64 binary was not run.
No VM tests were run. Apply was not run on `/`.

## 2026-12-14 later

Continued from the recorded status without treating the earlier report as
proof. Added audit-only rules ACC-008, SSH-009, LOG-004, and SVC-003.
Fixed the install script ELF check so it works with `/bin/sh`. Tested
rollback of an existing sysctl file, refusal after external edits, and
rollback when post-apply validation fails. Generated `dist/sbom.json`.
`go test ./...` and `go vet ./...` passed on go1.26.10. VM, watchdog, and
stable release remain blocked.

ادامه: چهار قاعده ممیزی جدید بدون تغییر میزبان اضافه شد. بازگشت فایل موجود،
رد rollback پس از ویرایش بیرونی، و شکست اعتبارسنجی تست شدند. نسخه همچنان
0.5.0-alpha است.

## 2026-12-14 remediation

P0 fixes on the 7ccd5ff tree, still `0.5.0-alpha`:

- Shared rollback restores recorded runtime sysctl values and reports
  `recovery_required` when the backup hash, file drift check, or runtime
  re-read fails. Automatic rollback uses a context that is not cancelled
  with the original apply.
- A second plan keeps allowlisted keys already stored in the managed file
  and does not replace a higher persisted value with a lower one.
- Transaction reconcile runs only after the host lock. Transaction IDs must
  be 16 hex characters. The backup path is rebuilt from that id.
- Recognized distributions stay `audit_only`. `--experimental` is required
  and is refused on `/` and inside a container. `--yes` does not grant it.
- Policy hashes sort roles, categories, remediate ids, exceptions, and scan
  roots. `audit` and `plan` accept `--policy`. Apply recomputes the hash.

`go test ./...` and `go vet ./...` passed. No apply was run on `/`. No VM,
reboot, SIGKILL, or arm64 execution was run. SSH and firewall apply stay
disabled.

ادامه: بازگشت مقدار runtime، حفظ کلیدهای قبلی sysctl، قفل قبل از
reconcile، و ممنوعیت apply روی ریشه زنده بدون مجوز آزمایشی جداگانه انجام شد.
نسخه پایدار نیست.

## 2026-12-14 release tooling

Added VERSION as the version source, an Ed25519 signing script that exits
when the key is missing, an installer that will not select an alpha release
by default, and `.github/workflows/release.yml`. A local signed package
build produced amd64 and arm64 archives and deb packages. The amd64 binary
was executed. The arm64 binary was not. rpmbuild is not installed here, so
no rpm was produced. No GitHub Release was created. The trusted public key
is not in the repository.

ابزار انتشار و نصب‌کننده اضافه شد. بدون کلید امضا و بدون انتشار پایدار،
نصب پیش‌فرض متوقف می‌شود. بستهٔ RPM روی این ماشین ساخته نشد.
