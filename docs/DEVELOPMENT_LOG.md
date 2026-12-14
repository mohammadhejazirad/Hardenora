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

خلاصه برای مالک: برنامه ممیزی واقعی دارد و فقط یک تغییر کم‌ریسک sysctl را
برمی‌گرداند. نسخه پایدار نیست و هیچ توزیعی تأییدشده اعلام نشده است.
