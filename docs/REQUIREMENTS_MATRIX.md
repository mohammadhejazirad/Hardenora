# Requirements matrix

Source documents: root `PROJECT_SPEC.md` v1.0 (2026-12-14) and `AGENTS.md`.
Status values: NOT_STARTED, IN_PROGRESS, IMPLEMENTED, TESTED, VERIFIED,
BLOCKED, NOT_APPLICABLE. A file or menu is not VERIFIED. No row is VERIFIED.

| ID | Source | Description | Priority | Location | Tests | Acceptance | Status | Limits | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| REQ-CORE-001 | Spec §1, §12 | No-args TTY opens the menu; non-TTY prints help; no automatic change | Critical | `internal/cli` | CLI help test | Help without a TTY; no apply | TESTED | TTY menu not driven in a PTY | `TestVersionJSONAndHelp` |
| REQ-CORE-002 | Spec §4 | Go, Cobra, Bubble Tea v2, Bubbles v2, Lip Gloss v2, CGO off | Critical | `go.mod` | build | Static linux binaries | TESTED | arm64 not executed | `file` on both binaries |
| REQ-CORE-003 | Spec §17 | Version stays below 1.0 until VM gates pass | Critical | `internal/version` | version test | Version is 0.5.0-alpha | TESTED | | `hardenora version` |
| REQ-AUDIT-001 | Spec §7 | Read-only audit; Unknown is not Pass | Critical | `internal/engine/audit` | score, executor fixture | Audit writes no host config | TESTED | Not every rule has its own fixture | workstation audit plus temp-root apply test |
| REQ-AUDIT-002 | Spec §7 | Findings carry status, severity, evidence, reference | High | `internal/finding`, `internal/rules` | catalog test | IDs unique, English, referenced | TESTED | Some remediation fields are empty | 79 rules listed |
| REQ-SCORE-001 | Spec §13 | Score is weighted pass/fail; 100 is not a certification | High | `internal/engine/score` | score tests | Unknown excluded; empty is N/A | TESTED | Info weight is zero | `TestScoreExcludesUnknown` |
| REQ-PLAN-001 | Spec §10 | Plan is read-only and bound to the host | Critical | `internal/engine/planner`, `internal/app` | executor tests | Stale plan refused | TESTED | Category-filtered plans do not match a full re-audit | temp-root apply |
| REQ-APPLY-001 | Spec §10 | Only allowlisted, idempotent, reversible actions | Critical | `internal/engine/executor` | apply, dry-run, symlink, experimental gate | Sysctl file only; symlink refused; `--yes` is not experimental permission | TESTED | Not tested on a VM or on `/`. Live root refuses `--experimental` | `TestLowRiskApplyIsIdempotentAndRollbackRemovesNewFile`, `TestExperimentalApplyRefusesLiveRootAndContainer` |
| REQ-TXN-001 | Spec §10 | Journal, lock, backup, no blind replay | High | `internal/engine/txn` | `TestOpenMarksInterruptedAsRecovery`, `TestRejectsTraversalID` | Lock, then reconcile. IDs are 16 hex characters. Backup path is rebuilt, not taken from the journal | TESTED | Not a live SIGKILL, disk-full, or power-loss run | txn tests |
| REQ-ROLL-001 | Spec §10 | Rollback succeeds only when the file and recorded runtime values match | Critical | `internal/engine/executor/restore.go` | restore, drift, validation, runtime, bad backup | `rolled_back` only after runtime values match; otherwise `recovery_required` | TESTED | No reboot test and no VM. ACL and xattrs are not recorded | `TestLowRiskApplyIsIdempotentAndRollbackRemovesNewFile`, `TestRestoreRejectsMismatchedBackup` |
| REQ-SSH-001 | Spec §8, §10 | SSH changes need a guard and a watchdog | Critical | `internal/rules/access_rules.go` | Match unknown, deprecated kex | Not applied | TESTED | Watchdog not installed; no VM | `TestSSHMatchWithoutEffectiveIsUnknown`, `TestDeprecatedKexIsWarningNotApplied` |
| REQ-FW-001 | Spec §8 | Do not flush firewalls or Docker chains | Critical | firewall rules | none specific | Audit and manual only | IMPLEMENTED | No VM | catalog |
| REQ-KRN-001 | Spec §8 | Low-risk sysctl subset only | High | `internal/rules/kernel_rules.go` | apply test | Seven keys; no IPv6 or forwarding disable | TESTED | ptrace stays manual | `safeSysctl` |
| REQ-WEB-001 | Spec §8 | Nginx, Apache, PHP, Laravel checks without restarts | High | `internal/rules/stack_rules.go` | catalog only | No artisan, no service restart | IMPLEMENTED | Workload scenarios not executed | code |
| REQ-DB-001 | Spec §8 | Database bind and auth checks, no credential changes | High | stack rules | catalog only | Secrets not copied from Redis config | IMPLEMENTED | No live DB fixture | code |
| REQ-CTR-001 | Spec §8 | Docker socket and published ports | High | stack rules | catalog only | No Docker network changes | IMPLEMENTED | | code |
| REQ-POL-001 | Spec §7 | Strict YAML, profiles, exceptions never become Pass | High | `internal/policy` | policy tests | Unknown field and duplicate key rejected | TESTED | | `TestRejectsUnknownFieldAndDuplicate` |
| REQ-PROF-001 | Spec §9 | basic, balanced, strict, custom and roles | High | policy and `policies/profiles` | profile file test | basic/strict do not auto-apply | TESTED | | `TestStrictDoesNotAutoApply` |
| REQ-INV-001 | Spec §5 | Detect distro, kernel, family, init, firewall, virt | High | `internal/inventory`, `internal/platform` | classify tests | Unknown is not Verified; EOL cannot apply | TESTED | Lifecycle table dated 2026-12-14 | `TestClassifyUnknownIsNotVerified`, doctor |
| REQ-OFF-001 | Spec §11 | Offline default; no insecure TLS or repo bypass | Critical | CLI, netcheck | TLS tests | Untrusted cert rejected | TESTED | One dial, not a mirror survey | `TestDialRejectsUntrustedCertificate` |
| REQ-BUNDLE-001 | Spec §11 | Checksums and optional Ed25519; no executable payload | High | `internal/policy/bundle.go` | bundle tests | `..` rejected; unsigned is not called signed | TESTED | | `TestBundleChecksumAndSignature` |
| REQ-TUI-001 | Spec §12 | English TUI on the shared service | High | `internal/tui` | TUI test | No color escapes in no-color mode | TESTED | Cancel does not stop the worker | `TestOverviewEnglishAndNavigation` |
| REQ-CLI-001 | Spec §12 | English CLI, stable exit codes | High | `internal/cli`, `internal/exitcode` | CLI tests | JSON version has no Arabic script | TESTED | `--fail-on high` uses high failures only | score `HighOpen` |
| REQ-SEC-001 | Spec §3, §16 | No shell injection, path escape, or secret echo | Critical | runner, security, fsys | runner, redact, symlink tests | Symlink write refused; `sshd -t;id` rejected | TESTED | | `TestAtomicWriteRefusesSymlink`, `TestRejectsShell` |
| REQ-REP-001 | Spec §13 | JSON, text, and escaped HTML reports | Medium | `internal/reporting` | `TestTextRedactsAndHTMLEscapes` | Text redacts; HTML escapes | TESTED | No golden file of a full audit | reporting test |
| REQ-IR-001 | Spec §11 | Usable from a copied binary without GitHub | High | install script, offline flag | install/uninstall script tests | Install copies and does not execute; uninstall keeps foreign files | TESTED | Not executed against a server | `TestInstallCopiesAndDoesNotRun` |
| REQ-PKG-001 | Spec §16 | amd64 and arm64 artifacts, checksums, SBOM, signing | High | `bin/`, `dist/SHA256SUMS`, `dist/sbom.json` | local builds and `scripts/sbom.sh` | Module list written | IMPLEMENTED | No signature, no RPM, no deb, CI not run | 38 modules in sbom |
| REQ-CI-001 | Spec §16 | GitHub Actions with pinned actions and read-only token | Medium | `.github/workflows/ci.yml` | not run | Workflow file matches the build flags | IMPLEMENTED | Never executed | file review |
| REQ-DOC-001 | Spec §2, §18 | English and Persian docs match the binary | High | `README.md`, `README.fa.md`, `docs/` | manual compare | Commands in USAGE exist in the CLI | IMPLEMENTED | Owner has not reviewed the prose | this tree |
| REQ-VM-001 | Spec §15, §17 | Disposable VM proof before Verified or stable | Critical | none | none | Not claimed | BLOCKED | No VM in this session | status file |
| REQ-WATCH-001 | Spec §10 | Out-of-session watchdog before SSH or firewall apply | Critical | none | none | Changes stay manual | BLOCKED | Unit is not rendered or installed | decisions file |
| REQ-LIC-001 | Spec §2 | Apache-2.0 after the owner confirms | High | `LICENSE` | n/a | Not published | IN_PROGRESS | Owner confirmation missing | ADR 0001 |

Acceptance for TESTED rows is the named Go test or the recorded command, not a production deployment.
