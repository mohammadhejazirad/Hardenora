# Hardenora — سند راهبردی و اجرایی توسعه برای Agent

> **Audit. Harden. Verify. Recover.**
>
> نوع سند: الزامات محصول، معماری، دستورالعمل توسعه Agent و معیارهای پذیرش؛ نسخه سند: 1.0؛ تاریخ مبنا: 2026-12-14. این سند بیانگر قابلیت‌های مورد انتظار است، نه ادعای پیاده‌سازی یا گواهی امنیتی.

## 1. مأموریت و دستورهای غیرقابل مذاکره

تو به‌عنوان Senior Go Engineer، Linux Security Engineer، DevSecOps Architect و QA Engineer مسئول توسعه Hardenora هستی. یک ابزار محلی، سبک، متن‌باز، قابل اعتماد و تخصصی برای **ممیزی و هاردنینگ دفاعی سرورهای لینوکسی** بساز. مخاطب آن مدیر سرور، توسعه‌دهنده وب و تیم DevOps است؛ مالک پروژه با Go آشنا نیست. وظیفه تو پیاده‌سازی واقعی، تست، مستندسازی و توضیح تصمیم‌ها به زبان فارسی است، نه صرفاً پیشنهاد کد یا ساخت منوهای ظاهری.

- نام محصول `Hardenora`، نام ریپازیتوری پیشنهادی `hardenora` و نام executable برابر `hardenora` باشد. پیش از انتشار عمومی، تداخل نام، علامت تجاری و نام پکیج‌ها را بررسی کن. نام پیشنهادی تضمین یکتایی نیست.
- تمام UI، TUI، CLI، help، errors، warnings، progress، confirmations، generated reports، log messages، release metadata، rule IDs و نام‌های فنی **فقط انگلیسی** باشند. کامنت کد و commit message نیز انگلیسی. README فارسی، راهنمای کاربر فارسی و گزارش پیشرفت خطاب به مالک پروژه فارسی باشند؛ README انگلیسی نیز ارائه شود. برای خروجی ابزار، رشته فارسی یا عربی تولید نکن. نام‌های واقعی فایل‌ها یا سرویس‌ها را برای نمایش امن escape کن، بدون تغییر دادن نام واقعی آن‌ها.
- Go زبان اصلی است. خروجی یک Binary مستقل برای Linux باشد؛ روی سرور به Go، Python، Node.js، Ansible، Docker یا محیط گرافیکی نیاز نباشد. وابستگی به ابزارهای بومی سیستم‌عامل در زمان اجرا باید شناسایی و مستند شود. از Shell فقط برای installer، packaging، تست‌های محیطی و recovery ضروری استفاده کن؛ منطق اصلی را به Shell منتقل نکن.
- Hardenora ابزار provisioning، کنترل‌پنل میزبانی، نصب‌کننده عمومی نرم‌افزار، ابزار offensive security، vulnerability exploitation، مدیریت ناوگان، مانیتورینگ دائمی، VPN یا پروژه جایگزین Opsnora نیست. نصب سرویس‌های وب/دیتابیس، تغییر نسخه آن‌ها و مدیریت CI/CD پروژه کاربر خارج از دامنه است. نصب یک وابستگی امنیتی تنها به شکل اختیاری، با برنامه مستقل و تأیید صریح مجاز است.
- پیش‌فرض: هیچ تغییر امنیتی بدون Audit، Plan، بررسی اثرات، تأیید کاربر و قابلیت بازگشت متناسب انجام نشود. اجرای بدون آرگومان فقط منو را باز می‌کند. هیچ auto-hardening یا auto-update در اولین اجرا وجود ندارد.
- **هرگز دسترسی SSH، سرویس فعال، مسیر ترافیک یا داده کاربر را برای گرفتن امتیاز امنیتی قربانی نکن.** در وضعیت نامطمئن، تغییر را متوقف و دلیل و راهکار دستی نمایش بده.
- روی سیستم توسعه‌دهنده، سرور واقعی یا زیرساختی که کاربر صریحاً اجازه تغییر نداده، تست مخرب یا `sudo` اجرایی انجام نده. همه تست‌های Apply در VM یا محیط disposable جدا انجام شوند.
- قابلیت ناقص را `Experimental`، `Audit only` یا `Not implemented` نشان بده. خروجی ساختگی، Pass جعلی، تست skip شده به‌عنوان موفق، وعده امنیت کامل، یا ادعای انطباق گواهی‌شده ممنوع است.

## 2. مطالعه منابع پیش از پیاده‌سازی

Agent باید منابع زیر، README، LICENSE، ساختار ruleها، تست‌ها، release notes و مسائل مرتبط با سازگاری را در حد مورد نیاز بررسی و نتیجه را در `docs/research.md` ثبت کند. لینک‌ها در انتهای سند آمده‌اند. برای هر منبع استفاده‌شده، tag یا commit، تاریخ دسترسی، مجوز و تصمیم reuse/independent implementation ثبت شود.

| منبع | هدف مطالعه | تصمیم برای Hardenora |
|---|---|---|
| CISOfy/lynis | تقسیم‌بندی ممیزی، تشخیص platform، وضعیت تست، profile و گزارش | الگوگیری مستقل؛ بدون ترجمه مستقیم کد GPLv3 |
| dev-sec/ansible-collection-hardening | قواعد قابل اعمال OS، SSH، Nginx، MySQL؛ استثناها و تست سازگاری | مقایسه سیاست‌ها، تحلیل ریسک، پیاده‌سازی native Go |
| dev-sec/linux-baseline و baselines سرویس‌ها | تعریف کنترل‌های قابل آزمون | تست مستقل، rule evidence و regression |
| ComplianceAsCode/content | rule ID، applicability، profile، نگاشت platform و remediation | الگوی طراحی catalog و references؛ بررسی مجوز هر بخش |
| OpenSCAP/openscap | ارزیابی، تفکیک نتیجه و گزارش | الهام؛ integration خارجی فقط اختیاری و read-only |
| ansible-lockdown | تفاوت قواعد توزیع و tailoring | مرجع مقایسه، نه موتور اجرایی اجباری |
| Canonical USG و Red Hat docs | تنظیمات رسمی، محدودیت‌ها و رویه‌های توزیع | منبع اولویت‌دار برای قواعد مختص platform |
| CIS Benchmarks و DISA STIG | کنترل‌ها، ریسک، applicability و سطح امنیت | نگاشت با نسخه دقیق؛ عدم ادعای certification |
| Bubble Tea / Bubbles / Lip Gloss | TUI، keyboard، render، component و تست | انتخاب اصلی؛ نسخه‌های سازگار v2 |
| grindlemire/go-tui | طراحی declarative و GSX، مقایسه maturity | بررسی‌شده؛ برای نسخه اول انتخاب نشده است |

**مجوز:** پیشنهاد Apache-2.0 برای کد مستقل Hardenora است، مشروط به تأیید مالک و بررسی سازگاری تمام وابستگی‌ها. Lynis تحت GPLv3 است؛ کپی، ترجمه خط‌به‌خط، port مشتق‌شده، برداشت محتوای اختصاصی یا حذف attribution بدون رعایت مجوز ممنوع. درباره CIS و DISA نیز شرایط استفاده از متن و داده را جداگانه بررسی کن؛ دسترسی رایگان به یک benchmark الزاماً حق بازتوزیع آن را نمی‌دهد. `LICENSE`، `THIRD_PARTY_NOTICES` و SBOM ایجاد شود. در صورت ابهام حقوقی، محتوای مورد بحث وارد ریپازیتوری نشود و موضوع در گزارش فارسی ذکر شود.

منابع بررسی‌شده در زمان تهیه سند نشان می‌دهند Lynis عمدتاً audit-oriented است؛ DevSec قواعد Linux، SSH، Nginx و MySQL دارد و برای Ubuntu 22.04/24.04/26.04 و چند توزیع دیگر اعلام پشتیبانی کرده؛ ComplianceAsCode محتوای چندپلتفرمی دارد. مستندات USG در زمان بررسی فقط پروفایل‌های 20.04، 22.04 و 24.04 را فهرست کرده‌اند. این موارد به معنی سازگاری خود Hardenora نیستند و باید با شواهد مستقل آزموده شوند.

## 3. اهداف، مدل تهدید و محدوده امنیت

هدف کاهش attack surface، جلوگیری از دسترسی ناخواسته، تنظیم سرویس‌های موجود به شیوه امن، تشخیص تنظیمات ضعیف و ارائه مسیر بازیابی است. حفاظت از فروشگاه‌های Laravel و APIها و میزبان‌های دیتابیس در اولویت است؛ بدون اینکه مدل خاصی از شبکه، سیستم init یا مدیر پکیج به همه تحمیل شود.

تهدیدها: ورود غیرمجاز SSH، حساب‌های دارای دسترسی بیش از حد، سرویس‌های در معرض اینترنت، اشتباه در firewall و Docker، افشای secrets، ضعف permission، پکیج‌های آسیب‌پذیر و قدیمی، خاموش بودن سازوکارهای دفاعی، ضعف TLS و logging، تغییر تنظیمات یا زنجیره تأمین آلوده. خود Hardenora نیز یک برنامه بالقوه privileged است و باید در برابر malicious config، command injection، path traversal، symlink race، unsafe plugin، privilege escalation، hostile terminal output و supply-chain compromise مقاوم باشد.

خارج از تضمین: حذف همه بدافزارها، پاسخ کامل به رخداد، اثبات پاک بودن یک میزبان compromise شده، جلوگیری از همه حملات DDoS، امنیت hypervisor و cloud provider، اصلاح خودکار CVE، امنیت کد Laravel و تضمین uptime مطلق. اگر نشانه compromise مشاهده شد، آن را به‌عنوان finding با محدودیت تشخیص گزارش کن؛ از پاک‌سازی خودکار یا تغییر شواهد خودداری کن. ابزار فقط برای میزبان و منابعی است که کاربر مجاز به مدیریت آن‌هاست؛ اسکن شبکه دیگران و تست بهره‌برداری وجود ندارد.

## 4. پشته فنی و استاندارد کد

- نسخه Go: آخرین نسخه پایدار و پشتیبانی‌شده در زمان شروع پیاده‌سازی را از go.dev بررسی کن و نسخه مشخص را در `go.mod` و CI ثابت کن. از نسخه RC و وابستگی floating در build انتشار استفاده نکن.
- TUI: `charm.land/bubbletea/v2`، `charm.land/bubbles/v2` و `charm.land/lipgloss/v2`؛ با بررسی سازگاری نسخه‌ها و مستندات همان نسخه. از go-tui یا یک framework TUI موازی در v1 استفاده نکن. دلیل: go-tui دارای GSX compiler و API پیش از 1.0 است، در حالی که Bubble Tea اکوسیستم بالغ‌تری دارد.
- CLI: `github.com/spf13/cobra`؛ ورودی policy با schema تایپ‌شده و YAML strict، JSON استاندارد برای automation؛ در صورت استفاده از کتابخانه YAML، نسخه maintained و license مناسب انتخاب شود. به کتابخانه اضافی بدون نیاز وابسته نشو.
- استاندارد Go: `context`، `errors`، `io/fs`، `os/exec`، `log/slog`، `encoding/json`، `crypto/sha256`، `embed`، `testing` و در صورت نیاز `golang.org/x/sys/unix`. مسیرهای privileged با API امن و platform-specific پیاده شوند. از `unsafe` جز در ضرورت مستندشده اجتناب کن.
- Linux `amd64` و `arm64` هدف انتشار هستند. `CGO_ENABLED=0` در صورت سازگاری همه وابستگی‌ها، build تک‌فایل و قابل حمل؛ وابستگی اجرایی به glibc یا libc را بررسی کن، نه اینکه صرفاً static بودن را ادعا کنی. اهداف دیگر مانند ppc64le و s390x فقط در roadmap با تست واقعی.
- استفاده از interface کوچک برای filesystem، command runner، service manager، package manager، firewall و clock؛ dependency injection برای mock. `context` و timeout در همه عملیات، bounded concurrency فقط برای Audit. Apply ترتیبی یا دارای DAG صریح و lock منابع باشد.
- هیچ Web UI، HTTP server، root daemon، telemetry، cloud dependency، runtime code generation یا خودبه‌روزرسانی خودکار پیش‌فرض اضافه نشود.

## 5. ماتریس توزیع‌ها و سطوح واقعی پشتیبانی

هدف معماری پوشش گسترده Linux Server است؛ پشتیبانی عملی باید per distro/version/arch/rule باشد. ترتیب زیر **هدف توسعه** است و در آغاز هیچ موردی Verified محسوب نمی‌شود.

| اولویت | توزیع/خانواده | نسخه‌های هدف اولیه یا راهبرد | مدیریت بسته / سرویس | هدف |
|---|---|---|---|---|
| P0 | Ubuntu Server LTS | 22.04، 24.04، 26.04 | APT / systemd | v1: Audit + Apply قواعد تأییدشده |
| P1 | Debian | 12، 13؛ 11 فقط مطابق وضعیت پشتیبانی و پوشش تست | APT / systemd یا init واقعی | Audit سپس Apply |
| P1 | RHEL | 8، 9، 10 در صورت پشتیبانی vendor | DNF/RPM / systemd | Audit سپس Apply |
| P1 | Rocky / AlmaLinux | 8، 9، 10 | DNF/RPM / systemd | adapter مستقل capability-aware |
| P2 | Oracle Linux / CentOS Stream | نسخه‌های پشتیبانی‌شده، از جمله خانواده 9/10 پس از بررسی | DNF/RPM / systemd | Audit سپس Apply |
| P2 | Amazon Linux | AL2023؛ AL2 فقط در صورت پشتیبانی معتبر | DNF یا YUM / systemd | Audit سپس Apply |
| P2 | SUSE Linux Enterprise / openSUSE | releaseهای پشتیبانی‌شده، Leap/Tumbleweed با تست مجزا | Zypper/RPM / systemd | Audit سپس Apply |
| P2 | Fedora Server | نسخه‌های فعال طبق lifecycle | DNF / systemd | Audit سپس Apply |
| P3 | Alpine Linux | شاخه‌های stable پشتیبانی‌شده | APK / OpenRC یا init واقعی، musl | ابتدا Audit؛ adapter ویژه |
| P3 | Arch Linux / Gentoo / Void | rolling یا supported | pacman / Portage / XBPS؛ init واقعی | ابتدا Audit؛ بدون ادعای full support |
| P3 | NixOS، Fedora CoreOS، Flatcar، Talos، Bottlerocket، Photon و سایر image-based hosts | releaseهای معتبر | declarative/immutable یا مدیر بومی | audit محدود در صورت امکان، بدون تغییر مستقیم |
| Fallback | سایر Linuxها، VPS محدود و محیط ناشناخته | هر نسخه قابل تشخیص | detect only | Generic audit؛ Apply ممنوع تا validation |

Windows، macOS و BSD هدف انتشار نیستند. محیط کانتینر، chroot، WSL و میزبان immutable با Linux Server کامل یکسان نیست؛ تشخیص آن‌ها ضروری است. روی توزیع EOL یا kernel محدود، ریسک را اعلام کن و upgrade خودکار انجام نده. برای همه نسخه‌ها lifecycle رسمی vendor را در زمان انتشار بررسی کن؛ جدول فوق تضمین فعال بودن پشتیبانی هر نسخه نیست.

وضعیت‌های رسمی `Verified`, `Partial`, `Audit only`, `Experimental`, `Unsupported`, `EOL` تعریف شوند. Verified برای هر tuple تنها پس از گذراندن VM integration tests، تست rollback و سناریوهای حفظ دسترسی اعلام شود. Unknown platform فقط generic read-only checks اجرا کند. فایل `docs/compatibility.md` و catalog ماشینی شامل آخرین نتیجه تست، release، arch، kernel و کنترل‌های پشتیبانی‌شده باشد.

## 6. معماری و ساختار ریپازیتوری

```text
hardenora/
  AGENTS.md
  README.md
  README.fa.md
  LICENSE
  THIRD_PARTY_NOTICES
  SECURITY.md
  CHANGELOG.md
  CONTRIBUTING.md
  go.mod
  go.sum
  cmd/hardenora/main.go
  internal/
    cli/
    tui/
    app/
    inventory/
    platform/
      linux/
      debian/
      ubuntu/
      rhel/
      suse/
      alpine/
      generic/
    adapters/
      packages/
      services/
      firewall/
      filesystem/
      runner/
    policy/
    engine/
      audit/
      planner/
      executor/
      validation/
      transactions/
      recovery/
    modules/
      host/
      accounts/
      ssh/
      network/
      firewall/
      kernel/
      permissions/
      packages/
      mac/
      logging/
      services/
      web/
      php/
      databases/
      containers/
      crypto/
      application/
      integrity/
      backups/
    reporting/
    state/
    security/
  policies/
    profiles/
    roles/
    rules/
    schema/
  docs/
    PROJECT_SPEC.md
    research.md
    architecture.md
    threat-model.md
    compatibility.md
    rule-catalog.md
    recovery.md
    user-guide.fa.md
    development.fa.md
    adr/
  tests/
    fixtures/
    integration/
    vm/
    e2e/
  scripts/
  packaging/
  .github/workflows/
  Makefile
```

معماری لایه‌ای: CLI/TUI → Application Use Cases → Inventory/Policy → Audit/Plan/Executor → Adapters. TUI حق اجرای مستقیم فرمان root ندارد؛ فقط درخواست typed و رویداد progress دریافت کند. هیچ وابستگی به TUI در engine نباشد. Rule metadata از منطق اجرا جدا باشد. تعداد فایل‌ها و پوشه‌ها باید متناسب با قابلیت‌های واقعی رشد کند؛ ساخت همه پوشه‌ها با فایل خالی به معنی انجام کار نیست.

Platform detection با خواندن امن `/etc/os-release` و fallback معتبر، `ID`, `ID_LIKE`, `VERSION_ID`, arch، kernel، PID1، virtualization/container، filesystem، package manager، service manager، firewall backend، MAC، root privilege، interfaces و قابلیت‌های ابزار انجام شود. `ID_LIKE` صرفاً راهنمای انتخاب adapter است؛ مجوز Apply نیست. هیچ فایل os-release یا config از طریق Shell source نشود.

## 7. Rule Engine و Policy as Code

هر کنترل باید یک شناسه پایدار (مثال `SSH-001`, `FW-003`, `PKG-002`) داشته باشد. Rule definition شامل عنوان انگلیسی، توضیح، ریسک، remediation impact، OS/نسخه/arch/services applicability، prerequisites، dependency/conflict، وضعیت support، check، proposed actions، validation، rollback strategy، منابع و نسخه reference، تست و استثناها باشد. Ruleها خودسرانه command executable از YAML دریافت نکنند؛ فقط handlerهای ثبت‌شده در کد با پارامترهای schema-validated.

نمونه schema مفهومی (برای توسعه؛ نام فیلدها پس از ADR تثبیت شوند):

```yaml
id: SSH-001
title: Disable direct root SSH login
category: ssh
severity: high
change_risk: high
handler: ssh_root_login
applicability:
  os: [ubuntu, debian, rhel, rocky, almalinux]
  requires: [openssh-server]
profiles: [balanced, strict]
remediation: guarded
requires:
  - verified_alternate_admin
  - tested_key_login
  - armed_access_recovery
validation:
  - ssh_config_syntax
  - ssh_effective_config
  - independent_admin_connection
rollback: required
references:
  - url: https://man.openbsd.org/sshd_config
    control: PermitRootLogin
```

رابط مفهومی Go:

```go
// Define the concrete types in the policy and engine packages.
type Rule interface {
    Metadata() RuleMeta
    Applies(ctx context.Context, host Inventory) Applicability
    Audit(ctx context.Context, host Inventory) Finding
    Plan(ctx context.Context, host Inventory, finding Finding) (ActionSet, error)
}
```

Apply/Verify/Rollback به engine و action handlerهای ثبت‌شده واگذار شود. Rule نباید به طور پنهان در Audit یا Plan تغییری انجام دهد. هر action idempotent باشد و وضعیت قبلی و مطلوب را ثبت کند. تصمیم به applicability با شواهد انجام شود؛ ناشناخته یعنی `Unknown`، نه `Pass`.

وضعیت finding: `Pass`, `Fail`, `Warning`, `Not Applicable`, `Manual Review`, `Skipped`, `Error`, `Unknown`, `Excepted`. شدت: `Critical`, `High`, `Medium`, `Low`, `Info`. ریسک تغییر جداگانه: `Low`, `Moderate`, `High`, `Disruptive`, `Irreversible`. Rule ناموجود یا ناشناخته، skipped و excepted در امتیاز Pass حساب نشوند. Evidence محدود، زمان‌دار، قابل بازتولید، redacted و شامل observed/expected باشد.

## 8. Profileها، نقش سرور و استثناها

سه محور مستقل:

| محور | گزینه‌ها |
|---|---|
| Security profile | `basic`, `balanced` (default), `strict`, `custom` |
| Workload roles | `general`, `web`, `laravel`, `database`, `container-host`, `reverse-proxy`, `mail`, `dns`, `vpn-gateway` |
| Connectivity | `offline`, `restricted`, `standard`؛ پیش‌فرض restricted یا offline بدون probing خارجی |

چند role همزمان مجاز است. نقش‌ها از inventory پیشنهاد شوند، نه اینکه قطعی فرض شوند. `balanced` بر اصول CIS Level 1 Server و راهنمای vendor با استثناهای workload مبتنی است، نه ادعای تطابق کامل. `strict` بسیاری از کنترل‌ها را به Manual Review تبدیل می‌کند و پیش‌فرض نیست. Basic برای baseline کم‌ریسک است. Custom با schema معتبر، root-owned config برای Apply و بدون اجرای کد خارجی. `mail`, `dns`, `vpn-gateway` در ابتدا فقط قابلیت‌های عمومی/حفظ سرویس دارند؛ remediation تخصصی پس از تست افزوده شود.

استثنا: Rule ID، scope، reason، owner، creation، expiry و evidence. استثنا نباید به Pass تبدیل شود. تقدم: invariantهای ایمنی > capability/platform support > استثناهای معتبر > workload compatibility > profile > پارامتر سفارشی معتبر. Conflict قابل حل نبود، Plan متوقف شود. تغییر profile یا انقضای استثنا موجب Apply خودکار نشود.

## 9. ماژول‌ها و کنترل‌های امنیتی مورد نیاز

فهرست زیر دامنه نهایی است. ابتدا P0 و قواعد کم‌ریسک/قابل بازگشت را پیاده کن؛ در بقیه ماژول‌ها ابتدا Audit. برای هر دسته، تشخیص واقعی و شواهد الزامی است. اعداد و مقادیر قطعی را براساس نسخه و مستندات rule تعیین کن؛ یک تنظیم ثابت برای همه Linuxها تعریف نکن.

| دسته | کنترل‌های الزامی یا هدف نهایی | قید اجرایی |
|---|---|---|
| OS & Lifecycle | release، EOL، kernel، pending reboot، architecture، virtualization، clock | Upgrade یا reboot خودکار ممنوع |
| Accounts & PAM | UID 0 اضافی، duplicate UID/GID، حساب بدون رمز، sudoers، shell و home، policy رمز، inactivity، MFA detection | حساب حذف/قفل نشود؛ PAM و sudo نیازمند console recovery؛ `visudo -c` و تست login |
| SSH | OpenSSH، کلیدها و permission، effective config، Include/Match، root/password login، forwarding، MaxAuthTries، crypto و socket activation | guard کامل SSH؛ غیرفعال‌سازی password فقط بعد از key login مستقل؛ تغییر پورت اختیاری |
| Firewall | IPv4/IPv6، inbound، established traffic، loopback، allowed ports، NAT، forwarding، firewalld/UFW/nftables/iptables | backend فعال و ownership تشخیص داده شود؛ flush/reset ممنوع |
| Network | listeners، bind addresses، routing، IP forwarding، rp_filter، ICMP، DNS، time sync، network namespaces | عدم قطع VPN/Docker/IPv6؛ بررسی خارجی فقط opt-in |
| Kernel | ASLR، ptrace، kptr، dmesg، symlink/hardlink protections، BPF، redirects، source routing و module exposure | بررسی availability و مؤثر بودن؛ عدم تغییر عمومی kernel module، boot یا namespace policy |
| Filesystem | ownership، mode، SUID/SGID، world-writable، sticky bit، ACL، capability، mount flags، حساسیت فایل‌ها | no recursive chmod/chown؛ exclude mounts؛ noexec و fstab فقط manual/guarded |
| Boot & systemd | bootloader risk، unit/drop-in، enabled services، security settings مانند NoNewPrivileges، ProtectSystem | تغییر bootloader یا sandbox عمومی سرویس‌ها ممنوع؛ per-unit validation |
| Packages | signature، trusted keys، repository، unsigned/expired metadata، security update status و vendor advisories | هیچ bypass امضا، auto upgrade یا auto remove؛ vendor backport بررسی شود |
| MAC | AppArmor، SELinux، policy state، profile confinement، denial summary | disable ممنوع؛ enforcing خودکار بدون بررسی workload ممنوع؛ RHEL policy native |
| Logs & Audit | journald persistence، auditd، log permission، logrotate، retention، disk pressure، failed logins | no delete/truncate logs؛ audit immutable فقط manual؛ secrets redacted |
| Brute-force defense | Fail2Ban/SSHGuard، backend، jail status، policy و allowlist | نصب اختیاری؛ عدم ban IP مدیریت؛ عدم همپوشانی ناسازگار firewall |
| Service Exposure | سرویس‌های ناامن/غیرضروری مثل Telnet، FTP، rsh، NFS، SNMP، RPC و debug listeners | فقط flag؛ disable/stop صرفاً پس از تأیید اختصاصی و dependency checks |
| TLS & Crypto | HTTPS، تاریخ انقضا، protocol، trust، key permissions، system crypto policies، SSH algorithms | بدون auto ACME/تغییر CA، no TLS downgrade، no FIPS switch خودکار |
| Web servers | Nginx، Apache HTTP Server، Caddy؛ root/exposure، TLS، methods، headers، rate limit، directory listing، proxy trust | validator مخصوص؛ reload ایمن؛ HSTS preload/CSP/WAF ابتدا manual |
| PHP runtime | PHP-FPM per pool، socket access، exposed phpinfo، production error handling، upload limits، privilege | تشخیص نسخه‌های همزمان؛ عدم blanket disable_functions یا تغییر limit بدون نیاز |
| Databases | MySQL، MariaDB، PostgreSQL، MongoDB، Redis/Valkey؛ listeners، access model، roles، TLS و insecure defaults | عدم تغییر credential، user، schema یا data؛ ACL و bind پرریسک با تأیید |
| Containers | Docker، Podman، containerd؛ published ports، privilege، socket، mounts، capabilities، rootless، seccomp و MAC | host networking محفوظ؛ no container prune/restart/migrate خودکار |
| App deployment | Laravel و PHP app: document root، APP_DEBUG، .env/.git، runtime permission، worker، queue، scheduler و admin endpoint | read-only by default؛ بدون اجرای artisan یا migration؛ بدون خواندن/نمایش مقدار secrets |
| Integrity | package integrity، drift، optional AIDE، suspicious permission/config changes | baseline صریح؛ بدون auto quarantine یا deletion؛ محدود کردن هزینه I/O |
| Backup readiness | وجود شواهد backup و recovery، محافظت از backups و recovery config | فقط audit؛ backup داده‌های برنامه کار ابزار نیست؛ rollback config خود Hardenora جداگانه |

### 9.1. SSH و حساب‌های مدیریتی

`sshd -t` و `sshd -T` و در صورت نیاز `-C` با context اتصال واقعی را برای صحت syntax و effective settings استفاده کن. تشخیص include ordering، cloud-init، distribution defaults، service یا socket activation، custom unit، SELinux port labels و firewall لازم است. به‌خصوص تفاوت Ubuntu 22.04/24.04/26.04 را در VM واقعی بررسی کن؛ صرفاً تغییر یک خط config کافی نیست.

قبل از محدود کردن root/password یا پورت، حساب sudo جایگزین و اتصال مستقل با روش جدید باید آزمایش شود. نشست فعلی یا وجود یک کلید به تنهایی دلیل کافی نیست. در تغییر پورت، ابتدا rule جدید، سپس listener و تست مستقل و فقط بعد از commit حذف rule/port قبلی. در صورت نبود مسیر بازیابی، حالت دستی؛ هیچ flag عمومی `--force` نباید این guard را دور بزند. عدم نیاز به X11، agent forwarding و TCP forwarding را per workload بسنج. crypto policy vendor را حفظ کن.

### 9.2. شبکه، Docker و دسترسی دیتابیس

مدل معمول وب‌سرور: TCP 80/443 عمومی، SSH محدود به محدوده تأییدشده، MySQL/MariaDB 3306، PostgreSQL 5432، Redis/Valkey 6379، MongoDB 27017 و PHP-FPM 9000 معمولاً private. پورت‌های اضافی مانند MQTT، Reverb/WebSocket، DNS، mail، VPN یا health check ممکن است عمداً باز باشند؛ هر listener ناشناخته finding است نه دلیل بستن خودکار.

UFW به تنهایی تضمین مسدود شدن published ports Docker نیست. backend واقعی Docker و packet path، `DOCKER-USER` فقط در سناریوی iptables مرتبط، nftables و integration با firewalld را جداگانه بررسی کن. به chainهای مدیریت‌شده Docker دست نزن و firewalling آن را خاموش نکن. Docker، Kubernetes، VPN، bridge و routed subnet ممکن است IP forwarding و تنظیمات ویژه را لازم داشته باشند. با IPv6 همان دقت IPv4 رفتار کن. قبل/بعد، snapshot شبکه و تست دسترسی از نقطه مجاز انجام شود. تست local فقط local reachability را تأیید می‌کند، نه exposure واقعی اینترنت.

### 9.3. Laravel و سرورهای وب Production

Detect نصب‌های متعدد، symlink `current` و release directory، staging/beta و production، PHP-FPM pools و نسخه‌های PHP، web root `public`، `storage` و `bootstrap/cache`، فایل‌های محیطی و Git، upload directory و PHP execution، queue/Horizon/Reverb، Cron/Scheduler، admin endpoints، proxy header trust و log files. به symlink deployment یا ownership release دست نزن. `.env` فقط با parser محدود و allowlist کلیدهای غیرحساس مانند APP_DEBUG/APP_ENV بررسی شود؛ سایر مقادیر هرگز به report یا log نروند و فایل کامل export نشود. Config cache و environment واقعی می‌تواند با فایل .env متفاوت باشد؛ اگر وضعیت مؤثر قابل اثبات نبود Unknown گزارش شود. روی پروژه untrusted فرمان `php artisan` یا Composer اجرا نکن.

تست سلامت می‌تواند URLهای explicitly configured توسط مدیر، با timeout، HTTPS verification و method مناسب را استفاده کند. وضعیت قبل و بعد، کد پاسخ، اتصال PHP-FPM، Redis و DB با credential موجود و روش read-only مجاز را در صورت ارائه کاربر بسنج؛ secrets را به CLI args نده. بدون credential، auth-sensitive controls را Manual Review/Unknown علامت بزن. `nginx -t`، `apachectl configtest` یا validator واقعی Caddy و PHP-FPM با نسخه و config path مناسب. Reload فقط پس از اعتبارسنجی، در حد پشتیبانی سرویس؛ restart و maintenance window با approval مستقل. وضعیت سلامت نامعلوم یا از قبل خراب، تغییر مرتبط را مسدود کند.

### 9.4. پشتیبانی امنیتی برای سرورهای ایران

Audit و Plan اصلی در حالت offline قابل انجام باشد؛ نتیجه درباره CVE/patch از روی cache قدیمی قطعی نیست و باید timestamp/freshness داشته باشد. برای هر probe شبکه opt-in و allowlist endpoint، timeout کوتاه، retry محدود و عدم نیاز به GitHub در runtime. عدم دسترسی به شبکه بین‌الملل به معنی ناامن یا سالم بودن مخزن نیست. mirrorهای موجود را فقط از نظر reachability و signature/metadata بررسی کن؛ تغییر DNS، mirror و route بخشی از هاردنینگ خودکار نیست.

بسته انتشار، checksum، detached signature و کلید اعتماد از مسیر مستقل، در قالب فایل قابل انتقال به سرور ارائه شود. Policy bundle اختیاری signed و versioned باشد؛ update دستی، offline import و expiration/freshness روشن. TLS verification، package signature و metadata expiry هرگز برای رفع محدودیت شبکه غیرفعال نشوند؛ استفاده از `trusted=yes`, `--allow-unauthenticated`, `curl -k`, disable GPG checks و `curl | bash` ممنوع. هیچ وابستگی اجباری به سرویس خارجی یا اشتراک تجاری ایجاد نشود. در صورت محدودیت شبکه، اطلاعات قدیمی به عنوان Unknown/Stale گزارش شود. HTTPS/DNS diagnostic اختیاری است، نه سیستم مدیریت اینترنت یا mirror عمومی.

## 10. چرخه اجرای امن و Transaction Engine

```text
Discover -> Audit -> Plan -> Review -> Preflight -> Backup
  -> Apply actions -> Verify -> Confirm / Commit -> Re-audit
                       |           |
                       +-----------+--> Rollback / Manual recovery
```

### 10.1. Audit / Plan

Audit به صورت read-only نسبت به تنظیمات سیستم باشد. نوشتن گزارش در مسیر اعلام‌شده خود ابزار اختیاری است؛ حتی refresh مخزن، نصب ابزار یا تغییر runtime در Audit ممنوع. دستورهای read-only قابل اعتماد از adapter اجرا شوند؛ audit با user عادی اجرا شود و داده‌های غیرقابل دسترس Unknown/permission-denied. Full audit با sudo اختیاری و واضح باشد. Plan فقط diff، actions، dependencies، preflight، impact، expected health check، rollback type، exclusions و تخمین نیاز به restart/reboot را نمایش دهد. Plan به host fingerprint، timestamp، TTL، policy version، precondition hashes و identity rule handler وابسته باشد. Host identity خام در گزارش اشتراکی افشا نشود. در صورت drift، stale plan یا policy change، Apply متوقف و Plan جدید ساخته شود.

### 10.2. Privilege و امنیت executor

TUI و CLI معمولی root نباشند مگر کاربر صریحاً از sudo استفاده کند؛ privileged operations تنها در Apply/Recovery با مجوز کافی. از SUID، world-writable socket، daemon root یا sudoers خودکار استفاده نکن. Root executor نباید Plan یا policy کاربر عادی را به‌عنوان فرمان قابل اجرا بپذیرد: ورودی untrusted با schema strict و سقف اندازه بررسی، از policy trusted و inventory جاری Plan بازسازی/اعتبارسنجی، digest مجدد کنترل و تأیید شود. hash به تنهایی احراز اصالت نیست؛ فایل‌های تراکنش و Plan قابل Apply تحت مالکیت root و mode امن ذخیره شوند. محتوای arbitrary script/plugin/command ممنوع است.

از `exec.CommandContext` با args جدا، executable allowlisted و absolute path معتبر، محیط محدود، PATH امن و locale انگلیسی استفاده کن. `sh -c`, `bash -c`, `eval`, shell interpolation و trust به PATH کاربر ممنوع. stdin/credential را کنترل کن؛ secrets در args، log و environment dump نروند. stdout/stderr bounded، ANSI/control sequences و untrusted output برای ترمینال sanitize شوند. cancellation، timeout و process group cleanup بررسی شود؛ اگر فرزند process خارج از کنترل است ادعای موفقیت نکن.

### 10.3. Backup و atomic changes

در `/var/lib/hardenora/transactions/<id>/` با mode 0700 و فایل‌های 0600، backup هر فایل/تغییر، manifest، hashes، permission، uid/gid، ACL، xattrs، SELinux context و نوع symlink مورد انتظار ثبت شود؛ metadata از فایل محرمانه نیز محرمانه است. پیش از تغییر، check free space و write-test روی state directory. path traversal، symlink race و TOCTOU با عملیات امن dirfd/no-follow و revalidation کنترل شوند. symlink قانونی فقط با policy صریح و هدف trusted؛ از دنبال کردن symlink ناشناس خودداری کن. برای فایل‌سیستم پشتیبان، atomic temp-file در همان directory، fsync، rename و sync directory؛ metadata لازم حفظ شود. روی فایل‌های managed توسط config management، cloud-init، immutable یا فایل shared بدون قرارداد، تغییر خودکار ممنوع. فایل اصلی را با نسخه stale بازنویسی نکن.

Journal پایدار قبل/بعد هر action؛ وضعیت‌های `planned`, `prepared`, `applying`, `verifying`, `awaiting_confirmation`, `committed`, `rolling_back`, `rolled_back`, `recovery_required`, `failed`. قفل host-wide و resource locks؛ فقط یک تراکنش تغییر در هر host. crash recovery باید action انجام‌شده/ناتمام را reconcile کند، نه blind replay. قبل از Apply دوباره precondition check شود؛ rollback فقط تغییرات همان transaction و owned resources را برگرداند و به تغییرات بعدی مدیر آسیب نزند.

### 10.4. SSH/firewall recovery و تأیید مستقل

برای تغییر access-sensitive، rollback watchdog خارج از process و نشست SSH، در مکانیزم native init و state پایدار ثبت و تست شود؛ مثال systemd service/timer مناسب با recovery پس از reboot، نه صرفاً goroutine یا transient timer وابسته به نشست. فایل backup، ابزار recovery و مسیرهای لازم باید مستقل و پیش از اعمال تغییر قابل اجرا باشند. اگر watchdog، OOB console یا مسیر مستقل تأیید فراهم نیست، Apply مربوطه ممنوع. برای OpenRC یا init ناشناخته، تا پیاده‌سازی و تست recovery معادل، فقط Audit/Manual.

پس از Apply، نشست مستقل جدید با روش مورد انتظار، دسترسی sudo و listener/firewall مؤثر آزمایش شود. مدیر از همان نشست جدید با `hardenora confirm <transaction-id>` (guard و identity لازم) یا health verification خارجی مجاز، تغییر را تأیید کند. Cancel یا timeout باعث rollback ترتیبی شود؛ watchdog و confirm با lock اتمیک race-free هماهنگ شوند. `--yes` و non-interactive حق bypass access recovery ندارند. old port/path تا تأیید مستقل حفظ شود. عدم تأیید یا سلامت نامعلوم نباید به `committed` تبدیل شود.

### 10.5. Rollback و محدودیت‌ها

برای actionهای reversible، reverse dependency order، restore config + metadata + runtime state، validator و health check دوباره. اگر drift خارجی رخ داده، بازیابی کورکورانه ممنوع و manual recovery با evidence. برای changeهای غیرقابل بازگشت مثل package upgrade، DB migration، تغییر رمز، reboot/bootloader، disk encryption و حذف داده، `Manual Review` و خارج از Apply پیش‌فرض. ابزار مسئول backup دیتابیس و snapshot provider نیست؛ نیاز به snapshot/console را به مدیر اطلاع بده. از عبارت `Rollback successful` فقط پس از بررسی عملی استفاده کن. در صورت شکست rollback، واضح `Recovery required` با دستورالعمل متناسب و بدون پنهان کردن خطا. Uninstall نباید تنظیمات امنیتی را خودکار برگرداند یا backupها را پاک کند.

## 11. طراحی TUI انگلیسی و UX

هدف: رابط حرفه‌ای، سریع، خوانا در SSH، keyboard-first، بدون نیاز به mouse، Nerd Font یا Unicode خاص. از Bubble Tea Model/Update/View و پیام‌های typed استفاده شود. عملیات طولانی در Cmd/worker با context، رویداد progress واقعی و قابلیت cancel ایمن انجام شوند. Render نباید I/O یا اجرای command داشته باشد. قابلیت‌ها در CLI و TUI مشترک باشند.

```text
+---------------------------------------------------------------------+
| HARDENORA   v0.x   | Linux Server Security                         |
| Ubuntu 24.04 LTS   | amd64 | Support: Audit only | Mode: Read-only   |
+----------------------+----------------------------------------------+
| MAIN MENU            | SECURITY OVERVIEW                            |
| > Overview           | Last audit: Not run                          |
|   Security Audit     | Critical findings: Unknown                   |
|   Findings           | High findings: Unknown                       |
|   Profiles & Roles   | Coverage: Not evaluated                      |
|   Hardening Plan     | Active profile: Balanced                     |
|   Apply & Verify     | Workload roles: Web, Laravel                 |
|   Recovery           | Connectivity: Offline                        |
|   Reports & History  | Active transaction: None                     |
|   Settings & Help    |                                              |
+----------------------+----------------------------------------------+
| Up/Down Move | Enter Select | Tab Focus | ? Help | q Quit            |
+---------------------------------------------------------------------+
```

این صفحه صرفاً نمونه طراحی است؛ وضعیت Verified در محصول واقعی فقط پس از تست نمایش داده شود. قبل از audit امتیاز یا تعداد finding ساختگی نمایش نده.

| صفحه | عملکرد واقعی |
|---|---|
| Overview | اطلاعات host، privileges، support، mode، profile، coverage، last audit، active transaction |
| Security Audit | انتخاب categories، quick/full audit، progress، cancel، نتیجه و خطا |
| Findings | فیلتر severity/category/status، evidence redacted، remediation risk، references و manual/exception |
| Profiles & Roles | انتخاب severity profile مستقل از role، scope، exclusions و preview |
| Hardening Plan | diff امن، actions، blockers، conflict، prerequisites، نیاز reload/reboot، rollback readiness |
| Apply & Verify | تأیید صریح plan digest، approval مرحله‌ای، progress واقعی، validation و confirmation |
| Recovery | لیست تراکنش‌ها، status، بررسی backup، rollback plan و manual recovery |
| Reports & History | compare auditها، export JSON/text/HTML اختیاری، history و retention |
| Settings & Help | theme، no-color، offline، output، help، نسخه و documentation |

TUI باید حداقل ترمینال 80x24 را پوشش دهد، resize و narrow fallback داشته باشد، حالت `TERM=dumb`/non-TTY به CLI برگردد و در خروج عادی/خطا terminal state را restore کند. theme dark/light، ANSI 16/256/truecolor detection، NO_COLOR و `--no-color`، علامت متنی کنار رنگ (`PASS`, `FAIL`, `WARN`) و ASCII fallback. Esc/back، Tab/Shift+Tab، arrow keys، Enter، Space، `/` search، `?` help و q. در حال Apply، خروج فقط با توضیح state و cancel safe؛ force termination یا Ctrl+C منجر به recovery journal شود. بدون انیمیشن سنگین؛ UI نباید CPU مصرفی قابل توجه در idle داشته باشد. Clipboard و OSC escape برای داده حساس ممنوع.

## 12. قرارداد CLI و automation

فرمان‌های هدف زیر باید مرحله‌ای پیاده شوند؛ مستندات help قابلیت ناقص را از واقعی جدا کند. اجرای بدون args در TTY منو، در non-TTY خروجی help و بدون انتظار input. همه flags انگلیسی.

```bash
hardenora
hardenora --help
hardenora version --format json
hardenora doctor --format json
hardenora audit --profile balanced --role web --role laravel --offline
sudo hardenora audit --profile balanced --role web --role laravel --offline --format json
hardenora audit --category ssh --category firewall --format text
hardenora rules list --category ssh
hardenora rules show SSH-001
hardenora profiles list
hardenora profiles show balanced
hardenora plan --profile balanced --role web --role laravel --offline --output ./plan.json
sudo hardenora apply --plan ./plan.json
sudo hardenora apply --plan ./plan.json --dry-run
sudo hardenora confirm <transaction-id>
sudo hardenora verify --transaction <transaction-id>
sudo hardenora rollback <transaction-id> --dry-run
sudo hardenora rollback <transaction-id>
hardenora history list
hardenora report export <audit-id> --format json --output ./report.json
hardenora report compare <audit-id-before> <audit-id-after>
hardenora config validate --file ./policy.yaml
hardenora policy verify ./policy-bundle.tar.gz
```

این‌ها API پیشنهادی‌اند؛ مثلاً plan غیرprivileged فقط preview است و executor root باید آن را از سیاست trusted و inventory جاری دوباره بسازد و تأیید کند. `apply --dry-run` هرگز تغییر سیستم یا آماده‌سازی تغییر privileged انجام ندهد. `--non-interactive` فقط برای Audit/Plan و Apply کم‌ریسک با `--yes` و allowlist صریح action/rule و plan تأییدشده؛ هیچ guard پرریسکی bypass نشود. `--format json` فقط JSON schema-versioned در stdout؛ diagnostics در stderr. `--offline`, `--no-color`, `--timeout`, `--profile`, `--role`, `--category` و output paths معتبر. `--network-check` اختیاری با allowlist؛ offline اولویت دارد. CLI exit codes مستند و ثابت:

| Code | Meaning |
|---:|---|
| 0 | Completed successfully (audit may contain findings) |
| 2 | Invalid usage or configuration |
| 3 | Requested operation is unsupported |
| 4 | Audit incomplete or required evidence unavailable |
| 5 | Findings threshold exceeded when explicitly requested |
| 6 | Preflight or plan validation failed |
| 7 | Apply failed; rollback verified |
| 8 | Recovery required or rollback failed |
| 9 | Transaction busy, expired or awaiting confirmation |
| 130 | Interrupted (unless a more important recovery state applies) |

## 13. گزارش‌ها، امتیاز، ذخیره‌سازی و حریم خصوصی

Report JSON دارای schema_version، tool_version، policy_version/hash، timestamp UTC، audit_id، sanitized host info، profile/roles، rules_total، evaluated، statuses، severity totals، coverage، findings، exceptions، source freshness و transaction reference. Text report و optional HTML static با escaping امن، بدون JS خارجی یا asset خارجی؛ CSV/SARIF در فاز بعد در صورت نیاز. Diff audit قبل/بعد و drift configuration نشان داده شود.

شاخص Hardenora صرفاً یک heuristic شفاف است: `sum(weights of passed evaluated rules) / sum(weights of pass + fail evaluated rules) * 100` با وزن‌های Critical=8, High=5, Medium=3, Low=1, Info=0. وضعیت Warning/Unknown/Error/Skipped/Manual Review/Excepted خارج از صورت و مخرج و جداگانه نمایش داده شود؛ coverage = قواعد Pass/Fail تقسیم بر قواعد applicable یا potentially applicable (بدون Not Applicable). اگر مخرج صفر، `N/A`، و coverage پایین با هشدار مشخص. score حتی 100 به معنای امنیت کامل، CIS certification یا نبود آسیب‌پذیری نیست. Critical finding همیشه مستقل از score برجسته شود. از مقایسه score دو profile یا نسخه rule متفاوت بدون هشدار خودداری کن.

مسیرهای پیشنهادی Linux: `/etc/hardenora/` برای سیاست trusted، `/var/lib/hardenora/` برای state، `/var/log/hardenora/` برای log، `/run/lock/hardenora/` برای lock؛ حالت عادی کاربر با مسیر XDG مناسب و جدا از root. دسترسی state خصوصی، retention قابل تنظیم با پیش‌نمایش، عدم purge backup فعال، secure handling برای فایل‌های secret. لاگ structured UTC، audit/action/transaction ID، result، duration، exit code و summary redacted. never log passwords, tokens, private keys, full `.env`, authentication hashes, credentials or sensitive command output. Export پیش‌فرض اطلاعات هویتی و IP و مسیر حساس را تا حد لازم redact کند؛ export کامل جداگانه و هشدار. بدون telemetry، analytics یا ارسال report به خارج. آرشیو و گزارش در میزبان compromise شده اثبات عدم دستکاری نیستند.

## 14. مواردی که نباید در Balanced خودکار انجام شوند

- flush/reset فایروال، تغییر default outbound به deny، غیرفعال کردن IPv6/ICMP/IP forwarding، یا قطع پورت ناشناخته؛
- خاموش کردن SSH/password/root login بدون تست و recovery، تغییر SSH port یا PAM و sudo بدون guard؛
- حذف کاربران، keyها، سرویس‌ها، packageها، logها، containerها یا volumeها؛
- تغییر fstab، noexec گسترده، partition، swap، GRUB، disk encryption، kernel module blacklist یا MAC enforcement سراسری؛
- upgrade/reboot خودکار، database credential/schema changes، تغییر config app، اجرای migration، Composer یا deployment؛
- تغییر DNS/NTP/route بدون نیاز و approval؛ HSTS preload، WAF سخت‌گیرانه، TLS/FIPS policy جدید بدون ارزیابی؛
- disable_functions گسترده PHP، blanket chmod/chown، تغییر symlinkهای deployment و restore کردن secrets از منبع غیرقابل اعتماد؛
- نصب agent شخص ثالث بدون درخواست، اجرای shell از اینترنت یا policy bundle دارای کد؛
- تغییر سیستم تحت ادعای `fix all` یا `100% secure`.

در تمام این موارد، finding + rationale + گزینه manual/guarded و prerequisites مناسب ارائه شود. گزینه کاربر نباید invariantهای امنیتی را خنثی کند.

## 15. تست، QA و معیارهای پذیرش

### تست‌های واحد و parser

`go test ./...`، `go test -race ./...` روی runner سازگار، `go vet ./...`، gofmt، lint و govulncheck. Fixtureهای واقعی/پاک‌سازی‌شده برای os-release، SSH Include/Match، systemd socket، firewall JSON/text، sysctl، ACL، package status، configs چندنسخه‌ای و container network. Fuzz parserها، untrusted ANSI/Unicode، YAML unknown fields، duplicate keys، oversize، path traversal، symlink/TOCTOU، invalid CIDR و command injection. تست negative: permission denied، missing dependency، partial output، timeout، malformed config، drift، stale plan و unknown OS. تست coverage برای engine، policy، runner و recovery حداقل هدف 80% line coverage به همراه تست سناریو؛ عدد به تنهایی کافی نیست.

### تست integration و VM

تست container برای parser، package adapter و build مفید است اما برای host hardening کافی نیست. VM disposable با init واقعی، kernel، firewall، networking و SSH لازم است. P0 matrix: Ubuntu 22.04/24.04/26.04 × amd64/arm64، قبل از ادعای Verified. Runner ARM64 واقعی یا VM مناسب با گزارش نوع اجرا؛ emulation محدود معادل تأیید سخت‌افزار نیست. P1/P2 طبق matrix به صورت incremental. CI باید موارد untested را ثبت کند. سناریوها:

- fresh server و existing web host با Nginx، PHP-FPM، Laravel-like workload، DB و Redis؛ وجود سرویس‌های همزمان و custom config؛
- Docker published ports و UFW/firewalld/nftables، IPv6، VPN/routed subnet، SSH custom port و socket activation؛
- حفظ login، HTTP/HTTPS health و DB connectivity قبل/بعد از Apply؛ rollback واقعی پس از قطع اتصال و watchdog timeout؛
- reboot/crash/SIGKILL در هر checkpoint، disk full، lock contention، partial Apply، failure of validation و failure of rollback؛
- Idempotency: بار دوم همان profile و host بدون drift باید zero effective changes تولید کند؛
- audit در user عادی و root، read-only invariants، offline network block، missing utilities، slow host، EOL و unsupported OS؛
- TUI 80x24، resize، SSH PTY، NO_COLOR، dumb terminal، Ctrl+C، non-TTY، redaction و عدم تولید حروف فارسی در UI/CLI.

### بودجه عملکرد پیشنهادی اولیه

روی VM مرجع 2 vCPU/1 GiB RAM با Ubuntu 24.04 و workload پایه، idle TUI RSS هدف حداکثر 40 MiB، audit core RSS هدف حداکثر 100 MiB، CPU idle کمتر از 1% به‌صورت میانگین، quick audit هدف کمتر از 30s در شرایط آفلاین عادی و بدون full filesystem scan، artifact فشرده هدف کمتر از 15 MiB به ازای معماری. این‌ها بودجه‌های قابل اندازه‌گیری پیشنهادی‌اند نه تضمین؛ روش benchmark، نسخه، سخت‌افزار، workload و نتیجه واقعی ثبت شود. امنیت و correctness بر رسیدن به عدد مقدم است؛ full audit/IO-intensive checks به صورت انتخابی و bounded اجرا شوند.

### Definition of Done برای هر Rule

1. مرجع معتبر، دلیل، ریسک و applicability دقیق دارد.
2. Audit قابل تکرار، status صحیح و evidence redacted دارد.
3. handler Apply فقط در صورت support مشخص، با guard، diff و preflight است؛ در غیر این صورت Audit only.
4. validation عملی و rollback متناسب یا manual-only وجود دارد.
5. unit/negative/idempotency tests و در صورت تغییر میزبان، VM test مرتبط موفق‌اند.
6. مستندات و compatibility status، help و پیام انگلیسی هماهنگ‌اند.

**Release gate:** هیچ P0 Apply پرریسک بدون تست VM و access recovery؛ هیچ finding ساختگی؛ no known unmitigated critical dependency vulnerability برای مسیرهای قابل بهره‌برداری (یافته حل‌نشده و پذیرش ریسک جدا ثبت شود)؛ گزارش coverage، test failures و محدودیت‌ها واقعی. اگر test infrastructure موجود نیست، Release باید pre-release/Audit-only و وضعیت دقیق منتشر شود.

## 16. CI/CD، انتشار و نصب امن

GitHub Actions با حداقل permissions، token محدود، third-party Actions با SHA کامل pin و بررسی license؛ secrets فقط در workflow trusted و protected release environment. روی PR untrusted هیچ secret یا runner privileged مشترک قرار نگیرد. Pipeline:

1. Pull Request: format/lint/vet/unit/race/fuzz smoke، schema، language test، govulncheck و dependency/secret scan.
2. Main: build Linux amd64/arm64، integration tests، report artifacts، reproducibility check در صورت امکان.
3. Scheduled: VM matrix و audit وابستگی‌ها؛ گزارش شکست‌ها، بدون release خودکار ناامن.
4. Version tag یا manual release تأییدشده: SemVer، CHANGELOG، archives، checksum SHA-256، detached signature، SBOM SPDX یا CycloneDX و provenance. Release stable تنها پس از gates. Version/commit/build info در CLI. انتشار pre-release واضح؛ عدم استفاده از tag متحرک برای install script.

خروجی نمونه `hardenora_<version>_linux_amd64.tar.gz` و `hardenora_<version>_linux_arm64.tar.gz` به همراه `SHA256SUMS` و signature. نصب دستی برای ایران: انتقال binary، manifest و signature از مسیر trusted؛ اعتبارسنجی signature با public key از کانال مستقل و سپس checksum و install. نمونه بعد از تأیید واقعی فایل:

```bash
sudo install -o root -g root -m 0755 ./hardenora /usr/local/bin/hardenora
hardenora version
hardenora doctor
hardenora
```

Installer اختیاری، صریح، idempotent، بدون تغییر تنظیمات امنیتی، بدون اجرای `curl | sh`، نسخه قابل انتخاب و arch/distro detect. `.deb` و `.rpm` در فاز بعد؛ package نصب نباید در postinst میزبان را harden کند. Policy bundle signed اختیاری، بررسی version/schema/digest و جلوگیری از replay ناخواسته؛ فقط metadata و handler IDs ثبت‌شده، no executable payload. Auto-update disabled؛ upgrade binary در transaction فعال ممنوع. Uninstall با حفظ state و backup مگر purge جداگانه با approval؛ حذف ابزار به معنای rollback نیست.

## 17. نقشه راه و خروجی مورد انتظار Agent

ترتیب توسعه عمداً کوچک و قابل تست است. از commit بزرگ یا ساخت ده‌ها ماژول ناقص به عنوان محصول نهایی خودداری کن.

| Milestone | تحویل واقعی | Gate |
|---|---|---|
| 0.1.0-dev | repository bootstrap، ADR، CLI version/doctor، OS inventory، Bubble Tea shell با منوهای وضعیت‌دار و Audit host اولیه | build و unit tests؛ هیچ تغییر host |
| 0.2.0-dev | Rule catalog، policy schema، Audit accounts/SSH/firewall/packages، report JSON/text و Findings TUI | fixture tests، status واقعی، offline و English-only |
| 0.3.0-dev | Plan، typed actions، state journal، backup/restore، dry-run، privileged executor با fake FS و VM | failure injection، drift، idempotency و recovery tests |
| 0.4.0-alpha | کنترل‌های محدود reversible Ubuntu، SSH/firewall فقط پس از watchdog و tests | سه Ubuntu؛ هر tuple untested به‌صورت Audit only |
| 0.5.0-alpha | service/web/PHP/Laravel/DB audit، workload roles، Docker network audit؛ Apply کم‌ریسک تأییدشده | سناریوهای Production-like، عدم قطع وب |
| 0.6.0-beta | Ubuntu matrix کامل، گزارش قبل/بعد، offline signed artifacts، docs و hardening rules validated | AMD64/ARM64 VM gates و security review |
| 1.0.0 | نسخه پایدار Ubuntu فقط در سطح rules/versions تأییدشده | تمام release gates؛ documentation و recovery guide |
| 1.x | Debian/RHEL/Rocky/Alma، سپس SUSE/Amazon/Fedora/Oracle/CentOS؛ Alpine و دیگران تدریجی | per-platform gates؛ broad generic audit قبل از Apply |

پشتیبانی Generic Audit و inventory سایر خانواده‌ها می‌تواند از 0.1 وجود داشته باشد. هیچ تاریخ قطعی انتشار یا پشتیبانی کامل همه توزیع‌ها بدون منابع و تست وعده داده نشود. اگر مالک اولویت دیگری تعیین کرد ADR و roadmap را با دلیل به‌روز کن.

## 18. دستور کار Agent در هر مرحله

1. ابتدا کل ریپازیتوری موجود، git status، فایل‌های دستورالعمل و tests را بخوان؛ چیزی را بی‌دلیل پاک یا بازنویسی نکن. اگر ریپازیتوری خالی است، scaffold حداقلی ایجاد کن. هیچ push، release عمومی یا تغییر تنظیمات remote بدون مجوز مالک.
2. منابع مرحله را از URLهای رسمی بررسی کن؛ نسخه‌ها و مجوزها را ثبت و معماری/تصمیم مهم را در ADR بنویس. dependencyهای ناامن یا deprecated را انتخاب نکن. نام module واقعی را از remote/مالک تعیین کن؛ نام حساب GitHub حدس نزن.
3. قبل از توسعه، به فارسی توضیح بده در این مرحله چه چیزهایی تغییر می‌کند، چه ریسکی دارد و معیار پذیرش چیست. در تصمیم ایمن و قابل بازگشت مستقل عمل کن؛ در تغییر پرریسک، irreversible، نیازمند secrets یا تعیین policy واقعی سرور از مالک تأیید بگیر.
4. یک vertical slice واقعی (از CLI/TUI تا engine و test) پیاده کن. هیچ placeholder را success نشان نده. refactor را به نیاز واقعی محدود کن و tests همراه feature اضافه کن.
5. دستورات `go fmt`/`gofmt`، `go vet`، `go test`، build و checks مرحله را واقعاً اجرا کن؛ فقط موارد اجراشده و خروجی واقعی را گزارش کن. اگر VM runner یا ابزار در محیط Agent موجود نیست، صریح بگو و قابلیت را Verified نکن.
6. README فارسی را برای مالک غیر Go به‌روزرسانی کن: نصب toolchain روی سیستم توسعه، build، اجرای local audit، VM test، نصب signed binary، استفاده CLI/TUI، rollback و uninstall. روی سرور production نصب Go لازم نباشد.
7. در پایان هر مرحله، گزارش فارسی شامل نسخه، خلاصه تغییرات، فایل‌های مهم، قواعد جدید، دستورات قابل کپی، خروجی تست، وضعیت support، limitations، security risks و next milestone ارائه کن. اگر امکان اجرای command نبود، نگوی «تست موفق بود»؛ دستور موردنیاز را بده.

### اولین کار اجرایی پس از دریافت سند

فقط milestone `0.1.0-dev` را به‌عنوان اولین vertical slice انجام بده، اما معماری و interfaces را با مراحل بعد سازگار کن. ابتدا research و ADR مربوط به Go/TUI/license/platform/privilege، سپس `go.mod`، CLI version/help/doctor و inventory واقعی read-only، تست parser و TUI Overview با English-only، سپس CI build/test و README فارسی/انگلیسی. حداقل دستورات قابل اجرا:

```bash
go build -o ./bin/hardenora ./cmd/hardenora
./bin/hardenora version
./bin/hardenora doctor
./bin/hardenora doctor --format json
./bin/hardenora

go test ./...
go vet ./...
```

Agent باید بدون نیاز به دانش Go مالک، توضیح دهد چگونه این دستورات روی سیستم توسعه اجرا شوند. در milestone اول، هیچ تغییر SSH، firewall، packages یا sysctl واقعی انجام نده. اگر Audit یک دسته هنوز وجود ندارد، آن را `Not implemented` اعلام کن. هدف از سند، شروع کنترل‌شده پروژه و ادامه واقعی مراحل است، نه پیاده‌سازی ناقص همه چیز در یک بار.

## 19. منابع اصلی (بازبینی مجدد در زمان توسعه)

- Lynis source / README / license: https://github.com/CISOfy/lynis
- Lynis audit implementation: https://github.com/CISOfy/lynis/blob/master/lynis
- DevSec hardening: https://github.com/dev-sec/ansible-collection-hardening
- DevSec baseline: https://github.com/dev-sec/linux-baseline
- ComplianceAsCode: https://github.com/ComplianceAsCode/content
- OpenSCAP: https://github.com/OpenSCAP/openscap
- Ansible Lockdown: https://github.com/ansible-lockdown
- CIS Benchmarks and terms: https://www.cisecurity.org/cis-benchmarks
- Ubuntu Security Guide: https://documentation.ubuntu.com/security/compliance/usg/
- Ubuntu profile customization: https://documentation.ubuntu.com/security/compliance/usg/cis-customize/
- Red Hat Security Hardening: https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html-single/security_hardening/security_hardening
- OpenSSH config and validation: https://man.openbsd.org/sshd_config — https://man.openbsd.org/sshd
- Docker packet filtering: https://docs.docker.com/engine/network/packet-filtering-firewalls/
- Docker rootless: https://docs.docker.com/engine/security/rootless/
- Bubble Tea: https://github.com/charmbracelet/bubbletea
- Bubbles: https://github.com/charmbracelet/bubbles
- Lip Gloss: https://github.com/charmbracelet/lipgloss
- go-tui: https://github.com/grindlemire/go-tui
- Cobra: https://github.com/spf13/cobra
- Go security and vulnerabilities: https://go.dev/doc/security/ — https://go.dev/doc/security/vuln/
- مراجع تکمیلی که Agent باید قبل از استفاده بررسی کند: lifecycle رسمی هر توزیع، man pages نصب‌شده برای نسخه واقعی سرویس‌ها، مستندات vendor درباره package signatures، systemd، nftables، SELinux/AppArmor و مستندات upstream برای Nginx/PHP/Laravel/DB.

**اصل نهایی:** هر تغییر باید با شواهد، دلیل، سطح ریسک، سازگاری و مسیر بازیابی همراه باشد. امنیت و پایداری از تعداد ruleها، ظاهر TUI و سرعت انتشار مهم‌ترند.
