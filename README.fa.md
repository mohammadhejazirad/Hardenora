# Hardenora

Hardenora ابزار محلی ممیزی و هاردنینگ دفاعی سرور لینوکس است. نسخه فعلی
**0.5.0-alpha** است. این نسخه پایدار، Production Ready، یا دارای گواهی CIS
نیست و هیچ توزیعی Verified اعلام نشده است.

نصب برنامه سرور را هاردن نمی‌کند. Audit و Plan فقط خواندنی هستند. تنها تغییر
خودکاری که Apply می‌تواند انجام دهد، نوشتن فایل
`/etc/sysctl.d/99-hardenora.conf` برای چند sysctl مجاز و کم‌ریسک است. تغییر
SSH، فایروال، پکیج، سرویس و احراز هویت اعمال نمی‌شود.

## ساخت

Go 1.26.10 روی همین محیط برای ساخت استفاده می‌شود (`toolchain` در `go.mod`):

```bash
CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/hardenora ./cmd/hardenora
```

## اجرا

```bash
./bin/hardenora version
./bin/hardenora doctor
./bin/hardenora audit
./bin/hardenora plan --output /tmp/hardenora-plan.json
```

اعمال روی میزبان واقعی فقط با root و فقط بعد از دیدن plan:

```bash
sudo ./bin/hardenora apply --plan /tmp/hardenora-plan.json --yes
sudo ./bin/hardenora rollback TRANSACTION_ID
```

این دستورها را روی لپ‌تاپ توسعه یا سرور production بدون قصد مشخص اجرا نکنید.
تست Apply در این مخزن روی یک فهرست موقت انجام شده، نه روی `/`.

## نصب

هنوز انتشار پایدار و کلید عمومی امضا در مخزن نیست. دستور پیش‌فرض نصب، نسخهٔ
آلفا را بی‌خبر نصب نمی‌کند و با پیام انگلیسی متوقف می‌شود. انتخاب نسخهٔ آزمایشی
باید صریح باشد و بدون امضای معتبر باز هم رد می‌شود.

بازبینی اسکریپت، سپس اجرا:

```bash
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh -o install.sh
sha256sum install.sh
sh install.sh
```

شکل لوله‌ای به هر چه در همان لحظه روی `master` باشد اعتماد می‌کند. بررسی امضا
فقط بعد از شروع همان اسکریپت و فقط با کلید داخل همان نسخه انجام می‌شود:

```bash
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh | bash
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh | bash -s -- --channel prerelease
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh | bash -s -- --version v0.5.0-alpha
```

آفلاین، بدون اتصال به شبکه:

```bash
sh install.sh --offline --bundle ./hardenora-linux-amd64.tar.gz
```

جزئیات فارسی نصب در `docs/INSTALLATION_FA.md` است. وضعیت واقعی توسعه در
`docs/IMPLEMENTATION_STATUS.md` است.
