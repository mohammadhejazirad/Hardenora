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

جزئیات فارسی نصب در `docs/INSTALLATION_FA.md` است. وضعیت واقعی توسعه در
`docs/IMPLEMENTATION_STATUS.md` است.
