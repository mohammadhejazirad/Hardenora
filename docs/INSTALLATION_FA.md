# نصب

نصب Hardenora هیچ هاردنینگی انجام نمی‌دهد.

نصب از GitHub Release فقط وقتی انجام می‌شود که کلید عمومی در
`scripts/trust/release-public-key.pem` باشد و امضای `SHA256SUMS` درست باشد.
نسخهٔ پایدار هنوز منتشر نشده است. این دستور آخرین نسخهٔ آزمایشی امضاشده را
از Releases نصب می‌کند:

```bash
curl -fsSL https://raw.githubusercontent.com/mohammadhejazirad/Hardenora/master/scripts/install.sh | bash -s -- --channel prerelease
```

بدون `--channel prerelease` یا `--version` نسخهٔ آلفا نصب نمی‌شود. حالت
آفلاین به شبکه وصل نمی‌شود:

```bash
sh scripts/install.sh --offline --bundle ./hardenora-linux-amd64.tar.gz
```

ساخت محلی، نصب توسعه است و امضای انتشار را بررسی نمی‌کند:

```bash
CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/hardenora ./cmd/hardenora
sh scripts/install.sh ./bin/hardenora
```

برای سرور بدون اینترنت، فایل اجرایی و در صورت وجود `SHA256SUMS` را کپی کنید
و همان اسکریپت را اجرا کنید. اسکریپت معماری، سیستم‌عامل و ELF بودن فایل را
بررسی می‌کند.

حذف:

```bash
sh scripts/uninstall.sh
```

این کار فقط فایل اجرایی را برمی‌دارد. تنظیمات sysctl و پوشه وضعیت پاک
نمی‌شوند. `HARDENORA_PURGE=yes` فقط داده‌های محلی Hardenora را حذف می‌کند و
سیستم را به حالت قبل برنمی‌گرداند.

امضای انتشار بدون کلید پیکربندی‌شده ساخته نمی‌شود. `scripts/sign-release.sh`
در نبود کلید با کد ۲ خارج می‌شود.
