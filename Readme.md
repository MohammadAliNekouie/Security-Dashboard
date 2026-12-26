# داشبورد مانیتورینگ و امنیت سرور و میکروتیک

سیستم یکپارچه پایش وضعیت سرور لینوکس (Debian / ISPConfig) و روتر میکروتیک (RouterOS 7.5+) شامل اسکریپت جمع‌آوری متریک، داشبورد وب PHP و اسکریپت ارسال متریک از میکروتیک.

بخش **شبکه داخلی (MikroTik)** داده را از MariaDB/MySQL می‌خواند و بخش **امنیت سرور (VPS)** از فایل JSON و پایگاه‌دادهٔ تولیدشده به‌وسیلهٔ `collector.py` استفاده می‌کند.

---

## اجزای پروژه

| فایل | نقش |
| :--- | :--- |
| `collector.py` | اسکریپت پایتون (اجرا با دسترسی `root` در `cron`) برای جمع‌آوری وضعیت منابع، سرویس‌ها، فایروال، لاگ وب‌سایت‌ها، وردپرس، SSH و ایمیل و ذخیره در `status.json`، دیتابیس تاریخچه `security_history.db` (نگهداری ۹۰ روزه) و مدیریت `security_baseline.json` و `security_triage.json`. |
| `security.php` | داشبورد وب تک‌فایلی (با احراز هویت) برای نمایش وضعیت سرور، گراف ۲۴ ساعته منابع، حملات وب/SSH، امتیاز سلامت، همبستگی رخدادها، تریاژ (`ack`/`fp`) و همچنین دریافت و نمایش متریک‌های امنیتی میکروتیک در MariaDB. |
| `send-security-metrics-v2-fixed.rsc` | اسکریپت RouterOS (نسخهٔ `v2-fixed`) برای ارسال متریک‌های روتر، ترافیک اینترفیس‌ها، کلاینت‌ها و رویدادهای امنیتی به `security.php`. |

---

## ۱. پیش‌نیازها

- **سرور لینوکس (VPS):** Debian / Ubuntu (سازگار با ISPConfig)
- **Python:** نسخهٔ `3.8` یا جدیدتر (فقط کتابخانه‌های استاندارد؛ بدون نیاز به `pip`)
- **سرور وب و PHP:** PHP `7.4` یا `8.x` (ترجیحاً ۶۴ بیتی) با `PDO`، افزونهٔ `pdo_mysql` و Session فعال + HTTPS با گواهی معتبر
- **دیتابیس:** MariaDB یا MySQL (برای ذخیره متریک‌ها و رویدادهای میکروتیک)
- **ابزارهای اختیاری روی سرور:** `ufw`، `fail2ban`، `postfix`، `dovecot`، `wp-cli`
- **روتر میکروتیک:** RouterOS نسخهٔ `7.5` به بالا؛ روتر باید نام دامنهٔ سرور را Resolve کند، ساعت درست داشته باشد و بتواند زنجیرهٔ گواهی HTTPS را اعتبارسنجی کند.

---

## ۲. امکانات داشبورد

- **منابع سیستم و گراف ۲۴ ساعته:** نمایش لحظه‌ای RAM، Swap، دیسک، Load Average، آپتایم، تعداد هسته‌ها و نمودار خطی چندرنگ ۲۴ ساعته (RAM / CPU / Swap) به همراه جدول پرمصرف‌ترین فرایندها.
- **فایروال و سرویس‌ها:** وضعیت قوانین `ufw`، پورت‌های عمومی باز، وضعیت سرویس‌ها و IPهای بن‌شده در `fail2ban`.
- **حملات SSH و وب:** آمار تلاش‌های ناموفق SSH در ۲۴ ساعت اخیر و کاربران هدف، به همراه کارت **۱۰ IP مهاجم برتر وب**.
- **امتیاز سلامت، همبستگی و تریاژ:** تحلیل ناهنجاری‌ها نسبت به Baseline خودکار یا دستی و امکان ثبت وضعیت رخدادها (`ack` / `fp`).
- **ایمیل و وب‌سایت‌ها:** آمار ارسال/دریافت/صف ایمیل (Postfix/Dovecot) و خلاصهٔ ۲۰ هزار درخواست آخر سایت‌ها (تعداد درخواست، خطاهای 5xx و درخواست‌های POST).
- **امنیت وردپرس:** بررسی سلامت هسته، فایل‌های مشکوک در `uploads`، و تفکیک حملات (`wp-login.php`، `xmlrpc.php`، `wp-cron.php`، اسکن دایرکتوری و `suspicious_200`).
- **پایش میکروتیک (v2):** نمایش CPU، حافظه آزاد، آپتایم، ترافیک اینترفیس‌ها، کلاینت‌ها و رویدادهای امنیتی روتر.

---

## ۳. پشتیبان‌گیری و راه‌اندازی دیتابیس (MariaDB / MySQL)

در نصب موجود، پیش از هر تغییری از `security.php` و دیتابیس نسخهٔ پشتیبان تهیه کنید و فایل پشتیبان را بیرون از ریشهٔ عمومی سایت نگه دارید:

```bash
umask 077
mariadb-dump --single-transaction -h 127.0.0.1 -u security_app -p c1security > c1security-backup.sql
```

### ساخت دیتابیس و کاربر (نصب تازه)

دستورات زیر را با حساب مدیر دیتابیس اجرا کنید (مقدار `REPLACE_WITH_A_STRONG_DB_PASSWORD` را با رمز قوی جایگزین کنید؛ در هاست اشتراکی یا پنل‌هایی مثل ISPConfig، نام دیتابیس و کاربر را از پنل بسازید):

```sql
CREATE DATABASE IF NOT EXISTS `c1security`
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE USER 'security_app'@'127.0.0.1'
  IDENTIFIED BY 'REPLACE_WITH_A_STRONG_DB_PASSWORD';

GRANT SELECT, INSERT, UPDATE, CREATE
  ON `c1security`.* TO 'security_app'@'127.0.0.1';
FLUSH PRIVILEGES;
```

> جداول مورد نیاز (`mikrotik_metrics`، `mikrotik_clients`، `mt_local_v2_reports` و `mt_local_v2_events`) در اولین اجرای `security.php` به‌صورت خودکار ساخته می‌شوند و داده‌های قدیمی‌تر از **۹۰ روز** به طور خودکار پاک‌سازی می‌شوند. برای `CREATE TABLE IF NOT EXISTS`، مجوز `CREATE` لازم است.

برای آزمایش اتصال:

```bash
mariadb -h 127.0.0.1 -u security_app -p c1security -e "SELECT CURRENT_USER(), DATABASE(); SHOW TABLES;"
```

---

## ۴. نصب داشبورد روی وب‌سرور (`security.php`)

۱. بالای فایل `security.php`، ثابت‌های زیر را تنظیم کنید (از مقادیر نمونه استفاده نکنید):

```php
define('ADMIN_USER', 'admin');
define('ADMIN_PASS', 'STRONG_ADMIN_PASSWORD');
define('API_TOKEN', 'STRONG_RANDOM_API_TOKEN'); // نمونه تولید: openssl rand -hex 32

define('DB_HOST', '127.0.0.1');
define('DB_NAME', 'c1security');
define('DB_USER', 'security_app');
define('DB_PASS', 'REPLACE_WITH_A_STRONG_DB_PASSWORD');
```

۲. در صورت دسترسی به PHP خط فرمان، سینتکس فایل را بررسی کنید (`php -l security.php`) و سپس آن را در ریشهٔ وب‌سایت قرار دهید (مثلاً `/var/www/clients/client1/web2/web/security.php`).

۳. **مسیر `private/` و دسترسی وب‌سرور:**
داشبورد مسیر فایل وضعیت را به‌صورت پیش‌فرض از `dirname(__DIR__) . '/private/status.json'` می‌خواند (مثلاً `/var/www/clients/client1/web2/private/status.json`). در همین پوشهٔ `private/` فایل‌های زیر نیز نگهداری می‌شوند:
- `resource_history.json` (تاریخچهٔ ۲۴ ساعتهٔ RAM، CPU و Swap)
- `security_history.db` (دیتابیس SQLite تاریخچهٔ ۹۰ روزه)
- `security_baseline.json` (خط مبنای خودکار/دستی)
- `security_triage.json` (وضعیت تریاژ `ack`/`fp`)

کاربر وب‌سرور (مثلاً `www-data` یا کاربر سایت در ISPConfig مثل `web2`) باید **دسترسی خواندن و نوشتن** در پوشهٔ `private/` داشته باشد تا ثبت تریاژ و ذخیرهٔ Baseline دستی از طریق داشبورد با خطا مواجه نشود.

---

## ۵. نصب و زمان‌بندی `collector.py` روی سرور لینوکس

این اسکریپت مستقل از MikroTik و MariaDB است، با قفل `/run/lock/security-collector.lock` از اجرای هم‌زمان جلوگیری می‌کند و خروجی را به‌صورت اتمی می‌نویسد.

### تطبیق تنظیمات
در ابتدای `collector.py` موارد زیر را با سرور خود هماهنگ کنید:
- `OUT_DIR` و `OUT_FILE`: مسیر پوشهٔ `private/` (خارج از ریشهٔ عمومی وب، هماهنگ با `security.php`)
- `SITES`: نام دامنه‌ها و مسیر `access.log` آن‌ها (مثلاً زیر `/var/log/ispconfig/httpd/`)
- `SERVICES` و `SERVICE_POLICY`: نام سرویس‌های systemd (از جمله نسخهٔ دقیق PHP-FPM) و سطح اهمیت (`required` یا `optional`)
- `WP_SITE_PATHS`: در صورت نیاز، مسیر دستی سایت‌های وردپرس

### نصب و تست دستی

```bash
/usr/bin/python3 --version
sudo install -o root -g root -m 0750 collector.py /usr/local/sbin/security-collector.py
sudo /usr/bin/python3 /usr/local/sbin/security-collector.py
```

بررسی سلامت خروجی و دسترسی خواندن توسط کاربر PHP (در مثال ISPConfig، کاربر `web2`):

```bash
sudo stat -c '%y %U:%G %a %n' /var/www/clients/client1/web2/private/status.json
sudo /usr/bin/python3 -m json.tool /var/www/clients/client1/web2/private/status.json >/dev/null
sudo -u web2 -- test -r /var/www/clients/client1/web2/private/status.json && echo 'Readable by PHP user'
```

### افزودن به Cron
ابتدا کرون‌های موجود را بررسی کنید تا اجرای تکراری نسازید:

```bash
sudo crontab -l | grep -Ei 'collector\.py|status\.json'
```

سپس در `sudo crontab -e` خط زیر را اضافه کنید (اجرا هر ۱ دقیقه):

```cron
* * * * * /usr/bin/python3 /usr/local/sbin/security-collector.py
```

---

## ۶. راه‌اندازی فرستنده روی روتر میکروتیک (RouterOS 7.5+)

### ۱. Import و ویرایش اسکریپت
فایل `send-security-metrics-v2-fixed.rsc` را در **WinBox → Files** آپلود کرده و در ترمینال روتر وارد کنید:

```routeros
/import file-name=send-security-metrics-v2-fixed.rsc
```

در **System → Scripts**، سورس اسکریپت `send-security-metrics-v2-test` را باز کرده و متغیرهای ابتدای آن را تنظیم کنید:
- `endpoint`: آدرس HTTPS کامل `security.php` (مثلاً `https://example.com/security.php`)
- `apiToken`: دقیقاً برابر با `API_TOKEN` در `security.php` (فقط مقدار خط `:local apiToken` را جایگزین کنید)
- `primaryWan`: نام اینترفیس اصلی اینترنت (مثلاً `ether1` یا `ether3 - TDLTE`)
- `extraPort`: نام اینترفیس دوم پایش‌شده (در صورت وجود)
- `blockList`: نام Address List مربوط به IPهای بلاک‌شده (پیش‌فرض: `blocked_attackers`)
- گزینهٔ `check-certificate=yes` را فعال نگه دارید.

### ۲. تست دستی
```routeros
/system script run send-security-metrics-v2-test
```
پاسخ مورد انتظار `{"status":"success","message":"Metrics saved"}` است. در تب **شبکه داخلی** داشبورد روی «به‌روزرسانی» بزنید و ثبت شدن **«آخرین گزارش کامل»** را بررسی کنید. برای محاسبهٔ ترافیک، یک بار دیگر با فاصلهٔ چند دقیقه (حداکثر ۱۵ دقیقه) اجرا کنید.

### ۳. زمان‌بندی خودکار (Scheduler)
پس از تأیید تست دستی، در **System → Scheduler** بررسی کنید که فرستندهٔ تکراری فعال نباشد و سپس زمان‌بندی را اضافه کنید:

```routeros
/system scheduler add name=send-security-metrics-v2 interval=5m on-event=send-security-metrics-v2-test policy=read,test start-time=startup
```

---

## ۷. عیب‌یابی سریع

- **`401 Unauthorized`:** توکن روتر و `API_TOKEN` یکسان نیستند، یا وب‌سرور هدر `X-Auth-Token` را به PHP نمی‌رساند.
- **`500 Telemetry could not be saved` / `1045 Access denied`:** لاگ PHP و دسترسی کاربر دیتابیس را بررسی کنید.
- **خطای TLS در روتر:** ساعت روتر، DNS و زنجیرهٔ گواهی HTTPS را بررسی کنید.
- **`Metrics saved` ولی فقط «گزارش پایه» دیده می‌شود:** مطمئن شوید `send-security-metrics-v2-test` اجرا شده و جدول `mt_local_v2_reports` ردیف جدید دارد.
- **تب VPS خالی است:** مسیر `status.json`، خروجی `collector.py`، لاگ `cron` (`journalctl -u cron`) و دسترسی خواندن کاربر وب‌سرور روی `private/` را بررسی کنید.

---

## ۸. نکات امنیتی

1. پیش از استفاده در محیط واقعی، مقادیر پیش‌فرض `ADMIN_PASS`، `API_TOKEN` و `DB_PASS` را تغییر دهید و آن‌ها را در مخزن کد یا چت ذخیره نکنید.
2. دسترسی عمومی وب به پوشهٔ `private/` (محل قرارگیری `status.json`، `resource_history.json`، `security_history.db`، `security_baseline.json` و `security_triage.json`) باید کاملاً مسدود باشد.
3. برای `security.php` حتماً از HTTPS معتبر استفاده کنید تا توکن و اطلاعات ورود رمزنگاری شوند.
