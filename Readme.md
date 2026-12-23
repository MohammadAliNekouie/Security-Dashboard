# داشبورد مانیتورینگ و امنیت سرور و میکروتیک

سیستم یکپارچه پایش وضعیت سرور لینوکس (Debian / ISPConfig) و روتر میکروتیک (RouterOS 7.5+) شامل اسکریپت جمع‌آوری متریک، داشبورد وب PHP و اسکریپت ارسال متریک از میکروتیک.

---

## اجزای پروژه

| فایل | نقش |
| :--- | :--- |
| `collector.py` | اسکریپت پایتون (اجرا با دسترسی `root` در `cron`) برای جمع‌آوری وضعیت منابع، سرویس‌ها، فایروال، لاگ وب‌سایت‌ها، وردپرس، SSH و ایمیل و ذخیره در `status.json`. |
| `security.php` | داشبورد وب (با احراز هویت) برای نمایش وضعیت سرور، گراف ۲۴ ساعته منابع، حملات وب/SSH و همچنین دریافت و نمایش متریک‌های امنیتی میکروتیک در MariaDB. |
| `send-security-metrics-v2-fixed.rsc` | اسکریپت RouterOS برای ارسال متریک‌های روتر، ترافیک اینترفیس‌ها، کلاینت‌ها و رویدادهای امنیتی به `security.php`. |

---

## پیش‌نیازها

- **سرور لینوکس:** Debian / Ubuntu (سازگار با ISPConfig)
- **Python 3** (کتابخانه‌های استاندارد؛ بدون نیاز به پکیج خارجی)
- **PHP 7.4 / 8.x** با افزونه `pdo_mysql`
- **MariaDB / MySQL** (برای ذخیره متریک‌ها و رویدادهای میکروتیک)
- **ابزارهای اختیاری روی سرور:** `ufw`، `fail2ban`، `postfix`، `dovecot`، `wp-cli`
- **میکروتیک:** RouterOS نسخه `7.5` به بالا با دسترسی HTTPS به آدرس داشبورد

---

## نصب و راه‌اندازی

### بخش اول: راه‌اندازی روی سرور لینوکس

#### ۱. ساخت دیتابیس در MariaDB / MySQL
وارد محیط MariaDB شوید و دیتابیس و کاربر اختصاصی بسازید:
```sql
CREATE DATABASE c1security CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'security_user'@'127.0.0.1' IDENTIFIED BY 'STRONG_PASSWORD';
GRANT ALL PRIVILEGES ON c1security.* TO 'security_user'@'127.0.0.1';
FLUSH PRIVILEGES;
```
> جداول مورد نیاز (`mikrotik_metrics`، `mikrotik_clients`، `mt_local_v2_reports` و `mt_local_v2_events`) در اولین اجرای `security.php` به صورت خودکار ساخته می‌شوند و داده‌های قدیمی‌تر از **۹۰ روز** به طور خودکار پاک‌سازی می‌شوند.

#### ۲. نصب و تنظیم `collector.py`
فایل `collector.py` را در مسیر دلخواه (مثلاً `/opt/security-monitor/collector.py`) قرار دهید و بخش تنظیمات ابتدای آن را ویرایش کنید:
- `OUT_DIR` و `OUT_FILE`: مسیر ذخیره فایل خروجی (خارج از `public_html`، مثلاً `/var/www/clients/client1/web2/private/status.json`)
- `SITES`: نام دامنه و مسیر `access.log` سایت‌ها
- `SERVICES` و `SERVICE_POLICY`: لیست سرویس‌ها و سطح اهمیت (`required` یا `optional`)
- `WP_SITE_PATHS`: در صورت نیاز، مسیر دستی سایت‌های وردپرس

دسترسی اجرا بدهید و یک بار دستی تست کنید:
```bash
chmod +x /opt/security-monitor/collector.py
python3 /opt/security-monitor/collector.py
```
سپس برای اجرای خودکار هر ۱ دقیقه، آن را به `crontab` کاربر `root` اضافه کنید (`crontab -e`):
```cron
* * * * * /usr/bin/python3 /opt/security-monitor/collector.py >/dev/null 2>&1
```

#### ۳. نصب و تنظیم `security.php`
فایل `security.php` را در ریشه وب‌سایت خود قرار دهید و ثابت‌های ابتدای فایل را ویرایش کنید:
```php
define('ADMIN_USER', 'admin');
define('ADMIN_PASS', 'STRONG_ADMIN_PASSWORD');
define('API_TOKEN', 'STRONG_RANDOM_API_TOKEN');

define('DB_HOST', '127.0.0.1');
define('DB_NAME', 'c1security');
define('DB_USER', 'security_user');
define('DB_PASS', 'STRONG_PASSWORD');
```
همچنین مسیر `$JSON` در فایل `security.php` را دقیقاً برابر با `OUT_FILE` در `collector.py` تنظیم کنید.

> **تاریخچه ۲۴ ساعته منابع:** داشبورد به صورت خودکار داده‌های RAM، CPU و Swap را هر ۵ دقیقه در فایل `resource_history.json` (در کنار `status.json`) ذخیره می‌کند تا گراف ۲۴ ساعته رسم شود.

---

### بخش دوم: راه‌اندازی روی روتر میکروتیک (RouterOS 7.5+)

#### ۱. ویرایش اسکریپت
فایل `send-security-metrics-v2-fixed.rsc` را باز کرده و متغیرهای ابتدای آن را متناسب با سرور و روتر خود تغییر دهید:
- `endpoint`: آدرس کامل `security.php` (مثلاً `https://example.com/security.php`)
- `apiToken`: دقیقاً برابر با `API_TOKEN` در `security.php`
- `primaryWan`: نام اینترفیس اصلی اینترنت (مثلاً `ether1` یا `ether3 - TDLTE`)
- `extraPort`: نام اینترفیس دوم (در صورت وجود)
- `blockList`: نام Address List مربوط به IPهای بلاک‌شده (پیش‌فرض: `blocked_attackers`)

#### ۲. آپلود و اجرای اسکریپت در روتر
فایل `.rsc` را از طریق WinBox (بخش `Files`) یا SCP روی روتر آپلود کنید و در ترمینال روتر دستور زیر را بزنید:
```routeros
/import file-name=send-security-metrics-v2-fixed.rsc
```
برای تست دستی و اطمینان از ارسال موفق به سرور:
```routeros
/system script run send-security-metrics-v2-test
```
> در صورت بروز خطا، لاگ روتر (`/log print`) را بررسی کنید.

#### ۳. زمان‌بندی اجرای خودکار (Scheduler)
برای ارسال خودکار متریک‌ها هر ۱ دقیقه، یک Scheduler در روتر بسازید:
```routeros
/system scheduler add name=send-security-metrics interval=1m on-event="/system script run send-security-metrics-v2-test" start-time=startup
```

---

## امکانات داشبورد

- **منابع سیستم و گراف ۲۴ ساعته:** نمایش لحظه‌ای RAM، Swap، دیسک، Load Average، آپتایم، تعداد هسته‌ها و نمودار خطی چندرنگ ۲۴ ساعته (RAM / CPU / Swap) به همراه جدول پرمصرف‌ترین فرایندها.
- **فایروال و سرویس‌ها:** وضعیت قوانین `ufw`، پورت‌های عمومی باز، وضعیت سرویس‌ها و IPهای بن‌شده در `fail2ban`.
- **حملات SSH و وب:**
  - آمار تلاش‌های ناموفق SSH در ۲۴ ساعت اخیر و کاربران هدف.
  - کارت اختصاصی **۱۰ IP مهاجم برتر وب** (تجمیع حملات وب به تفکیک IP).
- **ایمیل و وب‌سایت‌ها:** آمار ارسال/دریافت/صف ایمیل (Postfix/Dovecot) و خلاصه ۲۰ هزار درخواست آخر سایت‌ها (تعداد درخواست، خطاهای 5xx و درخواست‌های POST).
- **امنیت وردپرس:** بررسی سلامت هسته، فایل‌های مشکوک در `uploads`، و تفکیک حملات (`wp-login.php`، `xmlrpc.php`، `wp-cron.php`، اسکن دایرکتوری و `suspicious_200`).
- **پایش میکروتیک (v2):** نمایش CPU، حافظه آزاد، آپتایم، ترافیک اینترفیس‌ها، کلاینت‌ها و رویدادهای امنیتی روتر.

---

## نکات امنیتی

1. پیش از استفاده در محیط واقعی، حتماً مقادیر پیش‌فرض `ADMIN_PASS`، `API_TOKEN` و `DB_PASS` را تغییر دهید.
2. دسترسی عمومی وب به پوشه `private/` (محل قرارگیری `status.json` و `resource_history.json`) باید مسدود باشد.
3. برای `security.php` حتماً از HTTPS معتبر استفاده کنید تا توکن و اطلاعات ورود رمزنگاری شوند.
