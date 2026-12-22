# نصب و راه‌اندازی داشبورد امنیت VPS ، وردپرس و MikroTik

این راهنما برای نسخهٔ تک‌فایلی `security.php` و فرستندهٔ اصلاح‌شدهٔ RouterOS است. بخش **شبکه داخلی (MikroTik)** داده را از MariaDB/MySQL می‌خواند؛ بخش **امنیت سرور (VPS)** از فایل JSON تولیدشده به‌وسیلهٔ `collector.py` استفاده می‌کند. اگر Collector از قبل درست کار می‌کند، ارتقای بخش MikroTik نیازی به تغییر آن، تم، منطق ورود یا تنظیمات فایروال ندارد.

## ۱. فایل‌ها و پیش‌نیازها

- **سرور:** `security-(5).php` را با نام `security.php` مستقر کنید. اگر فایل تک‌فایلی `security.php` را قبلاً مستقر کرده‌اید و داشبورد «آخرین گزارش کامل» نشان می‌دهد، نصب مجدد لازم نیست.
- **روتر:** از `send-security-metrics-v2-fixed.rsc` استفاده کنید، نه فایل اولیهٔ `send-security-metrics.rsc`. نام فایل Import با نام اسکریپتی که در روتر ساخته می‌شود فرق دارد: `send-security-metrics-v2-test`.
- **سرور وب:** PHP نسخهٔ ۸.x پشتیبانی‌شده، ترجیحاً ۶۴ بیتی، با `PDO`، افزونهٔ `pdo_mysql` و Session فعال؛ MariaDB یا MySQL؛ و HTTPS با گواهی معتبر. اگر تنظیمات PHP خط فرمان و وب جداست، افزونه را در محیط PHP وب هم بررسی کنید.
- **جمع‌آورندهٔ VPS:** `collector.py` برای Debian/ISPConfig، با Python 3.8 یا جدیدتر و بدون نیاز به `pip`. مراحل نصب، تست و Cron در بخش ۷ آمده است.
- **پشتیبان‌گیری VPS:** `server-backup.sh`؛ نصب در `/opt` و اجرای روزانه ساعت ۰۳:۳۰ در بخش ۸ آمده است.
- **روتر:** این فرستنده برای RouterOS 7.5 تنظیم شده است. روتر باید نام دامنهٔ سرور را Resolve کند، ساعت درست داشته باشد و بتواند زنجیرهٔ گواهی HTTPS را اعتبارسنجی کند.

## ۲. پشتیبان‌گیری و راه‌اندازی دیتابیس

در نصب موجود، از `security.php` و دیتابیس نسخهٔ پشتیبان تهیه کنید. فایل PHP پشتیبان و dump دیتابیس را بیرون از ریشهٔ عمومی سایت و با دسترسی محدود نگه دارید. در مثال‌ها `c1security` نام دیتابیس و `security_app` نام کاربر نمونه است؛ هر دو را با نام‌های واقعی هاست هماهنگ کنید. اگر هاست پنل دارد، نام کامل دیتابیس و کاربر ممکن است پیشوند داشته باشد.

نمونهٔ پشتیبان‌گیری از دیتابیس موجود، در یک پوشهٔ خصوصی:

```bash
umask 077
mariadb-dump --single-transaction -h 127.0.0.1 -u security_app -p c1security > c1security-backup.sql
```

اگر ابزار MariaDB نصب نیست از `mysqldump` یا Export در پنل هاست استفاده کنید. در صورت شکست دستور، فایل خروجی را پشتیبان معتبر فرض نکنید. از کاربری استفاده کنید که مجوز لازم برای dump دارد؛ اگر پشتیبان‌گیری با کاربر برنامه ممکن نیست، از پنل یا کاربر مدیریتی استفاده کنید.

### ساخت دیتابیس و کاربر — فقط برای نصب تازه

دستورات زیر را با حساب مدیر دیتابیس اجرا کنید. مقدار `REPLACE_WITH_A_STRONG_DB_PASSWORD` را قبل از اجرا با یک رمز قوی و منحصربه‌فرد جایگزین کنید. در هاست اشتراکی، اگر `CREATE DATABASE` یا `CREATE USER` مجاز نیست، دیتابیس، کاربر و مجوزها را در پنل بسازید.

```sql
CREATE DATABASE IF NOT EXISTS `c1security`
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

CREATE USER 'security_app'@'127.0.0.1'
  IDENTIFIED BY 'REPLACE_WITH_A_STRONG_DB_PASSWORD';

GRANT SELECT, INSERT, UPDATE, CREATE
  ON `c1security`.* TO 'security_app'@'127.0.0.1';
```

اگر کاربر از قبل وجود دارد، `CREATE USER` را دوباره اجرا نکنید. بخش host در حساب MySQL/MariaDB باید با شیوهٔ اتصال و تنظیم هاست سازگار باشد. مثال بالا برای اتصال TCP محلی با `DB_HOST=127.0.0.1` است؛ اگر هاست حساب `@localhost` یا اتصال سوکت ارائه می‌دهد، از همان تنظیمات استفاده کنید. برنامه برای `CREATE TABLE IF NOT EXISTS` به مجوز `CREATE` نیاز دارد، حتی اگر جدول‌ها را دستی ساخته باشید. برای این نسخه به مجوز سراسری یا `DROP` نیازی نیست.

### ساخت دستی جدول‌ها — اختیاری

`security.php` دو جدول پایه را هنگام اولین اتصال دیتابیس و دو جدول v2 را در اولین POST معتبر v2 می‌سازد. اگر ترجیح می‌دهید جدول‌ها را از قبل بسازید، SQL زیر را در همان دیتابیس اجرا کنید. `IF NOT EXISTS` داده‌ها و ساختار جدول‌های موجود را تغییر نمی‌دهد؛ اگر ساختار قدیمی متفاوت است، ابتدا `SHOW CREATE TABLE` بگیرید و پس از پشتیبان‌گیری اختلاف را بررسی کنید. جدول‌های قدیمی را حذف نکنید.

```sql
USE `c1security`;

CREATE TABLE IF NOT EXISTS mikrotik_metrics (
    id INT AUTO_INCREMENT PRIMARY KEY,
    cpu INT DEFAULT 0,
    free_memory BIGINT DEFAULT 0,
    uptime VARCHAR(64) DEFAULT '',
    blocked_ips INT DEFAULT 0,
    rx_bytes BIGINT DEFAULT 0,
    tx_bytes BIGINT DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mikrotik_clients (
    id INT AUTO_INCREMENT PRIMARY KEY,
    mac VARCHAR(32) NOT NULL,
    ip VARCHAR(64) NOT NULL,
    name VARCHAR(128) DEFAULT 'Unknown',
    last_seen VARCHAR(64) DEFAULT '',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY (mac)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mt_local_v2_reports (
    metric_id INT NOT NULL PRIMARY KEY,
    received_at BIGINT UNSIGNED NOT NULL,
    uptime_s BIGINT UNSIGNED NOT NULL,
    ports TEXT NOT NULL,
    details MEDIUMTEXT NOT NULL,
    KEY mt_report_time (received_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS mt_local_v2_events (
    event_key BINARY(32) NOT NULL PRIMARY KEY,
    seen_at BIGINT UNSIGNED NOT NULL,
    kind VARCHAR(20) NOT NULL,
    source_ip VARCHAR(45) NOT NULL,
    router_time VARCHAR(64) NOT NULL,
    message VARCHAR(320) NOT NULL,
    KEY mt_event_time (seen_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

برای آزمایش اتصال، از همان host، کاربر و نام دیتابیسی استفاده کنید که در PHP می‌گذارید. گزینهٔ `-p` رمز را تعاملی می‌پرسد:

```bash
mariadb -h 127.0.0.1 -u security_app -p c1security -e "SELECT CURRENT_USER(), DATABASE(); SHOW TABLES;"
```

## ۳. نصب داشبورد روی وب‌سرور

۱. بالای `security.php`، ثابت‌های `DB_HOST`، `DB_NAME`، `DB_USER` و `DB_PASS` را با دیتابیس خود هماهنگ کنید. برای نصب جدید `ADMIN_USER` و `ADMIN_PASS` را تنظیم کنید و از رمز و توکن نمونه استفاده نکنید. برای `API_TOKEN` یک مقدار تصادفی و مستقل از رمز ورود بسازید؛ نمونهٔ تولید توکن سازگار با هدر و رشتهٔ RouterOS: `openssl rand -hex 32`. توکن و رمزها را در README، چت یا مخزن کد قرار ندهید. در نصب موجود، تعویض توکن را با همهٔ فرستنده‌های فعال هماهنگ کنید تا ارسالشان قطع نشود.

۲. در صورت دسترسی به PHP خط فرمان، `php -l security.php` را اجرا کنید. سپس فایل را در مسیر عمومی همان سایت بگذارید و `https://YOUR-DOMAIN/security.php` را باز کنید. اگر PHP به‌صورت متن خام دانلود یا نمایش داده شد، فوراً دسترسی عمومی فایل را ببندید، اجرای PHP را در وب‌سرور اصلاح کنید و رازهای افشاشده را عوض کنید.

۳. ورود و هر دو تب را بررسی کنید. دادهٔ تب VPS همچنان از `dirname(__DIR__) . '/private/status.json'` می‌آید؛ برای نمونه اگر PHP در `/home/USER/public_html/security.php` است، مسیر JSON می‌شود `/home/USER/private/status.json`. PHP باید بتواند فایل را بخواند، ولی آن فایل نباید عمومی شود. اگر فقط تب VPS داده ندارد، مسیر فایل و Collector را مطابق بخش ۷ بررسی کنید؛ این مورد به ارسال MikroTik وابسته نیست.

## ۴. نصب فرستنده و تست دستی روی RouterOS

اگر نسخهٔ اصلاح‌شده قبلاً نصب و آزمایش شده، دوباره Import نکنید. در غیر این صورت، فایل `send-security-metrics-v2-fixed.rsc` را در **WinBox → Files** آپلود کنید و این دستور را بزنید:

```routeros
/import file-name=send-security-metrics-v2-fixed.rsc
```

این Import فقط اسکریپت آزمایشی را اضافه می‌کند؛ Scheduler، فایروال و اسکریپت قدیمی را تغییر نمی‌دهد. برای بررسی وجود اسکریپت:

```routeros
/system script print count-only where name="send-security-metrics-v2-test"
```

در **System → Scripts**، Source اسکریپت `send-security-metrics-v2-test` را باز کنید:

- `endpoint` را روی آدرس HTTPS واقعی `security.php` بگذارید.
- مقدار توکن را **فقط در خط `:local apiToken`** جایگزین کنید. شرطی را که مقدار نمونه را بررسی می‌کند دست نزنید. API توکن را از هدر `X-Auth-Token` می‌خواند.
- اگر روتر دیگری دارید، نام رابط‌ها را با `/interface print` بررسی کنید. در تنظیم فعلی `primaryWan` برابر `ether3 - TDLTE`، `extraPort` برابر `ether1 - 2nd Wifi Acp` و `blockList` برابر `blocked_attackers` است. `extraPort` فقط رابط پایش‌شده است، نه لزوماً WAN.
- اعتبارسنجی TLS را روی `check-certificate=yes` نگه دارید.

بعد از ذخیره، اجرا کنید:

```routeros
/system script run send-security-metrics-v2-test
```

پاسخ مورد انتظار `{"status":"success","message":"Metrics saved"}` است. در تب **شبکه داخلی** روی «به‌روزرسانی» بزنید و بررسی کنید عنوان **«آخرین گزارش کامل»** همراه با زمان جدید دیده شود. پیام موفق به‌تنهایی کافی نیست؛ اسکریپت قدیمی هم می‌تواند همین پیام را بدهد. برای محاسبهٔ ترافیک، یک بار دیگر با فاصلهٔ چند دقیقه و حداکثر ۱۵ دقیقه اجرا کنید. ری‌استارت روتر یا صفر شدن شمارنده‌ها ممکن است باعث شود آن فاصله محاسبه نشود.

## ۵. فعال‌سازی ارسال دوره‌ای — بعد از تأیید تست دستی

ابتدا در **System → Scheduler** کارهای موجود را بررسی کنید تا دو فرستندهٔ فعال برای همین روتر نداشته باشید.

**اگر Scheduler قبلی دارید:** نام، `On Event` قبلی و فاصلهٔ اجرا را یادداشت کنید. در WinBox فقط پس از تأیید تست، `On Event` همان کار را به `send-security-metrics-v2-test` تغییر دهید و مطمئن شوید Policy اجرای اسکریپت (`read,test`) را پوشش می‌دهد. اگر وظیفهٔ موجود کارهای دیگری هم انجام می‌دهد، کل `On Event` را با نام اسکریپت جایگزین نکنید.

**اگر Scheduler قبلی ندارید:** نمونهٔ ساخت یک کار با فاصلهٔ پنج دقیقه:

```routeros
/system scheduler add name=send-security-metrics-v2 interval=5m on-event=send-security-metrics-v2-test policy=read,test
```

پس از اولین اجرای زمان‌بندی‌شده، هم Log روتر و هم زمان «آخرین گزارش کامل» را بررسی کنید. اگر کار جدید مشکل داشت، آن را غیرفعال کنید؛ اگر کار قبلی را تغییر داده‌اید، مقدار اصلی `On Event` را برگردانید. اسکریپت قدیمی را تا تأیید اجرای دوره‌ای نگه دارید.

```routeros
/system scheduler disable [find where name="send-security-metrics-v2"]
```

## ۶. بررسی دیتابیس و عیب‌یابی

این کوئری‌ها فقط خواندنی‌اند. بعد از ارسال v2، باید در نتیجهٔ JOIN ردیف جدید ببینید. لازم نیست جدول رخدادها بلافاصله ردیف داشته باشد؛ مقدار صفر می‌تواند به معنی نبود رخداد منطبق باشد.

```sql
USE `c1security`;
SHOW TABLES;

SELECT id, created_at, cpu, uptime
FROM mikrotik_metrics
ORDER BY id DESC LIMIT 5;

SELECT r.metric_id, m.created_at, r.uptime_s
FROM mt_local_v2_reports AS r
JOIN mikrotik_metrics AS m ON m.id = r.metric_id
ORDER BY r.metric_id DESC LIMIT 5;

SELECT kind, COUNT(*) AS total
FROM mt_local_v2_events
WHERE seen_at >= UNIX_TIMESTAMP() - 86400
GROUP BY kind;
```

- **`401 Unauthorized`:** توکن روتر و `API_TOKEN` یکسان نیستند، یا وب‌سرور/پروکسی هدر `X-Auth-Token` را به PHP نمی‌رساند. توکن را در لاگ یا پیام پشتیبانی چاپ نکنید.
- **`500 Telemetry could not be saved` یا `1045 Access denied`:** لاگ PHP را بررسی کنید و با همان میزبان، نام کاربر و رمز، اتصال را با دستور بالا آزمایش کنید. `using password: NO` یعنی در آن تلاش اتصال رمزی ارسال نشده است. به‌جای دادن دسترسی سراسری، تنظیمات حساب و مجوزهای همان دیتابیس را اصلاح کنید.
- **خطای TLS:** ساعت روتر، نام دامنه و زنجیرهٔ گواهی را بررسی کنید؛ اعتبارسنجی گواهی را خاموش نکنید.
- **`syntax error` هنگام Import:** نام فایل روی روتر را بررسی کنید و نسخهٔ `v2-fixed` را Import کنید. شمارهٔ خط و ستون خطا را یادداشت کنید.
- **`Metrics saved` ولی فقط «گزارش پایه» دیده می‌شود:** مطمئن شوید `send-security-metrics-v2-test` اجرا شده، endpoint به نسخهٔ تک‌فایلی درست اشاره می‌کند و جدول `mt_local_v2_reports` ردیف تازه دارد.
- **دادهٔ ترافیک هنوز خالی است:** دو گزارش کاملِ پی‌درپی با شمارنده‌های معتبر لازم است. فاصلهٔ زیاد، ری‌استارت یا تغییر شمارنده می‌تواند یک بازه را از محاسبه خارج کند.

**تفسیر داده‌ها:** Drop به‌تنهایی نشانهٔ حمله نیست. تنظیم سرویس یا DST-NAT به‌تنهایی دسترسی از اینترنت را ثابت نمی‌کند و اجارهٔ DHCP به معنی آنلاین بودن دستگاه نیست. داده‌های گزارش می‌توانند شامل IP داخلی، MAC و لاگ روتر باشند؛ دسترسی به داشبورد، دیتابیس و پشتیبان‌ها را محدود کنید.

## ۷. نصب و زمان‌بندی `collector.py` برای داشبورد VPS

این اسکریپت مستقل از MikroTik و MariaDB است. هر بار اجرا، وضعیت سیستم، سرویس‌ها و لاگ‌های VPS را جمع‌آوری می‌کند و یک `status.json` تازه می‌نویسد. فایل را به‌صورت اتمی جایگزین می‌کند و با قفل `/run/lock/security-collector.lock` جلوی اجرای هم‌زمان دو نمونه را می‌گیرد.

### تطبیق مسیر و تنظیمات با ISPConfig

در فایل ارسالی، `OUT_DIR` روی `/var/www/clients/client1/web2/private` تنظیم شده و خروجی این است:

```text
/var/www/clients/client1/web2/private/status.json
```

این مسیر با `security.php` هم‌خوان است **اگر** فایل PHP در `/var/www/clients/client1/web2/web/security.php` باشد. PHP مسیر را با `dirname(__DIR__) . '/private/status.json'` محاسبه می‌کند؛ اگر مسیر نصب متفاوت است، `OUT_DIR` را با مسیر مورد انتظار PHP هماهنگ کنید. فایل JSON و خود `collector.py` را در پوشهٔ عمومی وب قرار ندهید.

در ابتدای اسکریپت، `SITES` مسیر `access.log` دامنه‌های `teslaelectronic.ir` و `teslacnc.ir` را زیر `/var/log/ispconfig/httpd/` تعیین می‌کند. اگر دامنه یا مسیر لاگ متفاوت است، این نگاشت را تنظیم کنید. `SERVICES` نام واحدهای systemd برای پایش و `SERVICE_POLICY` ضروری یا اختیاری بودن آن‌ها برای هشدار را تعیین می‌کند؛ به‌ویژه نام سرویس PHP-FPM را با نسخهٔ واقعی سرور تطبیق دهید. جمع‌آوری بعضی بخش‌ها به ابزارها و فایل‌های همان سرویس‌ها وابسته است؛ برای نمونه، آمار SSH و ایمیل از لاگ‌های `/var/log/auth.log*` و `/var/log/mail.log*` خوانده می‌شود. نبود این لاگ‌ها یا ابزارهایی مثل `ufw`، `fail2ban-client` و `mailq` می‌تواند دادهٔ همان بخش را ناقص کند؛ برای راه‌اندازی داشبورد لازم نیست سرویس غیرضروری نصب یا فعال کنید.

### نصب و اجرای دستی

در VPS، از پوشه‌ای که نسخهٔ بررسی‌شدهٔ `collector.py` در آن قرار دارد، این دستورات را بزنید. اگر نصب فعال دارید، ابتدا نسخهٔ موجود را پشتیبان بگیرید و بدون بررسی بازنویسی نکنید.

```bash
/usr/bin/python3 --version
sudo install -o root -g root -m 0750 collector.py /usr/local/sbin/security-collector.py
sudo /usr/bin/python3 /usr/local/sbin/security-collector.py
```

اجرا با `root` مطابق خود اسکریپت است تا به لاگ‌ها و وضعیت سرویس‌ها دسترسی داشته باشد. چون همین فایل قرار است از کرون root اجرا شود، فایل و پوشهٔ نصب آن نباید برای کاربر سایت قابل‌نوشتن باشند.

موفقیت را با تازه بودن زمان فایل و معتبر بودن JSON بررسی کنید؛ دستور دوم محتوای حساس را نمایش نمی‌دهد:

```bash
sudo stat -c '%y %U:%G %a %n' /var/www/clients/client1/web2/private/status.json
sudo /usr/bin/python3 -m json.tool /var/www/clients/client1/web2/private/status.json >/dev/null
```

Collector فایل را با مجوز `0640` و در حالت عادی با مالکیت `root:client1` می‌سازد. اگر گروه سایت متفاوت است، گروه مشخص‌شده در `shutil.chown` را در اسکریپت با گروه درست هماهنگ کنید؛ تغییر دستی مالکیت فایل در اجرای بعدی بازنویسی می‌شود. کاربر واقعی PHP-FPM باید بتواند از پوشه‌های مسیر عبور کند و فایل را بخواند. در مثال ISPConfig، اگر کاربر PHP واقعاً `web2` است:

```bash
sudo -u web2 -- test -r /var/www/clients/client1/web2/private/status.json && echo 'Readable by PHP user'
```

اگر خواندن ناموفق بود، گروه فایل و مجوز پوشه‌های مسیر را بررسی کنید؛ فایل یا پوشه را عمومی یا `777` نکنید. سپس تب **امنیت سرور (VPS)** را تازه کنید و مطمئن شوید داده‌ها نمایش داده می‌شوند.

### افزودن Cron بعد از تست دستی

پیش از افزودن کار جدید، کرون root و کرون‌های سیستمی را بررسی کنید تا Collector تکراری نسازید:

```bash
sudo crontab -l | grep -Ei 'collector\.py|status\.json'
sudo grep -REn 'collector\.py|status\.json' /etc/crontab /etc/cron.d
```

اگر job فعالی همین خروجی را تولید می‌کند، همان را نگه دارید یا به‌روزرسانی کنید. برای نصب تازه در Debian، در صورت نیاز وجود سرویس `cron` را بررسی کنید (`systemctl is-active cron`). سپس **کرون root** را با `sudo crontab -e` باز کنید و این خط را اضافه کنید:

```cron
* * * * * /usr/bin/python3 /usr/local/sbin/security-collector.py
```

این نمونه هر دقیقه اجرا می‌شود. چون در crontab خود root نوشته شده، ستون نام کاربر ندارد. خروجی خطا را دور نریزید؛ اگر ارسال ایمیل Cron روی سرور تنظیم شده باشد، خطا به صاحب crontab ارسال می‌شود. پس از یکی دو دقیقه `stat` را دوباره اجرا کنید و تغییر زمان فایل را ببینید؛ وجود یک فایل قدیمی به‌تنهایی نشانهٔ کارکرد Cron نیست.

اگر زمان فایل به‌روز نمی‌شود، اول اجرای دستی را تکرار کنید و خطای آن را ببینید. سپس `sudo journalctl -u cron --since '10 minutes ago'` را برای بررسی ثبت اجرای کار نگاه کنید؛ این لاگ لزوماً متن خطای Python را ندارد. اگر فایل تازه است اما تب VPS خالی مانده، مسیر محاسبه‌شدهٔ PHP و دسترسی کاربر PHP را بررسی کنید. اگر فقط یک بخش خالی است، سراغ مسیر لاگ یا ابزار همان بخش بروید. برای توقف ارسال دوره‌ای، فقط خط مربوط به Collector را از `sudo crontab -e` بردارید؛ آخرین JSON باقی می‌ماند و به‌مرور قدیمی می‌شود.

## ۸. نصب `server-backup.sh` در `/opt` و اجرای روزانه ساعت ۰۳:۳۰

این اسکریپت مستقل از داشبورد و `collector.py` است. روی VPS اجرا می‌شود و از دیتابیس‌های MySQL/MariaDB، فایل‌های سایت در `/var/www`، ایمیل‌ها در `/var/vmail`، سرویس‌های موجود مانند n8n و Redis و برخی تنظیمات سیستم و ISPConfig نسخهٔ پشتیبان می‌گیرد. فایل نهایی در `/root/backups/server-backup-YYYY-MM-DD_HHMMSS.tar.gz` قرار می‌گیرد. این اسکریپت بکاپ کامل دیسک نیست و نسخه‌ای را به مقصد دیگری منتقل نمی‌کند.

### نصب و تست دستی

روی VPS از پوشه‌ای که `server-backup.sh` در آن است، دستورات زیر را اجرا کنید. اسکریپت باید با `root` اجرا شود؛ فایل نصب‌شده و پوشهٔ `/opt` نباید برای کاربران عادی یا کاربر سایت قابل‌نوشتن باشند.

```bash
bash -n ./server-backup.sh && sudo install -o root -g root -m 0700 ./server-backup.sh /opt/server-backup.sh
sudo install -d -o root -g root -m 0700 /root/backups
sudo df -h /root/backups
```

فضای کافی برای **هم فایل‌های موقت و هم آرشیو نهایی** در نظر بگیرید. اگر باید بکاپ دیتابیس گرفته شود، وجود `mysql`، `mysqldump` و فایل `/etc/mysql/debian.cnf` و کارکرد اتصال را بدون نمایش اعتبارنامه بررسی کنید. اسکریپت در نبود `mysql` یا آن فایل، بخش دیتابیس را رد می‌کند. برای n8n مبتنی بر SQLite، مسیر پیش‌فرض `/opt/n8n/data/database.sqlite` است و ساخت کپی سازگار به `sqlite3` یا Python 3 با ماژول `sqlite3` نیاز دارد.

پیش از اجرای دستی توجه کنید که این یک اجرای واقعی است: ممکن است از Redis درخواست `BGSAVE` کند و در پایان آرشیوهای منطبق با `server-backup-*.tar.gz` را طبق `-mtime +14` پاک کند. اگر نباید نسخه‌های قدیمی حذف شوند، قبل از تست آن‌ها را به مقصد امن دیگری منتقل کنید. در زمان کم‌بار اجرا کنید:

```bash
sudo /bin/bash -c 'umask 077; exec /bin/bash /opt/server-backup.sh'
sudo find /root/backups -maxdepth 1 -type f -name 'server-backup-*.tar.gz' -ls
```

برای آزمون آرشیو تازه، نام واقعی گزارش‌شده توسط اسکریپت را جایگزین کنید:

```bash
sudo tar -tzf /root/backups/server-backup-YYYY-MM-DD_HHMMSS.tar.gz >/dev/null
```

صفر بودن `Warnings/Errors`، وجود فایل و سالم بودن قالب آرشیو، کامل بودن بکاپ را تضمین نمی‌کنند. در نسخهٔ فعلی اسکریپت، `pipefail` فعال نیست و بعضی خطاها—از جمله شکست `mysqldump` در خط لوله—ممکن است در شمارنده دیده نشوند؛ همچنین پاک‌سازی فایل‌های موقت و آرشیوهای قدیمی به موفقیت ساخت آرشیو نهایی مشروط نشده است. وجود و قابل‌بازیابی بودن داده‌های موردنیاز، به‌ویژه dump دیتابیس، را با بازیابی آزمایشی در محیط جداگانه تأیید کنید و پیش از اتکا به اجرای خودکار، یک نسخهٔ خارج از VPS نگه دارید.

### تنظیم Cron روزانه در ساعت ۰۳:۳۰

بعد از تأیید تست دستی، با `timedatectl status` منطقهٔ زمانی VPS و با `systemctl is-active cron` وضعیت Cron را بررسی کنید. ساعت ۰۳:۳۰ بر اساس **زمان محلی VPS** است؛ اگر سرور روی UTC است، این خط در ۰۳:۳۰ UTC اجرا می‌شود، نه ۰۳:۳۰ ایران. قبل از افزودن، با `sudo crontab -l` و بررسی `/etc/crontab` و `/etc/cron.d` مطمئن شوید همین کار از قبل زمان‌بندی نشده است.

کرون root را با `sudo crontab -e` باز کنید و خط زیر را اضافه کنید؛ خط Collector موجود را تغییر ندهید:

```cron
30 3 * * * umask 077; /bin/bash /opt/server-backup.sh >> /root/backups/server-backup.log 2>&1
```

این خط مخصوص **crontab خود root** است و ستون نام کاربر ندارد. `umask 077` دسترسی فایل‌های تازه را محدود می‌کند؛ آرشیوها ممکن است حاوی داده‌های خصوصی و کلیدهای TLS باشند، پس آن‌ها را عمومی نکنید. پس از اولین نوبت زمان‌بندی‌شده، خروجی `sudo tail -n 60 /root/backups/server-backup.log` و زمان آرشیو تازه را بررسی کنید. این لاگ با پاک‌سازی آرشیوها حذف نمی‌شود؛ برای کنترل حجم آن از `logrotate` استفاده کنید.
