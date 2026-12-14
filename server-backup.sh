#!/bin/bash
set -u

BACKUP_ROOT="/root/backups"
DATE=$(date +"%Y-%m-%d_%H%M%S")
STAGING_DIR="${BACKUP_ROOT}/tmp_${DATE}"
FINAL_ARCHIVE="${BACKUP_ROOT}/server-backup-${DATE}.tar.gz"
RETENTION_DAYS=14
LOCK_FILE="/var/run/server-backup.lock"
ERRORS=0

exec 200>"$LOCK_FILE"
if ! flock -n 200; then
    echo "[ERROR] Backup is already running!"
    exit 1
fi

mkdir -p "${STAGING_DIR}"/{databases,websites,mail,private_services,system_configs}

echo "=== Starting Full Server Backup: ${DATE} ==="

# 1. MySQL / MariaDB
if command -v mysql >/dev/null 2>&1 && [ -f /etc/mysql/debian.cnf ]; then
    echo ">>> [1/6] Backing up MySQL/MariaDB databases..."
    DATABASES=$(mysql --defaults-file=/etc/mysql/debian.cnf -e "SHOW DATABASES;" 2>/dev/null | grep -Ev "^(Database|information_schema|performance_schema|sys)$")
    for DB in $DATABASES; do
        echo "  -> Dumping DB: ${DB}"
        if ! mysqldump --defaults-file=/etc/mysql/debian.cnf --single-transaction --quick --routines --triggers --events "${DB}" | gzip > "${STAGING_DIR}/databases/${DB}.sql.gz"; then
            echo "  [WARN] Failed to dump ${DB}"
            ERRORS=$((ERRORS+1))
        fi
    done
fi

# 2. وب‌سایت‌ها (/var/www)
echo ">>> [2/6] Backing up websites..."
if [ -d "/var/www" ]; then
    tar -czf "${STAGING_DIR}/websites/var_www.tar.gz" \
        --exclude="*/log/*.log" \
        --exclude="*/tmp/*" \
        -C /var www || { echo "  [WARN] tar /var/www had warnings"; ERRORS=$((ERRORS+1)); }
fi

# 3. ایمیل‌ها (/var/vmail)
echo ">>> [3/6] Backing up maildir (/var/vmail)..."
if [ -d "/var/vmail" ]; then
    tar -czf "${STAGING_DIR}/mail/var_vmail.tar.gz" -C /var vmail || ERRORS=$((ERRORS+1))
fi

# 4. سرویس‌های اختصاصی (/opt و Redis و Rspamd)
echo ">>> [4/6] Backing up private services (n8n, accounting, asterisk, chat, redis, rspamd)..."

# n8n (مسیر جدید)
if [ -d "/opt/n8n" ]; then
    mkdir -p "${STAGING_DIR}/private_services/n8n"
    EXCLUDE_N8N_DB=""
    N8N_DB_SRC="/opt/n8n/data/database.sqlite"
    N8N_DB_DST="${STAGING_DIR}/private_services/n8n/database.sqlite"
    if [ -f "${N8N_DB_SRC}" ]; then
        if command -v sqlite3 >/dev/null 2>&1 && sqlite3 "${N8N_DB_SRC}" ".backup '${N8N_DB_DST}'"; then
            EXCLUDE_N8N_DB="--exclude=n8n/data/database.sqlite*"
        elif python3 -c "import sqlite3, sys; src=sqlite3.connect(sys.argv[1], timeout=30.0); dst=sqlite3.connect(sys.argv[2]); src.backup(dst); dst.close(); src.close()" "${N8N_DB_SRC}" "${N8N_DB_DST}"; then
            EXCLUDE_N8N_DB="--exclude=n8n/data/database.sqlite*"
        else
            echo "  [WARN] sqlite3 backup failed; including database.sqlite in tar"
            rm -f "${N8N_DB_DST}"
            ERRORS=$((ERRORS+1))
        fi
    fi
    tar -czf "${STAGING_DIR}/private_services/n8n/n8n_full.tar.gz" \
        ${EXCLUDE_N8N_DB} \
        -C /opt n8n || ERRORS=$((ERRORS+1))
fi

# accounting, asterisk, chat
for SVC in accounting asterisk chat; do
    if [ -d "/opt/${SVC}" ]; then
        tar -czf "${STAGING_DIR}/private_services/${SVC}.tar.gz" -C /opt "${SVC}" || ERRORS=$((ERRORS+1))
    fi
done

# Redis (با انتظار برای اتمام BGSAVE)
if [ -d "/etc/redis" ] || [ -d "/var/lib/redis" ]; then
    mkdir -p "${STAGING_DIR}/private_services/redis"
    if command -v redis-cli >/dev/null 2>&1; then
        LAST_SAVE=$(redis-cli LASTSAVE 2>/dev/null || echo "0")
        redis-cli BGSAVE >/dev/null 2>&1 || true
        for i in $(seq 1 15); do
            CURR_SAVE=$(redis-cli LASTSAVE 2>/dev/null || echo "0")
            [ "$CURR_SAVE" != "$LAST_SAVE" ] && break
            sleep 1
        done
    fi
    [ -d "/etc/redis" ] && cp -a /etc/redis "${STAGING_DIR}/private_services/redis/etc_redis"
    [ -d "/var/lib/redis" ] && cp -a /var/lib/redis "${STAGING_DIR}/private_services/redis/var_lib_redis"
fi

# Rspamd
if [ -d "/etc/rspamd" ] || [ -d "/var/lib/rspamd" ]; then
    mkdir -p "${STAGING_DIR}/private_services/rspamd"
    [ -d "/etc/rspamd" ] && cp -a /etc/rspamd "${STAGING_DIR}/private_services/rspamd/etc_rspamd"
    [ -d "/var/lib/rspamd" ] && cp -a /var/lib/rspamd "${STAGING_DIR}/private_services/rspamd/var_lib_rspamd"
fi

# 5. تنظیمات ISPConfig، وب‌سرور، ایمیل، SSL و سیستم‌عامل
echo ">>> [5/6] Backing up ISPConfig, SSL & OS configs..."
CONFIG_PATHS=(
    "/usr/local/ispconfig"
    "/etc/nginx"
    "/etc/php"
    "/etc/postfix"
    "/etc/dovecot"
    "/etc/letsencrypt"
    "/root/.acme.sh"
    "/etc/systemd/system"
    "/var/spool/cron"
    "/etc/crontab"
    "/etc/cron.d"
    "/etc/ssh/sshd_config"
    "/etc/fail2ban"
    "/etc/hosts"
    "/etc/fstab"
    "/etc/netplan"
    "/etc/network"
    "/usr/local/bin"
)

EXISTING_PATHS=()
for P in "${CONFIG_PATHS[@]}"; do
    [ -e "$P" ] && EXISTING_PATHS+=("${P#/}")
done

if [ ${#EXISTING_PATHS[@]} -gt 0 ]; then
    tar -czf "${STAGING_DIR}/system_configs/configs.tar.gz" -C / "${EXISTING_PATHS[@]}" || ERRORS=$((ERRORS+1))
fi

dpkg --get-selections > "${STAGING_DIR}/system_configs/installed_packages.list" 2>/dev/null || true

# 6. فشرده‌سازی نهایی و پاکسازی قدیمی‌ها
echo ">>> [6/6] Creating final archive: ${FINAL_ARCHIVE}"
tar -czf "$FINAL_ARCHIVE" -C "$BACKUP_ROOT" "tmp_${DATE}"
rm -rf "$STAGING_DIR"

find "$BACKUP_ROOT" -maxdepth 1 -type f -name "server-backup-*.tar.gz" -mtime +${RETENTION_DAYS} -delete

echo "=== Backup Completed (Warnings/Errors: ${ERRORS}) ==="
ls -lh "$FINAL_ARCHIVE"
