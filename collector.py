#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Comprehensive server status, security correlation, baseline, triage & SQLite
history collector for security.php.

Target: Debian / ISPConfig, Python 3.8+ (stdlib only).
Run as root from cron (normally once per minute).

Output schema is backward-compatible with security.php:
host, ts, mem, disk, load, cpus, uptime_s, services, ports, ufw, f2b,
ssh, last_login, mail, web, top, wordpress, wp_attacks, collector_errors,
problems, plus additive keys:
supplementary, findings, correlations, score, baseline, triage,
res_history, history_summary.
"""

import datetime as dt
import fcntl
import grp
import ipaddress
import functools
import json
import os
import pwd
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import Counter
from pathlib import Path

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

os.environ["PATH"] = (
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)
os.environ["LC_ALL"] = "C"

OUT_DIR = Path("/var/www/clients/client1/web2/private")
OUT_FILE = OUT_DIR / "status.json"
HISTORY_DB = OUT_DIR / "security_history.db"
BASELINE_FILE = OUT_DIR / "security_baseline.json"
TRIAGE_FILE = OUT_DIR / "security_triage.json"
LOCK_FILE = Path("/run/lock/security-collector.lock")

# Keep these names aligned with the existing security.php dashboard.
SITES = {
    "teslacnc.ir": Path(
        "/var/log/ispconfig/httpd/teslacnc.ir/access.log"
    ),
    "teslaelectronic.ir": Path(
        "/var/log/ispconfig/httpd/teslaelectronic.ir/access.log"
    ),
}

SERVICES = [
    "nginx",
    "mariadb",
    "php7.4-fpm",
    "php8.3-fpm",
    "postfix",
    "dovecot",
    "fail2ban",
    "ufw",
    "docker",
    "pure-ftpd-mysql",
]

# Service policy affects alerts only; all services are still displayed.
# Change a service to "required" if it must always be active on this server.
SERVICE_POLICY = {
    "nginx": "required",
    "mariadb": "required",
    "php7.4-fpm": "optional",
    "php8.3-fpm": "required",
    "postfix": "optional",
    "dovecot": "optional",
    "fail2ban": "required",
    "ufw": "required",
    "docker": "optional",
    "pure-ftpd-mysql": "optional",
}

WEB_LINES = 20_000
WEB_TAIL_BYTES = 30_000_000
AUTH_TAIL_BYTES = 8_000_000
MAIL_TAIL_BYTES = 12_000_000
KERN_TAIL_BYTES = 4_000_000
LOG_WINDOW_HOURS = 24
COMMAND_TIMEOUT = 8
MAIL_QUEUE_TIMEOUT = 12
MAX_FAIL2BAN_IPS = 100

WP_CACHE_FILE = Path("/run/security-collector-wp-cache.json")
WP_CACHE_TTL_SECONDS = 1800  # 30 minutes for heavy WP-CLI checks
SYS_CACHE_FILE = Path("/run/security-collector-sys-cache.json")
SYS_CACHE_TTL_SECONDS = 3600  # 60 minutes for apt/heavy checks
WP_CLI_CANDIDATES = ("/usr/local/bin/wp", "/usr/bin/wp")

# Optional explicit WordPress site overrides: {"domain": Path("/path/to/web")}
WP_SITE_PATHS = {}

# Preserved WordPress root/checksum whitelist
WP_WHITELISTED_FILES = {"wp-security.php", "hns.php", "hns_backup.php", "security.php"}

IGNORED_POST_CODES = {"403", "404", "503"}

HISTORY_RETENTION_DAYS = 90


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def safe_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def safe_float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return default


def run(cmd, timeout=COMMAND_TIMEOUT):
    """Run a fixed argv command without a shell; preserve failure information."""
    try:
        result = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env=os.environ.copy(),
        )
        return {
            "ok": result.returncode == 0,
            "stdout": result.stdout or "",
            "stderr": result.stderr or "",
            "returncode": result.returncode,
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "stdout": "",
            "stderr": "command timeout",
            "returncode": -1,
        }
    except OSError as exc:
        return {
            "ok": False,
            "stdout": "",
            "stderr": str(exc),
            "returncode": -1,
        }


def command_text(cmd, timeout=COMMAND_TIMEOUT):
    result = run(cmd, timeout)
    return result["stdout"] if result["ok"] else ""


def read_tail(path, max_bytes):
    """
    Read a bounded tail and discard the first partial line when seeking
    into a large file. Returns [] on missing/unreadable files.
    """
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            start = max(0, size - max_bytes)
            handle.seek(start)
            raw = handle.read()

        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()

        if start > 0 and lines:
            lines = lines[1:]

        return lines
    except (OSError, ValueError):
        return []


def read_recent_log(paths, max_bytes):
    """Read bounded tails from current and immediately rotated log files."""
    collected = []
    for path in paths:
        collected.extend(read_tail(path, max_bytes))
    return collected


def parse_syslog_datetime(line, now=None):
    """
    Parse traditional rsyslog timestamps: 'Nov 30 11:22:33 ...'
    and ISO-8601 timestamps '2026-12-23T14:46:24+03:30 ...' (Debian 12+ journal/rsyslog).
    """
    if now is None:
        now = dt.datetime.now().astimezone()

    iso_match = re.match(
        r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s",
        line,
    )
    if iso_match:
        raw_ts = iso_match.group(1).replace("Z", "+00:00")
        try:
            parsed = dt.datetime.fromisoformat(raw_ts)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=now.tzinfo)
            return parsed
        except ValueError:
            pass

    match = re.match(
        r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+"
        r"(\d{2}):(\d{2}):(\d{2})\s",
        line,
    )
    if not match:
        return None

    month_name, day, hour, minute, second = match.groups()
    try:
        month = dt.datetime.strptime(month_name, "%b").month
        candidate = dt.datetime(
            now.year,
            month,
            int(day),
            int(hour),
            int(minute),
            int(second),
            tzinfo=now.tzinfo,
        )

        if candidate > now + dt.timedelta(days=1):
            candidate = candidate.replace(year=candidate.year - 1)

        if candidate < now - dt.timedelta(days=330):
            try:
                candidate = candidate.replace(year=candidate.year + 1)
            except ValueError:
                pass

        return candidate
    except (ValueError, OverflowError):
        return None


def is_within_window(line, hours=LOG_WINDOW_HOURS, now=None):
    timestamp = parse_syslog_datetime(line, now)
    if timestamp is None:
        return False
    if now is None:
        now = dt.datetime.now().astimezone()
    delta = now - timestamp
    return dt.timedelta(0) <= delta <= dt.timedelta(hours=hours)


def resolve_client1_gid():
    gid = 5005
    try:
        gid = grp.getgrnam("client1").gr_gid
    except Exception:
        pass
    return gid


def apply_private_perms(path, mode=0o640):
    gid = resolve_client1_gid()
    try:
        if os.geteuid() == 0:
            os.chown(str(path), 0, gid)
        os.chmod(str(path), mode)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# System information
# ---------------------------------------------------------------------------

def meminfo():
    values = {}
    try:
        with open("/proc/meminfo", "r", encoding="ascii") as handle:
            for line in handle:
                if ":" not in line:
                    continue
                key, raw_value = line.split(":", 1)
                parts = raw_value.split()
                if parts:
                    values[key] = safe_int(parts[0]) // 1024
    except OSError:
        pass

    total = max(0, values.get("MemTotal", 0))
    available = max(0, values.get("MemAvailable", values.get("MemFree", 0)))
    available = min(available, total) if total else available
    swap_total = max(0, values.get("SwapTotal", 0))
    swap_free = max(0, values.get("SwapFree", 0))
    swap_used = max(0, swap_total - swap_free)

    return {
        "total": total,
        "avail": available,
        "swap_total": swap_total,
        "swap_used": swap_used,
    }


def uptime_s():
    try:
        with open("/proc/uptime", "r", encoding="ascii") as handle:
            return max(0, int(float(handle.read().split()[0])))
    except (OSError, ValueError, IndexError):
        return 0


def disk_usage():
    try:
        usage = shutil.disk_usage("/")
        return {
            "used_gb": round(usage.used / (1024 ** 3), 1),
            "total_gb": round(usage.total / (1024 ** 3), 1),
        }
    except OSError:
        return {"used_gb": 0.0, "total_gb": 0.0}


def cpu_count():
    return max(1, os.cpu_count() or 1)


def load_average():
    try:
        return [round(float(x), 2) for x in os.getloadavg()]
    except (OSError, AttributeError):
        return [0.0, 0.0, 0.0]


def hostname():
    result = command_text(["/usr/bin/hostname", "-s"])
    return result.strip() or socket.gethostname() or "server"


# ---------------------------------------------------------------------------
# Services and network listeners
# ---------------------------------------------------------------------------

def services():
    result = {}
    for service in SERVICES:
        state = command_text(
            ["/usr/bin/systemctl", "is-active", service],
            timeout=5,
        ).strip()

        if state:
            result[service] = state
            continue

        show = run(
            ["/usr/bin/systemctl", "show", service, "--property=LoadState",
             "--value"],
            timeout=5,
        )
        load_state = show["stdout"].strip() if show["ok"] else ""

        if load_state == "not-found":
            result[service] = "not-found"
        elif show["ok"] and load_state:
            result[service] = "inactive"
        else:
            result[service] = "unknown"

    return result


def parse_local_endpoint(endpoint):
    endpoint = endpoint.strip()

    if endpoint.startswith("[") and "]:" in endpoint:
        host, port = endpoint[1:].rsplit("]:", 1)
        return host, port

    if ":" in endpoint:
        host, port = endpoint.rsplit(":", 1)
        return host, port

    return endpoint, ""


def endpoint_is_externally_bound(host):
    if host in {"*", "0.0.0.0", "::"}:
        return True

    clean_host = host.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(clean_host)
        return address.is_global
    except ValueError:
        return False


def listening_ports():
    result = set()
    output = command_text(["/usr/bin/ss", "-tulnH"])

    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue

        protocol = parts[0].lower()
        local_endpoint = parts[4]
        host, port = parse_local_endpoint(local_endpoint)

        if not port.isdigit():
            continue

        if endpoint_is_externally_bound(host):
            result.add(f"{protocol}/{port}")

    def sort_key(item):
        protocol, port = item.split("/", 1)
        return protocol, safe_int(port)

    return sorted(result, key=sort_key)


# ---------------------------------------------------------------------------
# Firewall and Fail2ban
# ---------------------------------------------------------------------------

def ufw():
    result = run(["/usr/sbin/ufw", "status", "verbose"])
    output = result["stdout"]
    status = "unknown"
    rules = []

    if result["ok"]:
        for line in output.splitlines():
            stripped = line.strip()
            if stripped.startswith("Status:"):
                status = stripped.split(":", 1)[1].strip().lower()
            elif "ALLOW" in stripped or "DENY" in stripped or "REJECT" in stripped:
                rules.append(re.sub(r"\s+", " ", stripped))

    if status not in {"active", "inactive"}:
        status = "unknown"

    return {"status": status, "rules": rules[:100]}


def fail2ban():
    base = {
        "status": "unknown",
        "current": 0,
        "total": 0,
        "ips": [],
    }

    overall = run(["/usr/bin/fail2ban-client", "ping"], timeout=5)
    if not overall["ok"]:
        return base

    base["status"] = "active"
    status_result = run(
        ["/usr/bin/fail2ban-client", "status"],
        timeout=5,
    )
    if not status_result["ok"]:
        return base

    jails = []
    for line in status_result["stdout"].splitlines():
        if "Jail list:" in line:
            raw = line.split(":", 1)[1]
            jails = [item.strip() for item in raw.split(",") if item.strip()]
            break

    current_total = 0
    historical_total = 0
    all_ips = []

    for jail in jails:
        jail_result = run(
            ["/usr/bin/fail2ban-client", "status", jail],
            timeout=5,
        )
        if not jail_result["ok"]:
            continue

        for line in jail_result["stdout"].splitlines():
            if "Currently banned:" in line:
                current_total += safe_int(line.split(":", 1)[1].strip())
            elif "Total banned:" in line:
                historical_total += safe_int(line.split(":", 1)[1].strip())
            elif "Banned IP list:" in line:
                raw_ips = line.split(":", 1)[1].split()
                all_ips.extend(raw_ips)

    base["current"] = current_total
    base["total"] = historical_total
    base["ips"] = list(dict.fromkeys(all_ips))[:MAX_FAIL2BAN_IPS]
    base["jails"] = jails
    return base


# ---------------------------------------------------------------------------
# SSH statistics
# ---------------------------------------------------------------------------

FAILED_PASSWORD_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\S+)"
)
INVALID_USER_RE = re.compile(r"Invalid user (\S+) from (\S+)")
PAM_FAILURE_RE = re.compile(
    r"pam_unix\(sshd:auth\): authentication failure;.*?"
    r"(?:user=(\S+))?.*?rhost=(\S+)"
)


def ssh_stats(now=None):
    if now is None:
        now = dt.datetime.now().astimezone()

    paths = [
        Path("/var/log/auth.log.1"),
        Path("/var/log/auth.log"),
    ]
    lines = read_recent_log(paths, AUTH_TAIL_BYTES)

    sources = Counter()
    users = Counter()
    failed = 0
    invalid_users = 0
    seen_failure_keys = set()

    for line in lines:
        if not is_within_window(line, LOG_WINDOW_HOURS, now):
            continue

        match = FAILED_PASSWORD_RE.search(line)
        if match:
            username, source_ip = match.groups()
            key = (line, username, source_ip)
            if key not in seen_failure_keys:
                seen_failure_keys.add(key)
                failed += 1
                users[username] += 1
                sources[source_ip] += 1
            continue

        invalid_match = INVALID_USER_RE.search(line)
        if invalid_match:
            username, source_ip = invalid_match.groups()
            key = (line, username, source_ip)
            if key not in seen_failure_keys:
                seen_failure_keys.add(key)
                failed += 1
                invalid_users += 1
                users[username] += 1
                sources[source_ip] += 1
            continue

        pam_match = PAM_FAILURE_RE.search(line)
        if pam_match:
            username = (pam_match.group(1) or "unknown").strip("';")
            source_ip = pam_match.group(2)
            key = (line, username, source_ip)
            if key not in seen_failure_keys:
                seen_failure_keys.add(key)
                failed += 1
                users[username] += 1
                sources[source_ip] += 1

    return {
        "fail_24h": failed,
        "top_src": sources.most_common(6),
        "top_users": users.most_common(5),
        "invalid_users_24h": invalid_users,
        "window_hours": LOG_WINDOW_HOURS,
    }


def last_login():
    result = run(
        ["/usr/bin/last", "-F", "-i", "-n", "10"],
        timeout=8,
    )
    if not result["ok"]:
        return None

    for line in result["stdout"].splitlines():
        parts = line.split()
        if len(parts) < 8:
            continue
        if parts[0] in {"reboot", "wtmp", "btmp", "shutdown"}:
            continue
        if parts[1] in {"still", "down"}:
            continue

        return {
            "user": parts[0],
            "ip": parts[2],
            "when": " ".join(parts[3:8]),
        }

    return None


# ---------------------------------------------------------------------------
# Mail statistics
# ---------------------------------------------------------------------------

def mail_stats(now=None):
    if now is None:
        now = dt.datetime.now().astimezone()

    paths = [
        Path("/var/log/mail.log.1"),
        Path("/var/log/mail.log"),
    ]
    lines = read_recent_log(paths, MAIL_TAIL_BYTES)

    counts = Counter()
    senders = Counter()

    sender_re = re.compile(r"from=<([^>]*)>")
    for line in lines:
        if not is_within_window(line, LOG_WINDOW_HOURS, now):
            continue

        if "status=sent" in line:
            counts["sent"] += 1
        if "status=deferred" in line:
            counts["deferred"] += 1
        if "status=bounced" in line:
            counts["bounced"] += 1
        if "NOQUEUE: reject" in line:
            counts["rejected"] += 1
        if "queued as" in line and "postfix/smtpd" in line:
            counts["received"] += 1
        if "imap-login: Login" in line:
            counts["imap_login"] += 1

        match = sender_re.search(line)
        if match and match.group(1):
            senders[match.group(1)] += 1

    queue_result = run(["/usr/bin/mailq"], timeout=MAIL_QUEUE_TIMEOUT)
    queue_count = 0
    if queue_result["ok"]:
        queue_count = sum(
            1
            for line in queue_result["stdout"].splitlines()
            if re.match(r"^[0-9A-F]{5,}(?:\*|!)?\s", line.strip())
        )

    maildrop_count = 0
    try:
        maildrop_path = Path("/var/spool/postfix/maildrop")
        with os.scandir(maildrop_path) as entries:
            maildrop_count = sum(1 for _ in entries)
    except OSError:
        maildrop_count = 0

    return {
        "sent": counts["sent"],
        "received": counts["received"],
        "imap_login": counts["imap_login"],
        "deferred": counts["deferred"],
        "bounced": counts["bounced"],
        "rejected": counts["rejected"],
        "queue": queue_count,
        "maildrop": maildrop_count,
        "top_senders": senders.most_common(5),
        "window_hours": LOG_WINDOW_HOURS,
    }


# ---------------------------------------------------------------------------
# Website access-log statistics
# ---------------------------------------------------------------------------

ACCESS_RE = re.compile(
    r'"(?P<method>[A-Z]+)\s+\S+\s+HTTP/[^"]+"\s+'
    r'(?P<status>\d{3})\b'
)


def web_stats():
    result = {}

    for domain, path in SITES.items():
        lines = read_tail(path, WEB_TAIL_BYTES)[-WEB_LINES:]
        request_count = 0
        server_errors = 0
        successful_posts = 0

        for line in lines:
            match = ACCESS_RE.search(line)
            if not match:
                continue

            request_count += 1
            method = match.group("method")
            status = match.group("status")

            if status.startswith("5"):
                server_errors += 1

            # Extract leading client IP from log line
            ip = line.split(None, 1)[0] if line else ""
            
            if (
                method == "POST"
                and (status.startswith("2") or status.startswith("3"))
                and status not in IGNORED_POST_CODES
                and not is_local_ip(ip)
            ):
                successful_posts += 1

        result[domain] = {
            "req": request_count,
            "e5xx": server_errors,
            "post": successful_posts,
            "sample_lines": min(len(lines), WEB_LINES),
        }

    return result


# ---------------------------------------------------------------------------
# Top processes
# ---------------------------------------------------------------------------

def top_procs():
    result = run(
        ["/usr/bin/ps", "-eo", "rss=,user=,comm=", "--sort=-rss"],
        timeout=8,
    )
    if not result["ok"]:
        return []

    aggregated = {}
    for line in result["stdout"].splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue

        rss_kb = safe_int(parts[0])
        username = parts[1]
        process_name = parts[2]
        key = (process_name, username)
        aggregated[key] = aggregated.get(key, 0) + rss_kb

    ordered = sorted(
        aggregated.items(),
        key=lambda item: item[1],
        reverse=True,
    )[:6]

    return [
        {
            "name": key[0],
            "user": key[1],
            "mb": max(0, rss // 1024),
        }
        for key, rss in ordered
    ]


# ---------------------------------------------------------------------------
# WordPress security & intrusion audit
# ---------------------------------------------------------------------------

STANDARD_WP_ROOT_PHPS = {
    "index.php",
    "wp-activate.php",
    "wp-blog-header.php",
    "wp-comments-post.php",
    "wp-config.php",
    "wp-config-sample.php",
    "wp-cron.php",
    "wp-links-opml.php",
    "wp-load.php",
    "wp-login.php",
    "wp-mail.php",
    "wp-settings.php",
    "wp-signup.php",
    "wp-trackback.php",
    "xmlrpc.php",
    "wordfence-waf.php",
}

PHP_EXEC_EXTS = {".php", ".phtml", ".php5", ".php7", ".php8", ".phar"}

SKIP_WALK_DIRS = {
    ".git",
    ".svn",
    "node_modules",
    "cache",
    "wp-rocket-config",
    "et-cache",
    "litespeed",
    "updraft",
    "ai1wm-backups",
}

WEBSHELL_PATTERNS = [
    ("eval_obfuscated", re.compile(
        r"\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|rawurldecode)\s*\(",
        re.IGNORECASE,
    )),
    ("dynamic_input_exec", re.compile(
        r"(?:\$_(?:POST|GET|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(|"
        r"\b(?:assert|create_function|system|exec|shell_exec|passthru|proc_open|popen)\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE))",
        re.IGNORECASE,
    )),
    ("known_webshell_sig", re.compile(
        r"(?:FilesMan|WSO\s+\d|c99shell|r57shell|b374k|Alfa-Team|IndoXploit|Mini\s*Shell)",
        re.IGNORECASE,
    )),
    ("preg_eval_modifier", re.compile(
        r"\bpreg_replace\s*\(\s*['\"][^'\"]*/e['\"]",
        re.IGNORECASE,
    )),
]

SENSITIVE_BACKUP_NAMES = {
    "wp-config.php.bak",
    "wp-config.php.old",
    "wp-config.php.save",
    "wp-config.php~",
    "wp-config.txt",
    ".env",
    "phpinfo.php",
    "info.php",
    "backup.zip",
    "backup.tar.gz",
    "backup.sql",
    "db.sql",
    "dump.sql",
    "database.sql",
}


def find_wp_cli():
    found = shutil.which("wp")
    if found:
        return found
    for candidate in WP_CLI_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def is_wordpress_dir(path):
    return (
        (path / "wp-includes" / "version.php").is_file()
        and (
            (path / "wp-config.php").is_file()
            or (path.parent / "wp-config.php").is_file()
            or (path / "wp-login.php").is_file()
        )
    )


def discover_wp_sites():
    discovered = {}
    seen_realpaths = set()

    def register(domain, candidate_path, log_path=None):
        try:
            real = Path(os.path.realpath(candidate_path))
        except OSError:
            return
        if not real.is_dir() or not is_wordpress_dir(real):
            return
        key = str(real)
        if key in seen_realpaths:
            return
        seen_realpaths.add(key)
        if log_path is None:
            candidate_log = Path(f"/var/log/ispconfig/httpd/{domain}/access.log")
            if candidate_log.is_file():
                log_path = candidate_log
        discovered[domain] = {"path": real, "log": log_path}

    for domain, path in WP_SITE_PATHS.items():
        register(domain, Path(path), SITES.get(domain))

    for domain, log_path in SITES.items():
        for candidate in (
            Path(f"/var/www/{domain}/web"),
            Path(f"/var/www/{domain}/public_html"),
            Path(f"/var/www/{domain}"),
        ):
            register(domain, candidate, log_path)

    www_dir = Path("/var/www")
    if www_dir.is_dir():
        try:
            for entry in sorted(www_dir.iterdir()):
                if entry.name in {"clients", "apps", "html", "php-fcgi-scripts", "conf"}:
                    continue
                web_sub = entry / "web"
                if web_sub.is_dir():
                    register(entry.name, web_sub)
                elif is_wordpress_dir(entry):
                    register(entry.name, entry)
        except OSError:
            pass

    clients_dir = Path("/var/www/clients")
    if clients_dir.is_dir():
        try:
            for web_sub in sorted(clients_dir.glob("*/*/web")):
                if web_sub.is_dir():
                    fallback_domain = f"{web_sub.parent.parent.name}/{web_sub.parent.name}"
                    register(fallback_domain, web_sub)
        except OSError:
            pass

    return discovered


def parse_wp_version(wp_path):
    ver_file = wp_path / "wp-includes" / "version.php"
    try:
        text = ver_file.read_text(encoding="utf-8", errors="replace")[:8192]
        match = re.search(r"\$wp_version\s*=\s*['\"]([^'\"]+)['\"]", text)
        return match.group(1) if match else "unknown"
    except OSError:
        return "unknown"


def scan_file_for_webshell(file_path):
    try:
        with open(file_path, "rb") as handle:
            raw = handle.read(65536)
        text = raw.decode("utf-8", errors="replace")
    except OSError:
        return None
    for rule_name, pattern in WEBSHELL_PATTERNS:
        if pattern.search(text):
            return rule_name
    return None


def inspect_wp_config(wp_path):
    cfg = wp_path / "wp-config.php"
    if not cfg.is_file() and (wp_path.parent / "wp-config.php").is_file():
        cfg = wp_path.parent / "wp-config.php"

    info = {
        "disallow_file_edit": False,
        "wp_debug": False,
        "wp_debug_display": False,
        "force_ssl_admin": False,
        "config_perms": "-",
        "config_world_readable": False,
        "debug_log_exposed": (wp_path / "wp-content" / "debug.log").is_file(),
        "install_php_exists": (wp_path / "wp-admin" / "install.php").is_file(),
        "backup_files_exposed": [],
    }

    try:
        st = cfg.stat()
        mode = st.st_mode & 0o777
        info["config_perms"] = f"{mode:04o}"
        info["config_world_readable"] = bool(mode & 0o004)
        text = cfg.read_text(encoding="utf-8", errors="replace")[:131072]
        cleaned = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
        cleaned = re.sub(r"(?m)^\s*(?://|#).*$", "", cleaned)

        def flag_true(const_name):
            pat = rf"define\s*\(\s*['\"]{re.escape(const_name)}['\"]\s*,\s*(true|1)\s*\)"
            return bool(re.search(pat, cleaned, re.IGNORECASE))

        info["disallow_file_edit"] = flag_true("DISALLOW_FILE_EDIT")
        info["wp_debug"] = flag_true("WP_DEBUG")
        info["wp_debug_display"] = flag_true("WP_DEBUG_DISPLAY")
        info["force_ssl_admin"] = flag_true("FORCE_SSL_ADMIN")
    except OSError:
        pass

    exposed = []
    for name in sorted(SENSITIVE_BACKUP_NAMES):
        if (wp_path / name).exists():
            exposed.append(name)
    info["backup_files_exposed"] = exposed[:20]
    return info


def run_wp_cli(wp_bin, wp_path, owner_uid, owner_gid, args, timeout=25):
    cmd = [wp_bin, f"--path={wp_path}", "--no-color", "--skip-packages"] + args
    env = os.environ.copy()
    env["HOME"] = "/tmp"
    env["WP_CLI_CACHE_DIR"] = "/tmp/.wp-cli-cache"

    if os.geteuid() == 0 and owner_uid == 0:
        cmd.append("--allow-root")
        preexec = None
    elif os.geteuid() == 0 and owner_uid > 0:
        def drop_privs():
            os.setgid(owner_gid)
            os.setuid(owner_uid)
        preexec = drop_privs
    else:
        preexec = None

    try:
        res = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env=env,
            preexec_fn=preexec,
        )
        return {
            "ok": res.returncode == 0,
            "stdout": res.stdout or "",
            "stderr": res.stderr or "",
            "returncode": res.returncode,
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "stdout": "", "stderr": "timeout", "returncode": -1}
    except OSError as exc:
        return {"ok": False, "stdout": "", "stderr": str(exc), "returncode": -1}


def load_json_cache(cache_path):
    try:
        with open(cache_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_json_cache(cache_path, cache):
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".cache.", suffix=".tmp", dir=str(cache_path.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(cache, handle, ensure_ascii=False)
            os.replace(tmp_name, cache_path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
    except OSError:
        pass


def get_wp_cli_cached_audit(wp_bin, wp_path, owner_uid, owner_gid, cache, now_ts):
    key = str(wp_path)
    entry = cache.get(key)
    if isinstance(entry, dict) and (now_ts - safe_int(entry.get("ts"))) < WP_CACHE_TTL_SECONDS:
        return entry, False

    result = {
        "ts": now_ts,
        "core_integrity": "unavailable",
        "core_detail": "wp-cli not installed",
        "core_modified_files": [],
        "plugin_updates": 0,
        "plugin_update_names": [],
        "theme_updates": 0,
        "admin_users": [],
        "admin_count": 0,
        "recent_admins": [],
    }

    if not wp_bin:
        return result, False

    # 1. Core checksums (with preserved WordPress whitelist)
    cs = run_wp_cli(wp_bin, wp_path, owner_uid, owner_gid, ["core", "verify-checksums"], timeout=25)
    combined_cs = (cs["stdout"] + "\n" + cs["stderr"]).strip()
    if cs["ok"]:
        result["core_integrity"] = "ok"
        result["core_detail"] = cs["stdout"].strip()[:240] or "OK"
    elif "doesn't verify against checksum" in combined_cs or "File should not exist" in combined_cs:
        whitelisted_cs = set(WP_WHITELISTED_FILES)
        bad_files = []
        for line in combined_cs.splitlines():
            sline = line.strip()
            if not ("Warning:" in sline or "Error:" in sline):
                continue
            if "Error: WordPress installation doesn't verify against checksums." in sline:
                continue
            if "File doesn't exist: readme.html" in sline:
                continue
            if any(f"File should not exist: {w}" in sline for w in whitelisted_cs):
                continue
            bad_files.append(sline[:160])
        if bad_files:
            result["core_integrity"] = "modified"
            result["core_modified_files"] = bad_files[:20]
            result["core_detail"] = f"{len(bad_files)} مورد تغییر یا فایل اضافی در هسته"
        else:
            result["core_integrity"] = "ok"
            result["core_detail"] = "OK"
    else:
        result["core_integrity"] = "error"
        result["core_detail"] = (cs["stderr"] or cs["stdout"]).strip()[:200]

    # 2. Plugin & theme updates
    pl = run_wp_cli(
        wp_bin, wp_path, owner_uid, owner_gid,
        ["plugin", "list", "--update=available", "--field=name", "--format=json"],
        timeout=20,
    )
    if pl["ok"]:
        try:
            names = json.loads(pl["stdout"] or "[]")
            if isinstance(names, list):
                result["plugin_updates"] = len(names)
                result["plugin_update_names"] = [str(n) for n in names[:20]]
        except json.JSONDecodeError:
            pass

    th = run_wp_cli(
        wp_bin, wp_path, owner_uid, owner_gid,
        ["theme", "list", "--update=available", "--field=name", "--format=json"],
        timeout=20,
    )
    if th["ok"]:
        try:
            tnames = json.loads(th["stdout"] or "[]")
            if isinstance(tnames, list):
                result["theme_updates"] = len(tnames)
        except json.JSONDecodeError:
            pass

    # 3. Admin users audit
    us = run_wp_cli(
        wp_bin, wp_path, owner_uid, owner_gid,
        ["user", "list", "--role=administrator", "--fields=user_login,user_registered", "--format=json"],
        timeout=15,
    )
    if us["ok"]:
        try:
            users = json.loads(us["stdout"] or "[]")
            if isinstance(users, list):
                result["admin_count"] = len(users)
                result["admin_users"] = [str(u.get("user_login", "")) for u in users[:20]]
                cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=7)
                recent_admins = []
                for u in users:
                    reg = str(u.get("user_registered", "")).strip()
                    if reg:
                        try:
                            reg_dt = dt.datetime.strptime(reg[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
                            if reg_dt >= cutoff:
                                recent_admins.append(str(u.get("user_login", "")))
                        except ValueError:
                            pass
                result["recent_admins"] = recent_admins[:10]
        except json.JSONDecodeError:
            pass

    cache[key] = result
    return result, True


def audit_single_wp_site(domain, wp_path, wp_bin, cache, now_ts):
    try:
        st = wp_path.stat()
        owner_uid, owner_gid = st.st_uid, st.st_gid
        try:
            owner_name = pwd.getpwuid(owner_uid).pw_name
        except KeyError:
            owner_name = str(owner_uid)
    except OSError:
        owner_uid, owner_gid, owner_name = 0, 0, "unknown"

    wp_version = parse_wp_version(wp_path)
    hardening = inspect_wp_config(wp_path)

    upload_phps = []
    unknown_root_phps = []
    recent_phps = []
    webshell_hits = []

    # Check root directory for unknown PHP files (preserving whitelist).
    whitelisted_root_phps = set(WP_WHITELISTED_FILES)
    try:
        for entry in wp_path.iterdir():
            if entry.is_file() and entry.suffix.lower() in PHP_EXEC_EXTS:
                if entry.name not in STANDARD_WP_ROOT_PHPS and entry.name not in whitelisted_root_phps:
                    rel = entry.name
                    unknown_root_phps.append(rel)
                    hit = scan_file_for_webshell(entry)
                    if hit:
                        webshell_hits.append({"file": rel, "rule": hit, "in_uploads": False})
    except OSError:
        pass

    cutoff_24h = now_ts - 86400
    uploads_dir = wp_path / "wp-content" / "uploads"
    scanned_files = 0
    max_walk_files = 30000

    for root, dirs, files in os.walk(wp_path, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_WALK_DIRS]
        root_path = Path(root)
        in_uploads = root_path == uploads_dir or uploads_dir in root_path.parents
        for fname in files:
            scanned_files += 1
            if scanned_files > max_walk_files:
                break
            ext = os.path.splitext(fname)[1].lower()
            if ext not in PHP_EXEC_EXTS:
                continue
            fpath = root_path / fname
            try:
                rel = str(fpath.relative_to(wp_path))
                mtime = fpath.stat().st_mtime
            except (OSError, ValueError):
                continue

            is_hidden = fname.startswith(".")
            suspicious_target = False
            if in_uploads:
                if len(upload_phps) < 30:
                    upload_phps.append(rel)
                suspicious_target = True

            if mtime >= cutoff_24h or is_hidden:
                if mtime >= cutoff_24h and len(recent_phps) < 50:
                    recent_phps.append(rel)
                suspicious_target = True

            if suspicious_target and len(webshell_hits) < 30:
                hit = scan_file_for_webshell(fpath)
                if hit:
                    webshell_hits.append({"file": rel, "rule": hit, "in_uploads": in_uploads})
        if scanned_files > max_walk_files:
            break

    cli_info, cache_dirty = get_wp_cli_cached_audit(
        wp_bin, wp_path, owner_uid, owner_gid, cache, now_ts
    )

    site_status = "ok"
    if (
        upload_phps
        or webshell_hits
        or cli_info.get("core_integrity") == "modified"
    ):
        site_status = "crit"
    elif (
        unknown_root_phps
        or cli_info.get("recent_admins")
        or hardening.get("config_world_readable")
        or hardening.get("debug_log_exposed")
        or hardening.get("backup_files_exposed")
        or cli_info.get("plugin_updates", 0) > 0
        or cli_info.get("theme_updates", 0) > 0
    ):
        site_status = "warn"

    site_obj = {
        "domain": domain,
        "path": str(wp_path),
        "owner": owner_name,
        "wp_version": wp_version,
        "wp_cli": bool(wp_bin),
        "core_integrity": cli_info.get("core_integrity", "unavailable"),
        "core_detail": cli_info.get("core_detail", ""),
        "core_modified_files": cli_info.get("core_modified_files", []),
        "upload_phps": upload_phps[:30],
        "unknown_root_phps": unknown_root_phps[:30],
        "recent_phps_24h": recent_phps[:30],
        "recent_phps_24h_count": len(recent_phps),
        "webshell_hits": webshell_hits[:30],
        "admin_users": cli_info.get("admin_users", []),
        "admin_count": cli_info.get("admin_count", 0),
        "recent_admins": cli_info.get("recent_admins", []),
        "plugin_updates": cli_info.get("plugin_updates", 0),
        "plugin_update_names": cli_info.get("plugin_update_names", []),
        "theme_updates": cli_info.get("theme_updates", 0),
        "hardening": hardening,
        "cache_age_s": max(0, now_ts - safe_int(cli_info.get("ts"), now_ts)),
        "status": site_status,
    }
    return site_obj, cache_dirty


def wp_security_audit(discovered_sites=None):
    if discovered_sites is None:
        discovered_sites = discover_wp_sites()
    wp_bin = find_wp_cli()
    cache = load_json_cache(WP_CACHE_FILE)
    now_ts = int(time.time())
    dirty = False

    sites_out = []
    for domain, meta in discovered_sites.items():
        site_obj, item_dirty = audit_single_wp_site(
            domain, meta["path"], wp_bin, cache, now_ts
        )
        dirty = dirty or item_dirty
        sites_out.append(site_obj)

    if dirty:
        save_json_cache(WP_CACHE_FILE, cache)

    summary = {
        "site_count": len(sites_out),
        "crit_sites": sum(1 for s in sites_out if s["status"] == "crit"),
        "warn_sites": sum(1 for s in sites_out if s["status"] == "warn"),
        "total_upload_phps": sum(len(s["upload_phps"]) for s in sites_out),
        "total_webshell_hits": sum(len(s["webshell_hits"]) for s in sites_out),
        "total_core_issues": sum(1 for s in sites_out if s["core_integrity"] == "modified"),
        "total_recent_phps": sum(s["recent_phps_24h_count"] for s in sites_out),
        "total_updates": sum(s["plugin_updates"] + s["theme_updates"] for s in sites_out),
    }
    return {"sites": sites_out, "summary": summary}


# ---------------------------------------------------------------------------
# Web attack, XML-RPC, scan & blind-attack indicator analysis
# ---------------------------------------------------------------------------

LOG_LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<target>\S+)(?:\s+HTTP/[^"]*)?"\s+'
    r'(?P<status>\d{3})\s+\S+'
    r'(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)

SCANNER_UA_RE = re.compile(
    r"(?:wpscan|nikto|sqlmap|nuclei|acunetix|nessus|openvas|masscan|zgrab|"
    r"gobuster|dirbuster|ffuf|wfuzz|feroxbuster|httpx|zmeu|morfeus|havij|"
    r"python-requests|go-http-client|libwww-perl|curl/|wget/)",
    re.IGNORECASE,
)

LEGIT_BOT_UA_RE = re.compile(
    r"(?:googlebot|bingbot|yandexbot|duckduckbot|applebot|slurp)",
    re.IGNORECASE,
)

SENSITIVE_PROBE_RE = re.compile(
    r"(?:/\.env\b|/\.git(?:/|$)|/wp-config\.php(?:~|\.bak|\.old|\.save|\.swp|\.txt)|"
    r"/wp-content/debug\.log\b|/wp-admin/(?:install|setup-config)\.php\b|"
    r"/wlwmanifest\.xml\b|/phpinfo(?:\.php)?\b|/phpmyadmin\b|/pma\b|/adminer|"
    r"\.(?:sql|tar\.gz|tgz|bak|old)$)",
    re.IGNORECASE,
)

WEBSHELL_PROBE_RE = re.compile(
    r"/(?:shell|wso|alfa|c99|r57|b374k|up|fm|filemanager|eval-stdin|cmd|backdoor|"
    r"xmrlpc|wp-22|wp-configs|mah|fx|gel4y|anon|marijuana)\.php\b|"
    r"/wp-content/(?:uploads|themes|plugins)/[^?\s]*?(?:shell|wso|alfa|c99|b374k|timthumb|revslider)",
    re.IGNORECASE,
)

BLIND_SQLI_RE = re.compile(
    r"(?:\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|dbms_pipe)\s*\(|"
    r"\bwaitfor\s+delay\b|"
    r"\bunion\s+(?:all\s+)?select\b|"
    r"(?:^|[?&=\s])(?:'|\"|%27)\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
    r"\b(?:or|and)\s+1\s*=\s*1\b|"
    r"/\*!|'\s*--)",
    re.IGNORECASE,
)

BLIND_RCE_RE = re.compile(
    r"(?:;\s*(?:wget|curl|bash|sh|nc|python|perl|php)\b|"
    r"\|\s*(?:bash|sh|nc)\b|"
    r"\$\((?:curl|wget|id|whoami|uname|cat)|"
    r"`(?:curl|wget|id|whoami|cat)|"
    r"/bin/(?:ba)?sh\b|"
    r"\bcat\s+/etc/passwd\b|"
    r"(?:^|[?&])(?:cmd|exec|command)=[^&]*(?:whoami|wget|curl|nslookup|ping))",
    re.IGNORECASE,
)

LFI_TRAVERSAL_RE = re.compile(
    r"(?:\.\./|\.\.\\|/etc/passwd\b|/etc/shadow\b|/proc/self/environ\b|"
    r"php://(?:input|filter)|phar://|expect://|file:///)",
    re.IGNORECASE,
)

SSRF_XXE_SSTI_RE = re.compile(
    r"(?:\$\{jndi:|<!entity\b|\{\{\s*7\s*\*\s*7\s*\}\}|\{\{\s*config\b|"
    r"169\.254\.169\.254)",
    re.IGNORECASE,
)

XSS_PROBE_RE = re.compile(
    r"(?:<script\b|javascript:|on(?:error|load|focus|mouseover)\s*=|document\.cookie)",
    re.IGNORECASE,
)

STATIC_EXT_RE = re.compile(
    r"\.(?:css|js|png|jpe?g|gif|webp|avif|svg|woff2?|ttf|eot|ico|map)(?:\?|$)",
    re.IGNORECASE,
)

USER_ENUM_RE = re.compile(
    r"(?:/wp-json/wp/v2/users\b|[?&]author=\d+\b)",
    re.IGNORECASE,
)


@functools.lru_cache(maxsize=1)
def get_server_ips() -> set:
    """Collect normalized IPs from ip command, hostname -I, and socket fallback."""
    ips = set()
    
    # Try ip -o addr show
    try:
        result = subprocess.run(
            ['ip', '-o', 'addr', 'show'],
            capture_output=True,
            text=True,
            timeout=2
        )
        if result.returncode == 0:
            for line in result.stdout.splitlines():
                # Format: 1: eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global eth0
                parts = line.split()
                for i, part in enumerate(parts):
                    if part == 'inet' and i + 1 < len(parts):
                        ip_with_cidr = parts[i + 1]
                        ip = ip_with_cidr.split('/')[0]
                        try:
                            # Normalize and add
                            ipaddress.ip_address(ip)
                            ips.add(ip)
                        except ValueError:
                            pass
    except Exception:
        pass
    
    # Try hostname -I
    try:
        result = subprocess.run(
            ['hostname', '-I'],
            capture_output=True,
            text=True,
            timeout=2
        )
        if result.returncode == 0:
            for ip in result.stdout.split():
                try:
                    ipaddress.ip_address(ip)
                    ips.add(ip)
                except ValueError:
                    pass
    except Exception:
        pass
    
    # Socket UDP connect fallback to 8.8.8.8
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            ipaddress.ip_address(ip)
            ips.add(ip)
    except Exception:
        pass
    
    return ips


def is_local_ip(ip_str: str) -> bool:
    """Check if IP is loopback or in server IPs."""
    # Normalize the IP string
    try:
        normalized = str(ipaddress.ip_address(ip_str.strip()))
    except (ValueError, AttributeError):
        return False
    
    # Check if it's loopback
    try:
        if ipaddress.ip_address(normalized).is_loopback:
            return True
    except ValueError:
        return False
    
    # Check if it's in server IPs
    server_ips = get_server_ips()
    if normalized in server_ips:
        return True
    
    return False

def shorten_target(target, limit=110):
    clean = re.sub(r"[\x00-\x1f\x7f]", "", target)
    return clean[:limit] + ("..." if len(clean) > limit else "")


def web_attack_indicators(discovered_sites=None):
    log_sources = dict(SITES)
    if discovered_sites:
        for domain, meta in discovered_sites.items():
            if domain not in log_sources and meta.get("log"):
                log_sources[domain] = meta["log"]

    totals = Counter()
    by_site = {}
    ip_stats = {}
    recent_events = []
    suspicious_200_events = []

    for domain, path in log_sources.items():
        if not path:
            continue
        lines = read_tail(path, WEB_TAIL_BYTES)[-WEB_LINES:]
        site_counts = Counter()
        site_403_404_by_ip = Counter()
        parsed_count = 0

        for line in lines:
            match = LOG_LINE_RE.match(line)
            if not match:
                continue

            parsed_count += 1
            ip = match.group("ip")
            raw_time = match.group("time")
            method = match.group("method")
            raw_target = match.group("target")
            status = match.group("status")
            ua = match.group("ua") or ""

            time_short = raw_time.split(":", 1)[1].split(" ", 1)[0] if ":" in raw_time else raw_time[:16]
            decoded_target = urllib.parse.unquote_plus(raw_target)
            target_lower = decoded_target.lower()
            path_only = target_lower.split("?", 1)[0]

            categories = []

            if path_only.endswith("/xmlrpc.php") or path_only == "/xmlrpc.php":
                site_counts["xmlrpc"] += 1
                totals["xmlrpc"] += 1
                categories.append("xmlrpc")
                if method == "POST":
                    site_counts["xmlrpc_post"] += 1
                    totals["xmlrpc_post"] += 1
                    if status == "200":
                        site_counts["xmlrpc_200"] += 1
                        totals["xmlrpc_200"] += 1

            if path_only.endswith("/wp-login.php") or path_only == "/wp-login.php":
                site_counts["wp_login"] += 1
                totals["wp_login"] += 1
                if method == "POST":
                    site_counts["wp_login_post"] += 1
                    totals["wp_login_post"] += 1
                    categories.append("wp_login")

            if USER_ENUM_RE.search(decoded_target):
                site_counts["user_enum"] += 1
                totals["user_enum"] += 1
                categories.append("user_enum")

            if path_only.endswith("/wp-cron.php") and not is_local_ip(ip):
                site_counts["wp_cron"] += 1
                totals["wp_cron_abuse"] += 1
                categories.append("wp_cron")

            is_scan = False
            if ua and not LEGIT_BOT_UA_RE.search(ua) and SCANNER_UA_RE.search(ua) and not is_local_ip(ip):
                site_counts["scans"] += 1
                totals["scans"] += 1
                totals["scanner_ua"] += 1
                is_scan = True
                categories.append("scanner_ua")

            if SENSITIVE_PROBE_RE.search(decoded_target):
                if not is_scan:
                    site_counts["scans"] += 1
                    totals["scans"] += 1
                totals["sensitive_probes"] += 1
                is_scan = True
                categories.append("sensitive_probe")

            if WEBSHELL_PROBE_RE.search(decoded_target):
                if not is_scan:
                    site_counts["scans"] += 1
                    totals["scans"] += 1
                totals["webshell_probes"] += 1
                is_scan = True
                categories.append("webshell_probe")

            inspect_blob = decoded_target + " " + urllib.parse.unquote_plus(ua)
            blind_hit = False
            if BLIND_SQLI_RE.search(inspect_blob):
                site_counts["blind_sqli"] += 1
                totals["blind_sqli"] += 1
                blind_hit = True
                categories.append("blind_sqli")
            if BLIND_RCE_RE.search(inspect_blob):
                site_counts["blind_rce"] += 1
                totals["blind_rce"] += 1
                blind_hit = True
                categories.append("blind_rce")
            if LFI_TRAVERSAL_RE.search(inspect_blob):
                site_counts["lfi_traversal"] += 1
                totals["lfi_traversal"] += 1
                blind_hit = True
                categories.append("lfi")
            if SSRF_XXE_SSTI_RE.search(inspect_blob):
                site_counts["ssrf_xxe_ssti"] += 1
                totals["ssrf_xxe_ssti"] += 1
                blind_hit = True
                categories.append("ssrf_xxe_ssti")
            if XSS_PROBE_RE.search(inspect_blob):
                site_counts["xss"] += 1
                totals["xss"] += 1
                blind_hit = True
                categories.append("xss")

            if blind_hit:
                site_counts["blind_attacks"] += 1
                totals["blind_attacks"] += 1

            if status in {"403", "404"} and not STATIC_EXT_RE.search(path_only) and not is_local_ip(ip):
                site_403_404_by_ip[ip] += 1

            if status == "200" and (
                blind_hit
                or "webshell_probe" in categories
                or "sensitive_probe" in categories
            ):
                site_counts["suspicious_200"] += 1
                totals["suspicious_200"] += 1
                suspicious_200_events.append({
                    "time": time_short,
                    "site": domain,
                    "ip": ip,
                    "method": method,
                    "status": status,
                    "category": ",".join(categories),
                    "target": shorten_target(decoded_target),
                })

            if categories and not is_local_ip(ip):
                key = (ip, domain)
                rec = ip_stats.get(key)
                if rec is None:
                    rec = {"ip": ip, "site": domain, "count": 0, "types": set(), "last_target": "", "last_status": ""}
                    ip_stats[key] = rec
                rec["count"] += 1
                rec["types"].update(categories)
                rec["last_target"] = shorten_target(decoded_target, 70)
                rec["last_status"] = status

                recent_events.append({
                    "time": time_short,
                    "site": domain,
                    "ip": ip,
                    "method": method,
                    "status": status,
                    "category": ",".join(categories[:2]),
                    "target": shorten_target(decoded_target, 90),
                })

        brute_ips = [ip for ip, cnt in site_403_404_by_ip.items() if cnt >= 20]
        totals["dir_bruteforce_ips"] += len(brute_ips)
        for ip in brute_ips:
            key = (ip, domain)
            rec = ip_stats.get(key)
            if rec is None:
                rec = {
                    "ip": ip,
                    "site": domain,
                    "count": site_403_404_by_ip[ip],
                    "types": {"dir_scan"},
                    "last_target": f"{site_403_404_by_ip[ip]}x 403/404",
                    "last_status": "404",
                }
                ip_stats[key] = rec
            else:
                rec["types"].add("dir_scan")

        by_site[domain] = {
            "sample_lines": parsed_count,
            "xmlrpc": site_counts["xmlrpc"],
            "xmlrpc_post": site_counts["xmlrpc_post"],
            "xmlrpc_200": site_counts["xmlrpc_200"],
            "wp_login": site_counts["wp_login"],
            "wp_login_post": site_counts["wp_login_post"],
            "user_enum": site_counts["user_enum"],
            "wp_cron": site_counts["wp_cron"],
            "scans": site_counts["scans"],
            "dir_brute_ips": len(brute_ips),
            "blind_attacks": site_counts["blind_attacks"],
            "blind_sqli": site_counts["blind_sqli"],
            "blind_rce": site_counts["blind_rce"],
            "lfi_traversal": site_counts["lfi_traversal"],
            "ssrf_xxe_ssti": site_counts["ssrf_xxe_ssti"],
            "xss": site_counts["xss"],
            "suspicious_200": site_counts["suspicious_200"],
        }

    top_attackers = sorted(
        ip_stats.values(),
        key=lambda item: item["count"],
        reverse=True,
    )[:12]
    for item in top_attackers:
        item["types"] = sorted(item["types"])

    recent_events = recent_events[-30:][::-1]
    suspicious_200_events = suspicious_200_events[-20:][::-1]

    return {
        "window_lines": WEB_LINES,
        "window_hours": LOG_WINDOW_HOURS,
        "totals": {
            "xmlrpc": totals["xmlrpc"],
            "xmlrpc_post": totals["xmlrpc_post"],
            "xmlrpc_200": totals["xmlrpc_200"],
            "wp_login": totals["wp_login"],
            "wp_login_post": totals["wp_login_post"],
            "user_enum": totals["user_enum"],
            "wp_cron_abuse": totals["wp_cron_abuse"],
            "scans": totals["scans"],
            "scanner_ua": totals["scanner_ua"],
            "sensitive_probes": totals["sensitive_probes"],
            "webshell_probes": totals["webshell_probes"],
            "dir_bruteforce_ips": totals["dir_bruteforce_ips"],
            "blind_attacks": totals["blind_attacks"],
            "blind_sqli": totals["blind_sqli"],
            "blind_rce": totals["blind_rce"],
            "lfi_traversal": totals["lfi_traversal"],
            "ssrf_xxe_ssti": totals["ssrf_xxe_ssti"],
            "xss": totals["xss"],
            "suspicious_200": totals["suspicious_200"],
        },
        "by_site": by_site,
        "top_attackers": top_attackers,
        "recent_events": recent_events,
        "suspicious_200_events": suspicious_200_events,
    }


# ---------------------------------------------------------------------------
# Supplementary monitoring (inodes, SSL certs, sockets, auth/sudo, persistence)
# ---------------------------------------------------------------------------

def check_disk_inodes():
    mounts = []
    for mpoint in ("/", "/var"):
        if mpoint == "/var" and not os.path.ismount("/var"):
            continue
        try:
            st = os.statvfs(mpoint)
            total = st.f_files
            free = st.f_ffree
            used = max(0, total - free)
            pct = round((used / total) * 100.0, 1) if total > 0 else 0.0
            mounts.append({
                "mount": mpoint,
                "inodes_total": total,
                "inodes_used": used,
                "inodes_free": free,
                "inodes_pct": pct,
            })
        except OSError:
            pass
    return mounts


def discover_ssl_cert_paths(discovered_wp=None):
    domains = set(SITES.keys())
    if discovered_wp:
        for dom in discovered_wp.keys():
            if "/" not in dom:
                domains.add(dom)
    candidates = []
    seen_files = set()

    for dom in sorted(domains):
        possible = [
            Path(f"/etc/letsencrypt/live/{dom}/cert.pem"),
            Path(f"/var/www/{dom}/ssl/{dom}-le.crt"),
            Path(f"/var/www/{dom}/ssl/{dom}.crt"),
        ]
        if discovered_wp and dom in discovered_wp:
            wp_path = discovered_wp[dom].get("path")
            if wp_path:
                possible.append(Path(wp_path).parent / "ssl" / f"{dom}-le.crt")
                possible.append(Path(wp_path).parent / "ssl" / f"{dom}.crt")

        for p in possible:
            try:
                if p.is_file():
                    real = os.path.realpath(p)
                    if real not in seen_files:
                        seen_files.add(real)
                        candidates.append((dom, Path(real)))
                        break
            except OSError:
                continue
    return candidates


def parse_openssl_enddate(raw_date):
    raw_date = raw_date.strip()
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            parsed = dt.datetime.strptime(raw_date, fmt)
            return parsed.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
    return None


def check_ssl_certs(discovered_wp=None, now=None):
    if now is None:
        now = dt.datetime.now(dt.timezone.utc)
    else:
        now = now.astimezone(dt.timezone.utc)

    certs = []
    openssl_bin = shutil.which("openssl") or "/usr/bin/openssl"
    if not os.path.isfile(openssl_bin):
        return certs

    for dom, cert_path in discover_ssl_cert_paths(discovered_wp):
        res = run([openssl_bin, "x509", "-in", str(cert_path), "-noout", "-enddate"], timeout=4)
        if not res["ok"]:
            continue
        line = res["stdout"].strip()
        if "=" not in line:
            continue
        raw_end = line.split("=", 1)[1].strip()
        end_dt = parse_openssl_enddate(raw_end)
        if end_dt is None:
            continue
        days_left = int((end_dt - now).total_seconds() // 86400)
        status = "ok"
        if days_left <= 5:
            status = "crit"
        elif days_left <= 14:
            status = "warn"
        certs.append({
            "domain": dom,
            "path": str(cert_path),
            "not_after": end_dt.strftime("%Y-%m-%d"),
            "days_left": days_left,
            "status": status,
        })
    return certs


def check_network_sockets():
    states = Counter()
    remote_ips = Counter()
    output = command_text(["/usr/bin/ss", "-tanH"], timeout=5)
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        st = parts[0].upper()
        states[st] += 1
        peer = parts[4]
        host, _ = parse_local_endpoint(peer)
        host = host.split("%", 1)[0]
        if host and host not in {"*", "0.0.0.0", "::"} and not is_local_ip(host):
            remote_ips[host] += 1

    return {
        "established": states.get("ESTAB", 0),
        "syn_recv": states.get("SYN-RECV", 0),
        "time_wait": states.get("TIME-WAIT", 0),
        "close_wait": states.get("CLOSE-WAIT", 0),
        "total_tcp": sum(states.values()),
        "top_remote_ips": remote_ips.most_common(8),
    }


def check_auth_and_users(now=None):
    if now is None:
        now = dt.datetime.now().astimezone()

    uid0_users = []
    try:
        for entry in pwd.getpwall():
            if entry.pw_uid == 0:
                uid0_users.append(entry.pw_name)
    except OSError:
        uid0_users = ["root"]

    lines = read_recent_log([Path("/var/log/auth.log.1"), Path("/var/log/auth.log")], AUTH_TAIL_BYTES)
    ssh_accepted = 0
    sudo_cmds = 0
    accepted_ips = Counter()

    acc_re = re.compile(r"Accepted\s+\S+\s+for\s+\S+\s+from\s+(\S+)")
    for line in lines:
        if not is_within_window(line, LOG_WINDOW_HOURS, now):
            continue
        m = acc_re.search(line)
        if m:
            ssh_accepted += 1
            accepted_ips[m.group(1)] += 1
        if "sudo:" in line and "COMMAND=" in line:
            sudo_cmds += 1

    sensitive_modified_24h = []
    cutoff = time.time() - 86400
    for fpath in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config"):
        try:
            if os.path.exists(fpath) and os.stat(fpath).st_mtime >= cutoff:
                sensitive_modified_24h.append(fpath)
        except OSError:
            pass

    who_out = command_text(["/usr/bin/who"], timeout=4)
    active_sessions = [l.strip() for l in who_out.splitlines() if l.strip()][:10]

    return {
        "uid0_users": sorted(uid0_users),
        "ssh_accepted_24h": ssh_accepted,
        "accepted_ips": accepted_ips.most_common(5),
        "sudo_commands_24h": sudo_cmds,
        "sensitive_files_modified_24h": sensitive_modified_24h,
        "active_sessions_count": len(active_sessions),
        "active_sessions": active_sessions,
    }


def check_persistence_and_system(now_ts):
    failed_units = []
    res_fail = run(["/usr/bin/systemctl", "--failed", "--no-legend", "--plain"], timeout=5)
    if res_fail["ok"]:
        for line in res_fail["stdout"].splitlines():
            parts = line.split()
            if parts:
                failed_units.append(parts[0])

    recent_cron_files = []
    cutoff = now_ts - 86400
    for cdir in ("/etc/cron.d", "/var/spool/cron/crontabs"):
        try:
            p = Path(cdir)
            if p.is_dir():
                for item in p.iterdir():
                    if item.is_file() and item.stat().st_mtime >= cutoff:
                        recent_cron_files.append(str(item))
        except OSError:
            pass

    oom_24h = 0
    kern_lines = read_recent_log(
        [Path("/var/log/kern.log"), Path("/var/log/syslog")],
        KERN_TAIL_BYTES,
    )
    now_dt = dt.datetime.now().astimezone()
    for line in kern_lines:
        if "Out of memory:" in line or "Killed process" in line:
            if is_within_window(line, LOG_WINDOW_HOURS, now_dt):
                oom_24h += 1

    reboot_required = Path("/var/run/reboot-required").exists()

    # Cached pending apt upgrades (60m TTL)
    sys_cache = load_json_cache(SYS_CACHE_FILE)
    apt_entry = sys_cache.get("apt")
    pending_updates = 0
    security_updates = 0
    if isinstance(apt_entry, dict) and (now_ts - safe_int(apt_entry.get("ts"))) < SYS_CACHE_TTL_SECONDS:
        pending_updates = safe_int(apt_entry.get("pending", 0))
        security_updates = safe_int(apt_entry.get("security", 0))
    else:
        apt_check = Path("/usr/lib/update-notifier/apt-check")
        if apt_check.is_file() and os.access(apt_check, os.X_OK):
            ac = run([str(apt_check)], timeout=10)
            combined = (ac["stdout"] + ac["stderr"]).strip()
            if ";" in combined:
                parts = combined.split(";", 1)
                pending_updates = safe_int(parts[0])
                security_updates = safe_int(parts[1])
        else:
            apt_get = shutil.which("apt-get")
            if apt_get:
                ag = run([apt_get, "-s", "-q", "upgrade"], timeout=10)
                if ag["ok"]:
                    for line in ag["stdout"].splitlines():
                        if line.startswith("Inst "):
                            pending_updates += 1
                            if "security" in line.lower():
                                security_updates += 1
        sys_cache["apt"] = {
            "ts": now_ts,
            "pending": pending_updates,
            "security": security_updates,
        }
        save_json_cache(SYS_CACHE_FILE, sys_cache)

    return {
        "failed_units": failed_units[:20],
        "recent_cron_files": recent_cron_files[:20],
        "oom_24h": oom_24h,
        "reboot_required": reboot_required,
        "pending_updates": pending_updates,
        "security_updates": security_updates,
    }


def supplementary_checks(discovered_wp=None, now=None):
    if now is None:
        now = dt.datetime.now().astimezone()
    now_ts = int(now.timestamp())
    return {
        "disk_inodes": check_disk_inodes(),
        "ssl_certs": check_ssl_certs(discovered_wp, now),
        "network": check_network_sockets(),
        "auth_audit": check_auth_and_users(now),
        "persistence": check_persistence_and_system(now_ts),
    }


# ---------------------------------------------------------------------------
# Baseline & Triage (Acknowledge / False Positive) loading
# ---------------------------------------------------------------------------

def load_triage_rules(now_ts=None):
    if now_ts is None:
        now_ts = int(time.time())
    try:
        with open(TRIAGE_FILE, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {}

    rules_raw = raw.get("rules", raw) if isinstance(raw, dict) else {}
    if not isinstance(rules_raw, dict):
        return {}

    active = {}
    for fid, rec in rules_raw.items():
        if not isinstance(rec, dict):
            continue
        status = rec.get("status")
        if status not in {"ack", "fp"}:
            continue
        exp = rec.get("expires_at")
        if exp is not None and safe_int(exp) > 0 and safe_int(exp) < now_ts:
            continue
        active[str(fid)] = {
            "status": status,
            "note": str(rec.get("note", ""))[:240],
            "updated_at": safe_int(rec.get("updated_at", 0)),
            "updated_by": str(rec.get("updated_by", "admin"))[:64],
        }
    return active


def load_manual_baseline():
    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def snapshot_current_baseline(data):
    mem = data.get("mem") or {}
    mem_total = max(1, safe_int(mem.get("total"), 1))
    ram_pct = round(((mem_total - safe_int(mem.get("avail"))) / mem_total) * 100.0, 1)
    swap_total = safe_int(mem.get("swap_total"))
    swap_pct = round((safe_int(mem.get("swap_used")) / swap_total) * 100.0, 1) if swap_total > 0 else 0.0
    disk = data.get("disk") or {}
    disk_total = safe_float(disk.get("total_gb"))
    disk_pct = round((safe_float(disk.get("used_gb")) / disk_total) * 100.0, 1) if disk_total > 0 else 0.0

    supp = data.get("supplementary") or {}
    auth = supp.get("auth_audit") or {}
    net = supp.get("network") or {}

    wp_admins = {}
    for site in (data.get("wordpress") or {}).get("sites", []):
        dom = site.get("domain")
        if dom:
            wp_admins[dom] = sorted(site.get("admin_users") or [])

    web_post_total = sum(safe_int(v.get("post")) for v in (data.get("web") or {}).values())

    return {
        "ports": sorted(data.get("ports") or []),
        "active_services": sorted(
            svc for svc, st in (data.get("services") or {}).items() if st == "active"
        ),
        "uid0_users": sorted(auth.get("uid0_users") or ["root"]),
        "wp_admins": wp_admins,
        "metrics": {
            "ram_pct": ram_pct,
            "swap_pct": swap_pct,
            "disk_pct": disk_pct,
            "load_1": safe_float((data.get("load") or [0.0])[0]),
            "mail_queue": safe_int((data.get("mail") or {}).get("queue")),
            "ssh_fail_24h": safe_int((data.get("ssh") or {}).get("fail_24h")),
            "web_post_total": web_post_total,
            "established_conns": safe_int(net.get("established")),
        },
    }


def evaluate_baseline(data, auto_stats=None):
    manual = load_manual_baseline()
    current = snapshot_current_baseline(data)
    drifts = []

    if manual:
        mode = "manual"
        saved_at = safe_int(manual.get("saved_at"))
        expected = {
            "ports": sorted(manual.get("ports") or []),
            "active_services": sorted(manual.get("active_services") or []),
            "uid0_users": sorted(manual.get("uid0_users") or ["root"]),
            "wp_admins": manual.get("wp_admins") or {},
            "thresholds": manual.get("thresholds") or {},
        }

        new_ports = sorted(set(current["ports"]) - set(expected["ports"]))
        if new_ports:
            drifts.append({
                "id": "drift:new_ports",
                "severity": "high",
                "metric": "ports",
                "expected": ", ".join(expected["ports"]) or "-",
                "actual": ", ".join(new_ports),
                "message": f"پورت عمومی جدید خارج از baseline: {', '.join(new_ports)}",
            })

        stopped_svcs = sorted(set(expected["active_services"]) - set(current["active_services"]))
        if stopped_svcs:
            drifts.append({
                "id": "drift:stopped_services",
                "severity": "high",
                "metric": "services",
                "expected": "active",
                "actual": ", ".join(stopped_svcs),
                "message": f"سرویس فعالِ baseline متوقف شده: {', '.join(stopped_svcs)}",
            })

        new_uid0 = sorted(set(current["uid0_users"]) - set(expected["uid0_users"]))
        if new_uid0:
            drifts.append({
                "id": "drift:new_uid0",
                "severity": "crit",
                "metric": "uid0_users",
                "expected": ", ".join(expected["uid0_users"]),
                "actual": ", ".join(new_uid0),
                "message": f"کاربر با UID=0 جدید نسبت به baseline: {', '.join(new_uid0)}",
            })

        for dom, cur_admins in current["wp_admins"].items():
            exp_admins = expected["wp_admins"].get(dom)
            if exp_admins is not None:
                added = sorted(set(cur_admins) - set(exp_admins))
                if added:
                    drifts.append({
                        "id": f"drift:wp_admin:{dom}",
                        "severity": "crit",
                        "metric": f"wp_admins:{dom}",
                        "expected": ", ".join(exp_admins) or "-",
                        "actual": ", ".join(added),
                        "message": f"ادمین جدید وردپرس روی {dom} خارج از baseline: {', '.join(added)}",
                    })

        th = expected["thresholds"]
        checks = [
            ("ram_pct", "مصرف RAM (%)", "warn", safe_float(th.get("ram_pct_max"), 85.0)),
            ("swap_pct", "مصرف Swap (%)", "warn", safe_float(th.get("swap_pct_max"), 50.0)),
            ("load_1", "Load 1m", "warn", safe_float(th.get("load_1_max"), max(2.0, data.get("cpus", 1) * 1.5))),
            ("mail_queue", "صف ایمیل", "warn", safe_float(th.get("mail_queue_max"), 50.0)),
            ("ssh_fail_24h", "تلاش ناموفق SSH", "warn", safe_float(th.get("ssh_fail_max"), 500.0)),
            ("web_post_total", "کل POST موفق وب", "warn", safe_float(th.get("web_post_max"), 400.0)),
        ]
        for key, label, sev, limit in checks:
            if limit > 0 and current["metrics"][key] > limit:
                drifts.append({
                    "id": f"drift:threshold:{key}",
                    "severity": sev,
                    "metric": key,
                    "expected": f"<= {limit}",
                    "actual": str(current["metrics"][key]),
                    "message": f"انحراف از آستانه baseline در {label}: مقدار {current['metrics'][key]} (سقف {limit})",
                })
    elif auto_stats and safe_int(auto_stats.get("sample_count")) >= 12:
        mode = "auto"
        saved_at = 0
        expected = {
            "sample_count": auto_stats["sample_count"],
            "avg": auto_stats.get("avg", {}),
            "max": auto_stats.get("max", {}),
        }
        avg = auto_stats.get("avg", {})
        cur_m = current["metrics"]
        if avg.get("ram_pct", 0) > 0 and cur_m["ram_pct"] > max(85.0, avg["ram_pct"] + 20.0):
            drifts.append({
                "id": "drift:auto:ram_spike",
                "severity": "warn",
                "metric": "ram_pct",
                "expected": f"avg {avg['ram_pct']:.1f}%",
                "actual": f"{cur_m['ram_pct']}%",
                "message": f"جهش مصرف RAM نسبت به میانگین تاریخی ({cur_m['ram_pct']}% در برابر میانگین {avg['ram_pct']:.1f}%)",
            })
        if avg.get("ssh_fail_24h", 0) >= 0 and cur_m["ssh_fail_24h"] > max(150.0, avg.get("ssh_fail_24h", 0) * 3.0):
            drifts.append({
                "id": "drift:auto:ssh_spike",
                "severity": "warn",
                "metric": "ssh_fail_24h",
                "expected": f"avg {avg.get('ssh_fail_24h', 0):.0f}",
                "actual": str(cur_m["ssh_fail_24h"]),
                "message": f"جهش حملات SSH نسبت به baseline خودکار ({cur_m['ssh_fail_24h']})",
            })
        if avg.get("web_post_total", 0) >= 0 and cur_m["web_post_total"] > max(150.0, avg.get("web_post_total", 0) * 2.5):
            drifts.append({
                "id": "drift:auto:web_post_spike",
                "severity": "warn",
                "metric": "web_post_total",
                "expected": f"avg {avg.get('web_post_total', 0):.0f}",
                "actual": str(cur_m["web_post_total"]),
                "message": f"جهش درخواست POST وب نسبت به میانگین ({cur_m['web_post_total']})",
            })
    else:
        mode = "initializing"
        saved_at = 0
        expected = {
            "sample_count": safe_int((auto_stats or {}).get("sample_count", 0)),
        }

    return {
        "mode": mode,
        "saved_at": saved_at,
        "expected": expected,
        "current": current,
        "drifts": drifts,
    }


# ---------------------------------------------------------------------------
# Finding generation, Correlation & Scoring
# ---------------------------------------------------------------------------

def build_correlations(data):
    correlations = []
    ssh = data.get("ssh") or {}
    f2b = data.get("f2b") or {}
    wp = data.get("wordpress") or {}
    wp_atk = data.get("wp_attacks") or {}
    mail = data.get("mail") or {}
    web = data.get("web") or {}
    supp = data.get("supplementary") or {}
    net = supp.get("network") or {}
    ufw_data = data.get("ufw") or {}

    f2b_banned = set(f2b.get("ips") or [])
    ssh_ips = {ip: safe_int(cnt) for ip, cnt in (ssh.get("top_src") or [])}
    web_ips = {}
    for atk in wp_atk.get("top_attackers") or []:
        ip = atk.get("ip")
        if ip:
            web_ips[ip] = web_ips.get(ip, 0) + safe_int(atk.get("count"))
    conn_ips = {ip: safe_int(cnt) for ip, cnt in (net.get("top_remote_ips") or [])}

    all_ips = set(ssh_ips) | set(web_ips) | set(conn_ips)
    for ip in sorted(all_ips):
        vectors = []
        if ip in ssh_ips:
            vectors.append(f"SSH({ssh_ips[ip]})")
        if ip in web_ips:
            vectors.append(f"Web({web_ips[ip]})")
        if ip in conn_ips and conn_ips[ip] >= 10:
            vectors.append(f"Conn({conn_ips[ip]})")
        if len(vectors) >= 2:
            banned = ip in f2b_banned
            correlations.append({
                "id": f"corr:multi_ip:{ip}",
                "type": "multi_vector_ip",
                "severity": "warn" if banned else "crit",
                "points": 8 if banned else 22,
                "ip": ip,
                "site": "",
                "signals": vectors + (["f2b_banned"] if banned else ["not_banned"]),
                "title": f"مهاجم چندبرداره روی IP {ip}",
                "detail": f"فعالیت هم‌زمان در {' + '.join(vectors)}؛ وضعیت Fail2ban: {'مسدود' if banned else 'آزاد'}",
            })

    # WordPress intrusion chain per site
    by_site_atk = wp_atk.get("by_site") or {}
    for site in wp.get("sites") or []:
        dom = site.get("domain", "")
        atk = by_site_atk.get(dom, {})
        exploit_signals = []
        if safe_int(atk.get("suspicious_200")) > 0:
            exploit_signals.append(f"suspicious_200={atk['suspicious_200']}")
        if safe_int(atk.get("xmlrpc_200")) > 0:
            exploit_signals.append(f"xmlrpc_200={atk['xmlrpc_200']}")
        if safe_int(atk.get("blind_attacks")) >= 5:
            exploit_signals.append(f"blind={atk['blind_attacks']}")

        fs_signals = []
        if site.get("upload_phps"):
            fs_signals.append(f"upload_phps={len(site['upload_phps'])}")
        if site.get("webshell_hits"):
            fs_signals.append(f"webshell={len(site['webshell_hits'])}")
        if site.get("core_integrity") == "modified":
            fs_signals.append("core_modified")
        if site.get("recent_admins"):
            fs_signals.append(f"new_admin={len(site['recent_admins'])}")

        if exploit_signals and fs_signals:
            correlations.append({
                "id": f"corr:wp_chain:{dom}",
                "type": "wp_intrusion_chain",
                "severity": "crit",
                "points": 35,
                "ip": "",
                "site": dom,
                "signals": exploit_signals + fs_signals,
                "title": f"زنجیره احتمالی نفوذ در وردپرس {dom}",
                "detail": f"همبستگی بین حملات وب ({', '.join(exploit_signals)}) و تغییرات فایل/ادمین ({', '.join(fs_signals)})",
            })

    # Mail spam / outbound abuse correlation
    deferred = safe_int(mail.get("deferred"))
    queue = safe_int(mail.get("queue"))
    maildrop = safe_int(mail.get("maildrop"))
    high_post_sites = [d for d, s in web.items() if safe_int(s.get("post")) > 100]
    if (deferred >= 200 or queue >= 30 or maildrop >= 50) and (high_post_sites or mail.get("top_senders")):
        sigs = []
        if deferred >= 200:
            sigs.append(f"deferred={deferred}")
        if queue >= 30:
            sigs.append(f"queue={queue}")
        if maildrop >= 50:
            sigs.append(f"maildrop={maildrop}")
        if high_post_sites:
            sigs.append(f"high_post={','.join(high_post_sites)}")
        correlations.append({
            "id": "corr:mail_abuse_chain",
            "type": "mail_abuse_chain",
            "severity": "high",
            "points": 16,
            "ip": "",
            "site": high_post_sites[0] if high_post_sites else "",
            "signals": sigs,
            "title": "همبستگی فشار صف ایمیل و ارسال وب/اسکریپت",
            "detail": f"نشانه‌های هم‌زمان: {', '.join(sigs)}",
        })

    # Resource pressure + network / web surge correlation
    mem = data.get("mem") or {}
    mem_total = max(1, safe_int(mem.get("total"), 1))
    ram_pct = ((mem_total - safe_int(mem.get("avail"))) / mem_total) * 100.0
    cpus = max(1, safe_int(data.get("cpus"), 1))
    load_1 = safe_float((data.get("load") or [0.0])[0])
    syn_recv = safe_int(net.get("syn_recv"))
    estab = safe_int(net.get("established"))
    total_5xx = sum(safe_int(w.get("e5xx")) for w in web.values())

    if (ram_pct >= 80.0 or load_1 >= cpus * 1.5) and (syn_recv >= 20 or estab >= 200 or total_5xx >= 10):
        sigs = [f"RAM={ram_pct:.0f}%", f"Load={load_1:.2f}"]
        if syn_recv >= 20:
            sigs.append(f"SYN_RECV={syn_recv}")
        if estab >= 200:
            sigs.append(f"ESTAB={estab}")
        if total_5xx >= 10:
            sigs.append(f"5xx={total_5xx}")
        correlations.append({
            "id": "corr:resource_traffic_pressure",
            "type": "resource_pressure",
            "severity": "high",
            "points": 15,
            "ip": "",
            "site": "",
            "signals": sigs,
            "title": "همبستگی فشار منابع و ترافیک/خطای شبکه",
            "detail": f"فشار هم‌زمان سیستم و شبکه: {', '.join(sigs)}",
        })

    # Exposure gap correlation
    if ufw_data.get("status") != "active" and (safe_int(ssh.get("fail_24h")) > 20 or safe_int((wp_atk.get("totals") or {}).get("scans")) > 20):
        correlations.append({
            "id": "corr:exposure_no_ufw",
            "type": "exposure_gap",
            "severity": "crit",
            "points": 28,
            "ip": "",
            "site": "",
            "signals": ["ufw_inactive", f"ssh_fail={ssh.get('fail_24h', 0)}"],
            "title": "حمله فعال در شرایط غیرفعال بودن فایروال UFW",
            "detail": "فایروال UFW فعال نیست در حالی که اسکن وب یا تلاش نفوذ SSH ثبت شده است.",
        })

    return correlations


def build_findings_and_score(data, baseline_info, correlations, triage_rules):
    findings = []

    def add_finding(fid, category, severity, points, title, detail, site="", ip=""):
        triage = triage_rules.get(fid)
        triage_status = triage["status"] if triage else "active"
        findings.append({
            "id": fid,
            "category": category,
            "severity": severity,
            "points": points,
            "site": site,
            "ip": ip,
            "title": title,
            "detail": detail,
            "triage_status": triage_status,
            "triage_note": triage["note"] if triage else "",
            "triage_updated_at": triage["updated_at"] if triage else 0,
        })

    memory = data["mem"]
    total_ram = safe_int(memory.get("total"))
    available_ram = safe_int(memory.get("avail"))
    if total_ram > 0 and available_ram < total_ram * 0.15:
        add_finding("sys:low_ram", "system", "crit", 22, f"RAM آزاد کم: {available_ram}MB",
                    f"از {total_ram}MB تنها {available_ram}MB آزاد است.")

    swap_total = safe_int(memory.get("swap_total"))
    swap_used = safe_int(memory.get("swap_used"))
    if swap_total > 0 and swap_used / swap_total > 0.5:
        pct_sw = round(swap_used / swap_total * 100, 1)
        add_finding("sys:high_swap", "system", "warn", 8, "Swap بالا",
                    f"مصرف Swap به {pct_sw}% ({swap_used}/{swap_total}MB) رسیده است.")

    disk_total = safe_float(data["disk"].get("total_gb"))
    disk_used = safe_float(data["disk"].get("used_gb"))
    if disk_total > 0 and disk_used / disk_total > 0.85:
        add_finding("sys:disk_full", "system", "crit", 24, "دیسک تقریباً پر است",
                    f"{disk_used}/{disk_total}GB مصرف شده است.")

    cpus = max(1, safe_int(data.get("cpus"), 1))
    load_1 = safe_float(data["load"][0] if data["load"] else 0)
    if load_1 > cpus * 2:
        add_finding("sys:high_load", "system", "crit", 20, f"Load بالا: {load_1:.2f}",
                    f"بار لحظه‌ای {load_1:.2f} بیش از ۲ برابر {cpus} هسته است.")

    for service, state in data["services"].items():
        policy = SERVICE_POLICY.get(service, "optional")
        if state == "active":
            continue
        if policy == "optional" and state in {"inactive", "not-found", "unknown"}:
            continue
        if state == "failed":
            add_finding(f"svc:{service}:failed", "service", "crit", 25,
                        f"سرویس {service}: {state}", f"سرویس {service} در وضعیت failed قرار دارد.")
        elif policy == "required":
            add_finding(f"svc:{service}:{state}", "service", "high", 15,
                        f"سرویس {service}: {state}", f"سرویس ضروری {service} فعال نیست ({state}).")

    if data["ufw"]["status"] != "active":
        add_finding("net:ufw_inactive", "network", "crit", 28,
                    "ufw فعال نیست یا وضعیت آن نامشخص است",
                    f"وضعیت فعلی ufw: {data['ufw']['status']}")

    if data["f2b"].get("status") != "active":
        add_finding("net:f2b_inactive", "network", "high", 14,
                    "Fail2ban فعال نیست یا قابل بررسی نیست",
                    "محافظت خودکار مسدودسازی IP در دسترس نیست.")

    if any(port.endswith("/21") for port in data["ports"]):
        add_finding("net:ftp_public", "network", "crit", 22,
                    "پورت 21 (FTP) روی رابط عمومی گوش می‌دهد",
                    "سرویس FTP بدون رمزنگاری روی اینترنت باز است.")

    if data["mail"]["maildrop"] > 100:
        add_finding("mail:maildrop_high", "mail", "crit", 20,
                    f"maildrop: {data['mail']['maildrop']}",
                    "تعداد بالای فایل در maildrop می‌تواند نشانه ارسال انبوه یا اختلال Postfix باشد.")

    if data["mail"]["queue"] > 50:
        add_finding("mail:queue_high", "mail", "warn", 9,
                    f"صف ایمیل: {data['mail']['queue']}",
                    f"{data['mail']['queue']} ایمیل در صف انتظار است.")

    if data["mail"]["deferred"] > 300:
        add_finding("mail:deferred_high", "mail", "warn", 7,
                    f"ایمیل‌های معوق (deferred) بالا: {data['mail']['deferred']}",
                    "تعداد زیاد ایمیل معوق در ۲۴ ساعت اخیر ثبت شده است.")

    if data["ssh"]["fail_24h"] >= 200:
        add_finding("auth:ssh_bruteforce", "auth", "warn", 8,
                    f"تلاش ناموفق SSH بالا: {data['ssh']['fail_24h']}",
                    "تعداد زیاد تلاش ناموفق ورود SSH در ۲۴ ساعت گذشته.")

    for domain, stats in data.get("web", {}).items():
        if stats.get("post", 0) > 50:
            add_finding(f"web:high_post:{domain}", "web", "warn", 6,
                        f"تعداد POST موفق بالا روی {domain}: {stats['post']}",
                        f"{stats['post']} درخواست POST موفق در نمونه لاگ اخیر ثبت شده است.",
                        site=domain)
        if stats.get("e5xx", 0) >= 20:
            add_finding(f"web:high_5xx:{domain}", "web", "warn", 7,
                        f"خطاهای 5xx بالا روی {domain}: {stats['e5xx']}",
                        f"{stats['e5xx']} خطای سرور در لاگ اخیر دیده شده است.",
                        site=domain)

    wp_data = data.get("wordpress") or {}
    for site in wp_data.get("sites", []):
        dom = site.get("domain", "wordpress")
        if site.get("upload_phps"):
            add_finding(f"wp:upload_php:{dom}", "wordpress", "crit", 32,
                        f"فایل PHP مشکوک در uploads سایت {dom}: {len(site['upload_phps'])} مورد",
                        ", ".join(site["upload_phps"][:5]), site=dom)
        if site.get("webshell_hits"):
            add_finding(f"wp:webshell:{dom}", "wordpress", "crit", 35,
                        f"احتمال بک‌دور/وب‌شل در {dom}: {len(site['webshell_hits'])} مورد",
                        ", ".join(f"{h.get('file')}[{h.get('rule')}]" for h in site["webshell_hits"][:4]),
                        site=dom)
        if site.get("core_integrity") == "modified":
            add_finding(f"wp:core_modified:{dom}", "wordpress", "crit", 28,
                        f"تغییر در فایل‌های هسته وردپرس {dom}",
                        site.get("core_detail", ""), site=dom)
        if site.get("unknown_root_phps"):
            add_finding(f"wp:unknown_root_php:{dom}", "wordpress", "warn", 9,
                        f"فایل PHP غیراستاندارد در ریشه {dom}: {len(site['unknown_root_phps'])} مورد",
                        ", ".join(site["unknown_root_phps"][:6]), site=dom)
        if site.get("recent_admins"):
            add_finding(f"wp:recent_admin:{dom}", "wordpress", "high", 15,
                        f"ادمین جدید در ۷ روز اخیر روی {dom}: {', '.join(site['recent_admins'])}",
                        "ساخت حساب مدیر تازه در وردپرس نیازمند تایید فوری است.", site=dom)
        hardening = site.get("hardening") or {}
        if hardening.get("config_world_readable"):
            add_finding(f"wp:config_perms:{dom}", "wordpress", "warn", 8,
                        f"دسترسی باز روی wp-config.php سایت {dom} ({hardening.get('config_perms', '')})",
                        "فایل تنظیمات برای کاربران عمومی قابل خواندن است.", site=dom)
        if hardening.get("debug_log_exposed"):
            add_finding(f"wp:debug_log:{dom}", "wordpress", "warn", 6,
                        f"فایل debug.log قابل دسترسی در {dom}",
                        "فایل لاگ دیباگ ممکن است مسیرها و خطاهای حساس را افشا کند.", site=dom)
        if hardening.get("backup_files_exposed"):
            add_finding(f"wp:backup_exposed:{dom}", "wordpress", "warn", 8,
                        f"فایل بکاپ/حساس در ریشه {dom}: {len(hardening['backup_files_exposed'])} مورد",
                        ", ".join(hardening["backup_files_exposed"][:5]), site=dom)
        upd = safe_int(site.get("plugin_updates")) + safe_int(site.get("theme_updates"))
        if upd > 0:
            add_finding(f"wp:updates:{dom}", "wordpress", "info", 3,
                        f"آپدیت در انتظار روی {dom}: {upd} مورد",
                        ", ".join(site.get("plugin_update_names", [])[:6]) or f"{upd} افزونه/قالب",
                        site=dom)

    wp_atk = data.get("wp_attacks") or {}
    totals = wp_atk.get("totals") or {}
    if totals.get("suspicious_200", 0) > 0:
        add_finding("web:suspicious_200", "web", "crit", 30,
                    f"پاسخ HTTP 200 به درخواست حمله/اسکن وب: {totals['suspicious_200']} مورد",
                    "پاسخ موفق سرور به مسیر حساس یا حمله کور نیازمند بررسی فوری است.")
    if totals.get("xmlrpc_200", 0) > 0:
        add_finding("web:xmlrpc_200", "web", "warn", 9,
                    f"مسیر xmlrpc.php به درخواست POST پاسخ 200 داده است ({totals['xmlrpc_200']} بار)",
                    "توصیه می‌شود در صورت عدم نیاز، xmlrpc.php مسدود شود.")
    elif totals.get("xmlrpc_post", 0) >= 20:
        add_finding("web:xmlrpc_post", "web", "warn", 6,
                    f"حمله XML-RPC روی سایت‌ها: {totals['xmlrpc_post']} درخواست POST",
                    "درخواست‌های متعدد POST به xmlrpc.php")
    if totals.get("blind_attacks", 0) >= 15:
        add_finding("web:blind_attacks", "web", "warn", 10,
                    f"تلاش‌های حمله کور وب (SQLi/RCE/LFI/XSS): {totals['blind_attacks']} مورد",
                    "پایش لاگ نشان‌دهنده تلاش‌های تزریق و اسکن است.")
    if totals.get("dir_bruteforce_ips", 0) > 0:
        add_finding("web:dir_bruteforce", "web", "warn", 5,
                    f"اسکنرهای فعال دایرکتوری/آسیب‌پذیری وب: {totals['dir_bruteforce_ips']} IP",
                    "IPهایی با بیش از ۲۰ خطای 403/404 غیرفایل استاتیک شناسایی شدند.")

    # Supplementary findings
    supp = data.get("supplementary") or {}
    for mnt in supp.get("disk_inodes") or []:
        if safe_float(mnt.get("inodes_pct")) >= 85.0:
            add_finding(f"supp:inode_high:{mnt['mount']}", "supplementary", "crit", 20,
                        f"مصرف inode بالا روی {mnt['mount']}: {mnt['inodes_pct']}%",
                        f"{mnt['inodes_used']}/{mnt['inodes_total']} inode مصرف شده است.")

    for cert in supp.get("ssl_certs") or []:
        days = safe_int(cert.get("days_left"))
        dom = cert.get("domain", "")
        if cert.get("status") == "crit":
            add_finding(f"supp:ssl_crit:{dom}", "supplementary", "crit", 20,
                        f"گواهی SSL سایت {dom} رو به انقضا/منقضی: {days} روز",
                        f"تاریخ انقضا: {cert.get('not_after')}", site=dom)
        elif cert.get("status") == "warn":
            add_finding(f"supp:ssl_warn:{dom}", "supplementary", "warn", 8,
                        f"گواهی SSL سایت {dom} نیاز به تمدید دارد ({days} روز)",
                        f"تاریخ انقضا: {cert.get('not_after')}", site=dom)

    net = supp.get("network") or {}
    if safe_int(net.get("syn_recv")) >= 40:
        add_finding("supp:syn_flood", "supplementary", "high", 16,
                    f"تعداد بالای اتصال SYN-RECV: {net['syn_recv']}",
                    "احتمال اسکن یا فشار SYN Flood روی پورت‌های سرور.")

    auth = supp.get("auth_audit") or {}
    uid0 = auth.get("uid0_users") or []
    extra_uid0 = [u for u in uid0 if u != "root"]
    if extra_uid0:
        add_finding("supp:extra_uid0", "supplementary", "crit", 35,
                    f"حساب کاربری غیر از root با UID=0: {', '.join(extra_uid0)}",
                    "وجود حساب با شناسه ریشه ریسک امنیتی بسیار بالا دارد.")
    if auth.get("sensitive_files_modified_24h"):
        add_finding("supp:sensitive_etc_mod", "supplementary", "warn", 7,
                    "تغییر اخیر در فایل‌های حساس سیستم",
                    ", ".join(auth["sensitive_files_modified_24h"]))

    pers = supp.get("persistence") or {}
    if pers.get("failed_units"):
        add_finding("supp:failed_units", "supplementary", "warn", 8,
                    f"سرویس‌های failed در systemd: {len(pers['failed_units'])} مورد",
                    ", ".join(pers["failed_units"][:6]))
    if safe_int(pers.get("oom_24h")) > 0:
        add_finding("supp:oom_killer", "supplementary", "high", 14,
                    f"رخداد OOM Killer در ۲۴ ساعت اخیر: {pers['oom_24h']} مورد",
                    "کرنل به دلیل کمبود حافظه فرایند(هایی) را متوقف کرده است.")
    if safe_int(pers.get("security_updates")) > 0:
        add_finding("supp:sec_updates", "supplementary", "info", 3,
                    f"به‌روزرسانی امنیتی در انتظار: {pers['security_updates']} بسته",
                    f"کل بسته‌های قابل ارتقا: {pers.get('pending_updates', 0)}")

    # Baseline drift findings
    for dr in (baseline_info or {}).get("drifts") or []:
        pts = 25 if dr["severity"] == "crit" else (14 if dr["severity"] == "high" else 7)
        add_finding(dr["id"], "baseline", dr["severity"], pts, dr["message"],
                    f"مورد انتظار: {dr['expected']} | فعلی: {dr['actual']}")

    # Correlated findings
    for corr in correlations:
        add_finding(corr["id"], "correlation", corr["severity"], corr["points"],
                    corr["title"], corr["detail"],
                    site=corr.get("site", ""), ip=corr.get("ip", ""))

    # Sort findings by triage status (active first), severity, points
    sev_rank = {"crit": 0, "high": 1, "warn": 2, "info": 3}
    triage_rank = {"active": 0, "ack": 1, "fp": 2}
    findings.sort(
        key=lambda f: (
            triage_rank.get(f["triage_status"], 0),
            sev_rank.get(f["severity"], 9),
            -f["points"],
            f["id"],
        )
    )

    raw_risk = sum(f["points"] for f in findings)
    active_risk = sum(f["points"] for f in findings if f["triage_status"] == "active")
    ack_risk = sum(f["points"] for f in findings if f["triage_status"] == "ack")
    fp_risk = sum(f["points"] for f in findings if f["triage_status"] == "fp")

    effective_risk = min(100, active_risk)
    health_score = max(0, 100 - effective_risk)
    if health_score >= 90:
        grade = "A"
    elif health_score >= 75:
        grade = "B"
    elif health_score >= 60:
        grade = "C"
    elif health_score >= 40:
        grade = "D"
    else:
        grade = "F"

    active_counts = Counter(f["severity"] for f in findings if f["triage_status"] == "active")
    triage_counts = Counter(f["triage_status"] for f in findings)

    score = {
        "health_score": health_score,
        "grade": grade,
        "raw_risk": raw_risk,
        "active_risk": active_risk,
        "effective_risk": effective_risk,
        "ack_risk": ack_risk,
        "fp_risk": fp_risk,
        "active_counts": {
            "crit": active_counts.get("crit", 0),
            "high": active_counts.get("high", 0),
            "warn": active_counts.get("warn", 0),
            "info": active_counts.get("info", 0),
        },
        "triage_counts": {
            "active": triage_counts.get("active", 0),
            "ack": triage_counts.get("ack", 0),
            "fp": triage_counts.get("fp", 0),
            "total": len(findings),
        },
    }
    return findings, score


def build_problems(data, findings=None):
    """
    Build backward-compatible `problems` list (`[[level, text], ...]`).
    Excludes findings marked as False Positive (`fp`) or Acknowledged (`ack`),
    and maps `high` -> `crit` or `warn` cleanly for legacy consumers.
    """
    if findings is not None:
        problems = []
        seen_titles = set()
        for f in findings:
            if f["triage_status"] != "active":
                continue
            if f["severity"] == "info":
                continue
            lv = "crit" if f["severity"] in {"crit", "high"} else "warn"
            if f["title"] not in seen_titles:
                seen_titles.add(f["title"])
                problems.append([lv, f["title"]])
        return problems

    # Fallback if called standalone without findings
    dummy_findings, _ = build_findings_and_score(data, None, [], {})
    return build_problems(data, dummy_findings)


# ---------------------------------------------------------------------------
# SQLite history store
# ---------------------------------------------------------------------------

def init_sqlite(db_path):
    db_path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            host TEXT,
            ram_pct REAL,
            cpu_pct REAL,
            swap_pct REAL,
            disk_pct REAL,
            load_1 REAL,
            mem_avail_mb INTEGER,
            ssh_fail_24h INTEGER,
            f2b_current INTEGER,
            mail_queue INTEGER,
            mail_deferred INTEGER,
            web_req_total INTEGER,
            web_post_total INTEGER,
            web_5xx_total INTEGER,
            wp_crit_sites INTEGER,
            wp_blind_attacks INTEGER,
            wp_suspicious_200 INTEGER,
            risk_score INTEGER,
            health_score INTEGER,
            active_findings INTEGER,
            corr_count INTEGER,
            conn_established INTEGER,
            conn_syn_recv INTEGER
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            finding_id TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            points INTEGER NOT NULL,
            site TEXT,
            ip TEXT,
            title TEXT,
            detail TEXT,
            triage_status TEXT DEFAULT 'active'
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_snapshots_ts ON snapshots(ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_fid ON events(finding_id, ts)")
    conn.commit()
    return conn


def get_auto_baseline_stats(conn, now_ts):
    cutoff = now_ts - 7 * 86400
    row = conn.execute(
        """
        SELECT COUNT(*) AS cnt,
               AVG(ram_pct), AVG(cpu_pct), AVG(swap_pct), AVG(load_1),
               AVG(mail_queue), AVG(ssh_fail_24h), AVG(web_post_total),
               MAX(ram_pct), MAX(load_1), MAX(ssh_fail_24h), MAX(web_post_total)
        FROM snapshots WHERE ts >= ?
        """,
        (cutoff,),
    ).fetchone()
    if not row or not row[0]:
        return {"sample_count": 0, "avg": {}, "max": {}}
    return {
        "sample_count": safe_int(row[0]),
        "avg": {
            "ram_pct": round(safe_float(row[1]), 1),
            "cpu_pct": round(safe_float(row[2]), 1),
            "swap_pct": round(safe_float(row[3]), 1),
            "load_1": round(safe_float(row[4]), 2),
            "mail_queue": round(safe_float(row[5]), 1),
            "ssh_fail_24h": round(safe_float(row[6]), 1),
            "web_post_total": round(safe_float(row[7]), 1),
        },
        "max": {
            "ram_pct": round(safe_float(row[8]), 1),
            "load_1": round(safe_float(row[9]), 2),
            "ssh_fail_24h": safe_int(row[10]),
            "web_post_total": safe_int(row[11]),
        },
    }


def record_sqlite_history(conn, data, findings, score, correlations):
    now_ts = safe_int(data.get("ts"), int(time.time()))
    mem = data.get("mem") or {}
    mem_total = max(1, safe_int(mem.get("total"), 1))
    ram_pct = round(((mem_total - safe_int(mem.get("avail"))) / mem_total) * 100.0, 1)
    swap_total = safe_int(mem.get("swap_total"))
    swap_pct = round((safe_int(mem.get("swap_used")) / swap_total) * 100.0, 1) if swap_total > 0 else 0.0
    cpus = max(1, safe_int(data.get("cpus"), 1))
    load_1 = safe_float((data.get("load") or [0.0])[0])
    cpu_pct = round(min(100.0, (load_1 / cpus) * 100.0), 1)
    disk = data.get("disk") or {}
    disk_total = safe_float(disk.get("total_gb"))
    disk_pct = round((safe_float(disk.get("used_gb")) / disk_total) * 100.0, 1) if disk_total > 0 else 0.0

    web = data.get("web") or {}
    web_req = sum(safe_int(v.get("req")) for v in web.values())
    web_post = sum(safe_int(v.get("post")) for v in web.values())
    web_5xx = sum(safe_int(v.get("e5xx")) for v in web.values())
    wp_sum = (data.get("wordpress") or {}).get("summary") or {}
    atk_tot = (data.get("wp_attacks") or {}).get("totals") or {}
    net = (data.get("supplementary") or {}).get("network") or {}

    conn.execute(
        """
        INSERT INTO snapshots (
            ts, host, ram_pct, cpu_pct, swap_pct, disk_pct, load_1, mem_avail_mb,
            ssh_fail_24h, f2b_current, mail_queue, mail_deferred,
            web_req_total, web_post_total, web_5xx_total,
            wp_crit_sites, wp_blind_attacks, wp_suspicious_200,
            risk_score, health_score, active_findings, corr_count,
            conn_established, conn_syn_recv
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            now_ts, data.get("host", "server"), ram_pct, cpu_pct, swap_pct, disk_pct, load_1,
            safe_int(mem.get("avail")), safe_int((data.get("ssh") or {}).get("fail_24h")),
            safe_int((data.get("f2b") or {}).get("current")),
            safe_int((data.get("mail") or {}).get("queue")),
            safe_int((data.get("mail") or {}).get("deferred")),
            web_req, web_post, web_5xx,
            safe_int(wp_sum.get("crit_sites")), safe_int(atk_tot.get("blind_attacks")),
            safe_int(atk_tot.get("suspicious_200")),
            safe_int(score.get("effective_risk")), safe_int(score.get("health_score")),
            safe_int((score.get("triage_counts") or {}).get("active")), len(correlations),
            safe_int(net.get("established")), safe_int(net.get("syn_recv")),
        ),
    )

    # Deduplicate event inserts: log when new, severity/triage changed, or >= 60m elapsed
    for f in findings:
        last_ev = conn.execute(
            "SELECT ts, severity, triage_status FROM events WHERE finding_id = ? ORDER BY id DESC LIMIT 1",
            (f["id"],),
        ).fetchone()
        should_insert = (
            last_ev is None
            or last_ev[1] != f["severity"]
            or last_ev[2] != f["triage_status"]
            or (now_ts - safe_int(last_ev[0])) >= 3600
        )
        if should_insert:
            conn.execute(
                """
                INSERT INTO events (
                    ts, finding_id, category, severity, points, site, ip, title, detail, triage_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_ts, f["id"], f["category"], f["severity"], f["points"],
                    f["site"], f["ip"], f["title"], f["detail"], f["triage_status"],
                ),
            )

    # Prune > 90 days
    prune_cutoff = now_ts - HISTORY_RETENTION_DAYS * 86400
    conn.execute("DELETE FROM snapshots WHERE ts < ?", (prune_cutoff,))
    conn.execute("DELETE FROM events WHERE ts < ?", (prune_cutoff,))
    conn.commit()


def query_history_bundle(conn, now_ts):
    cutoff_24h = now_ts - 86400
    rows_24h = conn.execute(
        """
        SELECT ts, ram_pct, cpu_pct, swap_pct, health_score, risk_score, load_1, ssh_fail_24h
        FROM snapshots WHERE ts >= ? ORDER BY ts ASC
        """,
        (cutoff_24h,),
    ).fetchall()

    # Downsample to ~5-minute buckets for clean 24h chart (max 288 points)
    res_history = []
    last_bucket_ts = -1
    for r in rows_24h:
        ts_val = safe_int(r[0])
        if last_bucket_ts < 0 or (ts_val - last_bucket_ts) >= 300:
            res_history.append({
                "ts": ts_val,
                "ram": round(safe_float(r[1]), 1),
                "cpu": round(safe_float(r[2]), 1),
                "swap": round(safe_float(r[3]), 1),
                "health": safe_int(r[4]),
                "risk": safe_int(r[5]),
            })
            last_bucket_ts = ts_val

    agg_24h = conn.execute(
        """
        SELECT COUNT(*), AVG(ram_pct), MAX(ram_pct), AVG(cpu_pct), MAX(cpu_pct),
               AVG(health_score), MIN(health_score), MAX(load_1)
        FROM snapshots WHERE ts >= ?
        """,
        (cutoff_24h,),
    ).fetchone()

    agg_7d = conn.execute(
        """
        SELECT COUNT(*), AVG(ram_pct), AVG(cpu_pct), AVG(health_score), MIN(health_score)
        FROM snapshots WHERE ts >= ?
        """,
        (now_ts - 7 * 86400,),
    ).fetchone()

    recent_events = conn.execute(
        """
        SELECT ts, finding_id, category, severity, points, site, ip, title, triage_status
        FROM events ORDER BY id DESC LIMIT 40
        """
    ).fetchall()

    history_summary = {
        "db_path": str(HISTORY_DB),
        "samples_24h": safe_int(agg_24h[0]) if agg_24h else 0,
        "avg_ram_24h": round(safe_float(agg_24h[1]), 1) if agg_24h and agg_24h[1] is not None else 0.0,
        "max_ram_24h": round(safe_float(agg_24h[2]), 1) if agg_24h and agg_24h[2] is not None else 0.0,
        "avg_cpu_24h": round(safe_float(agg_24h[3]), 1) if agg_24h and agg_24h[3] is not None else 0.0,
        "max_cpu_24h": round(safe_float(agg_24h[4]), 1) if agg_24h and agg_24h[4] is not None else 0.0,
        "avg_health_24h": round(safe_float(agg_24h[5]), 1) if agg_24h and agg_24h[5] is not None else 100.0,
        "min_health_24h": safe_int(agg_24h[6], 100) if agg_24h and agg_24h[6] is not None else 100,
        "max_load_24h": round(safe_float(agg_24h[7]), 2) if agg_24h and agg_24h[7] is not None else 0.0,
        "samples_7d": safe_int(agg_7d[0]) if agg_7d else 0,
        "avg_health_7d": round(safe_float(agg_7d[3]), 1) if agg_7d and agg_7d[3] is not None else 100.0,
        "min_health_7d": safe_int(agg_7d[4], 100) if agg_7d and agg_7d[4] is not None else 100,
        "recent_event_transitions": [
            {
                "ts": safe_int(e[0]),
                "finding_id": e[1],
                "category": e[2],
                "severity": e[3],
                "points": safe_int(e[4]),
                "site": e[5] or "",
                "ip": e[6] or "",
                "title": e[7] or "",
                "triage_status": e[8] or "active",
            }
            for e in recent_events
        ],
    }
    return res_history, history_summary


# ---------------------------------------------------------------------------
# Atomic JSON output
# ---------------------------------------------------------------------------

def atomic_write(path, content):
    """
    Write JSON to a temporary file in the same directory, fsync it,
    set owner/mode, then atomically replace the destination.
    """
    path = Path(path)
    directory = path.parent
    directory.mkdir(mode=0o750, parents=True, exist_ok=True)

    fd, temporary_name = tempfile.mkstemp(
        prefix=".status.",
        suffix=".tmp",
        dir=str(directory),
    )
    temporary_path = Path(temporary_name)
    gid = resolve_client1_gid()

    try:
        try:
            if os.geteuid() == 0:
                os.fchown(fd, 0, gid)
            os.fchmod(fd, 0o640)
        except Exception:
            pass

        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            if isinstance(content, str):
                handle.write(content)
            else:
                json.dump(content, handle, ensure_ascii=False, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary_path, path)
        apply_private_perms(path, 0o640)
    finally:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def collect():
    now = dt.datetime.now().astimezone()
    now_ts = int(now.timestamp())
    collector_errors = []
    discovered_wp = discover_wp_sites()

    data = {
        "host": hostname(),
        "ts": now_ts,
        "mem": meminfo(),
        "disk": disk_usage(),
        "load": load_average(),
        "cpus": cpu_count(),
        "uptime_s": uptime_s(),
        "services": {},
        "ports": [],
        "ufw": {"status": "unknown", "rules": []},
        "f2b": {"status": "unknown", "current": 0, "total": 0, "ips": []},
        "ssh": {"fail_24h": 0, "top_src": [], "top_users": []},
        "last_login": None,
        "mail": {
            "sent": 0, "received": 0, "imap_login": 0, "deferred": 0,
            "bounced": 0, "rejected": 0, "queue": 0, "maildrop": 0, "top_senders": [],
        },
        "web": {},
        "top": [],
        "wordpress": {"sites": [], "summary": {}},
        "wp_attacks": {"totals": {}, "by_site": {}, "top_attackers": [], "recent_events": [], "suspicious_200_events": []},
        "supplementary": {
            "disk_inodes": [],
            "ssl_certs": [],
            "network": {"established": 0, "syn_recv": 0, "time_wait": 0, "close_wait": 0, "total_tcp": 0, "top_remote_ips": []},
            "auth_audit": {"uid0_users": ["root"], "ssh_accepted_24h": 0, "accepted_ips": [], "sudo_commands_24h": 0, "sensitive_files_modified_24h": [], "active_sessions_count": 0, "active_sessions": []},
            "persistence": {"failed_units": [], "recent_cron_files": [], "oom_24h": 0, "reboot_required": False, "pending_updates": 0, "security_updates": 0},
        },
    }

    steps = [
        ("services", services),
        ("ports", listening_ports),
        ("ufw", ufw),
        ("f2b", fail2ban),
        ("ssh", lambda: ssh_stats(now)),
        ("last_login", last_login),
        ("mail", lambda: mail_stats(now)),
        ("web", web_stats),
        ("top", top_procs),
        ("wordpress", lambda: wp_security_audit(discovered_wp)),
        ("wp_attacks", lambda: web_attack_indicators(discovered_wp)),
        ("supplementary", lambda: supplementary_checks(discovered_wp, now)),
    ]

    for key, fn in steps:
        try:
            data[key] = fn()
        except Exception as exc:
            collector_errors.append(f"{key}: {exc}")

    # Load SQLite history for auto-baseline stats (if available)
    conn = None
    auto_stats = {"sample_count": 0, "avg": {}, "max": {}}
    try:
        conn = init_sqlite(HISTORY_DB)
        auto_stats = get_auto_baseline_stats(conn, now_ts)
    except Exception as exc:
        collector_errors.append(f"sqlite_init: {exc}")

    triage_rules = load_triage_rules(now_ts)
    baseline_info = evaluate_baseline(data, auto_stats)
    correlations = build_correlations(data)
    findings, score = build_findings_and_score(data, baseline_info, correlations, triage_rules)

    data["collector_errors"] = collector_errors
    data["triage"] = {"rules": triage_rules, "count": len(triage_rules)}
    data["baseline"] = baseline_info
    data["correlations"] = correlations
    data["findings"] = findings
    data["score"] = score
    data["problems"] = build_problems(data, findings)

    if collector_errors:
        data["problems"].append([
            "warn",
            f"خطا در ماژول‌های جمع‌آورنده: {', '.join(collector_errors[:3])}",
        ])

    if conn is not None:
        try:
            record_sqlite_history(conn, data, findings, score, correlations)
            res_history, history_summary = query_history_bundle(conn, now_ts)
            data["res_history"] = res_history
            data["history_summary"] = history_summary
        except Exception as exc:
            collector_errors.append(f"sqlite_write: {exc}")
        finally:
            conn.close()
            apply_private_perms(HISTORY_DB, 0o640)

    return data


def main():
    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(LOCK_FILE, "w", encoding="utf-8") as lock_handle:
        try:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("collector already running", file=sys.stderr)
            return 0

        data = collect()
        atomic_write(OUT_FILE, data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
