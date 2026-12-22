#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lightweight server status collector for security.php.

Target: Debian / ISPConfig, Python 3.
Run as root from cron (normally once per minute).

Output schema is intentionally compatible with the existing security.php:
host, ts, mem, disk, load, cpus, uptime_s, services, ports, ufw, f2b,
ssh, last_login, mail, web, top, problems.
"""

import datetime as dt
import fcntl
import grp
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import Counter, defaultdict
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
LOG_WINDOW_HOURS = 24
COMMAND_TIMEOUT = 8
MAIL_QUEUE_TIMEOUT = 12
MAX_FAIL2BAN_IPS = 100

WP_CACHE_FILE = Path("/run/security-collector-wp-cache.json")
WP_CACHE_TTL_SECONDS = 1800  # 30 minutes for heavy WP-CLI checks
WP_CLI_CANDIDATES = ("/usr/local/bin/wp", "/usr/bin/wp")

# Optional explicit WordPress site overrides: {"domain": Path("/path/to/web")}
WP_SITE_PATHS = {}

IGNORED_POST_CODES = {"403", "404", "503"}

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
    Parse traditional rsyslog timestamps: 'Nov 30 11:22:33 ...'.
    The year is inferred from current local time, including year rollover.
    """
    if now is None:
        now = dt.datetime.now().astimezone()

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

        # A log timestamp far in the future is probably from last year.
        if candidate > now + dt.timedelta(days=1):
            candidate = candidate.replace(year=candidate.year - 1)

        # A timestamp far in the past near New Year may belong to next year.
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


def safe_file_age_message(path):
    try:
        age = max(0, int(time.time() - path.stat().st_mtime))
        return age
    except OSError:
        return None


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
                    # Linux meminfo values are normally expressed in kB.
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

        # Distinguish missing units from other command failures.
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
    """
    Return (host, port) for ss output such as:
    0.0.0.0:22, [::]:443, [2001:db8::1]:443, *:25.
    """
    endpoint = endpoint.strip()

    if endpoint.startswith("[") and "]:" in endpoint:
        host, port = endpoint[1:].rsplit("]:", 1)
        return host, port

    if ":" in endpoint:
        host, port = endpoint.rsplit(":", 1)
        return host, port

    return endpoint, ""


def endpoint_is_externally_bound(host):
    """
    True for wildcard and globally routable addresses.
    Private, loopback, link-local and unspecified interface addresses
    are not classified as public listeners.
    """
    if host in {"*", "0.0.0.0", "::"}:
        return True

    # Remove IPv6 zone identifiers, e.g. fe80::1%eth0.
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

    # Do not infer an active firewall only from systemd service state.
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

    # Keep the existing PHP fields while aggregating all configured jails.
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

        # Count standalone invalid-user events only when the same line
        # does not already contain a Failed password event.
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
        # Extra fields are backward-compatible; current PHP ignores them.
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

        # Existing PHP expects user, ip and a human-readable date.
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
            maildrop_count = sum(1 for entry in entries)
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

            if (
                method == "POST"
                and (status.startswith("2") or status.startswith("3"))
                and status not in IGNORED_POST_CODES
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

    # Aggregate RSS by process name and user, preserving the old PHP schema.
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
# Alert generation
# ---------------------------------------------------------------------------

def build_problems(data):
    problems = []

    memory = data["mem"]
    total_ram = safe_int(memory.get("total"))
    available_ram = safe_int(memory.get("avail"))

    if total_ram > 0 and available_ram < total_ram * 0.15:
        problems.append([
            "crit",
            f"RAM آزاد کم: {available_ram}MB",
        ])

    swap_total = safe_int(memory.get("swap_total"))
    swap_used = safe_int(memory.get("swap_used"))
    if swap_total > 0 and swap_used / swap_total > 0.5:
        problems.append(["warn", "Swap بالا"])

    disk_total = safe_float(data["disk"].get("total_gb"))
    disk_used = safe_float(data["disk"].get("used_gb"))
    if disk_total > 0 and disk_used / disk_total > 0.85:
        problems.append(["crit", "دیسک تقریباً پر است"])

    cpus = max(1, safe_int(data.get("cpus"), 1))
    load_1 = safe_float(data["load"][0] if data["load"] else 0)
    if load_1 > cpus * 2:
        problems.append(["crit", f"Load بالا: {load_1:.2f}"])

    for service, state in data["services"].items():
        policy = SERVICE_POLICY.get(service, "optional")

        if state == "active":
            continue

        if policy == "optional" and state in {
            "inactive", "not-found", "unknown"
        }:
            continue

        if state == "failed":
            problems.append(["crit", f"سرویس {service}: {state}"])
        elif policy == "required":
            problems.append(["warn", f"سرویس {service}: {state}"])

    if data["ufw"]["status"] != "active":
        problems.append(["crit", "ufw فعال نیست یا وضعیت آن نامشخص است"])

    if data["f2b"].get("status") != "active":
        problems.append(["warn", "Fail2ban فعال نیست یا قابل بررسی نیست"])

    if any(port.endswith("/21") for port in data["ports"]):
        problems.append(["crit", "پورت 21 (FTP) روی رابط عمومی گوش می‌دهد"])

    if data["mail"]["maildrop"] > 100:
        problems.append([
            "crit",
            f"maildrop: {data['mail']['maildrop']}",
        ])

    if data["mail"]["queue"] > 50:
        problems.append([
            "warn",
            f"صف ایمیل: {data['mail']['queue']}",
        ])

    for domain, stats in data.get("web", {}).items():
        if stats.get("post", 0) > 50:
            problems.append([
                "warn",
                f"تعداد POST موفق بالا روی {domain}: {stats['post']}",
            ])

    wp_data = data.get("wordpress") or {}
    for site in wp_data.get("sites", []):
        dom = site.get("domain", "wordpress")
        if site.get("upload_phps"):
            problems.append([
                "crit",
                f"فایل PHP مشکوک در uploads سایت {dom}: {len(site['upload_phps'])} مورد",
            ])
        if site.get("webshell_hits"):
            problems.append([
                "crit",
                f"احتمال بک‌دور/وب‌شل در {dom}: {len(site['webshell_hits'])} مورد",
            ])
        if site.get("core_integrity") == "modified":
            problems.append([
                "crit",
                f"تغییر در فایل‌های هسته وردپرس {dom}",
            ])
        if site.get("recent_admins"):
            problems.append([
                "warn",
                f"ادمین جدید در ۷ روز اخیر روی {dom}: {', '.join(site['recent_admins'])}",
            ])
        hardening = site.get("hardening") or {}
        if hardening.get("config_world_readable"):
            problems.append([
                "warn",
                f"دسترسی باز روی wp-config.php سایت {dom} ({hardening.get('config_perms', '')})",
            ])
        if hardening.get("debug_log_exposed"):
            problems.append([
                "warn",
                f"فایل debug.log قابل دسترسی در {dom}",
            ])
        if hardening.get("backup_files_exposed"):
            problems.append([
                "warn",
                f"فایل بکاپ/حساس در ریشه {dom}: {len(hardening['backup_files_exposed'])} مورد",
            ])

    wp_atk = data.get("wp_attacks") or {}
    totals = wp_atk.get("totals") or {}
    if totals.get("suspicious_200", 0) > 0:
        problems.append([
            "crit",
            f"پاسخ HTTP 200 به درخواست حمله/اسکن وب: {totals['suspicious_200']} مورد",
        ])
    if totals.get("xmlrpc_200", 0) > 0:
        problems.append([
            "warn",
            f"مسیر xmlrpc.php به درخواست POST پاسخ 200 داده است ({totals['xmlrpc_200']} بار)",
        ])
    elif totals.get("xmlrpc_post", 0) >= 20:
        problems.append([
            "warn",
            f"حمله XML-RPC روی سایت‌ها: {totals['xmlrpc_post']} درخواست POST",
        ])
    if totals.get("blind_attacks", 0) >= 15:
        problems.append([
            "warn",
            f"تلاش‌های حمله کور وب (SQLi/RCE/LFI/XSS): {totals['blind_attacks']} مورد",
        ])
    if totals.get("dir_bruteforce_ips", 0) > 0:
        problems.append([
            "warn",
            f"اسکنرهای فعال دایرکتوری/آسیب‌پذیری وب: {totals['dir_bruteforce_ips']} IP",
        ])

    return problems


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

    # 5005 is client1 in ISPConfig
    gid = 5005
    try:
        import grp
        gid = grp.getgrnam("client1").gr_gid
    except Exception:
        pass

    try:
        # تنظیم پرمیشن و مالکیت مستقیماً روی توصیف‌گر فایل قبل از نوشتن
        try:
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

        # جایگزینی اتمیک
        os.replace(temporary_path, path)

        # اعمال قطعی مجدد روی فایل نهایی
        try:
            os.chown(str(path), 0, gid)
            os.chmod(str(path), 0o640)
        except Exception:
            pass

    finally:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass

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
    """
    Discover WordPress installations on the server across explicit WP_SITE_PATHS,
    configured SITES, and ISPConfig /var/www/clients/*/*/web directories.
    """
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

    # Scan /var/www/<domain>/web symlinks first so we learn clean domain names.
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

    # Fallback scan for any ISPConfig client site without a /var/www/<domain> symlink.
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
        # Strip PHP line/block comments before checking defines.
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


def load_wp_cache():
    try:
        with open(WP_CACHE_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_wp_cache(cache):
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".wp-cache.", suffix=".tmp", dir=str(WP_CACHE_FILE.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(cache, handle, ensure_ascii=False)
            os.replace(tmp_name, WP_CACHE_FILE)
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

    # 1. Core checksums
    cs = run_wp_cli(wp_bin, wp_path, owner_uid, owner_gid, ["core", "verify-checksums"], timeout=25)
    combined_cs = (cs["stdout"] + "\n" + cs["stderr"]).strip()
    if cs["ok"]:
        result["core_integrity"] = "ok"
        result["core_detail"] = cs["stdout"].strip()[:240] or "OK"
    elif "doesn't verify against checksum" in combined_cs or "File should not exist" in combined_cs:
        result["core_integrity"] = "modified"
        bad_files = []
        for line in combined_cs.splitlines():
            if "Warning:" in line or "Error:" in line:
                bad_files.append(line.strip()[:160])
        result["core_modified_files"] = bad_files[:20]
        result["core_detail"] = f"{len(bad_files)} مورد تغییر یا فایل اضافی در هسته"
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

    # Check root directory for unknown PHP files.
    try:
        for entry in wp_path.iterdir():
            if entry.is_file() and entry.suffix.lower() in PHP_EXEC_EXTS:
                if entry.name not in STANDARD_WP_ROOT_PHPS:
                    rel = entry.name
                    unknown_root_phps.append(rel)
                    hit = scan_file_for_webshell(entry)
                    if hit:
                        webshell_hits.append({"file": rel, "rule": hit, "in_uploads": False})
    except OSError:
        pass

    # Bounded walk across WP tree for upload PHPs and recently changed PHPs.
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
    cache = load_wp_cache()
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
        save_wp_cache(cache)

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


def is_local_ip(ip_str):
    if ip_str in {"127.0.0.1", "::1"}:
        return True
    try:
        return ipaddress.ip_address(ip_str).is_loopback
    except ValueError:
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
    ip_stats = {}  # (ip, site) -> {"count": int, "types": set, "last_target": str, "last_status": str}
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

            # Scans & probes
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

            # Blind attacks (checked on decoded target + UA)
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

            # Track directory / 404 probing bursts per IP
            if status in {"403", "404"} and not STATIC_EXT_RE.search(path_only) and not is_local_ip(ip):
                site_403_404_by_ip[ip] += 1

            # Critical: HTTP 200 returned to a sensitive/webshell probe or blind attack!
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

        # Directory bruteforce IPs (>= 20 non-asset 403/404 responses)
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

    # Keep most recent events cleanly bounded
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
# Main
# ---------------------------------------------------------------------------

def collect():
    now = dt.datetime.now().astimezone()
    collector_errors = []
    discovered_wp = discover_wp_sites()

    data = {
        "host": hostname(),
        "ts": int(time.time()),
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
    ]

    for key, fn in steps:
        try:
            data[key] = fn()
        except Exception as exc:
            collector_errors.append(f"{key}: {exc}")

    data["collector_errors"] = collector_errors
    data["problems"] = build_problems(data)
    if collector_errors:
        data["problems"].append([
            "warn",
            f"خطا در ماژول‌های جمع‌آورنده: {', '.join(collector_errors[:3])}",
        ])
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
