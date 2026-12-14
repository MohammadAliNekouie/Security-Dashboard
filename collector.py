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
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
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

    for domain, stats in data["web"].items():
        if stats["post"] > 50:
            problems.append([
                "warn",
                f"تعداد POST موفق بالا روی {domain}: {stats['post']}",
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

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())

        # Keep compatibility with the PHP/ISPConfig group.
        try:
            shutil.chown(temporary_path, user="root", group="client1")
        except (LookupError, PermissionError):
            # If the expected group is missing, retain root ownership.
            shutil.chown(temporary_path, user="root")

        # Apply mode after chown because chown may clear special mode bits.
        os.chmod(temporary_path, 0o640)
        os.replace(temporary_path, path)

        # Persist the directory entry where supported.
        try:
            dir_fd = os.open(str(directory), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass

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

    data = {
        "host": hostname(),
        "ts": int(time.time()),
        "mem": meminfo(),
        "disk": disk_usage(),
        "load": load_average(),
        "cpus": cpu_count(),
        "uptime_s": uptime_s(),
        "services": services(),
        "ports": listening_ports(),
        "ufw": ufw(),
        "f2b": fail2ban(),
        "ssh": ssh_stats(now),
        "last_login": last_login(),
        "mail": mail_stats(now),
        "web": web_stats(),
        "top": top_procs(),
    }

    data["problems"] = build_problems(data)
    return data


def main():
    # flock prevents overlapping cron executions.
    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)

    try:
        lock_handle = open(LOCK_FILE, "w", encoding="ascii")
    except OSError:
        # Do not run without the lock; overlapping root collectors are unsafe.
        return 1

    try:
        try:
            fcntl.flock(
                lock_handle.fileno(),
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )
        except BlockingIOError:
            return 0

        data = collect()
        serialized = json.dumps(
            data,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        atomic_write(OUT_FILE, serialized)
        return 0

    except Exception as exc:
        # Never overwrite a previously good status.json with partial data.
        # Log a short error to stderr / cron mail.
        print(
            f"security-collector: {type(exc).__name__}: {exc}",
            file=__import__("sys").stderr,
        )
        return 1

    finally:
        try:
            lock_handle.close()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
