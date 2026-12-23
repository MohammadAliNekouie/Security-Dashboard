<?php
session_start();
date_default_timezone_set('Asia/Tehran');

// ========================================================
// 1. تنظیمات و متغیرهای اصلی
// ========================================================
define('ADMIN_USER', 'admin');
define('ADMIN_PASS', 'admin');
define('API_TOKEN', 'man1988');

define('DB_HOST', '127.0.0.1');
define('DB_NAME', 'c1security');
define('DB_USER', 'c1teslaiot');
define('DB_PASS', 'xxy6dZH@V'); // در صورت نیاز پسورد را چک کنید

// تابع اتصال امن به MariaDB و ساخت جداول خودکار
function getDb() {
    static $pdo = null;
    if ($pdo === null) {
        $pdo = new PDO("mysql:host=" . DB_HOST . ";dbname=" . DB_NAME . ";charset=utf8mb4", DB_USER, DB_PASS, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
        ]);
        // اطمینان از وجود جداول تا ارور 1146 رخ ندهد
        $pdo->exec("CREATE TABLE IF NOT EXISTS mikrotik_metrics (
            id INT AUTO_INCREMENT PRIMARY KEY,
            cpu INT DEFAULT 0,
            free_memory BIGINT DEFAULT 0,
            uptime VARCHAR(64) DEFAULT '',
            blocked_ips INT DEFAULT 0,
            rx_bytes BIGINT DEFAULT 0,
            tx_bytes BIGINT DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )");
        $pdo->exec("CREATE TABLE IF NOT EXISTS mikrotik_clients (
            id INT AUTO_INCREMENT PRIMARY KEY,
            mac VARCHAR(32) NOT NULL,
            ip VARCHAR(64) NOT NULL,
            name VARCHAR(128) DEFAULT 'Unknown',
            last_seen VARCHAR(64) DEFAULT '',
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            UNIQUE KEY (mac)
        )");

        // 90-day data retention policy
        $pdo->exec("DELETE FROM mikrotik_metrics WHERE created_at < (NOW() - INTERVAL 90 DAY)");
        $pdo->exec("DELETE FROM mt_local_v2_reports WHERE received_at < UNIX_TIMESTAMP(NOW() - INTERVAL 90 DAY)");
        $pdo->exec("DELETE FROM mt_local_v2_events WHERE seen_at < UNIX_TIMESTAMP(NOW() - INTERVAL 90 DAY)");
    }
    return $pdo;
}

// MikroTik Local Security: validation, persistence and reporting.
function mtSchema($db) {
    $db->exec("CREATE TABLE IF NOT EXISTS mt_local_v2_reports (
        metric_id INT NOT NULL PRIMARY KEY,
        received_at BIGINT UNSIGNED NOT NULL,
        uptime_s BIGINT UNSIGNED NOT NULL,
        ports TEXT NOT NULL,
        details MEDIUMTEXT NOT NULL,
        KEY mt_report_time (received_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
    $db->exec("CREATE TABLE IF NOT EXISTS mt_local_v2_events (
        event_key BINARY(32) NOT NULL PRIMARY KEY,
        seen_at BIGINT UNSIGNED NOT NULL,
        kind VARCHAR(20) NOT NULL,
        source_ip VARCHAR(45) NOT NULL,
        router_time VARCHAR(64) NOT NULL,
        message VARCHAR(320) NOT NULL,
        KEY mt_event_time (seen_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
}

function mtInt($v, $max = PHP_INT_MAX, $min = 0) {
    if ((!is_int($v) && !is_string($v)) || !preg_match('/^[0-9]{1,19}$/D', (string)$v)) {
        throw new InvalidArgumentException('Invalid integer');
    }
    $s = ltrim((string)$v, '0');
    $limit = (string)$max;
    if (strlen($s) > strlen($limit) || (strlen($s) === strlen($limit) && strcmp($s, $limit) > 0) || (int)$s < $min) {
        throw new InvalidArgumentException('Integer out of range');
    }
    return (int)$s;
}

function mtText($v, $max, $required = false) {
    if (!is_string($v) || strlen($v) > $max || ($required && $v === '') || preg_match('/[\x00-\x1F\x7F]/', $v)) {
        throw new InvalidArgumentException('Invalid text');
    }
    return $v;
}

function mtList($v, $max) {
    if (!is_array($v) || count($v) > $max || ($v && array_keys($v) !== range(0, count($v) - 1))) {
        throw new InvalidArgumentException('Invalid list');
    }
    foreach ($v as $row) {
        if (!is_array($row)) throw new InvalidArgumentException('Invalid row');
    }
    return $v;
}

function mtEvent($row) {
    $id = mtText($row['id'] ?? '', 32, true);
    $at = mtText($row['time'] ?? '', 64, true);
    $msg = mtText($row['message'] ?? '', 320, true);
    if (stripos($msg, 'login failure for user ') === 0) $kind = 'login_failure';
    elseif (preg_match('/^user .+ logged in(?: from | via |$)/i', $msg)) $kind = 'login_success';
    elseif (stripos($msg, 'PORT_SCAN:') === 0) $kind = 'port_scan';
    elseif (stripos($msg, 'LOGIN_ATTACK:') === 0 || stripos($msg, 'SSH_ATTACK:') === 0) $kind = 'login_alert';
    else return null;
    $ip = '';
    if ($kind === 'login_failure' || $kind === 'login_success') {
        if (preg_match('/\sfrom\s+(\S+)/i', $msg, $m)) $ip = trim($m[1], '[],');
    } elseif (preg_match('/\b([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?::[0-9]+)?\s*->/', $msg, $m)) {
        $ip = $m[1];
    }
    // RouterOS may add a date prefix to a log's display time as it ages.
    $clock = preg_match('/\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b/', $at, $m) ? $m[0] : $at;
    return [hash('sha256', $id . "\n" . $clock . "\n" . $msg), $kind, filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '', $at, $msg];
}

function mtPayload($d) {
    if (!is_array($d)) throw new InvalidArgumentException('Invalid JSON');
    $schema = mtInt($d['schema'] ?? 1, 2, 1);
    $legacy = [mtInt($d['cpu'] ?? null, 100), mtInt($d['free_memory'] ?? null), mtText($d['uptime'] ?? '', 64, true),
        mtInt($d['blocked_ips'] ?? 0, 2147483647), mtInt($d['rx_bytes'] ?? 0), mtInt($d['tx_bytes'] ?? 0)];
    $clients = [];
    foreach (mtList($d['clients'] ?? [], 150) as $c) {
        $mac = strtoupper(mtText($c['mac'] ?? '', 17, true));
        $ip = mtText($c['ip'] ?? '', 45, true);
        if (!preg_match('/^(?:[A-F0-9]{2}:){5}[A-F0-9]{2}$/D', $mac) || !filter_var($ip, FILTER_VALIDATE_IP)) {
            throw new InvalidArgumentException('Invalid DHCP client');
        }
        $clients[] = [$mac, $ip, mtText($c['name'] ?? '', 128), mtText($c['last_seen'] ?? '', 64)];
    }
    if ($schema === 1) return [$legacy, $clients, null, null, []];

    $details = [
        'wan' => mtText($d['wan'] ?? '', 96, true),
        'board' => mtText($d['board'] ?? '', 96), 'version' => mtText($d['version'] ?? '', 96),
        'total_memory' => mtInt($d['total_memory'] ?? null, PHP_INT_MAX, 1),
        'free_disk' => mtInt($d['free_disk'] ?? null), 'total_disk' => mtInt($d['total_disk'] ?? null, PHP_INT_MAX, 1),
    ];
    if ($legacy[1] > $details['total_memory'] || $details['free_disk'] > $details['total_disk']) {
        throw new InvalidArgumentException('Invalid capacity');
    }
    $ports = [];
    foreach (mtList($d['interfaces'] ?? [], 32) as $r) {
        $name = mtText($r['name'] ?? '', 96, true);
        if (isset($ports[$name])) throw new InvalidArgumentException('Repeated interface');
        $ports[$name] = [mtInt($r['rx'] ?? null), mtInt($r['tx'] ?? null), mtInt($r['running'] ?? null, 1), mtInt($r['disabled'] ?? null, 1)];
    }
    if (!isset($ports[$details['wan']])) throw new InvalidArgumentException('Missing WAN interface');
    [$legacy[4], $legacy[5]] = $ports[$details['wan']];
    $legacy[3] = 0; // Without a reported address-list, the dashboard shows unknown, not this placeholder.
    if (isset($d['blocked'])) {
        $b = $d['blocked'];
        if (!is_array($b)) throw new InvalidArgumentException('Invalid address-list');
        $total = mtInt($b['total'] ?? null, 2147483647);
        $items = [];
        foreach (mtList($b['items'] ?? [], 100) as $r) {
            $items[] = [mtText($r['address'] ?? '', 128, true), mtText($r['timeout'] ?? '', 64)];
        }
        if ($total < count($items)) throw new InvalidArgumentException('Invalid address-list count');
        $details['blocked'] = [mtText($b['name'] ?? '', 96, true), $total, $items];
        $legacy[3] = $total;
    }
    if (isset($d['drop'])) $details['drop'] = mtInt($d['drop']);
    if (isset($d['conntrack'])) $details['conntrack'] = mtInt($d['conntrack']);
    foreach (['services' => 24, 'forwards' => 50] as $key => $limit) {
        if (!isset($d[$key])) continue;
        $details[$key] = [];
        foreach (mtList($d[$key], $limit) as $r) {
            $details[$key][] = $key === 'services'
                ? [mtText($r['name'] ?? '', 48, true), mtInt($r['port'] ?? null, 65535, 1), mtText($r['address'] ?? '', 512)]
                : [mtText($r['protocol'] ?? '', 24), mtText($r['port'] ?? '', 128), mtText($r['to'] ?? '', 128), mtText($r['to_port'] ?? '', 128), mtText($r['interface'] ?? '', 96), mtText($r['interface_list'] ?? '', 96)];
        }
    }
    $details['limited'] = [];
    foreach (['clients', 'forwards', 'services'] as $key) {
        if (isset($d[$key . '_limited'])) $details['limited'][$key] = mtInt($d[$key . '_limited'], 1);
    }
    if (isset($d['clients'])) $details['clients'] = $clients;
    $events = [];
    if (isset($d['events'])) {
        $details['event_limited'] = mtInt($d['events_limited'] ?? 0, 1);
        foreach (mtList($d['events'], 80) as $r) {
            $event = mtEvent($r);
            if ($event !== null) $events[$event[0]] = $event;
        }
    }
    return [$legacy, $clients, [mtInt($d['uptime_s'] ?? null), $details], $ports, array_values($events)];
}

function mtPost() {
    if (session_status() === PHP_SESSION_ACTIVE) session_write_close();
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    $token = $_SERVER['HTTP_X_AUTH_TOKEN'] ?? '';
    if (!is_string($token) || !hash_equals(API_TOKEN, $token)) return [401, 'Unauthorized'];
    $raw = file_get_contents('php://input', false, null, 0, 65537);
    if (!is_string($raw) || strlen($raw) > 65536) return [413, 'Payload too large'];
    try {
        [$legacy, $clients, $report, $ports, $events] = mtPayload(json_decode($raw, true, 24, JSON_THROW_ON_ERROR));
    } catch (JsonException $e) {
        return [400, 'Invalid JSON'];
    } catch (InvalidArgumentException $e) {
        return [422, $e->getMessage()];
    }
    $db = null;
    try {
        $db = getDb();
        if ($report !== null) mtSchema($db); // DDL must be outside the write transaction.
        $db->beginTransaction();
        $stmt = $db->prepare('INSERT INTO mikrotik_metrics (cpu, free_memory, uptime, blocked_ips, rx_bytes, tx_bytes) VALUES (?, ?, ?, ?, ?, ?)');
        $stmt->execute($legacy);
        $id = (int)$db->lastInsertId();
        if ($report !== null) {
            [$up, $details] = $report;
            $now = time();
            $stmt = $db->prepare('INSERT INTO mt_local_v2_reports (metric_id, received_at, uptime_s, ports, details) VALUES (?, ?, ?, ?, ?)');
            $stmt->execute([$id, $now, $up, json_encode((object)$ports, JSON_THROW_ON_ERROR), json_encode($details, JSON_THROW_ON_ERROR)]);
            if ($events) {
                $stmt = $db->prepare('INSERT INTO mt_local_v2_events (event_key, seen_at, kind, source_ip, router_time, message) VALUES (UNHEX(?), ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE event_key = event_key');
                foreach ($events as [$key, $kind, $ip, $at, $msg]) $stmt->execute([$key, $now, $kind, $ip, $at, $msg]);
            }
        } elseif ($clients) {
            // Preserve writes to the existing DHCP table for legacy senders.
            $stmt = $db->prepare('INSERT INTO mikrotik_clients (mac, ip, name, last_seen) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE ip=VALUES(ip), name=VALUES(name), last_seen=VALUES(last_seen)');
            foreach ($clients as $client) $stmt->execute($client);
        }
        $db->commit();
        return [200, 'Metrics saved'];
    } catch (Throwable $e) {
        if ($db && $db->inTransaction()) $db->rollBack();
        error_log('MikroTik telemetry write failed: ' . $e->getMessage());
        return [500, 'Telemetry could not be saved'];
    }
}

function mtWindow($days, $now) {
    $today = (new DateTimeImmutable('@' . $now))->setTimezone(new DateTimeZone('Asia/Tehran'))->setTime(0, 0);
    $start = $today->modify('-' . $days . ' days');
    return [$start, $start->modify('+1 day')];
}

function mtInterval($a, $b) {
    if (!$a || !$b) return null;
    $dt = $b['t'] - $a['t'];
    if ($dt < 1 || $dt > 900 || $b['u'] < $a['u'] || abs(($b['u'] - $a['u']) - $dt) > 45 || $b['rx'] < $a['rx'] || $b['tx'] < $a['tx']) return null;
    return [$dt, $b['rx'] - $a['rx'], $b['tx'] - $a['tx']];
}

function mtHourly($samples, $start, $until) {
    $hours = array_fill(0, 24, [0.0, 0.0, 0]);
    $prev = null;
    foreach ($samples as $sample) {
        if ($part = mtInterval($prev, $sample)) {
            [$dt, $rx, $tx] = $part;
            $from = max($start, $prev['t']);
            $to = min($until, $sample['t']);
            while ($from < $to) {
                $k = intdiv($from - $start, 3600);
                if ($k >= 24) break;
                $next = min($to, $start + ($k + 1) * 3600);
                $span = $next - $from;
                $hours[$k][0] += $rx * ($span / $dt);
                $hours[$k][1] += $tx * ($span / $dt);
                $hours[$k][2] += $span;
                $from = $next;
            }
        }
        $prev = $sample;
    }
    return $hours;
}

function mtLoad() {
    $db = getDb();
    $base = $db->query('SELECT *, UNIX_TIMESTAMP(created_at) AS t FROM mikrotik_metrics ORDER BY id DESC LIMIT 1')->fetch();
    if (!$base) return [];
    $legacyOverview = static function () use ($db, $base) {
        $legacyClients = $db->query('SELECT mac, ip, name, last_seen FROM mikrotik_clients ORDER BY updated_at DESC LIMIT 150')->fetchAll(PDO::FETCH_NUM);
        return compact('base', 'legacyClients');
    };
    // Until the first rich POST creates its additive tables, the legacy overview still works.
    try {
        $report = $db->query('SELECT r.*, m.cpu, m.free_memory, m.uptime FROM mt_local_v2_reports r JOIN mikrotik_metrics m ON r.metric_id = m.id ORDER BY r.metric_id DESC LIMIT 1')->fetch();
    } catch (PDOException $e) {
        if (($e->errorInfo[1] ?? null) != 1146) throw $e;
        $report = false;
    }
    if (!$report) return $legacyOverview();
    $now = time();
    $details = json_decode($report['details'], true, 32, JSON_THROW_ON_ERROR);
    $ports = json_decode($report['ports'], true, 32, JSON_THROW_ON_ERROR);
    $requested = $_GET['port'] ?? 'all';
    $port = ($requested === 'all' || !is_string($requested) || !isset($ports[$requested])) ? 'all' : $requested;
    $day = $_GET['day'] ?? '';
    $days = is_string($day) && preg_match('/^[0-6]$/D', $day) ? (int)$day : 0;
    [$start, $end] = mtWindow($days, $now);
    $stmt = $db->prepare('SELECT received_at, uptime_s, ports FROM mt_local_v2_reports WHERE received_at BETWEEN ? AND ? ORDER BY received_at, metric_id');
    $stmt->execute([$start->getTimestamp() - 900, min($end->getTimestamp() + 900, $now)]);
    $allSamples = [];
    if ($port === 'all') {
        foreach ($ports as $pName => $_) $allSamples[$pName] = [];
    } else {
        $allSamples[$port] = [];
    }
    while ($r = $stmt->fetch()) {
        $arr = json_decode($r['ports'], true, 32, JSON_THROW_ON_ERROR);
        foreach ($allSamples as $pName => $_) {
            $allSamples[$pName][] = isset($arr[$pName]) ? ['t' => (int)$r['received_at'], 'u' => (int)$r['uptime_s'], 'rx' => $arr[$pName][0], 'tx' => $arr[$pName][1]] : null;
        }
    }
    $allHours = [];
    foreach ($allSamples as $pName => $pSamples) {
        $allHours[$pName] = mtHourly($pSamples, $start->getTimestamp(), min($end->getTimestamp(), $now));
    }
    if ($port === 'all') {
        $hours = array_fill(0, 24, [0, 0, 0]);
        foreach ($allHours as $pHours) {
            foreach ($pHours as $h => [$rx, $tx, $sec]) {
                $hours[$h][0] += $rx;
                $hours[$h][1] += $tx;
                $hours[$h][2] = max($hours[$h][2], $sec);
            }
        }
    } else {
        $hours = $allHours[$port];
    }
    $stmt = $db->prepare('SELECT received_at, uptime_s, ports FROM mt_local_v2_reports WHERE metric_id < ? ORDER BY metric_id DESC LIMIT 1');
    $stmt->execute([$report['metric_id']]);
    $prev = $stmt->fetch();
    $rates = [];
    if ($prev) {
        $old = json_decode($prev['ports'], true, 32, JSON_THROW_ON_ERROR);
        foreach ($ports as $name => $p) {
            if (!isset($old[$name])) continue;
            $a = ['t' => (int)$prev['received_at'], 'u' => (int)$prev['uptime_s'], 'rx' => $old[$name][0], 'tx' => $old[$name][1]];
            $b = ['t' => (int)$report['received_at'], 'u' => (int)$report['uptime_s'], 'rx' => $p[0], 'tx' => $p[1]];
            if ($delta = mtInterval($a, $b)) $rates[$name] = [8 * $delta[1] / $delta[0], 8 * $delta[2] / $delta[0]];
        }
    }
    $from = $now - 86400;
    $stmt = $db->prepare('SELECT kind, COUNT(*) AS n FROM mt_local_v2_events WHERE seen_at >= ? GROUP BY kind');
    $stmt->execute([$from]);
    $counts = $stmt->fetchAll(PDO::FETCH_KEY_PAIR);
    $stmt = $db->prepare("SELECT source_ip, COUNT(*) AS n FROM mt_local_v2_events WHERE seen_at >= ? AND source_ip <> '' AND kind IN ('login_failure','login_alert','port_scan') GROUP BY source_ip ORDER BY n DESC, source_ip LIMIT 8");
    $stmt->execute([$from]);
    $sources = $stmt->fetchAll();
    $stmt = $db->prepare('SELECT seen_at, kind, source_ip, router_time, message FROM mt_local_v2_events WHERE seen_at >= ? ORDER BY seen_at DESC, event_key LIMIT 50');
    $stmt->execute([$from]);
    $events = $stmt->fetchAll();
    return compact('base', 'report', 'details', 'ports', 'port', 'days', 'start', 'hours', 'allHours', 'rates', 'counts', 'sources', 'events', 'now');
}

// ========================================================
// 2. وب‌سرویس دریافت داده از روتر میکروتیک (POST API)
// ========================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST' && (!isset($_POST['action']) || $_POST['action'] !== 'login')) {
    [$status, $message] = mtPost();
    http_response_code($status);
    echo json_encode(['status' => $status === 200 ? 'success' : 'error', 'message' => $message]);
    exit;
}

// ========================================================
// 3. خروج و بررسی احراز هویت وب (Session Login)
// ========================================================
if (isset($_GET['logout'])) {
    unset($_SESSION['logged_in']);
    session_destroy();
    header('Location: security.php');
    exit;
}

$login_error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'login') {
    if (($_POST['username'] ?? '') === ADMIN_USER && ($_POST['password'] ?? '') === ADMIN_PASS) {
        $_SESSION['logged_in'] = true;
        header('Location: security.php');
        exit;
    } else {
        $login_error = 'نام کاربری یا کلمه عبور نادرست است.';
    }
}

if (empty($_SESSION['logged_in']) || $_SESSION['logged_in'] !== true):
?>
<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ورود به سامانه پایش امنیت</title>
<style>
body{background:#eef1f5;color:#1f2937;font:13px/1.5 Tahoma,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{background:#fff;border:1px solid #d6dce5;border-radius:8px;padding:30px;width:100%;max-width:320px;box-shadow:0 4px 12px rgba(0,0,0,0.05)}
h2{margin:0 0 20px;font-size:16px;color:#1e3a5f;text-align:center}
.f{margin-bottom:14px}
label{display:block;margin-bottom:4px;color:#4b5563;font-size:12px}
input{width:100%;padding:8px 10px;border:1px solid #cbd5e1;border-radius:4px;box-sizing:border-box}
button{width:100%;padding:9px;background:#1e3a5f;color:#fff;border:none;border-radius:4px;font-family:inherit;font-weight:bold;cursor:pointer;margin-top:6px}
button:hover{background:#162a45}
.err{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;padding:8px;border-radius:4px;margin-bottom:14px;font-size:12px;text-align:center}
</style></head>
<body>
<div class="box">
    <h2>ورود به پایش امنیت</h2>
    <?php if($login_error): ?><div class="err"><?=htmlspecialchars($login_error)?></div><?php endif; ?>
    <form method="POST">
        <input type="hidden" name="action" value="login">
        <div class="f"><label>نام کاربری:</label><input type="text" name="username" required autofocus></div>
        <div class="f"><label>کلمه عبور:</label><input type="password" name="password" required></div>
        <button type="submit">ورود به سیستم</button>
    </form>
</div>
</body></html>
<?php
    exit;
endif;

// ========================================================
// 4. بارگذاری داده‌های داشبورد (پس از احراز هویت)
// ========================================================
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex');
header('X-Frame-Options: DENY');

// الف) بارگذاری داده‌های فایل سرور (VPS)
$JSON = dirname(__DIR__) . '/private/status.json';
$d = is_readable($JSON) ? json_decode(file_get_contents($JSON), true) : null;

// داده‌های میکروتیک فقط هنگام باز کردن تب شبکه داخلی بارگیری می‌شوند.
$active_tab = $_GET['tab'] ?? 'vps';

if (isset($_GET['download_report'])) {
    header('Content-Type: application/json; charset=utf-8');
    $fname = 'security-report-' . ($active_tab === 'local' ? 'mikrotik' : 'vps') . '-' . date('Y-m-d_H-i-s') . '.json';
    header('Content-Disposition: attachment; filename="' . $fname . '"');
    $payload = $active_tab === 'local' ? mtLoad() : $d;
    echo json_encode(['tab' => $active_tab, 'generated_at' => date('c'), 'data' => $payload], JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    exit;
}

function e($s){ return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }
function pct($a,$b){ return $b ? max(0, min(100, round($a/$b*100))) : 0; }
function col($p){ return $p >= 85 ? '#dc2626' : ($p >= 65 ? '#d97706' : '#16a34a'); }
function meter($label, $p, $val){
  $p = (int)$p; $c = col($p);
  return "<div class='m'><div class='mh'><span>".e($label)."</span><span>".e($val)."</span></div>"
       . "<div class='track'><i style='width:{$p}%;background:$c'></i></div></div>";
}
function pill($txt, $cls){ return "<span class='pill $cls'>".e($txt)."</span>"; }
function fmtBytes($bytes){
    $b = (float)$bytes;
    if ($b < 1024) return $b . ' B';
    if ($b < 1048576) return round($b / 1024, 1) . ' KB';
    if ($b < 1073741824) return round($b / 1048576, 1) . ' MB';
    return round($b / 1073741824, 2) . ' GB';
}
?>
<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<?php if ($active_tab === 'vps'): ?>
<meta http-equiv="refresh" content="60">
<?php endif; ?>
<title>پایش جامع امنیت</title>
<style>
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:#eef1f5;color:#1f2937;font:12px/1.5 Tahoma,sans-serif;display:flex;flex-direction:column;overflow:hidden}
header{background:#fff;border-bottom:1px solid #d6dce5;padding:6px 14px;display:flex;flex-wrap:wrap;gap:8px 16px;justify-content:space-between;align-items:center}
header h1{margin:0;font-size:14px;color:#1e3a5f;display:flex;align-items:center;gap:6px}
.mut{color:#6b7280}
.nav-tabs{display:flex;gap:6px;align-items:center}
.nav-btn{text-decoration:none;padding:4px 12px;border-radius:4px;font-weight:bold;font-size:11px;color:#4b5563;background:#f3f4f6;border:1px solid #d1d5db}
.nav-btn.active{background:#1e3a5f;color:#fff;border-color:#1e3a5f}
.btn-out{text-decoration:none;padding:3px 8px;border-radius:4px;font-size:11px;color:#991b1b;background:#fef2f2;border:1px solid #fecaca}
main{flex:1;min-height:0;overflow-y:auto;display:grid;gap:8px;padding:8px;grid-template-columns:repeat(12,minmax(0,1fr));grid-template-rows:auto minmax(185px,auto) minmax(185px,auto) auto}
.card{background:#fff;border:1px solid #d6dce5;border-radius:5px;padding:8px 10px;min-height:0;overflow:auto}
.card h2{margin:0 0 6px;font-size:12px;color:#1e3a5f;border-bottom:1px solid #e5e9f0;padding-bottom:4px;display:flex;justify-content:space-between;align-items:center}
.c12{grid-column:span 12}.c8{grid-column:span 8}.c6{grid-column:span 6}.c4{grid-column:span 4}
.m{margin-bottom:6px}.mh{display:flex;justify-content:space-between;font-size:11px;color:#374151}
.track{height:6px;background:#e5e9f0;border-radius:4px;overflow:hidden;margin-top:2px}
.track i{display:block;height:100%}
.res{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.kpi{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;margin-bottom:6px}
.kpi.kpi6{grid-template-columns:repeat(6,minmax(0,1fr))}
.kpi div{background:#f5f7fa;border:1px solid #e5e9f0;border-radius:4px;padding:4px;text-align:center;font-size:11px}
.kpi b{display:block;font-size:16px;color:#1e3a5f}
.wp-split{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.wp-box{background:#f9fafb;border:1px solid #e5e9f0;border-radius:4px;padding:6px 8px}
.wp-box h3{margin:0 0 6px;font-size:11px;color:#1e3a5f}
.wp-scroll{max-height:220px;overflow:auto;margin-top:4px}
details.wp-det{margin-top:6px;border-top:1px dashed #e5e9f0;padding-top:4px}
details.wp-det summary{cursor:pointer;color:#1e3a5f;font-weight:bold;font-size:11px}
.pill{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;margin:2px;border:1px solid}
.ok{background:#ecfdf3;color:#166534;border-color:#bbf7d0}
.bad{background:#fef2f2;color:#991b1b;border-color:#fecaca}
.warn{background:#fffbeb;color:#92400e;border-color:#fde68a}
table{width:100%;border-collapse:collapse}
td,th{padding:2px 4px;border-bottom:1px solid #eef1f5;text-align:right;font-size:11px;vertical-align:middle}
th{color:#6b7280;font-weight:normal}
code{direction:ltr;unicode-bidi:embed;font-size:11px;color:#1e3a5f}
.prob{padding:4px 8px;border-radius:4px;margin:3px 0;font-size:11px}
.prob.crit{background:#fef2f2;border-right:3px solid #dc2626}
.prob.warn{background:#fffbeb;border-right:3px solid #d97706}
.prob.good{background:#ecfdf3;border-right:3px solid #16a34a}
.sub{font-size:11px;color:#6b7280;margin:4px 0 2px}
@media(max-width:900px){
  body{height:auto;overflow:auto}
  main{grid-template-columns:1fr;grid-template-rows:none;overflow:visible}
  .card,.c12,.c8,.c6,.c4{grid-column:1/-1;overflow:visible}
  .res,.wp-split{grid-template-columns:1fr}
  .kpi.kpi6{grid-template-columns:repeat(2,minmax(0,1fr))}
}
<?php if ($active_tab !== 'vps'): ?>
#mt-local{display:block;overflow:auto}
#mt-local .mt-grid{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:8px}
#mt-local .mt-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px}
#mt-local .mt-controls{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:8px 0}
#mt-local .mt-controls select,#mt-local .mt-controls button{font:inherit;padding:4px 8px;border:1px solid #d6dce5;border-radius:4px;background:#fff;color:#1e3a5f;max-width:100%}
#mt-local .mt-controls button{background:#1e3a5f;color:#fff;cursor:pointer}
#mt-local .mt-x{overflow-x:auto}
#mt-local .mt-x svg{width:100%;min-width:640px;height:auto;display:block}
#mt-local .mt-kpi{grid-template-columns:repeat(4,minmax(0,1fr))}
#mt-local td{overflow-wrap:anywhere}
#mt-local summary{cursor:pointer;color:#1e3a5f}
#mt-local svg text{fill:#4b5563;font:11px Tahoma,sans-serif}
#mt-local .mt-rx{color:#2563eb;fill:#2563eb}
#mt-local .mt-tx{color:#0f766e;fill:#0f766e}
@media(max-width:900px){#mt-local .mt-grid{grid-template-columns:minmax(0,1fr)}#mt-local .mt-kpi{grid-template-columns:repeat(2,minmax(0,1fr))}}
<?php endif; ?>
</style></head><body>

<header>
  <div style="display:flex;align-items:center;gap:12px">
    <h1>🛡️ پایش امنیت</h1>
    <div class="nav-tabs">
      <a href="?tab=vps" class="nav-btn <?=($active_tab==='vps'?'active':'')?>">🖥️ امنیت سرور (VPS)</a>
      <a href="?tab=local" class="nav-btn <?=($active_tab==='local'?'active':'')?>">🌐 شبکه داخلی (MikroTik)</a>
    </div>
  </div>
  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
    <a href="?tab=<?=e($active_tab)?>&download_report=1<?= $active_tab === 'local' ? '&port='.urlencode($_GET['port'] ?? 'all').'&day='.urlencode($_GET['day'] ?? '0') : '' ?>" class="nav-btn" style="background:#0f766e;color:#fff;border-color:#0f766e">📥 دانلود گزارش (JSON)</a>
    <span class="mut">ساعت: <b dir="ltr"><?=date('H:i:s')?></b></span>
    <a href="?logout=1" class="btn-out">خروج</a>
  </div>
</header>

<?php if ($active_tab === 'vps'): ?>
<!-- ========================================================
     تب ۱: تمام بخش‌های اصلی بدون کم‌وکاست سرور VPS
     ======================================================== -->
<?php if(!$d): ?>
<main><div class="card c12">داده‌ای نیست؛ collector.py را اجرا کنید یا مسیر private/status.json را بررسی کنید.</div></main>
<?php else: 
$m = $d['mem']; $ramU = $m['total'] - $m['avail']; $age = time() - $d['ts'];
$ufwOk = ($d['ufw']['status'] ?? '') === 'active';
$ll = $d['last_login'] ?? null;
?>
<main>
<section class="card c8" style="grid-row:1">
  <h2>📊 منابع و سیستم (<?=e($d['host'])?>)</h2>
  <div class="res">
    <div><?=meter('RAM', pct($ramU,$m['total']), "$ramU/{$m['total']}MB")?></div>
    <div><?=meter('Swap', pct($m['swap_used'],$m['swap_total']), "{$m['swap_used']}/{$m['swap_total']}MB")?></div>
    <div><?=meter('دیسک', pct($d['disk']['used_gb'],$d['disk']['total_gb']), "{$d['disk']['used_gb']}/{$d['disk']['total_gb']}GB")?></div>
    <div><?=meter('Load', pct($d['load'][0],$d['cpus']*2), implode(' / ', array_map(fn($x)=>round($x,2), $d['load'])))?></div>
  </div>
  <div class="kpi">
    <div><b><?=floor($d['uptime_s']/86400)?></b>روز آپتایم</div>
    <div><b><?=(int)$d['cpus']?></b>هسته</div>
    <div><b><?=count($d['ports'])?></b>پورت عمومی</div>
  </div>
</section>

<section class="card c4" style="grid-row:1">
  <h2>⚠️ مشکلات احتمالی</h2>
  <?php if($age>600) echo "<div class='prob crit'>داده قدیمی است؛ cron کار نمی‌کند</div>"; ?>
  <?php if(!$d['problems'] && $age<=600) echo "<div class='prob good'>مشکل مهمی شناسایی نشد.</div>";
  foreach($d['problems'] as [$lv,$tx]) echo "<div class='prob ".e($lv)."'>".e($tx)."</div>"; ?>
</section>

<section class="card c4" style="grid-row:3">
  <h2>🔥 فایروال و پورت‌ها</h2>
  <p style="margin:0 0 4px">ufw: <?=pill($d['ufw']['status'] ?? '-', $ufwOk ? 'ok' : 'bad')?></p>
  <table>
  <?php foreach(array_slice($d['ufw']['rules'] ?? [],0,12) as $r) echo "<tr><td><code>".e(preg_replace('/\s+/',' ',$r))."</code></td></tr>"; ?>
  </table>
  <p class="sub">پورت‌های عمومی:</p>
  <code><?=e(implode(' ', $d['ports']))?></code>
</section>

<section class="card c4" style="grid-row:3">
  <h2>🧩 سرویس‌ها و IPهای بلاک‌شده</h2>
  <div>
  <?php foreach($d['services'] as $s=>$st){ $c = $st==='active'?'ok':($st==='inactive'?'warn':'bad'); echo pill("$s • $st", $c); } ?>
  </div>
  <p class="sub">بلاک‌شده: اکنون <b><?=(int)$d['f2b']['current']?></b> ، کل <b><?=(int)$d['f2b']['total']?></b></p>
  <div>
  <?php foreach($d['f2b']['ips'] as $i) echo pill($i,'bad'); if(!$d['f2b']['ips']) echo "<span class='mut'>هیچ‌کدام</span>"; ?>
  </div>
</section>

<section class="card c4" style="grid-row:3">
  <h2>🕵️ حملات SSH (۲۴ ساعت)</h2>
  <div class="kpi" style="grid-template-columns:1fr"><div><b><?=(int)$d['ssh']['fail_24h']?></b>تلاش ناموفق</div></div>
  <table>
  <?php foreach(array_slice($d['ssh']['top_src'],0,6) as [$i,$n]) echo "<tr><td><code>".e($i)."</code></td><td>".(int)$n."</td></tr>"; ?>
  </table>
  <p class="sub">کاربران هدف:</p>
  <div><?php foreach($d['ssh']['top_users'] as [$u,$n]) echo pill("$u  $n",'warn'); ?></div>
</section>

<section class="card c8" style="grid-row:2">
  <h2>📈 گراف ۲۴ ساعته منابع سیستم (RAM / CPU / Swap)</h2>
  <?php
  $ramPct = pct($ramU, $m['total']);
  $swapPct = pct($m['swap_used'], $m['swap_total']);
  $cpuPct = min(100, pct($d['load'][0] ?? 0, max(1, (int)($d['cpus'] ?? 1))));
  $histFile = dirname($JSON) . '/resource_history.json';
  $hist = is_readable($histFile) ? (json_decode(@file_get_contents($histFile), true) ?: []) : [];
  $nowTs = (int)($d['ts'] ?? time());
  $cutoff = $nowTs - 86400;
  $hist = array_values(array_filter($hist, fn($p) => is_array($p) && ($p['ts'] ?? 0) >= $cutoff));
  $lastTs = $hist ? (int)($hist[count($hist)-1]['ts'] ?? 0) : 0;
  if ($nowTs - $lastTs >= 300) {
      $hist[] = ['ts' => $nowTs, 'ram' => $ramPct, 'cpu' => $cpuPct, 'swap' => $swapPct];
      @file_put_contents($histFile, json_encode($hist, JSON_UNESCAPED_UNICODE));
  }
  $pts = $d['res_history'] ?? $hist;
  if (count($pts) < 2) {
      $pts = [
          ['ts' => $nowTs - 86400, 'ram' => $ramPct, 'cpu' => $cpuPct, 'swap' => $swapPct],
          ['ts' => $nowTs, 'ram' => $ramPct, 'cpu' => $cpuPct, 'swap' => $swapPct],
      ];
  }
  $W = 640; $H = 170; $padL = 34; $padR = 10; $padT = 10; $padB = 24;
  $pw = $W - $padL - $padR; $ph = $H - $padT - $padB;
  $nPts = count($pts);
  $mkPath = function($key) use ($pts, $nPts, $padL, $padT, $pw, $ph) {
      $coords = [];
      foreach ($pts as $i => $p) {
          $x = $padL + ($nPts > 1 ? ($i / ($nPts - 1)) * $pw : $pw);
          $v = max(0, min(100, (float)($p[$key] ?? 0)));
          $y = $padT + $ph - ($v / 100) * $ph;
          $coords[] = round($x, 1) . ',' . round($y, 1);
      }
      return 'M' . implode(' L', $coords);
  };
  ?>
  <div style="display:flex;gap:14px;flex-wrap:wrap;margin-bottom:8px;font-size:12px">
    <span><i style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#3b82f6;margin-left:4px"></i>RAM: <b><?=$ramPct?>%</b></span>
    <span><i style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#f59e0b;margin-left:4px"></i>CPU: <b><?=$cpuPct?>%</b></span>
    <span><i style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#8b5cf6;margin-left:4px"></i>Swap: <b><?=$swapPct?>%</b></span>
  </div>
  <svg viewBox="0 0 <?=$W?> <?=$H?>" style="width:100%;height:auto;display:block">
    <?php foreach ([0, 25, 50, 75, 100] as $gy):
      $yy = $padT + $ph - ($gy / 100) * $ph; ?>
      <line x1="<?=$padL?>" y1="<?=$yy?>" x2="<?=$W-$padR?>" y2="<?=$yy?>" stroke="#e5e7eb" stroke-width="1"/>
      <text x="<?=$padL-5?>" y="<?=$yy+4?>" text-anchor="end" font-size="10" fill="#6b7280"><?=$gy?>%</text>
    <?php endforeach; ?>
    <path d="<?=$mkPath('ram')?>" fill="none" stroke="#3b82f6" stroke-width="2.2" stroke-linejoin="round"/>
    <path d="<?=$mkPath('cpu')?>" fill="none" stroke="#f59e0b" stroke-width="2.2" stroke-linejoin="round"/>
    <path d="<?=$mkPath('swap')?>" fill="none" stroke="#8b5cf6" stroke-width="2.2" stroke-linejoin="round"/>
    <text x="<?=$padL?>" y="<?=$H-6?>" font-size="10" fill="#6b7280">۲۴ ساعت قبل</text>
    <text x="<?=$W-$padR?>" y="<?=$H-6?>" text-anchor="end" font-size="10" fill="#6b7280">اکنون</text>
  </svg>
</section>

<section class="card c4" style="grid-row:4">
  <h2>🌐 ۱۰ IP مهاجم برتر وب (هفته)</h2>
  <?php
  $webTopIps = [];
  foreach (($d['wp_attacks']['top_attackers'] ?? []) as $atk) {
      $ip = trim((string)($atk['ip'] ?? ''));
      if ($ip === '') continue;
      $webTopIps[$ip] = ($webTopIps[$ip] ?? 0) + (int)($atk['count'] ?? 0);
  }
  arsort($webTopIps);
  $webTopIps = array_slice($webTopIps, 0, 10, true);
  ?>
  <?php if ($webTopIps): ?>
    <table>
      <tr><th>IP</th><th>تعداد حملات</th></tr>
      <?php foreach ($webTopIps as $ip => $cnt): ?>
        <tr><td><code><?=e($ip)?></code></td><td><b><?=(int)$cnt?></b></td></tr>
      <?php endforeach; ?>
    </table>
  <?php else: ?>
    <p class="mut">موردی ثبت نشده است.</p>
  <?php endif; ?>
</section>

<section class="card c4" style="grid-row:4">
  <h2>✉️ ایمیل</h2>
  <div class="kpi">
    <?php $k=[['sent','ارسال'],['received','دریافت'],['imap_login','ورود IMAP'],['deferred','معوق'],['bounced','برگشتی'],['rejected','ردشده'],['queue','صف'],['maildrop','maildrop']];
    foreach($k as [$a,$b]) echo "<div><b>".(int)$d['mail'][$a]."</b>$b</div>"; ?>
  </div>
  <p class="sub">بیشترین فرستنده‌ها:</p>
  <table>
  <?php foreach(array_slice($d['mail']['top_senders'],0,5) as [$s,$n]) echo "<tr><td><code>".e($s)."</code></td><td>".(int)$n."</td></tr>"; ?>
  </table>
</section>

<section class="card c4" style="grid-row:4">
  <h2>🌐 وب‌سایت‌ها (۲۰ هزار درخواست آخر)</h2>
  <table>
    <tr><th>سایت</th><th>درخواست</th><th>5xx</th><th>POST</th></tr>
    <?php foreach($d['web'] as $dom=>$w) echo "<tr><td><code>".e($dom)."</code></td><td>".(int)$w['req']."</td><td>".(int)$w['e5xx']."</td><td>".(int)$w['post']."</td></tr>"; ?>
  </table>
  <p class="sub">جهش ناگهانی POST روی teslacnc.ir می‌تواند نشانه‌ی بازگشت بک‌دور باشد.</p>
</section>

<section class="card c4" style="grid-row:2">
  <h2>🧠 پرمصرف‌ترین فرایندها</h2>
  <table>
  <?php $mx = max(1, $d['top'][0]['mb'] ?? 1);
  foreach($d['top'] as $t) echo "<tr><td><code>".e($t['name'])."</code></td><td>".e($t['user'])."</td><td>".(int)$t['mb']." MB</td><td><span class='track' style='width:60px;display:inline-block'><i style='width:".pct($t['mb'],$mx)."%;background:#3b82f6'></i></span></td></tr>"; ?>
  </table>
</section>

<?php
$wp = $d['wordpress'] ?? null;
$wpAtk = $d['wp_attacks'] ?? null;
$wpSites = is_array($wp['sites'] ?? null) ? $wp['sites'] : [];
$wpSum = is_array($wp['summary'] ?? null) ? $wp['summary'] : [];
$atkTot = is_array($wpAtk['totals'] ?? null) ? $wpAtk['totals'] : [];
$atkBySite = is_array($wpAtk['by_site'] ?? null) ? $wpAtk['by_site'] : [];
$topAtkIps = is_array($wpAtk['top_attackers'] ?? null) ? $wpAtk['top_attackers'] : [];
$recentAtk = is_array($wpAtk['recent_events'] ?? null) ? $wpAtk['recent_events'] : [];
$susp200 = is_array($wpAtk['suspicious_200_events'] ?? null) ? $wpAtk['suspicious_200_events'] : [];
$f2bSet = array_flip($d['f2b']['ips'] ?? []);

$intrusionCount = (int)($wpSum['total_upload_phps'] ?? 0)
    + (int)($wpSum['total_webshell_hits'] ?? 0)
    + (int)($wpSum['total_core_issues'] ?? 0)
    + (int)($atkTot['suspicious_200'] ?? 0);
$hasWpCrit = $intrusionCount > 0 || (int)($wpSum['crit_sites'] ?? 0) > 0;
$hasWpWarn = (int)($wpSum['warn_sites'] ?? 0) > 0
    || (int)($atkTot['xmlrpc_200'] ?? 0) > 0
    || (int)($atkTot['xmlrpc_post'] ?? 0) > 0
    || (int)($atkTot['blind_attacks'] ?? 0) > 0
    || (int)($atkTot['scans'] ?? 0) > 0;
$wpBadge = $wp === null && $wpAtk === null
    ? pill('نیازمند اجرای collector جدید', 'warn')
    : ($hasWpCrit ? pill('هشدار نفوذ / وضعیت بحرانی', 'bad')
    : ($hasWpWarn ? pill('حمله/اسکن ثبت شده — نیازمند بررسی', 'warn')
    : pill('امن و عادی', 'ok')));
?>
<section class="card c12" style="grid-row:5">
  <h2><span>🛡️ بررسی امنیت سایت‌های وردپرسی، نفوذ، اسکن و حملات کور</span><span><?=$wpBadge?></span></h2>
  <?php if ($wp === null && $wpAtk === null): ?>
    <div class="prob warn">داده‌های بخش وردپرس در <code>status.json</code> وجود ندارد؛ نسخهٔ جدید <code>collector.py</code> را روی سرور مستقر و اجرا کنید.</div>
  <?php else: ?>
    <div class="kpi kpi6">
      <div><b><?=(int)($wpSum['site_count'] ?? count($wpSites))?></b>سایت وردپرسی</div>
      <div><b><?=(int)($atkTot['xmlrpc'] ?? 0)?></b>درخواست XML-RPC (POST: <?=(int)($atkTot['xmlrpc_post'] ?? 0)?> / 200: <?=(int)($atkTot['xmlrpc_200'] ?? 0)?>)</div>
      <div><b><?=(int)($atkTot['wp_login'] ?? 0) + (int)($atkTot['user_enum'] ?? 0) + (int)($atkTot['wp_cron_abuse'] ?? 0)?></b>ورود / Enum / Cron</div>
      <div><b><?=(int)($atkTot['scans'] ?? 0)?></b>اسکن و پویش (<?=(int)($atkTot['dir_bruteforce_ips'] ?? 0)?> IP)</div>
      <div><b><?=(int)($atkTot['blind_attacks'] ?? 0)?></b>حمله کور (SQLi/RCE/LFI/XSS)</div>
      <div><b style="color:<?=$intrusionCount > 0 ? '#dc2626' : '#16a34a'?>"><?=$intrusionCount?></b>نشانه نفوذ / پاسخ ۲۰۰ خطرناک</div>
    </div>

    <?php if ($susp200): ?>
      <div class="prob crit"><b>هشدار فوری نفوذ:</b> به <?=(int)count($susp200)?> درخواست مشکوک (حمله کور، وب‌شل یا فایل حساس) پاسخ HTTP 200 داده شده است!</div>
      <div class="wp-scroll">
        <table>
          <tr><th>ساعت</th><th>سایت</th><th>IP مهاجم</th><th>متد</th><th>دسته</th><th>مسیر درخواست</th></tr>
          <?php foreach ($susp200 as $ev): ?>
            <tr>
              <td><bdi><?=e($ev['time'] ?? '')?></bdi></td>
              <td><code><?=e($ev['site'] ?? '')?></code></td>
              <td><code><?=e($ev['ip'] ?? '')?></code></td>
              <td><code><?=e($ev['method'] ?? '')?></code></td>
              <td><?=pill($ev['category'] ?? '', 'bad')?></td>
              <td><code><?=e($ev['target'] ?? '')?></code></td>
            </tr>
          <?php endforeach; ?>
        </table>
      </div>
    <?php endif; ?>

    <div class="wp-split">
      <div class="wp-box">
        <h3>🔍 وضعیت امنیت و یکپارچگی سایت‌های وردپرسی</h3>
        <?php if (!$wpSites): ?>
          <p class="sub">هیچ نصب وردپرسی در مسیرهای وب سرور شناسایی نشد.</p>
        <?php else: ?>
          <table>
            <tr><th>سایت</th><th>نسخه</th><th>هسته</th><th>PHP در Uploads/ریشه</th><th>وب‌شل / ۲۴ساعت</th><th>ادمین / آپدیت</th><th>تنظیمات</th></tr>
            <?php foreach ($wpSites as $s):
              $st = $s['status'] ?? 'ok';
              $stCls = $st === 'crit' ? 'bad' : ($st === 'warn' ? 'warn' : 'ok');
              $cs = $s['core_integrity'] ?? 'unavailable';
              $csPill = $cs === 'ok' ? pill('سالم', 'ok')
                : ($cs === 'modified' ? pill('تغییریافته!', 'bad')
                : ($cs === 'unavailable' ? pill('بدون WP-CLI', 'warn') : pill('نامشخص', 'warn')));
              $upCnt = count($s['upload_phps'] ?? []);
              $unkCnt = count($s['unknown_root_phps'] ?? []);
              $wsCnt = count($s['webshell_hits'] ?? []);
              $recCnt = (int)($s['recent_phps_24h_count'] ?? 0);
              $h = $s['hardening'] ?? [];
              $cfgIssues = [];
              if (empty($h['disallow_file_edit'])) $cfgIssues[] = 'ویرایشگر باز';
              if (!empty($h['wp_debug'])) $cfgIssues[] = 'WP_DEBUG';
              if (!empty($h['config_world_readable'])) $cfgIssues[] = 'دسترسی باز config';
              if (!empty($h['debug_log_exposed'])) $cfgIssues[] = 'debug.log';
              if (!empty($h['backup_files_exposed'])) $cfgIssues[] = count($h['backup_files_exposed']) . ' بکاپ';
            ?>
            <tr>
              <td><code><?=e($s['domain'] ?? '')?></code> <?=pill($st === 'crit' ? 'بحرانی' : ($st === 'warn' ? 'هشدار' : 'امن'), $stCls)?></td>
              <td><bdi><?=e($s['wp_version'] ?? '?')?></bdi></td>
              <td><?=$csPill?></td>
              <td>
                <?=$upCnt > 0 ? pill("uploads: $upCnt", 'bad') : pill('uploads: 0', 'ok')?>
                <?=$unkCnt > 0 ? pill("ریشه: $unkCnt", 'warn') : ''?>
              </td>
              <td>
                <?=$wsCnt > 0 ? pill("وب‌شل: $wsCnt", 'bad') : pill('وب‌شل: 0', 'ok')?>
                <span class="mut">(تغییر ۲۴ساعت: <?=$recCnt?>)</span>
              </td>
              <td>
                <bdi><?=(int)($s['admin_count'] ?? 0)?></bdi> ادمین
                <?php if (!empty($s['recent_admins'])) echo pill('جدید: ' . count($s['recent_admins']), 'bad'); ?>
                · <bdi><?=(int)($s['plugin_updates'] ?? 0) + (int)($s['theme_updates'] ?? 0)?></bdi> آپدیت
              </td>
              <td><?=$cfgIssues ? pill(implode('، ', $cfgIssues), 'warn') : pill('مناسب', 'ok')?></td>
            </tr>
            <?php endforeach; ?>
          </table>

          <?php
          $hasDetails = false;
          foreach ($wpSites as $s) {
              if (!empty($s['upload_phps']) || !empty($s['webshell_hits']) || !empty($s['core_modified_files'])
                  || !empty($s['unknown_root_phps']) || !empty($s['recent_phps_24h'])
                  || !empty($s['plugin_update_names']) || !empty($s['hardening']['backup_files_exposed'])
                  || !empty($s['admin_users'])) {
                  $hasDetails = true;
                  break;
              }
          }
          if ($hasDetails):
          ?>
          <details class="wp-det">
            <summary>جزئیات فایل‌های مشکوک، تغییرات اخیر، ادمین‌ها و افزونه‌های نیازمند آپدیت</summary>
            <div class="wp-scroll">
              <?php foreach ($wpSites as $s): ?>
                <p class="sub"><b><code><?=e($s['domain'] ?? '')?></code></b> (مسیر: <code><?=e($s['path'] ?? '')?></code> · مالک: <code><?=e($s['owner'] ?? '')?></code> · دسترسی config: <code><?=e($s['hardening']['config_perms'] ?? '-')?></code>)</p>
                <?php if (!empty($s['webshell_hits'])): ?>
                  <div class="prob crit">الگوی بک‌دور/وب‌شل: <?php foreach ($s['webshell_hits'] as $w) echo '<code>' . e(($w['file'] ?? '') . ' [' . ($w['rule'] ?? '') . ']') . '</code> '; ?></div>
                <?php endif; ?>
                <?php if (!empty($s['upload_phps'])): ?>
                  <div class="prob crit">فایل PHP در uploads: <code><?=e(implode(', ', $s['upload_phps']))?></code></div>
                <?php endif; ?>
                <?php if (!empty($s['core_modified_files'])): ?>
                  <div class="prob crit">هسته تغییریافته: <code><?=e(implode(' | ', $s['core_modified_files']))?></code></div>
                <?php endif; ?>
                <?php if (!empty($s['unknown_root_phps'])): ?>
                  <div class="prob warn">فایل PHP غیراستاندارد در ریشه: <code><?=e(implode(', ', $s['unknown_root_phps']))?></code></div>
                <?php endif; ?>
                <?php if (!empty($s['hardening']['backup_files_exposed'])): ?>
                  <div class="prob warn">فایل حساس/بکاپ در ریشه: <code><?=e(implode(', ', $s['hardening']['backup_files_exposed']))?></code></div>
                <?php endif; ?>
                <?php if (!empty($s['recent_phps_24h'])): ?>
                  <p class="sub">PHP تغییریافته در ۲۴ ساعت اخیر: <code><?=e(implode(', ', array_slice($s['recent_phps_24h'], 0, 15)))?></code><?=count($s['recent_phps_24h']) > 15 ? ' ...' : ''?></p>
                <?php endif; ?>
                <?php if (!empty($s['admin_users'])): ?>
                  <p class="sub">اکانت‌های ادمین: <code><?=e(implode(', ', $s['admin_users']))?></code></p>
                <?php endif; ?>
                <?php if (!empty($s['plugin_update_names'])): ?>
                  <p class="sub">افزونه‌های نیازمند آپدیت: <code><?=e(implode(', ', $s['plugin_update_names']))?></code></p>
                <?php endif; ?>
              <?php endforeach; ?>
            </div>
          </details>
          <?php endif; ?>
        <?php endif; ?>
      </div>

      <div class="wp-box">
        <h3>⚔️ حملات XML-RPC، اسکن‌ها و حملات کور (۲۰ هزار درخواست آخر)</h3>
        <?php if ($atkBySite): ?>
          <table>
            <tr><th>سایت</th><th>XML-RPC (POST/200)</th><th>ورود / Enum / Cron</th><th>اسکن و کشف</th><th>حملات کور</th><th>۲۰۰ مشکوک</th></tr>
            <?php foreach ($atkBySite as $dom => $st): ?>
              <tr>
                <td><code><?=e($dom)?></code></td>
                <td>
                  <bdi><?=(int)($st['xmlrpc'] ?? 0)?></bdi>
                  <span class="mut">(<?=(int)($st['xmlrpc_post'] ?? 0)?> /</span>
                  <span style="color:<?=((int)($st['xmlrpc_200'] ?? 0) > 0) ? '#dc2626;font-weight:bold' : '#6b7280'?>"><?=(int)($st['xmlrpc_200'] ?? 0)?></span><span class="mut">)</span>
                </td>
                <td><bdi><?=(int)($st['wp_login'] ?? 0)?></bdi> / <bdi><?=(int)($st['user_enum'] ?? 0)?></bdi> / <bdi><?=(int)($st['wp_cron'] ?? 0)?></bdi></td>
                <td><bdi><?=(int)($st['scans'] ?? 0)?></bdi> <span class="mut">(<?=(int)($st['dir_brute_ips'] ?? 0)?> IP)</span></td>
                <td><bdi><?=(int)($st['blind_attacks'] ?? 0)?></bdi></td>
                <td><?=(int)($st['suspicious_200'] ?? 0) > 0 ? pill((string)$st['suspicious_200'], 'bad') : '0'?></td>
              </tr>
            <?php endforeach; ?>
          </table>
        <?php else: ?>
          <p class="sub">لاگ دسترسی سایت‌ها یافت نشد یا درخواست ثبت نشده است.</p>
        <?php endif; ?>

        <p class="sub">تفکیک حملات کور و اسکن‌ها:</p>
        <div class="tag-list">
          <?=pill('Blind SQLi: ' . (int)($atkTot['blind_sqli'] ?? 0), ((int)($atkTot['blind_sqli'] ?? 0) > 0 ? 'bad' : 'ok'))?>
          <?=pill('Blind RCE: ' . (int)($atkTot['blind_rce'] ?? 0), ((int)($atkTot['blind_rce'] ?? 0) > 0 ? 'bad' : 'ok'))?>
          <?=pill('LFI / Traversal: ' . (int)($atkTot['lfi_traversal'] ?? 0), ((int)($atkTot['lfi_traversal'] ?? 0) > 0 ? 'warn' : 'ok'))?>
          <?=pill('SSRF/XXE/Log4Shell: ' . (int)($atkTot['ssrf_xxe_ssti'] ?? 0), ((int)($atkTot['ssrf_xxe_ssti'] ?? 0) > 0 ? 'bad' : 'ok'))?>
          <?=pill('XSS: ' . (int)($atkTot['xss'] ?? 0), ((int)($atkTot['xss'] ?? 0) > 0 ? 'warn' : 'ok'))?>
          <?=pill('اسکنر UA: ' . (int)($atkTot['scanner_ua'] ?? 0), ((int)($atkTot['scanner_ua'] ?? 0) > 0 ? 'warn' : 'ok'))?>
          <?=pill('فایل حساس: ' . (int)($atkTot['sensitive_probes'] ?? 0), ((int)($atkTot['sensitive_probes'] ?? 0) > 0 ? 'warn' : 'ok'))?>
          <?=pill('پویش وب‌شل: ' . (int)($atkTot['webshell_probes'] ?? 0), ((int)($atkTot['webshell_probes'] ?? 0) > 0 ? 'warn' : 'ok'))?>
        </div>

        <?php if ($topAtkIps): ?>
          <p class="sub">مهاجمان و اسکنرهای پرتکرار:</p>
          <div class="wp-scroll">
            <table>
              <tr><th>IP</th><th>سایت</th><th>تعداد</th><th>نوع حملات</th><th>وضعیت Fail2ban</th></tr>
              <?php foreach (array_slice($topAtkIps, 0, 8) as $atk):
                $aip = (string)($atk['ip'] ?? '');
                $banned = isset($f2bSet[$aip]);
              ?>
                <tr>
                  <td><code><?=e($aip)?></code></td>
                  <td><code><?=e($atk['site'] ?? '')?></code></td>
                  <td><b><?=(int)($atk['count'] ?? 0)?></b></td>
                  <td><code><?=e(implode(', ', $atk['types'] ?? []))?></code></td>
                  <td><?=$banned ? pill('مسدود در f2b', 'ok') : pill('بلاک‌نشده', 'warn')?></td>
                </tr>
              <?php endforeach; ?>
            </table>
          </div>
        <?php endif; ?>

        <?php if ($recentAtk): ?>
          <details class="wp-det">
            <summary>آخرین رخدادهای حمله XML-RPC، اسکن و حمله کور (حداکثر ۳۰ مورد)</summary>
            <div class="wp-scroll">
              <table>
                <tr><th>ساعت</th><th>سایت</th><th>IP</th><th>کد</th><th>دسته</th><th>مسیر</th></tr>
                <?php foreach ($recentAtk as $ev): ?>
                  <tr>
                    <td><bdi><?=e($ev['time'] ?? '')?></bdi></td>
                    <td><code><?=e($ev['site'] ?? '')?></code></td>
                    <td><code><?=e($ev['ip'] ?? '')?></code></td>
                    <td><bdi><?=e($ev['status'] ?? '')?></bdi></td>
                    <td><code><?=e($ev['category'] ?? '')?></code></td>
                    <td><code><?=e($ev['target'] ?? '')?></code></td>
                  </tr>
                <?php endforeach; ?>
              </table>
            </div>
          </details>
        <?php endif; ?>
      </div>
    </div>
  <?php endif; ?>
</section>
</main>
<?php endif; ?>

<?php else: ?>
<?php
$error = false;
try { $local = mtLoad(); }
catch (Throwable $ex) {
    error_log('MikroTik dashboard load failed: ' . $ex->getMessage());
    $error = true;
    $local = [];
}
$base = $local['base'] ?? null;
$report = $local['report'] ?? null;
$details = $local['details'] ?? [];
$snapshot = $report ?: $base;
$now = time();
$received = (int)($report['received_at'] ?? $base['t'] ?? 0);
$age = max(0, $now - $received);
$isStale = $age > 900;
$time = static function ($ts) { return date('Y-m-d H:i:s', (int)$ts); };
$volume = static function ($v) { return fmtBytes(round($v)); };
$rate = static function ($v) {
    if ($v >= 1000000000) return round($v / 1000000000, 2) . ' Gbit/s';
    if ($v >= 1000000) return round($v / 1000000, 2) . ' Mbit/s';
    if ($v >= 1000) return round($v / 1000, 1) . ' kbit/s';
    return round($v) . ' bit/s';
};
$labels = ['login_success' => 'ورود موفق', 'login_failure' => 'ورود ناموفق', 'port_scan' => 'هشدار اسکن پورت', 'login_alert' => 'هشدار ورود مشکوک'];
$table = static function ($headers, $rows, $empty = 'موردی در گزارش ثبت نشده است.') {
    if (!$rows) { echo '<p class="sub">' . e($empty) . '</p>'; return; }
    echo '<div class="mt-x"><table><thead><tr>';
    foreach ($headers as $h) echo '<th scope="col">' . e($h) . '</th>';
    echo '</tr></thead><tbody>';
    foreach ($rows as $row) {
        echo '<tr>';
        foreach ($row as $v) echo '<td><bdi>' . e($v === '' || $v === null ? '—' : $v) . '</bdi></td>';
        echo '</tr>';
    }
    echo '</tbody></table></div>';
};
?>
<main id="mt-local">
<div class="mt-grid">
<?php if ($error): ?>
  <div class="card c12"><div class="prob crit">گزارش میکروتیک از پایگاه داده خوانده نشد. جزئیات در لاگ PHP ثبت شد.</div></div>
<?php elseif (!$base): ?>
  <div class="card c12"><div class="prob warn">هنوز گزارشی از روتر دریافت نشده است. اسکریپت ارسال را روی روتر اجرا کنید.</div></div>
<?php else: ?>
  <section class="card c12">
    <div class="mt-head"><div>
      <?=pill($isStale ? 'گزارش قدیمی / ارتباط نامشخص' : 'گزارش تازه دریافت شده', $isStale ? 'warn' : 'ok')?>
      آخرین <?= $report ? 'گزارش کامل' : 'گزارش پایه' ?>: <bdi><?=$time($received)?></bdi> به وقت تهران
    </div><a class="nav-btn" href="?<?=e(http_build_query(['tab'=>'local','day'=>$local['days'] ?? 0,'port'=>$local['port'] ?? '']))?>">به‌روزرسانی</a></div>
    <?php if (!$report): ?><p class="sub">فعلاً فرستندهٔ قدیمی فعال است. گزارش رخدادها، وضعیت پورت‌ها و نمودار پس از نصب فرستندهٔ جدید و دریافت نمونه‌ها فعال می‌شود.</p><?php endif; ?>
    <?php if ($report && (int)$base['id'] > (int)$report['metric_id']): ?><p class="sub">گزارشی جدیدتر از فرستندهٔ قدیمی دریافت شده؛ جزئیات این صفحه از آخرین گزارش کامل هستند.</p><?php endif; ?>
  </section>
  <section class="card c6">
    <h2>وضعیت و منابع روتر</h2>
    <?php if ($report): ?><p class="sub">مدل: <bdi><?=e($details['board'])?></bdi> · RouterOS: <bdi><?=e($details['version'])?></bdi></p><?php endif; ?>
    <?=meter('بار پردازنده', (int)$snapshot['cpu'], (int)$snapshot['cpu'].'%')?>
    <?php if ($report): ?>
      <?=meter('رم مصرف‌شده', pct($details['total_memory'] - $report['free_memory'], $details['total_memory']), $volume($report['free_memory']) . ' آزاد از ' . $volume($details['total_memory']))?>
      <?=meter('فضای ذخیره‌سازی مصرف‌شده', pct($details['total_disk'] - $details['free_disk'], $details['total_disk']), $volume($details['free_disk']) . ' آزاد از ' . $volume($details['total_disk']))?>
    <?php else: ?><p>رم آزاد: <bdi><?=$volume($base['free_memory'])?></bdi></p><?php endif; ?>
    <p>مدت کارکرد: <bdi><?=e($snapshot['uptime'])?></bdi></p>
  </section>
  <section class="card c6">
    <h2>ترافیک و وضعیت فایروال</h2>
    <?php if ($report): $wan = $details['wan']; $p = $local['ports'][$wan]; $speed = $isStale ? null : ($local['rates'][$wan] ?? null); ?>
      <p>رابط WAN انتخاب‌شده: <bdi><?=e($wan)?></bdi></p>
      <div class="kpi"><div><b><bdi><?=$speed ? $rate($speed[0]) : '—'?></bdi></b>نرخ دریافت</div>
      <div><b><bdi><?=$speed ? $rate($speed[1]) : '—'?></bdi></b>نرخ ارسال</div>
      <div><b><?=e($details['conntrack'] ?? '—')?></b>اتصال در جدول رهگیری</div></div>
      <p class="sub">نرخ‌ها میانگین بین دو گزارش معتبر آخرند، نه سرعت لحظه‌ای. شمارنده‌های WAN: دریافت <bdi><?=$volume($p[0])?></bdi> · ارسال <bdi><?=$volume($p[1])?></bdi>.</p>
      <p>بسته‌های ردشده در قوانین فعال IPv4 با <code>chain=input</code> و <code>action=drop</code>: <bdi><?=e($details['drop'] ?? '—')?></bdi></p>
      <p class="sub">جمع شمارنده‌های فعلی این قوانین است؛ نه تعداد حملات، و نه شمارندهٔ همهٔ زنجیره‌ها. با تغییر قوانین یا بازنشانی شمارنده ممکن است کاهش یابد.</p>
    <?php else: ?>
      <p>شمارنده‌های رابط در گزارش پایه: دریافت <bdi><?=$volume($base['rx_bytes'])?></bdi> · ارسال <bdi><?=$volume($base['tx_bytes'])?></bdi></p>
      <p class="sub">گزارش پایه جزئیات قابل اتکا برای شمارش IPهای مسدود یا رخدادهای امنیتی ندارد.</p>
    <?php endif; ?>
  </section>
  <?php if ($report): ?>
  <section class="card c12">
    <h2>نمودار حجم ساعتی هر پورت یا رابط</h2>
    <form class="mt-controls" method="get">
      <input type="hidden" name="tab" value="local">
      <label for="mt-port">رابط</label><select name="port" id="mt-port">
        <option value="all" <?=$local['port'] === 'all' ? 'selected' : ''?>>همه رابط‌ها (تجمیعی)</option>
        <?php foreach ($local['ports'] as $name => $_): ?><option value="<?=e($name)?>" <?=(string)$name === $local['port'] ? 'selected' : ''?>><?=e($name)?></option><?php endforeach; ?>
      </select>
      <label for="mt-day">روز</label><select name="day" id="mt-day">
        <?php for ($d = 0; $d < 7; $d++): [$dayStart] = mtWindow($d, $now); ?><option value="<?=$d?>" <?=$d === $local['days'] ? 'selected' : ''?>><?=e($d === 0 ? 'امروز' : ($d === 1 ? 'دیروز' : $dayStart->format('Y-m-d')))?></option><?php endfor; ?>
      </select><button>نمایش نمودار</button>
    </form>
    <?php
    $hours = $local['hours'];
    $allHours = $local['allHours'] ?? [$local['port'] => $hours];
    $coverage = array_sum(array_column($hours, 2));
    $palette = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#ec4899', '#06b6d4', '#84cc16', '#f97316', '#6366f1'];
    if ($local['port'] === 'all') {
        $max = 1;
        foreach ($allHours as $pHours) {
            $max = max($max, max(array_column($pHours, 0)), max(array_column($pHours, 1)));
        }
    } else {
        $max = max(1, max(array_column($hours, 0)), max(array_column($hours, 1)));
    }
    $chartRows = [];
    foreach ($hours as $h => [$rx, $tx, $sec]) {
        $chartRows[] = [$h, $rx, $tx, $sec];
    }
    ?>
    <?php if ($local['port'] === 'all'): ?>
    <p class="sub">روز <bdi><?=e($local['start']->format('Y-m-d'))?></bdi> به وقت تهران · خط پر: دریافت (RX) · خط‌چین: ارسال (TX)</p>
    <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:6px;font-size:11px">
      <?php $idx = 0; foreach ($allHours as $pName => $_): $c = $palette[$idx % count($palette)]; $idx++; ?>
        <span style="display:inline-flex;align-items:center;gap:4px"><i style="display:inline-block;width:10px;height:10px;border-radius:2px;background:<?=$c?>"></i><code><?=e($pName)?></code></span>
      <?php endforeach; ?>
    </div>
    <?php else: ?>
    <p class="sub">روز <bdi><?=e($local['start']->format('Y-m-d'))?></bdi> به وقت تهران. <b class="mt-rx">آبی: دریافت (RX)</b> · <b class="mt-tx">سبز: ارسال (TX)</b> · خاکستری: بدون نمونه یا با پوشش ناقص.</p>
    <?php endif; ?>
    <?php if (!$coverage): ?><p class="prob warn">برای این رابط و روز، هنوز دو نمونهٔ متوالیِ معتبر وجود ندارد.</p><?php else: ?>
    <div class="mt-x" dir="ltr">
    <svg viewBox="0 0 850 160" role="img" aria-label="نمودار ترافیک شبکه">
        <?php for ($j=0; $j<=4; $j++): $y=130-$j*28; ?>
        <path d="M 78 <?=$y?> H 844" stroke="#e5e9f0"/>
        <text x="74" y="<?=$y+4?>" text-anchor="end"><?=e($volume($max*$j/4))?></text>
        <?php endfor; ?>
        
        <?php
        if (!function_exists('build_spline')) {
            function build_spline($pts) {
                if (empty($pts)) return '';
                $p = "M " . $pts[0][0] . " " . $pts[0][1];
                for ($i = 0; $i < count($pts) - 1; $i++) {
                    $x0 = $pts[$i][0]; $y0 = $pts[$i][1];
                    $x1 = $pts[$i+1][0]; $y1 = $pts[$i+1][1];
                    $cx = ($x0 + $x1) / 2;
                    $p .= " C $cx $y0, $cx $y1, $x1 $y1";
                }
                return $p;
            }
        }
        if ($local['port'] === 'all') {
            $idx = 0;
            foreach ($allHours as $pName => $pHours) {
                $c = $palette[$idx % count($palette)];
                $idx++;
                $rx_pts = []; $tx_pts = [];
                foreach ($pHours as $h => [$rx, $tx, $sec]) {
                    $x = 80 + 32 * $h + 14;
                    $rx_pts[] = [$x, 130 - round(112 * $rx / $max, 2)];
                    $tx_pts[] = [$x, 130 - round(112 * $tx / $max, 2)];
                }
                echo '<path d="' . build_spline($rx_pts) . '" fill="none" stroke="' . $c . '" stroke-width="2" stroke-linecap="round"/>';
                echo '<path d="' . build_spline($tx_pts) . '" fill="none" stroke="' . $c . '" stroke-width="1.5" stroke-dasharray="4 3" stroke-linecap="round"/>';
            }
        } else {
            $rx_pts = []; $tx_pts = [];
            foreach ($hours as $h => [$rx, $tx, $sec]) {
                $x = 80 + 32 * $h + 14;
                $rx_pts[] = [$x, 130 - round(112 * $rx / $max, 2)];
                $tx_pts[] = [$x, 130 - round(112 * $tx / $max, 2)];
            }
            echo '<path d="' . build_spline($rx_pts) . '" fill="none" stroke="#3b82f6" stroke-width="2.5" stroke-linecap="round"/>';
            echo '<path d="' . build_spline($tx_pts) . '" fill="none" stroke="#10b981" stroke-width="2.5" stroke-linecap="round"/>';
        }
        ?>
        
        <!-- Points & Hours -->
        <?php foreach ($hours as $h => [$rx, $tx, $sec]): $x = 80 + 32 * $h; ?>
            <text x="<?=$x+14?>" y="147" text-anchor="middle" font-size="11" fill="#64748b"><?=sprintf('%02d', $h)?></text>
        <?php endforeach; ?>
    </svg>
    </div>
    <p>جمع در بازه‌های دارای نمونه: دریافت <bdi><?=$volume(array_sum(array_column($hours, 0)))?></bdi> · ارسال <bdi><?=$volume(array_sum(array_column($hours, 1)))?></bdi> · پوشش تقریبی: <?=(int)round($coverage/60)?> دقیقه</p>
    <details><summary>جدول ساعتی و میزان پوشش</summary><?php $table(['ساعت','دریافت','ارسال','پوشش'], $chartRows); ?></details>
    <?php endif; ?>
    <p class="sub">حجم از اختلاف شمارنده‌ها برآورد می‌شود. وقفه‌های طولانی، راه‌اندازی مجدد یا کاهش شمارنده از محاسبه کنار می‌روند. مجموع چند رابط ممکن است ترافیک مشترک را دوبار بشمارد.</p>
  </section>
  <section class="card c12">
    <h2>رابط‌های شبکه و پورت‌های فیزیکی</h2>
    <?php $ifRows = []; foreach ($local['ports'] as $name => $p) {
      $s = $isStale ? null : ($local['rates'][$name] ?? null);
      $link = '?'.http_build_query(['tab'=>'local','port'=>$name,'day'=>$local['days']]);
      $ifRows[] = [$name, $p[3] ? 'غیرفعال' : ($p[2] ? 'در حال کار' : 'بدون لینک / متوقف'), $volume($p[0]), $volume($p[1]), $s ? $rate($s[0]) : '', $s ? $rate($s[1]) : ''];
    }
    $table(['رابط','وضعیت در آخرین گزارش','دریافت تجمعی','ارسال تجمعی','نرخ دریافت','نرخ ارسال'], $ifRows); ?>
  </section>
  <section class="card c8">
    <h2>ورودها و هشدارهای ثبت‌شده</h2>
    <?php if (isset($details['event_limited'])): ?>
    <div class="kpi mt-kpi">
      <?php foreach ($labels as $key => $label): ?><div><b><?=(int)($local['counts'][$key] ?? 0)?></b><?=e($label)?></div><?php endforeach; ?>
    </div>
    <?php if ($details['event_limited']): ?><p class="prob warn">در آخرین نمونه فقط تازه‌ترین رخدادهای بافر ارسال شده‌اند؛ شمارش ممکن است ناقص باشد.</p><?php endif; ?>
    <p class="sub">رخدادهای یکتایی که در ۲۴ ساعت اخیر برای اولین بار دریافت شده‌اند. تعداد هشدار، تعداد بسته‌های لاگ‌شده است و معادل تعداد حملات مستقل یا موفق نیست. صفر یعنی رخدادی جمع‌آوری نشده؛ نبود حمله را اثبات نمی‌کند.</p>
    <?php $rows = []; foreach ($local['events'] as $item) $rows[] = [$labels[$item['kind']] ?? $item['kind'], $item['source_ip'], $item['router_time'], $time($item['seen_at']), $item['message']];
    $table(['نوع','IP مبدأ','زمان لاگ روتر','اولین دریافت (تهران)','پیام روتر؛ حداکثر ۵۰ ردیف'], $rows, 'در این بازه رخدادی دریافت نشده است.'); ?>
    <?php else: ?><p class="sub">در این نمونه دادهٔ لاگ دریافت نشد.</p><?php endif; ?>
  </section>
  <section class="card c4">
    <h2>مبدأهای پرتکرارِ رخداد مشکوک</h2>
    <?php if (isset($details['event_limited'])) {
      $table(['IP مبدأ','تعداد رخداد'], array_map(static function ($r) { return [$r['source_ip'], $r['n']]; }, $local['sources']), 'مبدأ قابل‌استخراجی در رخدادهای دریافتی نیست.');
    } else { ?><p class="sub">دادهٔ لاگ در دسترس نیست.</p><?php } ?>
    <p class="sub">شامل ورود ناموفق و هشدارهای ثبت‌شده؛ این فهرست به معنی مسدودشدن آن IPها نیست.</p>
  </section>
  <section class="card c6">
    <h2>فهرست آدرس‌های مسدود</h2>
    <?php if (isset($details['blocked'])): [$name, $total, $items] = $details['blocked']; ?>
      <p>فهرست <bdi><?=e($name)?></bdi>: <b><?=$total?></b> ورودی فعال<?=count($items) < $total ? '؛ نمایش ' . count($items) . ' مورد اول' : ''?>.</p>
      <?php $table(['IP / شبکه / آدرس','زمان باقی‌مانده (اگر گزارش شده)'], $items, 'فهرست تنظیم‌شده ورودی فعالی ندارد.'); ?>
      <p class="sub">هر ورودی ممکن است یک IP یا یک محدوده باشد. اعمال مسدودسازی به استفادهٔ فایروال از این فهرست بستگی دارد.</p>
    <?php else: ?><p class="sub">نام فهرست IPv4 روی فرستنده تنظیم نشده یا فهرست در این نمونه خوانده نشد.</p><?php endif; ?>
  </section>
  <section class="card c6">
    <h2>سرویس‌های فعال و قواعد انتقال پورت</h2>
    <p class="prob warn">این‌ها تنظیمات روترند؛ دسترسی از اینترنت بررسی نشده است. فایروال، محدودیت مبدأ، IPv6 و NAT بالادستی ممکن است نتیجه را تغییر دهند.</p>
    <h3>سرویس‌های مدیریتی فعال (<code>/ip service</code>)</h3>
    <?php if (isset($details['services'])) {
      $table(['سرویس','پورت','محدودیت آدرس'], $details['services']);
      if (!empty($details['limited']['services'])) echo '<p class="sub">فهرست از سقف نمونه بیشتر است.</p>';
    } else { ?><p class="sub">تنظیمات سرویس‌ها دریافت نشد.</p><?php } ?>
    <h3>قواعد فعال <code>dst-nat</code> / <code>redirect</code> در IPv4</h3>
    <?php if (isset($details['forwards'])) {
      $table(['پروتکل','پورت مقصد','آدرس انتقال / نوع','پورت انتقال','رابط ورودی','لیست رابط ورودی'], $details['forwards']);
      if (!empty($details['limited']['forwards'])) echo '<p class="sub">فهرست از سقف نمونه بیشتر است.</p>';
    } else { ?><p class="sub">قواعد NAT دریافت نشد.</p><?php } ?>
  </section>
  <?php endif; ?>
  <section class="card c12">
    <h2>اجاره‌های DHCP شبکهٔ داخلی</h2>
    <?php $clientRows = $report ? ($details['clients'] ?? null) : ($local['legacyClients'] ?? []);
    if ($clientRows === null) echo '<p class="sub">دادهٔ DHCP دریافت نشد.</p>';
    else $table(['MAC','IP','نام دستگاه','آخرین مشاهده (گزارش روتر)'], $clientRows, $report ? 'اجارهٔ DHCP از نوع bound گزارش نشد.' : 'داده‌ای از فرستندهٔ قدیمی ثبت نشده است.'); ?>
    <?php if (!empty($details['limited']['clients']) || (!$report && count($clientRows) === 150)): ?><p class="sub">حداکثر ۱۵۰ دستگاه نمایش داده می‌شود.</p><?php endif; ?>
    <p class="sub">اجارهٔ DHCP به معنی آنلاین بودن دستگاه نیست؛ دستگاه‌های با IP دستی ممکن است در فهرست نباشند.</p>
  </section>
<?php endif; ?>
</div>
</main>
<?php endif; ?>

</body></html>
