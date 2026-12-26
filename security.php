<?php
session_start();
date_default_timezone_set('Asia/Tehran');

// ========================================================
// 1. تنظیمات و متغیرهای اصلی
// ========================================================
define('ADMIN_USER', 'admin');
define('ADMIN_PASS', 'admin');
define('API_TOKEN', 'token');

define('DB_HOST', '127.0.0.1');
define('DB_NAME', 'dbname');
define('DB_USER', 'dbuser');
define('DB_PASS', 'dbpass'); // در صورت نیاز پسورد را چک کنید

$JSON = dirname(__DIR__) . '/private/status.json';
$PRIVATE_DIR = dirname($JSON);
$BASELINE_FILE = $PRIVATE_DIR . '/security_baseline.json';
$TRIAGE_FILE = $PRIVATE_DIR . '/security_triage.json';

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
    if ($s === '') $s = '0';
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
$isApiPost = ($_SERVER['REQUEST_METHOD'] === 'POST') && (
    isset($_SERVER['HTTP_X_AUTH_TOKEN']) ||
    !isset($_POST['action']) ||
    stripos($_SERVER['CONTENT_TYPE'] ?? '', 'application/json') !== false
);
if ($isApiPost) {
    [$status, $message] = mtPost();
    http_response_code($status);
    echo json_encode(['status' => $status === 200 ? 'success' : 'error', 'message' => $message]);
    exit;
}

// ========================================================
// 3. خروج و بررسی احراز هویت وب (Session Login + CSRF)
// ========================================================
if (isset($_GET['logout'])) {
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
    }
    session_destroy();
    header('Location: security.php');
    exit;
}

$login_error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'login') {
    $u = (string)($_POST['username'] ?? '');
    $p = (string)($_POST['password'] ?? '');
    if (hash_equals(ADMIN_USER, $u) && hash_equals(ADMIN_PASS, $p)) {
        session_regenerate_id(true);
        $_SESSION['logged_in'] = true;
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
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
<meta name="robots" content="noindex,nofollow">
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
    <?php if($login_error): ?><div class="err"><?=htmlspecialchars($login_error, ENT_QUOTES, 'UTF-8')?></div><?php endif; ?>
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

if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['csrf_token'];

// ========================================================
// 4. توابع کمکی، مدیریت Baseline و Triage (با CSRF)
// ========================================================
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
function sevClass($sev){
    return $sev === 'crit' ? 'bad' : ($sev === 'high' ? 'bad' : ($sev === 'warn' ? 'warn' : 'ok'));
}
function sevLabel($sev){
    return ['crit' => 'بحرانی', 'high' => 'بالا', 'warn' => 'هشدار', 'info' => 'اطلاع'][$sev] ?? $sev;
}
function triageLabel($st){
    return ['active' => 'فعال', 'ack' => 'تایید/بررسی‌شده (ACK)', 'fp' => 'مثبت کاذب (FP)'][$st] ?? $st;
}
function catLabel($cat){
    return [
        'system' => 'منابع سیستم',
        'service' => 'سرویس‌ها',
        'network' => 'شبکه و فایروال',
        'mail' => 'ایمیل',
        'auth' => 'احراز هویت و SSH',
        'web' => 'وب و ترافیک',
        'wordpress' => 'وردپرس',
        'supplementary' => 'پایش تکمیلی',
        'baseline' => 'انحراف Baseline',
        'correlation' => 'همبستگی حملات',
    ][$cat] ?? $cat;
}
function atomicJsonWrite($path, $data, &$err = '') {
    $dir = dirname($path);
    if (!is_dir($dir) || !is_writable($dir)) {
        $err = 'پوشه private قابل نوشتن نیست: ' . $dir . ' (دسترسی گروه client1 را بررسی کنید).';
        return false;
    }
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    if ($json === false) {
        $err = 'خطا در تبدیل داده به JSON.';
        return false;
    }
    $tmp = tempnam($dir, '.sec_');
    if ($tmp === false) {
        $err = 'ساخت فایل موقت در private ناموفق بود.';
        return false;
    }
    $ok = @file_put_contents($tmp, $json . "\n", LOCK_EX);
    if ($ok === false) {
        @unlink($tmp);
        $err = 'نوشتن در فایل موقت ناموفق بود.';
        return false;
    }
    @chmod($tmp, 0640);
    if (!@rename($tmp, $path)) {
        @unlink($tmp);
        $err = 'جایگزینی اتمی فایل ناموفق بود: ' . basename($path);
        return false;
    }
    return true;
}
function loadJsonFile($path, $default = []) {
    if (!is_readable($path)) return $default;
    $raw = @file_get_contents($path);
    if (!is_string($raw) || $raw === '') return $default;
    $dec = json_decode($raw, true);
    return is_array($dec) ? $dec : $default;
}
function buildBaselineSnapshotFromStatus($d, $existing = []) {
    $cur = $d['baseline']['current'] ?? null;
    if (!is_array($cur)) {
        $wpAdmins = [];
        foreach (($d['wordpress']['sites'] ?? []) as $s) {
            if (!empty($s['domain'])) $wpAdmins[$s['domain']] = array_values($s['admin_users'] ?? []);
        }
        $activeSvcs = [];
        foreach (($d['services'] ?? []) as $svc => $st) {
            if ($st === 'active') $activeSvcs[] = $svc;
        }
        sort($activeSvcs);
        $ports = array_values($d['ports'] ?? []);
        sort($ports);
        $cur = [
            'ports' => $ports,
            'active_services' => $activeSvcs,
            'uid0_users' => $d['supplementary']['auth_audit']['uid0_users'] ?? ['root'],
            'wp_admins' => $wpAdmins,
        ];
    }
    $cpus = max(1, (int)($d['cpus'] ?? 1));
    $defThresholds = [
        'ram_pct_max' => 85.0,
        'swap_pct_max' => 50.0,
        'load_1_max' => round(max(2.0, $cpus * 1.5), 2),
        'mail_queue_max' => 50,
        'ssh_fail_max' => 500,
        'web_post_max' => 400,
    ];
    $oldTh = is_array($existing['thresholds'] ?? null) ? $existing['thresholds'] : [];
    return [
        'saved_at' => time(),
        'saved_by' => ADMIN_USER,
        'ports' => array_values($cur['ports'] ?? []),
        'active_services' => array_values($cur['active_services'] ?? []),
        'uid0_users' => array_values($cur['uid0_users'] ?? ['root']),
        'wp_admins' => is_array($cur['wp_admins'] ?? null) ? $cur['wp_admins'] : [],
        'thresholds' => array_merge($defThresholds, $oldTh),
    ];
}
function getParameterRegistry() {
    return [
        ['id' => 'sys:low_ram', 'cat' => 'system', 'sev' => 'crit', 'pts' => 22, 'title' => 'کمبود حافظه RAM آزاد', 'rule' => 'RAM آزاد < 15% از کل حافظه'],
        ['id' => 'sys:high_swap', 'cat' => 'system', 'sev' => 'warn', 'pts' => 8, 'title' => 'مصرف بالای Swap', 'rule' => 'Swap مصرف‌شده > 50%'],
        ['id' => 'sys:disk_full', 'cat' => 'system', 'sev' => 'crit', 'pts' => 24, 'title' => 'پر شدن فضای دیسک', 'rule' => 'دیسک مصرف‌شده > 85%'],
        ['id' => 'sys:high_load', 'cat' => 'system', 'sev' => 'crit', 'pts' => 20, 'title' => 'Load Average بالا', 'rule' => 'Load 1m > (2 × تعداد هسته‌ها)'],
        ['id' => 'svc:*', 'cat' => 'service', 'sev' => 'high/crit', 'pts' => '15-25', 'title' => 'توقف سرویس ضروری یا وضعیت failed', 'rule' => 'بر اساس SERVICE_POLICY (سرویس‌های required یا وضعیت failed)'],
        ['id' => 'net:ufw_inactive', 'cat' => 'network', 'sev' => 'crit', 'pts' => 28, 'title' => 'غیرفعال بودن فایروال UFW', 'rule' => 'ufw status != active'],
        ['id' => 'net:f2b_inactive', 'cat' => 'network', 'sev' => 'high', 'pts' => 14, 'title' => 'غیرفعال بودن Fail2ban', 'rule' => 'fail2ban-client در دسترس یا فعال نیست'],
        ['id' => 'net:ftp_public', 'cat' => 'network', 'sev' => 'crit', 'pts' => 22, 'title' => 'باز بودن پورت 21 (FTP) روی اینترنت', 'rule' => 'پورت عمومی */21 باز است'],
        ['id' => 'mail:maildrop_high', 'cat' => 'mail', 'sev' => 'crit', 'pts' => 20, 'title' => 'تراکم در پوشه maildrop', 'rule' => 'فایل‌های maildrop > 100'],
        ['id' => 'mail:queue_high', 'cat' => 'mail', 'sev' => 'warn', 'pts' => 9, 'title' => 'افزایش صف ایمیل', 'rule' => 'تعداد ایمیل‌های صف > 50'],
        ['id' => 'mail:deferred_high', 'cat' => 'mail', 'sev' => 'warn', 'pts' => 7, 'title' => 'ایمیل‌های معوق (Deferred) بالا', 'rule' => 'ایمیل‌های deferred در ۲۴ ساعت > 300'],
        ['id' => 'auth:ssh_bruteforce', 'cat' => 'auth', 'sev' => 'warn', 'pts' => 8, 'title' => 'حمله Brute-force به SSH', 'rule' => 'تلاش ناموفق SSH در ۲۴ ساعت >= 200'],
        ['id' => 'web:high_post:*', 'cat' => 'web', 'sev' => 'warn', 'pts' => 6, 'title' => 'افزایش درخواست‌های POST موفق وب', 'rule' => 'POST موفق (غیر از 403/404/503) > 50 در ۲۰ هزار درخواست آخر'],
        ['id' => 'web:high_5xx:*', 'cat' => 'web', 'sev' => 'warn', 'pts' => 7, 'title' => 'افزایش خطاهای 5xx وب‌سایت', 'rule' => 'خطای 5xx >= 20 در ۲۰ هزار درخواست آخر'],
        ['id' => 'web:suspicious_200', 'cat' => 'web', 'sev' => 'crit', 'pts' => 30, 'title' => 'پاسخ HTTP 200 به درخواست مشکوک', 'rule' => 'پاسخ موفق 200 به مسیرهای حمله کور، وب‌شل یا فایل حساس'],
        ['id' => 'web:xmlrpc_200', 'cat' => 'web', 'sev' => 'warn', 'pts' => 9, 'title' => 'پاسخ 200 روی xmlrpc.php', 'rule' => 'درخواست POST به xmlrpc.php با پاسخ HTTP 200'],
        ['id' => 'web:xmlrpc_post', 'cat' => 'web', 'sev' => 'warn', 'pts' => 6, 'title' => 'حمله XML-RPC', 'rule' => 'تعداد POST به xmlrpc.php >= 20'],
        ['id' => 'web:blind_attacks', 'cat' => 'web', 'sev' => 'warn', 'pts' => 10, 'title' => 'حملات کور وب (SQLi/RCE/LFI/XSS)', 'rule' => 'مجموع الگوهای حمله کور >= 15'],
        ['id' => 'web:dir_bruteforce', 'cat' => 'web', 'sev' => 'warn', 'pts' => 5, 'title' => 'اسکنرهای دایرکتوری و فایل حساس', 'rule' => 'وجود IP با بیش از ۲۰ خطای 403/404 غیرفایل استاتیک'],
        ['id' => 'wp:upload_php:*', 'cat' => 'wordpress', 'sev' => 'crit', 'pts' => 32, 'title' => 'فایل PHP در پوشه uploads وردپرس', 'rule' => 'وجود فایل .php/.phtml/.phar در wp-content/uploads'],
        ['id' => 'wp:webshell:*', 'cat' => 'wordpress', 'sev' => 'crit', 'pts' => 35, 'title' => 'شناسایی امضای وب‌شل یا بک‌دور', 'rule' => 'الگوهای eval/base64/system/exec در فایل‌های PHP اخیر'],
        ['id' => 'wp:core_modified:*', 'cat' => 'wordpress', 'sev' => 'crit', 'pts' => 28, 'title' => 'تغییر فایل‌های هسته وردپرس', 'rule' => 'عدم تطابق checksum در wp core verify-checksums'],
        ['id' => 'wp:unknown_root_php:*', 'cat' => 'wordpress', 'sev' => 'warn', 'pts' => 9, 'title' => 'فایل PHP غیراستاندارد در ریشه سایت', 'rule' => 'فایل PHP خارج از لیست استاندارد و لیست سفید'],
        ['id' => 'wp:recent_admin:*', 'cat' => 'wordpress', 'sev' => 'high', 'pts' => 15, 'title' => 'ساخت کاربر ادمین جدید در ۷ روز اخیر', 'rule' => 'اکانت administrator تازه ثبت‌شده در وردپرس'],
        ['id' => 'wp:config_perms:*', 'cat' => 'wordpress', 'sev' => 'warn', 'pts' => 8, 'title' => 'دسترسی باز روی wp-config.php', 'rule' => 'مجوز world-readable روی wp-config.php'],
        ['id' => 'wp:debug_log:*', 'cat' => 'wordpress', 'sev' => 'warn', 'pts' => 6, 'title' => 'در دسترس بودن debug.log', 'rule' => 'وجود wp-content/debug.log'],
        ['id' => 'wp:backup_exposed:*', 'cat' => 'wordpress', 'sev' => 'warn', 'pts' => 8, 'title' => 'فایل بکاپ یا SQL در ریشه وب', 'rule' => 'وجود فایل‌های .sql/.zip/.tar.gz/.bak در ریشه'],
        ['id' => 'wp:updates:*', 'cat' => 'wordpress', 'sev' => 'info', 'pts' => 3, 'title' => 'آپدیت‌های در انتظار وردپرس', 'rule' => 'وجود افزونه یا قالب نیازمند به‌روزرسانی'],
        ['id' => 'supp:inode_high:*', 'cat' => 'supplementary', 'sev' => 'crit', 'pts' => 20, 'title' => 'مصرف بالای Inode دیسک', 'rule' => 'مصرف inode >= 85%'],
        ['id' => 'supp:ssl_crit:*', 'cat' => 'supplementary', 'sev' => 'crit', 'pts' => 20, 'title' => 'گواهی SSL منقضی یا در آستانه انقضا', 'rule' => 'باقی‌مانده <= 5 روز'],
        ['id' => 'supp:ssl_warn:*', 'cat' => 'supplementary', 'sev' => 'warn', 'pts' => 8, 'title' => 'نیاز به تمدید گواهی SSL', 'rule' => 'باقی‌مانده <= 14 روز'],
        ['id' => 'supp:syn_flood', 'cat' => 'supplementary', 'sev' => 'high', 'pts' => 16, 'title' => 'افزایش اتصالات SYN-RECV', 'rule' => 'تعداد سوکت SYN-RECV >= 40'],
        ['id' => 'supp:extra_uid0', 'cat' => 'supplementary', 'sev' => 'crit', 'pts' => 35, 'title' => 'حساب کاربری با UID=0 غیر از root', 'rule' => 'وجود کاربر اضافی با شناسه UID=0 در سیستم'],
        ['id' => 'supp:sensitive_etc_mod', 'cat' => 'supplementary', 'sev' => 'warn', 'pts' => 7, 'title' => 'تغییر فایل‌های حساس /etc در ۲۴ ساعت اخیر', 'rule' => 'تغییر mtime روی passwd/shadow/group/sudoers/sshd_config'],
        ['id' => 'supp:failed_units', 'cat' => 'supplementary', 'sev' => 'warn', 'pts' => 8, 'title' => 'سرویس‌های failed در systemd', 'rule' => 'systemctl --failed غیرخالی'],
        ['id' => 'supp:oom_killer', 'cat' => 'supplementary', 'sev' => 'high', 'pts' => 14, 'title' => 'فعال شدن OOM Killer در ۲۴ ساعت اخیر', 'rule' => 'ثبت Out of memory / Killed process در لاگ کرنل'],
        ['id' => 'supp:sec_updates', 'cat' => 'supplementary', 'sev' => 'info', 'pts' => 3, 'title' => 'بسته‌های امنیتی در انتظار نصب', 'rule' => 'خروجی apt-check / apt-get upgrade'],
        ['id' => 'drift:*', 'cat' => 'baseline', 'sev' => 'warn/high/crit', 'pts' => '7-25', 'title' => 'انحراف از Baseline دستی یا خودکار', 'rule' => 'تغییر پورت‌ها، سرویس‌ها، UID=0، ادمین WP یا عبور از سقف آستانه‌ها'],
        ['id' => 'corr:multi_ip:*', 'cat' => 'correlation', 'sev' => 'warn/crit', 'pts' => '8-22', 'title' => 'همبستگی مهاجم چندبرداره (SSH + Web + Conn)', 'rule' => 'حضور هم‌زمان یک IP در حداقل ۲ بردار حمله/اتصال'],
        ['id' => 'corr:wp_chain:*', 'cat' => 'correlation', 'sev' => 'crit', 'pts' => 35, 'title' => 'زنجیره نفوذ وردپرس', 'rule' => 'هم‌زمانی حملات موفق/کور وب با تغییر فایل یا ساخت ادمین'],
        ['id' => 'corr:mail_abuse_chain', 'cat' => 'correlation', 'sev' => 'high', 'pts' => 16, 'title' => 'همبستگی فشار صف ایمیل و ارسال وب', 'rule' => 'صف/معوق بالای ایمیل همراه با POST بالا در وب'],
        ['id' => 'corr:resource_traffic_pressure', 'cat' => 'correlation', 'sev' => 'high', 'pts' => 15, 'title' => 'همبستگی فشار منابع و ترافیک شبکه', 'rule' => 'RAM/Load بالا هم‌زمان با SYN_RECV/ESTAB/5xx بالا'],
        ['id' => 'corr:exposure_no_ufw', 'cat' => 'correlation', 'sev' => 'crit', 'pts' => 28, 'title' => 'حمله فعال بدون محافظت UFW', 'rule' => 'غیرفعال بودن UFW هم‌زمان با اسکن وب یا SSH'],
    ];
}

// ========================================================
// 5. بارگذاری داده‌ها و پردازش فرم‌های داشبورد (POST + CSRF)
// ========================================================
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex');
header('X-Frame-Options: DENY');

$d = is_readable($JSON) ? json_decode(@file_get_contents($JSON), true) : null;
$active_tab = ($_GET['tab'] ?? 'vps') === 'local' ? 'local' : 'vps';
$valid_subs = ['overview', 'findings', 'correlations', 'wordpress', 'system', 'baseline', 'params'];
$vps_sub = in_array($_GET['sub'] ?? 'overview', $valid_subs, true) ? ($_GET['sub'] ?? 'overview') : 'overview';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] !== 'login') {
    $postedCsrf = (string)($_POST['csrf_token'] ?? '');
    if (!hash_equals($csrfToken, $postedCsrf)) {
        $_SESSION['flash_err'] = 'توکن امنیتی (CSRF) نامعتبر یا منقضی است؛ صفحه را تازه کنید و دوباره تلاش کنید.';
        $retSub = in_array($_POST['return_sub'] ?? 'overview', $valid_subs, true) ? $_POST['return_sub'] : 'overview';
        header('Location: ?tab=vps&sub=' . urlencode($retSub));
        exit;
    }

    $act = (string)$_POST['action'];
    $retSub = in_array($_POST['return_sub'] ?? 'overview', $valid_subs, true) ? $_POST['return_sub'] : 'overview';
    $writeErr = '';

    if ($act === 'triage_set') {
        $fid = trim((string)($_POST['finding_id'] ?? ''));
        $tStatus = (string)($_POST['triage_status'] ?? 'ack');
        $note = mb_substr(trim((string)($_POST['note'] ?? '')), 0, 240, 'UTF-8');
        $ttlHours = max(0, min(8760, (int)($_POST['expires_hours'] ?? 0)));
        if ($fid !== '' && in_array($tStatus, ['ack', 'fp'], true)) {
            $raw = loadJsonFile($TRIAGE_FILE, []);
            $rules = is_array($raw['rules'] ?? null) ? $raw['rules'] : (is_array($raw) && !isset($raw['rules']) ? $raw : []);
            $rules[$fid] = [
                'status' => $tStatus,
                'note' => $note,
                'updated_at' => time(),
                'updated_by' => ADMIN_USER,
                'expires_at' => $ttlHours > 0 ? (time() + $ttlHours * 3600) : null,
            ];
            if (atomicJsonWrite($TRIAGE_FILE, ['updated_at' => time(), 'rules' => $rules], $writeErr)) {
                $_SESSION['flash_ok'] = 'وضعیت تریاژ برای «' . $fid . '» ذخیره شد (در اجرای بعدی collector.py امتیاز نهایی همگام می‌شود).';
            } else {
                $_SESSION['flash_err'] = $writeErr;
            }
        } else {
            $_SESSION['flash_err'] = 'شناسه یافته یا وضعیت تریاژ نامعتبر است.';
        }
    } elseif ($act === 'triage_delete') {
        $fid = trim((string)($_POST['finding_id'] ?? ''));
        $raw = loadJsonFile($TRIAGE_FILE, []);
        $rules = is_array($raw['rules'] ?? null) ? $raw['rules'] : (is_array($raw) && !isset($raw['rules']) ? $raw : []);
        if ($fid !== '' && isset($rules[$fid])) {
            unset($rules[$fid]);
            if (atomicJsonWrite($TRIAGE_FILE, ['updated_at' => time(), 'rules' => $rules], $writeErr)) {
                $_SESSION['flash_ok'] = 'قانون تریاژ برای «' . $fid . '» حذف و یافته مجدداً فعال شد.';
            } else {
                $_SESSION['flash_err'] = $writeErr;
            }
        }
    } elseif ($act === 'baseline_snapshot') {
        if (!is_array($d)) {
            $_SESSION['flash_err'] = 'برای ثبت Baseline، ابتدا باید فایل status.json موجود باشد.';
        } else {
            $existing = loadJsonFile($BASELINE_FILE, []);
            $snap = buildBaselineSnapshotFromStatus($d, $existing);
            if (atomicJsonWrite($BASELINE_FILE, $snap, $writeErr)) {
                $_SESSION['flash_ok'] = 'وضعیت فعلی سرور با موفقیت به‌عنوان Baseline دستی ذخیره شد.';
            } else {
                $_SESSION['flash_err'] = $writeErr;
            }
        }
    } elseif ($act === 'baseline_thresholds') {
        $existing = loadJsonFile($BASELINE_FILE, []);
        if (!$existing && is_array($d)) {
            $existing = buildBaselineSnapshotFromStatus($d, []);
        }
        $existing['saved_at'] = time();
        $existing['saved_by'] = ADMIN_USER;
        $existing['thresholds'] = [
            'ram_pct_max' => max(10.0, min(100.0, (float)($_POST['ram_pct_max'] ?? 85))),
            'swap_pct_max' => max(5.0, min(100.0, (float)($_POST['swap_pct_max'] ?? 50))),
            'load_1_max' => max(0.5, min(256.0, (float)($_POST['load_1_max'] ?? 4))),
            'mail_queue_max' => max(1, min(100000, (int)($_POST['mail_queue_max'] ?? 50))),
            'ssh_fail_max' => max(10, min(100000, (int)($_POST['ssh_fail_max'] ?? 500))),
            'web_post_max' => max(10, min(100000, (int)($_POST['web_post_max'] ?? 400))),
        ];
        if (atomicJsonWrite($BASELINE_FILE, $existing, $writeErr)) {
            $_SESSION['flash_ok'] = 'آستانه‌های Baseline دستی به‌روزرسانی شد.';
        } else {
            $_SESSION['flash_err'] = $writeErr;
        }
    } elseif ($act === 'baseline_clear') {
        if (file_exists($BASELINE_FILE)) {
            if (@unlink($BASELINE_FILE)) {
                $_SESSION['flash_ok'] = 'Baseline دستی حذف شد و پایش به حالت خودکار بازگشت.';
            } else {
                $_SESSION['flash_err'] = 'حذف فایل security_baseline.json ناموفق بود (دسترسی نوشتن را بررسی کنید).';
            }
        } else {
            $_SESSION['flash_ok'] = 'فایل Baseline دستی وجود نداشت.';
        }
    }

    header('Location: ?tab=vps&sub=' . urlencode($retSub));
    exit;
}

$flash_ok = $_SESSION['flash_ok'] ?? '';
$flash_err = $_SESSION['flash_err'] ?? '';
unset($_SESSION['flash_ok'], $_SESSION['flash_err']);

if (isset($_GET['download_report'])) {
    header('Content-Type: application/json; charset=utf-8');
    $fname = 'security-report-' . ($active_tab === 'local' ? 'mikrotik' : 'vps') . '-' . date('Y-m-d_H-i-s') . '.json';
    header('Content-Disposition: attachment; filename="' . $fname . '"');
    $payload = $active_tab === 'local' ? mtLoad() : $d;
    echo json_encode(['tab' => $active_tab, 'generated_at' => date('c'), 'data' => $payload], JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    exit;
}

// Overlay live triage rules onto findings so user sees instant feedback before next cron run
$liveTriageRaw = loadJsonFile($TRIAGE_FILE, []);
$liveTriageRules = is_array($liveTriageRaw['rules'] ?? null) ? $liveTriageRaw['rules'] : (is_array($liveTriageRaw) && !isset($liveTriageRaw['rules']) ? $liveTriageRaw : []);
$liveBaseline = loadJsonFile($BASELINE_FILE, null);
$nowTsGlobal = time();
$activeTriageMap = [];
foreach ($liveTriageRules as $fid => $rec) {
    if (!is_array($rec) || !in_array($rec['status'] ?? '', ['ack', 'fp'], true)) continue;
    $exp = isset($rec['expires_at']) ? (int)$rec['expires_at'] : 0;
    if ($exp > 0 && $exp < $nowTsGlobal) continue;
    $activeTriageMap[(string)$fid] = $rec;
}
if (is_array($d) && is_array($d['findings'] ?? null)) {
    foreach ($d['findings'] as &$fItem) {
        $fid = (string)($fItem['id'] ?? '');
        if (isset($activeTriageMap[$fid])) {
            $fItem['triage_status'] = $activeTriageMap[$fid]['status'];
            $fItem['triage_note'] = (string)($activeTriageMap[$fid]['note'] ?? '');
            $fItem['triage_updated_at'] = (int)($activeTriageMap[$fid]['updated_at'] ?? 0);
        } elseif (!empty($liveTriageRaw) && ($fItem['triage_status'] ?? 'active') !== 'active' && !isset($activeTriageMap[$fid])) {
            $fItem['triage_status'] = 'active';
            $fItem['triage_note'] = '';
        }
    }
    unset($fItem);
}

$enableAutoRefresh = ($active_tab === 'vps' && !in_array($vps_sub, ['findings', 'baseline'], true));
?>
<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<?php if ($enableAutoRefresh): ?>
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
.nav-tabs,.sub-tabs{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.sub-tabs{background:#fff;border-bottom:1px solid #d6dce5;padding:5px 14px}
.nav-btn{text-decoration:none;padding:4px 12px;border-radius:4px;font-weight:bold;font-size:11px;color:#4b5563;background:#f3f4f6;border:1px solid #d1d5db;display:inline-flex;align-items:center;gap:4px}
.nav-btn.active{background:#1e3a5f;color:#fff;border-color:#1e3a5f}
.sub-btn{text-decoration:none;padding:3px 10px;border-radius:4px;font-size:11px;color:#374151;background:#f8fafc;border:1px solid #e2e8f0}
.sub-btn.active{background:#0f766e;color:#fff;border-color:#0f766e;font-weight:bold}
.btn-out{text-decoration:none;padding:3px 8px;border-radius:4px;font-size:11px;color:#991b1b;background:#fef2f2;border:1px solid #fecaca}
main{flex:1;min-height:0;overflow-y:auto;display:grid;gap:8px;padding:8px;grid-template-columns:repeat(12,minmax(0,1fr));align-content:start}
.card{background:#fff;border:1px solid #d6dce5;border-radius:5px;padding:8px 10px;min-height:0;overflow:auto}
.card h2{margin:0 0 6px;font-size:12px;color:#1e3a5f;border-bottom:1px solid #e5e9f0;padding-bottom:4px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.card h3{margin:8px 0 4px;font-size:11px;color:#1e3a5f}
.c12{grid-column:span 12}.c8{grid-column:span 8}.c6{grid-column:span 6}.c4{grid-column:span 4}
.m{margin-bottom:6px}.mh{display:flex;justify-content:space-between;font-size:11px;color:#374151}
.track{height:6px;background:#e5e9f0;border-radius:4px;overflow:hidden;margin-top:2px}
.track i{display:block;height:100%}
.res{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.kpi{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;margin-bottom:6px}
.kpi.kpi4{grid-template-columns:repeat(4,minmax(0,1fr))}
.kpi.kpi6{grid-template-columns:repeat(6,minmax(0,1fr))}
.kpi div{background:#f5f7fa;border:1px solid #e5e9f0;border-radius:4px;padding:4px;text-align:center;font-size:11px}
.kpi b{display:block;font-size:15px;color:#1e3a5f}
.wp-split{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.wp-box{background:#f9fafb;border:1px solid #e5e9f0;border-radius:4px;padding:6px 8px}
.wp-box h3{margin:0 0 6px;font-size:11px;color:#1e3a5f}
.wp-scroll{max-height:240px;overflow:auto;margin-top:4px}
details.wp-det{margin-top:6px;border-top:1px dashed #e5e9f0;padding-top:4px}
details.wp-det summary{cursor:pointer;color:#1e3a5f;font-weight:bold;font-size:11px}
.pill{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;margin:2px;border:1px solid}
.ok{background:#ecfdf3;color:#166534;border-color:#bbf7d0}
.bad{background:#fef2f2;color:#991b1b;border-color:#fecaca}
.warn{background:#fffbeb;color:#92400e;border-color:#fde68a}
.info{background:#eff6ff;color:#1d4ed8;border-color:#bfdbfe}
table{width:100%;border-collapse:collapse}
td,th{padding:3px 5px;border-bottom:1px solid #eef1f5;text-align:right;font-size:11px;vertical-align:middle}
th{color:#6b7280;font-weight:normal;background:#f8fafc}
code{direction:ltr;unicode-bidi:embed;font-size:11px;color:#1e3a5f}
.prob{padding:5px 8px;border-radius:4px;margin:3px 0;font-size:11px}
.prob.crit{background:#fef2f2;border-right:3px solid #dc2626}
.prob.warn{background:#fffbeb;border-right:3px solid #d97706}
.prob.good{background:#ecfdf3;border-right:3px solid #16a34a}
.prob.info{background:#eff6ff;border-right:3px solid #2563eb}
.sub{font-size:11px;color:#6b7280;margin:4px 0 2px}
.score-banner{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px}
.score-badge{display:flex;align-items:center;gap:10px}
.score-circle{width:54px;height:54px;border-radius:50%;display:flex;flex-direction:column;align-items:center;justify-content:center;font-weight:bold;color:#fff;line-height:1.1}
.score-circle b{font-size:18px}
.score-circle span{font-size:10px}
.fbar{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:8px;padding:6px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:4px}
.fbar select,.fbar input,.fbar button,.inline-form select,.inline-form input,.inline-form button{font:inherit;padding:3px 7px;border:1px solid #cbd5e1;border-radius:4px;background:#fff;color:#1f2937}
.fbar button,.btn-prim{background:#1e3a5f;color:#fff;border-color:#1e3a5f;cursor:pointer;font-weight:bold;padding:4px 10px;border-radius:4px;border:1px solid #1e3a5f;font-family:inherit;font-size:11px}
.btn-sec{background:#0f766e;color:#fff;border:1px solid #0f766e;cursor:pointer;padding:3px 8px;border-radius:4px;font-family:inherit;font-size:11px}
.btn-warn{background:#b45309;color:#fff;border:1px solid #b45309;cursor:pointer;padding:3px 8px;border-radius:4px;font-family:inherit;font-size:11px}
.btn-del{background:#fef2f2;color:#991b1b;border:1px solid #fecaca;cursor:pointer;padding:3px 8px;border-radius:4px;font-family:inherit;font-size:11px}
.inline-form{display:flex;flex-wrap:wrap;gap:4px;align-items:center}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.tag-list{display:flex;flex-wrap:wrap;gap:3px}
@media(max-width:900px){
  body{height:auto;overflow:auto}
  main{grid-template-columns:1fr;overflow:visible}
  .card,.c12,.c8,.c6,.c4{grid-column:1/-1;overflow:visible}
  .res,.wp-split,.grid2{grid-template-columns:1fr}
  .kpi.kpi6,.kpi.kpi4{grid-template-columns:repeat(2,minmax(0,1fr))}
}
<?php if ($active_tab !== 'vps'): ?>
#mt-local{display:block;overflow:auto}
#mt-local .mt-grid{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:8px}
#mt-local .mt-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px}
#mt-local .mt-controls{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:8px 0}
#mt-local .mt-controls select,#mt-local .mt-controls button{font:inherit;padding:4px 8px;border:1px solid #d6dce5;border-radius:4px;background:#fff;color:#1e3a5f;max-width:100%}
#mt-local .mt-controls button{background:#1e3a5f;color:#fff;cursor:pointer}
#mt-local .mt-x{overflow:hidden}
#mt-local .mt-x svg{width:100%;height:auto;display:block}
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
  <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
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
<?php
$findingsAll = is_array($d['findings'] ?? null) ? $d['findings'] : [];
$corrsAll = is_array($d['correlations'] ?? null) ? $d['correlations'] : [];
$scoreData = is_array($d['score'] ?? null) ? $d['score'] : null;
$suppData = is_array($d['supplementary'] ?? null) ? $d['supplementary'] : null;
$baseData = is_array($d['baseline'] ?? null) ? $d['baseline'] : null;
$histSum = is_array($d['history_summary'] ?? null) ? $d['history_summary'] : null;
$activeFindingCnt = 0;
foreach ($findingsAll as $f) {
    if (($f['triage_status'] ?? 'active') === 'active') $activeFindingCnt++;
}
?>
<nav class="sub-tabs" aria-label="زیربخش‌های سرور">
  <a href="?tab=vps&sub=overview" class="sub-btn <?=$vps_sub==='overview'?'active':''?>">📊 نمای کلی</a>
  <a href="?tab=vps&sub=findings" class="sub-btn <?=$vps_sub==='findings'?'active':''?>">🚨 یافته‌ها و تریاژ (<?=$activeFindingCnt?>)</a>
  <a href="?tab=vps&sub=correlations" class="sub-btn <?=$vps_sub==='correlations'?'active':''?>">🔗 همبستگی‌ها و حملات (<?=count($corrsAll)?>)</a>
  <a href="?tab=vps&sub=wordpress" class="sub-btn <?=$vps_sub==='wordpress'?'active':''?>">🛡️ امنیت وردپرس</a>
  <a href="?tab=vps&sub=system" class="sub-btn <?=$vps_sub==='system'?'active':''?>">⚙️ سیستم و پایش تکمیلی</a>
  <a href="?tab=vps&sub=baseline" class="sub-btn <?=$vps_sub==='baseline'?'active':''?>">📏 Baseline و تاریخچه</a>
  <a href="?tab=vps&sub=params" class="sub-btn <?=$vps_sub==='params'?'active':''?>">🎛️ رجیستری پارامترها</a>
</nav>

<?php if(!$d): ?>
<main><div class="card c12">داده‌ای نیست؛ <code>collector.py</code> را اجرا کنید یا مسیر <code>private/status.json</code> را بررسی کنید.</div></main>
<?php else:
$m = $d['mem']; $ramU = $m['total'] - $m['avail']; $age = time() - (int)$d['ts'];
$ufwOk = ($d['ufw']['status'] ?? '') === 'active';
$ll = $d['last_login'] ?? null;
$ramPct = pct($ramU, $m['total']);
$swapPct = pct($m['swap_used'], $m['swap_total']);
$cpuPct = min(100, pct($d['load'][0] ?? 0, max(1, (int)($d['cpus'] ?? 1))));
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
$webTopIps = [];
foreach ($topAtkIps as $atk) {
    $ip = trim((string)($atk['ip'] ?? ''));
    if ($ip === '') continue;
    $webTopIps[$ip] = ($webTopIps[$ip] ?? 0) + (int)($atk['count'] ?? 0);
}
arsort($webTopIps);
$webTopIps = array_slice($webTopIps, 0, 10, true);
?>
<main>
<?php if ($flash_ok): ?><div class="card c12"><div class="prob good"><?=e($flash_ok)?></div></div><?php endif; ?>
<?php if ($flash_err): ?><div class="card c12"><div class="prob crit"><?=e($flash_err)?></div></div><?php endif; ?>

<?php if ($vps_sub === 'overview'): ?>
<?php if ($scoreData):
    $hScore = (int)($scoreData['health_score'] ?? 100);
    $grade = (string)($scoreData['grade'] ?? 'A');
    $scoreCol = $hScore >= 85 ? '#16a34a' : ($hScore >= 60 ? '#d97706' : '#dc2626');
    $ac = $scoreData['active_counts'] ?? [];
    $tc = $scoreData['triage_counts'] ?? [];
?>
<section class="card c12">
  <div class="score-banner">
    <div class="score-badge">
      <div class="score-circle" style="background:<?=$scoreCol?>">
        <b><?=$hScore?></b><span>رتبه <?=e($grade)?></span>
      </div>
      <div>
        <div style="font-size:13px;font-weight:bold;color:#1e3a5f">امتیاز سلامت امنیتی سرور (<?=e($d['host'])?>)</div>
        <div class="sub">
          ریسک موثر: <b><?=(int)($scoreData['effective_risk'] ?? 0)?>/100</b>
          · ریسک خام: <?=(int)($scoreData['raw_risk'] ?? 0)?>
          · همبستگی‌ها: <b><?=count($corrsAll)?></b>
          · آخرین بروزرسانی: <bdi><?=date('H:i:s', (int)$d['ts'])?></bdi> (<?=$age?> ثانیه قبل)
        </div>
      </div>
    </div>
    <div class="tag-list">
      <?=pill('بحرانی: '.(int)($ac['crit'] ?? 0), ((int)($ac['crit'] ?? 0) > 0 ? 'bad' : 'ok'))?>
      <?=pill('بالا: '.(int)($ac['high'] ?? 0), ((int)($ac['high'] ?? 0) > 0 ? 'bad' : 'ok'))?>
      <?=pill('هشدار: '.(int)($ac['warn'] ?? 0), ((int)($ac['warn'] ?? 0) > 0 ? 'warn' : 'ok'))?>
      <?=pill('اطلاع: '.(int)($ac['info'] ?? 0), 'info')?>
      <?=pill('ACK/FP: '.((int)($tc['ack'] ?? 0) + (int)($tc['fp'] ?? 0)), 'info')?>
      <?php if ($baseData): ?>
        <?=pill('Baseline: ' . ($baseData['mode'] === 'manual' ? 'دستی' : ($baseData['mode'] === 'auto' ? 'خودکار' : 'در حال جمع‌آوری')) . ' (' . count($baseData['drifts'] ?? []) . ' انحراف)', count($baseData['drifts'] ?? []) > 0 ? 'warn' : 'ok')?>
      <?php endif; ?>
    </div>
  </div>
</section>
<?php endif; ?>

<section class="card c8" style="display:flex;flex-direction:column;overflow:hidden">
  <h2>📊 منابع و سیستم (<?=e($d['host'])?>)</h2>
  <div class="res">
    <div><?=meter('RAM', $ramPct, "$ramU/{$m['total']}MB")?></div>
    <div><?=meter('Swap', $swapPct, "{$m['swap_used']}/{$m['swap_total']}MB")?></div>
    <div><?=meter('دیسک', pct($d['disk']['used_gb'],$d['disk']['total_gb']), "{$d['disk']['used_gb']}/{$d['disk']['total_gb']}GB")?></div>
    <div><?=meter('Load', pct($d['load'][0],$d['cpus']*2), implode(' / ', array_map(fn($x)=>round($x,2), $d['load'])))?></div>
  </div>
  <div class="kpi">
    <div><b><?=floor($d['uptime_s']/86400)?></b>روز آپتایم</div>
    <div><b><?=(int)$d['cpus']?></b>هسته</div>
    <div><b><?=count($d['ports'])?></b>پورت عمومی</div>
  </div>
  <?php if ($ll): ?>
    <p class="sub">آخرین ورود موفق: <code><?=e($ll['user'] ?? '')?></code> از <code><?=e($ll['ip'] ?? '')?></code> در <bdi><?=e($ll['when'] ?? '')?></bdi></p>
  <?php endif; ?>
</section>

<section class="card c4">
  <h2><span>⚠️ مشکلات احتمالی</span><a href="?tab=vps&sub=findings" class="sub-btn">مدیریت تریاژ</a></h2>
  <?php if($age>600) echo "<div class='prob crit'>داده قدیمی است؛ cron کار نمی‌کند</div>"; ?>
  <?php if(!$d['problems'] && $age<=600) echo "<div class='prob good'>مشکل مهمی شناسایی نشد.</div>";
  foreach(array_slice($d['problems'], 0, 8) as [$lv,$tx]) echo "<div class='prob ".e($lv)."'>".e($tx)."</div>"; ?>
  <?php if(count($d['problems']) > 8): ?><p class="sub"><a href="?tab=vps&sub=findings">مشاهده همه موارد (<?=count($d['problems'])?>)</a></p><?php endif; ?>
</section>

<section class="card c8" style="display:flex;flex-direction:column;overflow:hidden">
  <h2>📈 گراف ۲۴ ساعته منابع سیستم (RAM / CPU / Swap)</h2>
  <?php
  $histFile = dirname($JSON) . '/resource_history.json';
  $pts = $d['res_history'] ?? null;
  if (!is_array($pts) || count($pts) < 2) {
      $hist = is_readable($histFile) ? (json_decode(@file_get_contents($histFile), true) ?: []) : [];
      $nowTs = (int)($d['ts'] ?? time());
      $cutoff = $nowTs - 86400;
      $hist = array_values(array_filter($hist, fn($p) => is_array($p) && ($p['ts'] ?? 0) >= $cutoff));
      $lastTs = $hist ? (int)($hist[count($hist)-1]['ts'] ?? 0) : 0;
      if ($nowTs - $lastTs >= 300) {
          $hist[] = ['ts' => $nowTs, 'ram' => $ramPct, 'cpu' => $cpuPct, 'swap' => $swapPct];
          @file_put_contents($histFile, json_encode($hist, JSON_UNESCAPED_UNICODE));
      }
      $pts = $hist;
  }
  $nowTs = (int)($d['ts'] ?? time());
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
  $hasHealthLine = isset($pts[0]['health']);
  ?>
  <div style="display:flex;gap:14px;flex-wrap:wrap;margin-bottom:8px;font-size:12px">
    <span><i style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#3b82f6;margin-left:4px"></i>RAM: <b><?=$ramPct?>%</b></span>
    <span><i style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#f59e0b;margin-left:4px"></i>CPU: <b><?=$cpuPct?>%</b></span>
    <span><i style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#8b5cf6;margin-left:4px"></i>Swap: <b><?=$swapPct?>%</b></span>
    <?php if ($hasHealthLine && $scoreData): ?>
    <span><i style="display:inline-block;width:10px;height:10px;border-radius:2px;background:#10b981;margin-left:4px"></i>Health: <b><?=(int)$scoreData['health_score']?>%</b></span>
    <?php endif; ?>
    <?php if ($histSum): ?>
    <span class="mut">نمونه‌های ۲۴ساعت SQLite: <b><?=(int)($histSum['samples_24h'] ?? 0)?></b></span>
    <?php endif; ?>
  </div>
  <svg viewBox="0 0 <?=$W?> <?=$H?>" preserveAspectRatio="none" style="width:100%;height:170px;max-height:100%;flex:1;min-height:0;display:block">
    <?php foreach ([0, 25, 50, 75, 100] as $gy):
      $yy = $padT + $ph - ($gy / 100) * $ph; ?>
      <line x1="<?=$padL?>" y1="<?=$yy?>" x2="<?=$W-$padR?>" y2="<?=$yy?>" stroke="#e5e7eb" stroke-width="1"/>
      <text x="<?=$padL-5?>" y="<?=$yy+4?>" text-anchor="end" font-size="10" fill="#6b7280"><?=$gy?>%</text>
    <?php endforeach; ?>
    <path d="<?=$mkPath('ram')?>" fill="none" stroke="#3b82f6" stroke-width="2.2" stroke-linejoin="round"/>
    <path d="<?=$mkPath('cpu')?>" fill="none" stroke="#f59e0b" stroke-width="2.2" stroke-linejoin="round"/>
    <path d="<?=$mkPath('swap')?>" fill="none" stroke="#8b5cf6" stroke-width="2.2" stroke-linejoin="round"/>
    <?php if ($hasHealthLine): ?>
    <path d="<?=$mkPath('health')?>" fill="none" stroke="#10b981" stroke-width="1.6" stroke-dasharray="4 3" stroke-linejoin="round"/>
    <?php endif; ?>
    <text x="<?=$padL?>" y="<?=$H-6?>" font-size="10" fill="#6b7280">۲۴ ساعت قبل</text>
    <text x="<?=$W-$padR?>" y="<?=$H-6?>" text-anchor="end" font-size="10" fill="#6b7280">اکنون</text>
  </svg>
</section>

<section class="card c4">
  <h2>🧠 پرمصرف‌ترین فرایندها</h2>
  <table>
  <?php $mx = max(1, $d['top'][0]['mb'] ?? 1);
  foreach($d['top'] as $t) echo "<tr><td><code>".e($t['name'])."</code></td><td>".e($t['user'])."</td><td>".(int)$t['mb']." MB</td><td><span class='track' style='width:60px;display:inline-block'><i style='width:".pct($t['mb'],$mx)."%;background:#3b82f6'></i></span></td></tr>"; ?>
  </table>
</section>

<?php if ($corrsAll): ?>
<section class="card c12">
  <h2><span>🔗 همبستگی‌های امنیتی شناسایی‌شده</span><a href="?tab=vps&sub=correlations" class="sub-btn">جزئیات کامل</a></h2>
  <?php foreach (array_slice($corrsAll, 0, 4) as $c): ?>
    <div class="prob <?=($c['severity'] === 'crit' || $c['severity'] === 'high') ? 'crit' : 'warn'?>">
      <b><?=e($c['title'] ?? '')?></b> — <?=e($c['detail'] ?? '')?>
      <span class="mut">(<?=e(implode(', ', $c['signals'] ?? []))?>)</span>
    </div>
  <?php endforeach; ?>
</section>
<?php endif; ?>

<section class="card c4">
  <h2>🔥 فایروال و پورت‌ها</h2>
  <p style="margin:0 0 4px">ufw: <?=pill($d['ufw']['status'] ?? '-', $ufwOk ? 'ok' : 'bad')?></p>
  <table>
  <?php foreach(array_slice($d['ufw']['rules'] ?? [],0,12) as $r) echo "<tr><td><code>".e(preg_replace('/\s+/',' ',$r))."</code></td></tr>"; ?>
  </table>
  <p class="sub">پورت‌های عمومی:</p>
  <code><?=e(implode(' ', $d['ports']))?></code>
</section>

<section class="card c4">
  <h2>🧩 سرویس‌ها و IPهای بلاک‌شده</h2>
  <div>
  <?php foreach($d['services'] as $s=>$st){ $c = $st==='active'?'ok':($st==='inactive'?'warn':'bad'); echo pill("$s • $st", $c); } ?>
  </div>
  <p class="sub">بلاک‌شده: اکنون <b><?=(int)$d['f2b']['current']?></b> ، کل <b><?=(int)$d['f2b']['total']?></b></p>
  <div>
  <?php foreach(array_slice($d['f2b']['ips'] ?? [], 0, 20) as $i) echo pill($i,'bad'); if(empty($d['f2b']['ips'])) echo "<span class='mut'>هیچ‌کدام</span>"; ?>
  </div>
</section>

<section class="card c4">
  <h2>🕵️ حملات SSH (۲۴ ساعت)</h2>
  <div class="kpi" style="grid-template-columns:1fr"><div><b><?=(int)$d['ssh']['fail_24h']?></b>تلاش ناموفق</div></div>
  <table>
  <?php foreach(array_slice($d['ssh']['top_src'],0,6) as [$i,$n]) echo "<tr><td><code>".e($i)."</code></td><td>".(int)$n."</td></tr>"; ?>
  </table>
  <p class="sub">کاربران هدف:</p>
  <div><?php foreach($d['ssh']['top_users'] as [$u,$n]) echo pill("$u  $n",'warn'); ?></div>
</section>

<section class="card c4">
  <h2>🌐 ۱۰ IP مهاجم برتر وب (هفته)</h2>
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

<section class="card c4">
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

<section class="card c4">
  <h2>🌐 وب‌سایت‌ها (۲۰ هزار درخواست آخر)</h2>
  <table>
    <tr><th>سایت</th><th>درخواست</th><th>5xx</th><th>POST</th></tr>
    <?php foreach($d['web'] as $dom=>$w) echo "<tr><td><code>".e($dom)."</code></td><td>".(int)$w['req']."</td><td>".(int)$w['e5xx']."</td><td>".(int)$w['post']."</td></tr>"; ?>
  </table>
  <p class="sub">جهش ناگهانی POST روی teslacnc.ir می‌تواند نشانه‌ی بازگشت بک‌دور باشد.</p>
</section>

<section class="card c12">
  <h2><span>🛡️ خلاصه امنیت وردپرس و حملات وب</span><span><?=$wpBadge?> <a href="?tab=vps&sub=wordpress" class="sub-btn">صفحه کامل وردپرس</a></span></h2>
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
  <?php endif; ?>
</section>

<?php elseif ($vps_sub === 'findings'): ?>
<?php
$fSev = (string)($_GET['sev'] ?? 'all');
$fTri = (string)($_GET['triage'] ?? 'all');
$fCat = (string)($_GET['cat'] ?? 'all');
$fQ = trim((string)($_GET['q'] ?? ''));

$filteredFindings = array_values(array_filter($findingsAll, static function ($f) use ($fSev, $fTri, $fCat, $fQ) {
    if ($fSev !== 'all' && ($f['severity'] ?? '') !== $fSev) return false;
    if ($fTri !== 'all' && ($f['triage_status'] ?? 'active') !== $fTri) return false;
    if ($fCat !== 'all' && ($f['category'] ?? '') !== $fCat) return false;
    if ($fQ !== '') {
        $hay = strtolower(($f['id'] ?? '') . ' ' . ($f['title'] ?? '') . ' ' . ($f['detail'] ?? '') . ' ' . ($f['site'] ?? '') . ' ' . ($f['ip'] ?? ''));
        if (strpos($hay, strtolower($fQ)) === false) return false;
    }
    return true;
}));
?>
<section class="card c12">
  <h2><span>🚨 مدیریت یافته‌های امنیتی و تریاژ (Acknowledge / False Positive)</span><span class="mut">کل: <?=count($findingsAll)?> · نمایش: <?=count($filteredFindings)?></span></h2>
  <?php if (!$findingsAll && !$scoreData): ?>
    <div class="prob warn">ساختار یافته‌های جدید (<code>findings</code>) در <code>status.json</code> موجود نیست؛ نسخهٔ جدید <code>collector.py</code> را اجرا کنید.</div>
  <?php else: ?>
    <?php if ($scoreData): ?>
    <div class="kpi kpi6">
      <div><b><?=(int)$scoreData['health_score']?> (<?=e($scoreData['grade'])?>)</b>امتیاز سلامت</div>
      <div><b><?=(int)($scoreData['active_counts']['crit'] ?? 0)?></b>بحرانی فعال</div>
      <div><b><?=(int)($scoreData['active_counts']['high'] ?? 0)?></b>بالا فعال</div>
      <div><b><?=(int)($scoreData['active_counts']['warn'] ?? 0)?></b>هشدار فعال</div>
      <div><b><?=(int)($scoreData['triage_counts']['ack'] ?? 0)?></b>تاییدشده (ACK)</div>
      <div><b><?=(int)($scoreData['triage_counts']['fp'] ?? 0)?></b>مثبت کاذب (FP)</div>
    </div>
    <?php endif; ?>

    <form class="fbar" method="get">
      <input type="hidden" name="tab" value="vps">
      <input type="hidden" name="sub" value="findings">
      <label>شدت:</label>
      <select name="sev">
        <option value="all" <?=$fSev==='all'?'selected':''?>>همه</option>
        <option value="crit" <?=$fSev==='crit'?'selected':''?>>بحرانی (crit)</option>
        <option value="high" <?=$fSev==='high'?'selected':''?>>بالا (high)</option>
        <option value="warn" <?=$fSev==='warn'?'selected':''?>>هشدار (warn)</option>
        <option value="info" <?=$fSev==='info'?'selected':''?>>اطلاع (info)</option>
      </select>
      <label>تریاژ:</label>
      <select name="triage">
        <option value="all" <?=$fTri==='all'?'selected':''?>>همه</option>
        <option value="active" <?=$fTri==='active'?'selected':''?>>فعال</option>
        <option value="ack" <?=$fTri==='ack'?'selected':''?>>تاییدشده (ACK)</option>
        <option value="fp" <?=$fTri==='fp'?'selected':''?>>مثبت کاذب (FP)</option>
      </select>
      <label>دسته:</label>
      <select name="cat">
        <option value="all" <?=$fCat==='all'?'selected':''?>>همه</option>
        <?php foreach (['system','service','network','mail','auth','web','wordpress','supplementary','baseline','correlation'] as $cKey): ?>
          <option value="<?=e($cKey)?>" <?=$fCat===$cKey?'selected':''?>><?=e(catLabel($cKey))?></option>
        <?php endforeach; ?>
      </select>
      <input type="text" name="q" value="<?=e($fQ)?>" placeholder="جستجو در شناسه، IP، دامنه، متن...">
      <button type="submit">اعمال فیلتر</button>
      <a href="?tab=vps&sub=findings" class="sub-btn">پاک‌کردن فیلتر</a>
    </form>

    <?php if (!$filteredFindings): ?>
      <div class="prob good">یافته‌ای با فیلتر انتخاب‌شده وجود ندارد.</div>
    <?php else: ?>
      <table>
        <tr><th>شدت / امتیاز</th><th>شناسه و دسته</th><th>عنوان و جزئیات</th><th>وضعیت تریاژ</th><th>عملیات تریاژ (CSRF)</th></tr>
        <?php foreach ($filteredFindings as $f):
          $fid = (string)($f['id'] ?? '');
          $tSt = (string)($f['triage_status'] ?? 'active');
          $fSevItem = (string)($f['severity'] ?? 'info');
        ?>
        <tr>
          <td>
            <?=pill(sevLabel($fSevItem), sevClass($fSevItem))?>
            <div class="mut">وزن: <?=(int)($f['points'] ?? 0)?></div>
          </td>
          <td>
            <code><?=e($fid)?></code>
            <div class="mut"><?=e(catLabel($f['category'] ?? ''))?><?=!empty($f['site']) ? ' · '.e($f['site']) : ''?><?=!empty($f['ip']) ? ' · '.e($f['ip']) : ''?></div>
          </td>
          <td>
            <b><?=e($f['title'] ?? '')?></b>
            <div class="sub"><?=e($f['detail'] ?? '')?></div>
            <?php if (!empty($f['triage_note'])): ?>
              <div class="prob info">یادداشت: <?=e($f['triage_note'])?></div>
            <?php endif; ?>
          </td>
          <td><?=pill(triageLabel($tSt), $tSt === 'active' ? 'warn' : 'ok')?></td>
          <td>
            <form method="post" class="inline-form">
              <input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>">
              <input type="hidden" name="action" value="triage_set">
              <input type="hidden" name="return_sub" value="findings">
              <input type="hidden" name="finding_id" value="<?=e($fid)?>">
              <select name="triage_status">
                <option value="ack" <?=$tSt==='ack'?'selected':''?>>ACK (تایید)</option>
                <option value="fp" <?=$tSt==='fp'?'selected':''?>>FP (مثبت کاذب)</option>
              </select>
              <select name="expires_hours" title="مدت اعتبار">
                <option value="0">دائمی</option>
                <option value="24">۲۴ ساعت</option>
                <option value="168">۷ روز</option>
                <option value="720">۳۰ روز</option>
              </select>
              <input type="text" name="note" value="<?=e($f['triage_note'] ?? '')?>" placeholder="یادداشت..." style="width:120px">
              <button type="submit" class="btn-sec">ثبت</button>
            </form>
            <?php if ($tSt !== 'active' || isset($activeTriageMap[$fid])): ?>
            <form method="post" style="margin-top:4px">
              <input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>">
              <input type="hidden" name="action" value="triage_delete">
              <input type="hidden" name="return_sub" value="findings">
              <input type="hidden" name="finding_id" value="<?=e($fid)?>">
              <button type="submit" class="btn-del">حذف تریاژ / فعال‌سازی</button>
            </form>
            <?php endif; ?>
          </td>
        </tr>
        <?php endforeach; ?>
      </table>
    <?php endif; ?>
  <?php endif; ?>
</section>

<?php elseif ($vps_sub === 'correlations'): ?>
<section class="card c12">
  <h2>🔗 همبستگی‌های چندبرداره و زنجیره حملات</h2>
  <?php if (!$corrsAll): ?>
    <div class="prob good">هیچ همبستگی بحرانی یا زنجیره حمله هم‌زمانی در این بازه شناسایی نشده است.</div>
  <?php else: ?>
    <table>
      <tr><th>شدت</th><th>نوع</th><th>عنوان و توضیح</th><th>سیگنال‌های هم‌زمان</th><th>هدف / IP</th></tr>
      <?php foreach ($corrsAll as $c): ?>
      <tr>
        <td><?=pill(sevLabel($c['severity'] ?? 'warn'), sevClass($c['severity'] ?? 'warn'))?> (<?=(int)($c['points'] ?? 0)?>)</td>
        <td><code><?=e($c['type'] ?? '')?></code></td>
        <td><b><?=e($c['title'] ?? '')?></b><div class="sub"><?=e($c['detail'] ?? '')?></div></td>
        <td><code><?=e(implode(', ', $c['signals'] ?? []))?></code></td>
        <td><code><?=e($c['ip'] ?: ($c['site'] ?: '—'))?></code></td>
      </tr>
      <?php endforeach; ?>
    </table>
  <?php endif; ?>
</section>

<section class="card c6">
  <h2>🕵️ حملات SSH (۲۴ ساعت)</h2>
  <div class="kpi">
    <div><b><?=(int)($d['ssh']['fail_24h'] ?? 0)?></b>تلاش ناموفق SSH</div>
    <div><b><?=(int)($suppData['auth_audit']['ssh_accepted_24h'] ?? 0)?></b>ورود موفق SSH</div>
    <div><b><?=(int)($d['f2b']['current'] ?? 0)?></b>مسدود فعلی f2b</div>
  </div>
  <table>
    <tr><th>IP مبدأ</th><th>تلاش ناموفق</th><th>وضعیت Fail2ban</th></tr>
    <?php foreach (($d['ssh']['top_src'] ?? []) as [$ip, $cnt]): ?>
      <tr>
        <td><code><?=e($ip)?></code></td>
        <td><b><?=(int)$cnt?></b></td>
        <td><?=isset($f2bSet[$ip]) ? pill('مسدود', 'ok') : pill('آزاد', 'warn')?></td>
      </tr>
    <?php endforeach; ?>
  </table>
  <p class="sub">کاربران هدف:</p>
  <div><?php foreach(($d['ssh']['top_users'] ?? []) as [$u,$n]) echo pill("$u ($n)",'warn'); ?></div>
</section>

<section class="card c6">
  <h2>🌐 ۱۰ IP مهاجم برتر وب (تجمیعی)</h2>
  <?php if ($webTopIps): ?>
    <table>
      <tr><th>IP</th><th>تعداد حملات</th><th>وضعیت Fail2ban</th></tr>
      <?php foreach ($webTopIps as $ip => $cnt): ?>
        <tr>
          <td><code><?=e($ip)?></code></td>
          <td><b><?=(int)$cnt?></b></td>
          <td><?=isset($f2bSet[$ip]) ? pill('مسدود', 'ok') : pill('آزاد', 'warn')?></td>
        </tr>
      <?php endforeach; ?>
    </table>
  <?php else: ?>
    <p class="mut">موردی ثبت نشده است.</p>
  <?php endif; ?>
</section>

<section class="card c12">
  <h2>⚔️ حملات XML-RPC، اسکن‌ها و حملات کور (۲۰ هزار درخواست آخر)</h2>
  <div class="tag-list" style="margin-bottom:8px">
    <?=pill('Blind SQLi: ' . (int)($atkTot['blind_sqli'] ?? 0), ((int)($atkTot['blind_sqli'] ?? 0) > 0 ? 'bad' : 'ok'))?>
    <?=pill('Blind RCE: ' . (int)($atkTot['blind_rce'] ?? 0), ((int)($atkTot['blind_rce'] ?? 0) > 0 ? 'bad' : 'ok'))?>
    <?=pill('LFI / Traversal: ' . (int)($atkTot['lfi_traversal'] ?? 0), ((int)($atkTot['lfi_traversal'] ?? 0) > 0 ? 'warn' : 'ok'))?>
    <?=pill('SSRF/XXE/Log4Shell: ' . (int)($atkTot['ssrf_xxe_ssti'] ?? 0), ((int)($atkTot['ssrf_xxe_ssti'] ?? 0) > 0 ? 'bad' : 'ok'))?>
    <?=pill('XSS: ' . (int)($atkTot['xss'] ?? 0), ((int)($atkTot['xss'] ?? 0) > 0 ? 'warn' : 'ok'))?>
    <?=pill('اسکنر UA: ' . (int)($atkTot['scanner_ua'] ?? 0), ((int)($atkTot['scanner_ua'] ?? 0) > 0 ? 'warn' : 'ok'))?>
    <?=pill('فایل حساس: ' . (int)($atkTot['sensitive_probes'] ?? 0), ((int)($atkTot['sensitive_probes'] ?? 0) > 0 ? 'warn' : 'ok'))?>
    <?=pill('پویش وب‌شل: ' . (int)($atkTot['webshell_probes'] ?? 0), ((int)($atkTot['webshell_probes'] ?? 0) > 0 ? 'warn' : 'ok'))?>
  </div>
  <?php if ($recentAtk): ?>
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
  <?php else: ?>
    <p class="sub">رخدادی در لاگ اخیر ثبت نشده است.</p>
  <?php endif; ?>
</section>

<?php elseif ($vps_sub === 'wordpress'): ?>
<section class="card c12">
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
        <?php endif; ?>
      </div>

      <div class="wp-box">
        <h3>⚔️ حملات به تفکیک سایت</h3>
        <?php if ($atkBySite): ?>
          <table>
            <tr><th>سایت</th><th>XML-RPC (POST/200)</th><th>ورود / Enum / Cron</th><th>اسکن و کشف</th><th>حملات کور</th><th>۲۰۰ مشکوک</th></tr>
            <?php foreach ($atkBySite as $dom => $st): ?>
              <tr>
                <td><code><?=e($dom)?></code></td>
                <td><bdi><?=(int)($st['xmlrpc'] ?? 0)?></bdi> (<bdi><?=(int)($st['xmlrpc_post'] ?? 0)?></bdi> / <bdi><?=(int)($st['xmlrpc_200'] ?? 0)?></bdi>)</td>
                <td><bdi><?=(int)($st['wp_login'] ?? 0)?></bdi> / <bdi><?=(int)($st['user_enum'] ?? 0)?></bdi> / <bdi><?=(int)($st['wp_cron'] ?? 0)?></bdi></td>
                <td><bdi><?=(int)($st['scans'] ?? 0)?></bdi> (<bdi><?=(int)($st['dir_brute_ips'] ?? 0)?></bdi> IP)</td>
                <td><bdi><?=(int)($st['blind_attacks'] ?? 0)?></bdi></td>
                <td><?=(int)($st['suspicious_200'] ?? 0) > 0 ? pill((string)$st['suspicious_200'], 'bad') : '0'?></td>
              </tr>
            <?php endforeach; ?>
          </table>
        <?php else: ?>
          <p class="sub">لاگ دسترسی سایت‌ها یافت نشد یا درخواست ثبت نشده است.</p>
        <?php endif; ?>

        <?php if ($topAtkIps): ?>
          <h3>مهاجمان و اسکنرهای پرتکرار</h3>
          <table>
            <tr><th>IP</th><th>سایت</th><th>تعداد</th><th>نوع حملات</th><th>وضعیت Fail2ban</th></tr>
            <?php foreach ($topAtkIps as $atk):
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
        <?php endif; ?>
      </div>
    </div>
  <?php endif; ?>
</section>

<?php elseif ($vps_sub === 'system'): ?>
<section class="card c6">
  <h2>🔐 حسابرسی احراز هویت و پایداری سیستم</h2>
  <?php if (!$suppData): ?>
    <div class="prob warn">داده‌های پایش تکمیلی (<code>supplementary</code>) در <code>status.json</code> وجود ندارد.</div>
  <?php else:
    $authA = $suppData['auth_audit'] ?? [];
    $pers = $suppData['persistence'] ?? [];
  ?>
    <div class="kpi kpi4">
      <div><b><?=count($authA['uid0_users'] ?? [])?></b>کاربر UID=0</div>
      <div><b><?=(int)($authA['ssh_accepted_24h'] ?? 0)?></b>ورود موفق SSH</div>
      <div><b><?=(int)($authA['sudo_commands_24h'] ?? 0)?></b>دستور sudo (24h)</div>
      <div><b><?=(int)($authA['active_sessions_count'] ?? 0)?></b>نشست فعال (who)</div>
    </div>
    <p class="sub">کاربران با UID=0: <code><?=e(implode(', ', $authA['uid0_users'] ?? ['root']))?></code></p>
    <?php if (!empty($authA['sensitive_files_modified_24h'])): ?>
      <div class="prob warn">تغییر فایل‌های حساس در ۲۴ ساعت اخیر: <code><?=e(implode(', ', $authA['sensitive_files_modified_24h']))?></code></div>
    <?php endif; ?>
    <?php if (!empty($authA['active_sessions'])): ?>
      <p class="sub">نشست‌های فعال:</p>
      <?php foreach ($authA['active_sessions'] as $ses): ?><div><code><?=e($ses)?></code></div><?php endforeach; ?>
    <?php endif; ?>
    <hr style="border:none;border-top:1px solid #eef1f5;margin:8px 0">
    <div class="tag-list">
      <?=pill('OOM 24h: '.(int)($pers['oom_24h'] ?? 0), ((int)($pers['oom_24h'] ?? 0) > 0 ? 'bad' : 'ok'))?>
      <?=pill('سرویس failed: '.count($pers['failed_units'] ?? []), (count($pers['failed_units'] ?? []) > 0 ? 'warn' : 'ok'))?>
      <?=pill('نیاز به Reboot: '.(!empty($pers['reboot_required']) ? 'بله' : 'خیر'), (!empty($pers['reboot_required']) ? 'warn' : 'ok'))?>
      <?=pill('آپدیت امنیتی: '.(int)($pers['security_updates'] ?? 0).' / کل: '.(int)($pers['pending_updates'] ?? 0), ((int)($pers['security_updates'] ?? 0) > 0 ? 'warn' : 'ok'))?>
    </div>
    <?php if (!empty($pers['failed_units'])): ?>
      <p class="sub">سرویس‌های failed: <code><?=e(implode(', ', $pers['failed_units']))?></code></p>
    <?php endif; ?>
    <?php if (!empty($pers['recent_cron_files'])): ?>
      <p class="sub">فایل‌های Cron تغییریافته در ۲۴ ساعت اخیر: <code><?=e(implode(', ', $pers['recent_cron_files']))?></code></p>
    <?php endif; ?>
  <?php endif; ?>
</section>

<section class="card c6">
  <h2>🌐 وضعیت سوکت‌های شبکه، Inode و گواهی SSL</h2>
  <?php if (!$suppData): ?>
    <p class="sub">داده‌های تکمیلی موجود نیست.</p>
  <?php else:
    $net = $suppData['network'] ?? [];
  ?>
    <div class="kpi kpi4">
      <div><b><?=(int)($net['established'] ?? 0)?></b>ESTABLISHED</div>
      <div><b><?=(int)($net['syn_recv'] ?? 0)?></b>SYN-RECV</div>
      <div><b><?=(int)($net['time_wait'] ?? 0)?></b>TIME-WAIT</div>
      <div><b><?=(int)($net['close_wait'] ?? 0)?></b>CLOSE-WAIT</div>
    </div>
    <?php if (!empty($net['top_remote_ips'])): ?>
      <h3>پراتصال‌ترین IPهای ریموت (TCP)</h3>
      <table>
        <tr><th>IP</th><th>تعداد سوکت</th></tr>
        <?php foreach ($net['top_remote_ips'] as [$rip, $rcnt]): ?>
          <tr><td><code><?=e($rip)?></code></td><td><?=(int)$rcnt?></td></tr>
        <?php endforeach; ?>
      </table>
    <?php endif; ?>
    <h3>مصرف Inode دیسک</h3>
    <table>
      <tr><th>مسیر</th><th>مصرف‌شده</th><th>درصد</th></tr>
      <?php foreach (($suppData['disk_inodes'] ?? []) as $in): ?>
        <tr><td><code><?=e($in['mount'] ?? '')?></code></td><td><?=(int)($in['inodes_used'] ?? 0)?> / <?=(int)($in['inodes_total'] ?? 0)?></td><td><?=pill(($in['inodes_pct'] ?? 0).'%', ((float)($in['inodes_pct'] ?? 0) >= 85 ? 'bad' : 'ok'))?></td></tr>
      <?php endforeach; ?>
    </table>
    <h3>گواهی‌های SSL</h3>
    <?php if (empty($suppData['ssl_certs'])): ?>
      <p class="sub">گواهی SSL قابل خواندن یافت نشد.</p>
    <?php else: ?>
      <table>
        <tr><th>دامنه</th><th>انقضا</th><th>روز باقی‌مانده</th></tr>
        <?php foreach ($suppData['ssl_certs'] as $sc): ?>
          <tr>
            <td><code><?=e($sc['domain'] ?? '')?></code></td>
            <td><bdi><?=e($sc['not_after'] ?? '')?></bdi></td>
            <td><?=pill((int)($sc['days_left'] ?? 0) . ' روز', ($sc['status'] ?? 'ok') === 'crit' ? 'bad' : (($sc['status'] ?? 'ok') === 'warn' ? 'warn' : 'ok'))?></td>
          </tr>
        <?php endforeach; ?>
      </table>
    <?php endif; ?>
  <?php endif; ?>
</section>

<section class="card c6">
  <h2>🔥 فایروال و تمام پورت‌های عمومی</h2>
  <p>ufw: <?=pill($d['ufw']['status'] ?? '-', $ufwOk ? 'ok' : 'bad')?></p>
  <table>
    <?php foreach(($d['ufw']['rules'] ?? []) as $r) echo "<tr><td><code>".e(preg_replace('/\s+/',' ',$r))."</code></td></tr>"; ?>
  </table>
  <p class="sub">پورت‌های باز روی رابط عمومی:</p>
  <code><?=e(implode('  ', $d['ports'] ?? []))?></code>
</section>

<section class="card c6">
  <h2>🧩 سرویس‌ها و Fail2ban</h2>
  <div><?php foreach(($d['services'] ?? []) as $s=>$st){ $c = $st==='active'?'ok':($st==='inactive'?'warn':'bad'); echo pill("$s • $st", $c); } ?></div>
  <p class="sub">IPهای بلاک‌شده در Fail2ban (فعلی: <?=(int)($d['f2b']['current'] ?? 0)?> / کل: <?=(int)($d['f2b']['total'] ?? 0)?>):</p>
  <div><?php foreach(($d['f2b']['ips'] ?? []) as $i) echo pill($i,'bad'); if(empty($d['f2b']['ips'])) echo "<span class='mut'>هیچ‌کدام</span>"; ?></div>
</section>

<?php elseif ($vps_sub === 'baseline'): ?>
<section class="card c6">
  <h2>📏 مدیریت Baseline (دستی / خودکار)</h2>
  <?php if (!$baseData): ?>
    <div class="prob warn">داده‌های Baseline در <code>status.json</code> وجود ندارد؛ پس از اجرای نسخهٔ جدید <code>collector.py</code> فعال می‌شود.</div>
  <?php else:
    $bMode = $baseData['mode'] ?? 'initializing';
    $bDrifts = $baseData['drifts'] ?? [];
    $exp = $baseData['expected'] ?? [];
    $curB = $baseData['current'] ?? [];
    $th = $liveBaseline['thresholds'] ?? ($exp['thresholds'] ?? [
        'ram_pct_max' => 85, 'swap_pct_max' => 50, 'load_1_max' => max(2, round(($d['cpus'] ?? 1) * 1.5, 1)),
        'mail_queue_max' => 50, 'ssh_fail_max' => 500, 'web_post_max' => 400
    ]);
  ?>
    <p>
      حالت فعلی در گزارش: <?=pill($bMode === 'manual' ? 'Baseline دستی فعال' : ($bMode === 'auto' ? 'Baseline خودکار ۷روزه' : 'در حال جمع‌آوری نمونه اولیه'), $bMode === 'manual' ? 'ok' : 'info')?>
      <?php if ($liveBaseline): ?>
        <?=pill('فایل دستی موجود است (ذخیره: '.date('Y-m-d H:i', (int)($liveBaseline['saved_at'] ?? time())).')', 'ok')?>
      <?php endif; ?>
    </p>
    <div class="inline-form" style="margin-bottom:10px">
      <form method="post">
        <input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>">
        <input type="hidden" name="action" value="baseline_snapshot">
        <input type="hidden" name="return_sub" value="baseline">
        <button type="submit" class="btn-prim">📸 ثبت وضعیت فعلی به‌عنوان Baseline دستی</button>
      </form>
      <?php if ($liveBaseline): ?>
      <form method="post">
        <input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>">
        <input type="hidden" name="action" value="baseline_clear">
        <input type="hidden" name="return_sub" value="baseline">
        <button type="submit" class="btn-del">🗑️ حذف Baseline دستی</button>
      </form>
      <?php endif; ?>
    </div>

    <h3>تنظیم آستانه‌های Baseline دستی</h3>
    <form method="post" class="grid2">
      <input type="hidden" name="csrf_token" value="<?=e($csrfToken)?>">
      <input type="hidden" name="action" value="baseline_thresholds">
      <input type="hidden" name="return_sub" value="baseline">
      <div><label>سقف RAM (%): </label><input type="number" step="0.5" name="ram_pct_max" value="<?=e($th['ram_pct_max'] ?? 85)?>" style="width:90px"></div>
      <div><label>سقف Swap (%): </label><input type="number" step="0.5" name="swap_pct_max" value="<?=e($th['swap_pct_max'] ?? 50)?>" style="width:90px"></div>
      <div><label>سقف Load 1m: </label><input type="number" step="0.1" name="load_1_max" value="<?=e($th['load_1_max'] ?? 4)?>" style="width:90px"></div>
      <div><label>سقف صف ایمیل: </label><input type="number" name="mail_queue_max" value="<?=e($th['mail_queue_max'] ?? 50)?>" style="width:90px"></div>
      <div><label>سقف SSH Fail 24h: </label><input type="number" name="ssh_fail_max" value="<?=e($th['ssh_fail_max'] ?? 500)?>" style="width:90px"></div>
      <div><label>سقف Web POST: </label><input type="number" name="web_post_max" value="<?=e($th['web_post_max'] ?? 400)?>" style="width:90px"></div>
      <div style="grid-column:1/-1"><button type="submit" class="btn-sec">💾 ذخیره آستانه‌ها</button></div>
    </form>

    <h3>انحرافات فعلی از Baseline (<?=count($bDrifts)?>)</h3>
    <?php if (!$bDrifts): ?>
      <div class="prob good">هیچ انحرافی نسبت به Baseline شناسایی نشد.</div>
    <?php else: ?>
      <table>
        <tr><th>شدت</th><th>شاخص</th><th>مورد انتظار</th><th>فعلی</th><th>پیام</th></tr>
        <?php foreach ($bDrifts as $dr): ?>
          <tr>
            <td><?=pill(sevLabel($dr['severity'] ?? 'warn'), sevClass($dr['severity'] ?? 'warn'))?></td>
            <td><code><?=e($dr['metric'] ?? '')?></code></td>
            <td><code><?=e($dr['expected'] ?? '')?></code></td>
            <td><code><?=e($dr['actual'] ?? '')?></code></td>
            <td><?=e($dr['message'] ?? '')?></td>
          </tr>
        <?php endforeach; ?>
      </table>
    <?php endif; ?>
  <?php endif; ?>
</section>

<section class="card c6">
  <h2>🗄️ خلاصه تاریخچه SQLite و تغییرات اخیر رخدادها</h2>
  <?php if (!$histSum): ?>
    <div class="prob warn">تاریخچه SQLite در <code>status.json</code> ثبت نشده است.</div>
  <?php else: ?>
    <div class="kpi kpi4">
      <div><b><?=(int)($histSum['samples_24h'] ?? 0)?></b>نمونه ۲۴ساعت</div>
      <div><b><?=e($histSum['avg_health_24h'] ?? 100)?></b>میانگین سلامت ۲۴h</div>
      <div><b><?=(int)($histSum['min_health_24h'] ?? 100)?></b>کمینه سلامت ۲۴h</div>
      <div><b><?=(int)($histSum['samples_7d'] ?? 0)?></b>نمونه ۷روز</div>
    </div>
    <p class="sub">
      میانگین RAM (24h): <b><?=e($histSum['avg_ram_24h'] ?? 0)?>%</b> (حداکثر <?=e($histSum['max_ram_24h'] ?? 0)?>%) ·
      میانگین CPU (24h): <b><?=e($histSum['avg_cpu_24h'] ?? 0)?>%</b> (حداکثر Load: <?=e($histSum['max_load_24h'] ?? 0)?>) ·
      میانگین سلامت ۷ روز: <b><?=e($histSum['avg_health_7d'] ?? 100)?></b>
    </p>
    <h3>آخرین رخدادهای ثبت‌شده در تاریخچه SQLite</h3>
    <?php $evTrans = $histSum['recent_event_transitions'] ?? []; ?>
    <?php if (!$evTrans): ?>
      <p class="sub">هنوز تغییری در جدول رخدادها ثبت نشده است.</p>
    <?php else: ?>
      <div class="wp-scroll" style="max-height:320px">
        <table>
          <tr><th>زمان</th><th>شناسه</th><th>شدت</th><th>تریاژ</th><th>عنوان</th></tr>
          <?php foreach ($evTrans as $et): ?>
            <tr>
              <td><bdi><?=date('m-d H:i', (int)($et['ts'] ?? 0))?></bdi></td>
              <td><code><?=e($et['finding_id'] ?? '')?></code></td>
              <td><?=pill(sevLabel($et['severity'] ?? 'info'), sevClass($et['severity'] ?? 'info'))?></td>
              <td><?=e($et['triage_status'] ?? 'active')?></td>
              <td><?=e($et['title'] ?? '')?></td>
            </tr>
          <?php endforeach; ?>
        </table>
      </div>
    <?php endif; ?>
  <?php endif; ?>
</section>

<?php elseif ($vps_sub === 'params'): ?>
<?php
$pCat = (string)($_GET['pcat'] ?? 'all');
$pQ = trim((string)($_GET['pq'] ?? ''));
$reg = getParameterRegistry();
$findingsByPrefix = [];
foreach ($findingsAll as $f) {
    $findingsByPrefix[(string)($f['id'] ?? '')] = $f;
}
$filteredReg = array_values(array_filter($reg, static function ($r) use ($pCat, $pQ) {
    if ($pCat !== 'all' && $r['cat'] !== $pCat) return false;
    if ($pQ !== '') {
        $hay = strtolower($r['id'] . ' ' . $r['title'] . ' ' . $r['rule']);
        if (strpos($hay, strtolower($pQ)) === false) return false;
    }
    return true;
}));
?>
<section class="card c12">
  <h2><span>🎛️ رجیستری پارامترها و منطق پایش امنیتی</span><span class="mut">تعداد پارامترها: <?=count($filteredReg)?></span></h2>
  <form class="fbar" method="get">
    <input type="hidden" name="tab" value="vps">
    <input type="hidden" name="sub" value="params">
    <label>دسته:</label>
    <select name="pcat">
      <option value="all" <?=$pCat==='all'?'selected':''?>>همه دسته‌ها</option>
      <?php foreach (['system','service','network','mail','auth','web','wordpress','supplementary','baseline','correlation'] as $cKey): ?>
        <option value="<?=e($cKey)?>" <?=$pCat===$cKey?'selected':''?>><?=e(catLabel($cKey))?></option>
      <?php endforeach; ?>
    </select>
    <input type="text" name="pq" value="<?=e($pQ)?>" placeholder="جستجو در نام پارامتر یا آستانه...">
    <button type="submit">فیلتر</button>
    <a href="?tab=vps&sub=params" class="sub-btn">بازنشانی</a>
  </form>
  <table>
    <tr><th>شناسه پارامتر</th><th>دسته</th><th>شدت</th><th>وزن ریسک</th><th>عنوان</th><th>قانون / آستانه</th><th>وضعیت فعلی</th></tr>
    <?php foreach ($filteredReg as $r):
      $prefix = rtrim($r['id'], '*');
      $matched = 0;
      foreach ($findingsAll as $f) {
          $fid = (string)($f['id'] ?? '');
          if ($fid === $r['id'] || ($prefix !== $r['id'] && strpos($fid, $prefix) === 0)) {
              if (($f['triage_status'] ?? 'active') === 'active') $matched++;
          }
      }
    ?>
    <tr>
      <td><code><?=e($r['id'])?></code></td>
      <td><?=e(catLabel($r['cat']))?></td>
      <td><code><?=e($r['sev'])?></code></td>
      <td><b><?=e($r['pts'])?></b></td>
      <td><?=e($r['title'])?></td>
      <td class="sub"><?=e($r['rule'])?></td>
      <td>
        <?php if ($matched > 0): ?>
          <a href="?tab=vps&sub=findings&cat=<?=urlencode($r['cat'])?>" style="text-decoration:none"><?=pill($matched . ' یافته فعال', 'bad')?></a>
        <?php else: ?>
          <?=pill('عادی', 'ok')?>
        <?php endif; ?>
      </td>
    </tr>
    <?php endforeach; ?>
  </table>
</section>
<?php endif; ?>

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
      $ifRows[] = [$name, $p[3] ? 'غیرفعال' : ($p[2] ? 'در حال کار' : 'بدون لینک / متوقف'), $volume($p[0]), $volume($p[1]), $s ? $rate($s[0]) : '', $s ? $rate($s[1]) : ''];
    }
    $table(['رابط','وضعیت در آخرین گزارش','دریافت تجمعی','ارسال تجمعی','نرخ دریافت','نرخ ارسال'], $ifRows); ?>
  </section>
  <section class="card c8" style="display:flex;flex-direction:column;overflow:hidden">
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
