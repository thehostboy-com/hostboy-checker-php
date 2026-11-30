<?php
declare(strict_types=1);

header('Cache-Control: no-store, max-age=0');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'none'; img-src https://thehostboy.com; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

$privateDir = __DIR__ . '/.hostboy-private';
define('HOSTBOY_CHECKER_BOOTSTRAP', true);
$configPath = $privateDir . '/config.php';
if (!is_file($configPath) || !is_readable($configPath)) {
    http_response_code(503);
    exit('Checker setup is incomplete.');
}
$config = require $configPath;
$configDefaults = [
    'mode' => 'form', 'cooldownSeconds' => 60, 'reportUrl' => '', 'checkerKey' => '',
    'provider' => 'Hosting provider', 'plan' => 'Plan', 'region' => 'Not disclosed',
    'configuration' => 'PHP web runtime', 'brand' => 'TheHostBoy',
    'mysql' => ['enabled' => false, 'host' => '', 'port' => 3306, 'database' => '', 'username' => '', 'password' => '', 'connectTimeoutSeconds' => 5, 'readTimeoutSeconds' => 5],
];
if (!is_array($config)) $config = [];
$config = array_merge($configDefaults, $config);
$mysqlConfig = is_array($config['mysql']) ? array_merge($configDefaults['mysql'], $config['mysql']) : null;
$endpoint = parse_url((string) $config['reportUrl']);
if (!in_array($config['mode'], ['form', 'auto'], true) || !is_int($config['cooldownSeconds']) || $config['cooldownSeconds'] < 60 || $config['cooldownSeconds'] > 86400 ||
    !is_array($endpoint) || ($endpoint['scheme'] ?? '') !== 'https' || empty($endpoint['host']) || isset($endpoint['user']) || isset($endpoint['pass']) || isset($endpoint['fragment']) ||
    !is_string($config['checkerKey']) || strlen($config['checkerKey']) < 32 || $mysqlConfig === null || !is_bool($mysqlConfig['enabled'])) {
    http_response_code(503);
    exit('Checker configuration is invalid.');
}
if ($mysqlConfig['enabled'] &&
    (!is_string($mysqlConfig['host']) || $mysqlConfig['host'] === '' || strlen($mysqlConfig['host']) > 253 || !preg_match('/^[A-Za-z0-9.-]+$/', $mysqlConfig['host']) ||
        !is_string($mysqlConfig['database']) || $mysqlConfig['database'] === '' || strlen($mysqlConfig['database']) > 64 ||
        !is_string($mysqlConfig['username']) || $mysqlConfig['username'] === '' || strlen($mysqlConfig['username']) > 64 ||
        !is_string($mysqlConfig['password']) || $mysqlConfig['password'] === '' || strlen($mysqlConfig['password']) > 255 ||
        !is_int($mysqlConfig['port']) || $mysqlConfig['port'] < 1 || $mysqlConfig['port'] > 65535 ||
        !is_int($mysqlConfig['connectTimeoutSeconds']) || $mysqlConfig['connectTimeoutSeconds'] < 1 || $mysqlConfig['connectTimeoutSeconds'] > 15 ||
        !is_int($mysqlConfig['readTimeoutSeconds']) || $mysqlConfig['readTimeoutSeconds'] < 1 || $mysqlConfig['readTimeoutSeconds'] > 15)) {
    http_response_code(503);
    exit('Checker configuration is invalid.');
}

if (!is_file($privateDir . '/.htaccess') || !is_dir($privateDir)) {
    http_response_code(503);
    exit('Private checker storage is not protected.');
}
$statePath = $privateDir . '/index-state.json';
$lockPath = $privateDir . '/index-run.lock';
$lastRun = static function () use ($statePath): array {
    $data = @file_get_contents($statePath);
    $state = is_string($data) ? json_decode($data, true) : null;
    return is_array($state) ? $state : [];
};
$saveState = static function (array $state) use ($privateDir, $statePath): bool {
    $encoded = json_encode($state, JSON_THROW_ON_ERROR);
    $temporary = @tempnam($privateDir, '.state-');
    if ($temporary === false) return false;
    try {
        $written = @file_put_contents($temporary, $encoded, LOCK_EX);
        if ($written !== strlen($encoded)) return false;
        @chmod($temporary, 0600);
        return @rename($temporary, $statePath);
    } finally {
        if (is_file($temporary)) @unlink($temporary);
    }
};
$escape = static fn(mixed $value): string => htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$message = '';
$runMetrics = null;
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method !== 'GET' && $method !== 'POST') {
    header('Allow: GET, POST');
    http_response_code(405);
    exit('Method not allowed.');
}
$shouldRun = $config['mode'] === 'auto' ? $method === 'GET' : $method === 'POST';

function memoryLimitBytes(): ?int
{
    $limit = ini_get('memory_limit');
    if (!preg_match('/^(\d+)\s*([KMG]?)$/i', (string) $limit, $parts)) return null;
    return (int) $parts[1] * ['' => 1, 'K' => 1024, 'M' => 1048576, 'G' => 1073741824][strtoupper($parts[2])];
}

function mysqlCheck(array $settings): array
{
    if (!$settings['enabled']) return ['mysqlStatus' => 'disabled', 'mysqlQueryMs' => null];
    if (!extension_loaded('mysqli')) return ['mysqlStatus' => 'unavailable', 'mysqlQueryMs' => null];

    $started = hrtime(true);
    $connection = null;
    try {
        mysqli_report(MYSQLI_REPORT_OFF);
        $connection = mysqli_init();
        if ($connection === false) throw new RuntimeException('MySQL client unavailable');
        if (!$connection->options(MYSQLI_OPT_CONNECT_TIMEOUT, $settings['connectTimeoutSeconds']) ||
            !$connection->options(MYSQLI_OPT_READ_TIMEOUT, $settings['readTimeoutSeconds'])) {
            throw new RuntimeException('MySQL timeouts unavailable');
        }
        if (!$connection->real_connect($settings['host'], $settings['username'], $settings['password'], $settings['database'], $settings['port'])) {
            throw new RuntimeException('MySQL connection failed');
        }
        $result = $connection->query('SELECT 1');
        if ($result === false) throw new RuntimeException('MySQL probe failed');
        $row = $result->fetch_row();
        $result->free();
        if (!is_array($row) || (string) ($row[0] ?? '') !== '1') throw new RuntimeException('MySQL probe failed');
        return ['mysqlStatus' => 'connected', 'mysqlQueryMs' => (hrtime(true) - $started) / 1000000];
    } catch (Throwable $error) {
        return ['mysqlStatus' => 'failed', 'mysqlQueryMs' => (hrtime(true) - $started) / 1000000];
    } finally {
        if ($connection instanceof mysqli) $connection->close();
    }
}

function reserveWebActions(string $reportUrl, string $key, array $requested): array
{
    if (!$requested) return [null, []];
    $actionUrl = preg_replace('~/reports$~', '/actions', $reportUrl);
    if (!is_string($actionUrl) || $actionUrl === $reportUrl) return [null, []];
    $context = stream_context_create(['http' => [
        'method' => 'POST',
        'header' => "Authorization: Bearer {$key}\r\nContent-Type: application/json\r\n",
        'content' => json_encode(['actions' => array_values($requested)], JSON_THROW_ON_ERROR),
        'timeout' => 10, 'follow_location' => 0, 'ignore_errors' => true,
    ]]);
    $response = @file_get_contents($actionUrl, false, $context);
    $headers = $http_response_header ?? [];
    if (!preg_match('/^HTTP\/\S+ 200\b/', $headers[0] ?? '') || !is_string($response) || strlen($response) > 4096) return [null, []];
    $reservation = json_decode($response, true);
    if (!is_array($reservation) || !is_array($reservation['allowedActions'] ?? null)) return [null, []];
    return [is_string($reservation['reservationId'] ?? null) ? $reservation['reservationId'] : null, $reservation['allowedActions']];
}

if ($shouldRun) {
    $lock = @fopen($lockPath, 'c+');
    if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
        if (is_resource($lock)) fclose($lock);
        $message = 'A check is already running. Please wait and refresh.';
    } else {
        $state = $lastRun();
        $lastStarted = (int) ($state['startedAt'] ?? 0);
        $remaining = $config['cooldownSeconds'] - (time() - $lastStarted);
        if ($lastStarted > 0 && $remaining > 0) {
            $message = 'A check ran recently. Try again in ' . $remaining . ' seconds.';
        } else {
            $actionSchedule = is_array($state['actionSchedule'] ?? null) ? $state['actionSchedule'] : [];
            $now = time();
            $actionsDue = [];
            if ($now - (int) ($actionSchedule['compression1MiB'] ?? 0) >= 3600) $actionsDue['compression1MiB'] = $now;
            if ($now - (int) ($actionSchedule['fileIo4MiB'] ?? 0) >= 21600) $actionsDue['fileIo4MiB'] = $now;
            if ($mysqlConfig['enabled'] && $now - (int) ($actionSchedule['mysql'] ?? 0) >= 3600) $actionsDue['mysql'] = $now;
            $state = ['startedAt' => $now, 'status' => 'running', 'actionSchedule' => $actionSchedule];
            if (!$saveState($state)) {
                $message = 'The check could not start because its rate-limit state is unavailable.';
            } else try {
                $block = str_repeat('a', 1048576);
                $start = hrtime(true);
                for ($i = 0; $i < 32; $i++) hash('sha256', $block, true);
                $hashMs = (hrtime(true) - $start) / 1000000;
                $diskMs = null;
                $tmpFile = @tempnam(sys_get_temp_dir(), 'hostboy-');
                if ($tmpFile !== false) {
                    try {
                        $start = hrtime(true);
                        if (@file_put_contents($tmpFile, $block) === strlen($block) && @file_get_contents($tmpFile) !== false) $diskMs = (hrtime(true) - $start) / 1000000;
                    } finally { @unlink($tmpFile); }
                }
                [$actionReservationId, $allowedActions] = reserveWebActions($config['reportUrl'], $config['checkerKey'], array_keys($actionsDue));
                $actionsDue = array_intersect_key($actionsDue, array_flip($allowedActions));
                $actionSchedule = array_merge($actionSchedule, $actionsDue);
                $actions = [];
                if (in_array('compression1MiB', $allowedActions, true) && function_exists('gzencode')) {
                    $sample = str_repeat('a', 1048576);
                    $start = hrtime(true);
                    $compressed = @gzencode($sample, 6, FORCE_GZIP);
                    $duration = (hrtime(true) - $start) / 1000000;
                    if (is_string($compressed)) $actions['compression1MiB'] = ['durationMs' => $duration, 'inputBytes' => strlen($sample), 'outputBytes' => strlen($compressed)];
                }
                if (in_array('fileIo4MiB', $allowedActions, true)) {
                    $tmpAction = @tempnam(sys_get_temp_dir(), 'hostboy-action-');
                    if ($tmpAction !== false) {
                        try {
                            $handle = @fopen($tmpAction, 'wb+');
                            if ($handle !== false) {
                                try {
                                    $chunk = str_repeat('a', 65536);
                                    $complete = true;
                                    $start = hrtime(true);
                                    for ($i = 0; $i < 64; $i++) {
                                        if (@fwrite($handle, $chunk) !== strlen($chunk)) { $complete = false; break; }
                                    }
                                    $writeMs = (hrtime(true) - $start) / 1000000;
                                    if (!@rewind($handle)) $complete = false;
                                    $start = hrtime(true);
                                    $readBytes = 0;
                                    while ($complete && !feof($handle)) {
                                        $part = @fread($handle, 65536);
                                        if (!is_string($part) || $part === '') { if (!feof($handle)) $complete = false; break; }
                                        $readBytes += strlen($part);
                                    }
                                    $readMs = (hrtime(true) - $start) / 1000000;
                                } finally { fclose($handle); }
                                if ($complete && $readBytes === 4194304) {
                                    $actions['fileIo4MiB'] = ['writeMs' => $writeMs, 'readMs' => $readMs, 'bytes' => $readBytes];
                                }
                            }
                        } finally { @unlink($tmpAction); }
                    }
                }
                $mysqlMetrics = ['mysqlStatus' => $mysqlConfig['enabled'] ? null : 'disabled', 'mysqlQueryMs' => null];
                if ($mysqlConfig['enabled'] && in_array('mysql', $allowedActions, true)) {
                    $mysqlMetrics = mysqlCheck($mysqlConfig);
                    $actions['mysql'] = ['status' => $mysqlMetrics['mysqlStatus'], 'queryMs' => $mysqlMetrics['mysqlQueryMs']];
                }
                $requestId = bin2hex(random_bytes(16));
                $payload = json_encode([
                    'runtime' => 'php', 'schemaVersion' => 1,
                    'version' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION,
                    'suite' => 'hostboy-v1', 'requestId' => $requestId, 'hashMs' => $hashMs,
                    'diskMs' => $diskMs, 'memoryLimitBytes' => memoryLimitBytes(), 'availableParallelism' => null,
                    'mysqlStatus' => $mysqlMetrics['mysqlStatus'], 'mysqlQueryMs' => $mysqlMetrics['mysqlQueryMs'],
                    'actionReservationId' => $actionReservationId, 'actions' => $actions,
                ], JSON_THROW_ON_ERROR);
                $context = stream_context_create(['http' => [
                    'method' => 'POST',
                    'header' => "Authorization: Bearer {$config['checkerKey']}\r\nContent-Type: application/json\r\n",
                    'content' => $payload, 'timeout' => 10, 'follow_location' => 0, 'ignore_errors' => true,
                ]]);
                $accepted = false;
                for ($attempt = 0; $attempt < 3; $attempt++) {
                    $response = @file_get_contents($config['reportUrl'], false, $context);
                    $headers = $http_response_header ?? [];
                    $status = 0;
                    if (preg_match('/^HTTP\/\S+ (\d{3})\b/', $headers[0] ?? '', $matches)) $status = (int) $matches[1];
                    if ($status === 201 && $response !== false) { $accepted = true; break; }
                    if (($status >= 400 && $status < 500) || $attempt === 2) break;
                    usleep((int) (250000 * (2 ** $attempt)));
                }
                $runMetrics = ['phpVersion' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION, 'hashMs' => $hashMs,
                    'diskMs' => $diskMs, 'memoryLimitBytes' => memoryLimitBytes(), 'actions' => $actions] + $mysqlMetrics;
                $state = ['startedAt' => time(), 'status' => $accepted ? 'accepted' : 'rejected', 'metrics' => $runMetrics, 'actionSchedule' => $actionSchedule];
                $message = $accepted ? 'Check complete. TheHostBoy accepted the report.' : 'The check ran, but the report was not accepted.';
            } catch (Throwable $error) {
                $state = ['startedAt' => time(), 'status' => 'error', 'actionSchedule' => $actionSchedule];
                $message = 'The check failed. Please try again after the cooldown.';
            }
            if (!$saveState($state)) $message = 'The result could not be saved; the cooldown remains active.';
        }
        flock($lock, LOCK_UN);
        fclose($lock);
    }
}

$state = $lastRun();
$lastTimestamp = (int) ($state['startedAt'] ?? 0);
$lastMetrics = is_array($state['metrics'] ?? null) ? $state['metrics'] : null;
?><!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#073d3b"><title><?= $escape($config['brand']) ?> · Hosting check</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&family=Manrope:wght@600;700;800&display=swap');
:root{color-scheme:light;--ink:#102e2c;--muted:#52615f;--coral:#df5b4c;--coral-dark:#bd4438;--teal:#073f40;--cream:#fff8ed;--line:#eadfd2;--mint:#e5f2e4;font:15px/1.5 'DM Sans',system-ui,sans-serif;color:var(--ink);background:#fffaf2}*{box-sizing:border-box}body{margin:0;background:linear-gradient(180deg,#fff3e5 0,#fffaf3 460px,#fffaf3 100%)}a{color:inherit}.site-header{height:62px;background:#fff8ed;border-bottom:1px solid #efe3d5}.nav,.main{width:min(1200px,calc(100% - 48px));margin:auto}.nav{height:100%;display:flex;align-items:center;justify-content:space-between;gap:24px}.brand{display:flex;align-items:center;gap:9px;text-decoration:none;font:800 25px/1 Manrope,system-ui,sans-serif;letter-spacing:-1.3px;white-space:nowrap}.brand img{width:38px;height:38px;object-fit:contain}.brand span{color:var(--coral)}.nav-links{display:flex;align-items:center;gap:clamp(14px,2.8vw,36px);font-size:13px;font-weight:700}.nav-links a{text-decoration:none}.nav-links a:hover{color:var(--coral-dark)}.nav-links .nav-cta{padding:9px 14px;border-radius:22px;background:var(--teal);color:#fff}.main{padding:24px 0 56px}.hero{display:grid;grid-template-columns:minmax(0,1fr) minmax(300px,370px);align-items:center;gap:28px;min-height:250px;padding:16px 0 20px}.hero-copy{max-width:680px}.eyebrow{margin:0 0 9px;color:#a64437;font-size:11px;font-weight:800;letter-spacing:2.4px;text-transform:uppercase}.hero h1{max-width:620px;margin:0;color:var(--ink);font:800 clamp(36px,4.2vw,52px)/1.04 Manrope,system-ui,sans-serif;letter-spacing:-2.4px}.hero h1 em{color:var(--coral);font-style:normal}.intro{max-width:580px;margin:12px 0 0;color:#324643;font-size:16px}.hero-card{position:relative;overflow:hidden;border:1px solid #e7d1bc;border-radius:17px;background:#fff8ed;box-shadow:0 7px 22px #57422b14}.hero-card-head{padding:12px 17px;background:var(--teal);color:white;font:800 16px Manrope,system-ui,sans-serif}.hero-card-body{padding:17px}.plan-label{margin:0 0 5px;color:var(--muted);font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.07em}.plan-name{margin:0 0 13px;font:800 22px/1.2 Manrope,system-ui,sans-serif;overflow-wrap:anywhere}.meta-row{display:flex;justify-content:space-between;gap:14px;padding:8px 0;border-top:1px solid var(--line);font-size:13px}.meta-row span{color:var(--muted)}.meta-row strong{text-align:right;overflow-wrap:anywhere}.status-pill{display:inline-flex;align-items:center;gap:7px;padding:6px 10px;border-radius:20px;background:#e5f2e4;color:#28552b;font-size:12px;font-weight:800}.status-pill:before{content:'';width:7px;height:7px;border-radius:50%;background:#4a9a58}.status-pill.failed{background:#ffebe3;color:#a64437}.status-pill.failed:before{background:var(--coral)}.status-pill.pending{background:#f4eddb;color:#705b2d}.status-pill.pending:before{background:#c59a36}.value-strip{display:grid;grid-template-columns:repeat(3,1fr);margin:0 -24px 25px;padding:13px 24px;background:#fff2e2;border-block:1px solid #f0e1cd}.value-strip div{padding:3px 16px;border-right:1px solid #e5d2bd}.value-strip div:last-child{border:0}.value-strip strong,.value-strip small{display:block}.value-strip strong{font-size:13px}.value-strip small{margin-top:2px;color:var(--muted);font-size:11px}.panel{margin-top:19px;padding:clamp(19px,3vw,28px);border:1px solid var(--line);border-radius:16px;background:#fffdf9;box-shadow:0 4px 13px #57422b0c}.section-heading{display:flex;align-items:flex-end;justify-content:space-between;gap:15px;margin-bottom:15px}.section-heading h2{margin:0;font:800 22px/1.2 Manrope,system-ui,sans-serif;letter-spacing:-.6px}.section-heading p{margin:4px 0 0;color:var(--muted);font-size:13px}.detail-grid,.metric-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}.detail,.metric{min-width:0;padding:13px;border:1px solid var(--line);border-radius:11px;background:#fffaf2}.detail small,.metric small{display:block;color:var(--muted);font-size:11px}.detail strong{display:block;margin-top:4px;font-size:14px;overflow-wrap:anywhere}.metric{background:#fff}.metric strong{display:block;margin-bottom:4px;font:800 20px/1.2 Manrope,system-ui,sans-serif;overflow-wrap:anywhere}.metric-grid{grid-template-columns:repeat(auto-fit,minmax(175px,1fr))}.metric.good{background:#f1f7ec;border-color:#d9e9d4}.message{margin:18px 0 0;padding:12px 14px;border:1px solid #ecd4b7;border-radius:11px;background:#fff4e3;color:#3f4642;font-size:14px}.latest-top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:15px}.latest-time{color:var(--muted);font-size:12px;text-align:right}.empty-state{margin:0;padding:16px;border-radius:11px;background:#fff8ed;color:var(--muted)}.actions{display:flex;align-items:center;gap:12px;margin-top:17px}.run{display:inline-flex;align-items:center;justify-content:center;min-height:45px;padding:0 19px;border:0;border-radius:10px;background:var(--coral);color:#fff;font:700 14px 'DM Sans',sans-serif;text-decoration:none;cursor:pointer}.run:hover{background:var(--coral-dark)}.auto-note{margin:0;color:var(--muted);font-size:13px}.foot{margin:21px 0 0;color:var(--muted);font-size:12px}.foot a{color:var(--teal);font-weight:700}
@media(max-width:760px){.site-header{height:auto;min-height:58px}.nav,.main{width:min(100% - 30px,600px)}.nav{flex-wrap:wrap;gap:0;padding:7px 0}.brand{font-size:22px}.brand img{width:35px;height:35px}.nav-links{width:100%;justify-content:flex-start;gap:20px;overflow:auto;padding:10px 1px 3px;font-size:12px}.nav-links a{flex:0 0 auto}.main{padding-top:14px}.hero{grid-template-columns:1fr;gap:16px;min-height:0;padding:19px 0 17px}.hero h1{font-size:clamp(34px,9vw,43px);letter-spacing:-1.8px}.intro{font-size:14px}.hero-card{max-width:none}.value-strip{grid-template-columns:1fr;margin:0 -15px 19px;padding:8px 15px}.value-strip div{padding:8px 4px;border-right:0;border-bottom:1px solid #e5d2bd}.value-strip div:last-child{border:0}.detail-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.panel{padding:17px 14px;border-radius:13px}.section-heading h2{font-size:19px}.latest-top{align-items:flex-start}.latest-time{max-width:50%;font-size:11px}.actions{align-items:stretch;flex-direction:column}.run{width:100%}.auto-note{font-size:12px}}
@media(max-width:360px){.detail-grid,.metric-grid{grid-template-columns:1fr 1fr}.metric{padding:11px}.metric strong{font-size:17px}.nav-links{gap:14px}}
</style></head><body><header class="site-header"><nav class="nav" aria-label="Main navigation"><a class="brand" href="https://thehostboy.com/"><img src="https://thehostboy.com/hostboy-face-mark.png" alt="">TheHost<span>Boy</span></a><div class="nav-links"><a href="https://thehostboy.com/compare/">Compare hosting</a><a href="https://thehostboy.com/reviews/">Reviews</a><a href="https://thehostboy.com/guides/">Guides</a><a href="https://thehostboy.com/deals/">Deals</a><a class="nav-cta" href="https://thehostboy.com/">Visit TheHostBoy</a></div></nav></header><main class="main">
<section class="hero"><div class="hero-copy"><p class="eyebrow">Independent · Real checks · Clear results</p><h1>A closer look at <em><?= $escape($config['provider']) ?></em></h1><p class="intro">A real PHP check from this hosting account. Results are sent to TheHostBoy so you can compare a live sample alongside hosting plans and provider details.</p></div><aside class="hero-card"><div class="hero-card-head">Hosting account under test</div><div class="hero-card-body"><p class="plan-label">Provider · Plan</p><h2 class="plan-name"><?= $escape($config['provider']) ?> · <?= $escape($config['plan']) ?></h2><?php $displayStatus = (string) ($state['status'] ?? ''); $statusClass = in_array($displayStatus, ['rejected', 'error'], true) ? 'failed' : ($displayStatus === 'running' ? 'pending' : ''); ?><span class="status-pill <?= $statusClass ?>"><?= $lastTimestamp > 0 ? $escape(ucfirst($displayStatus !== '' ? $displayStatus : 'unknown')) : 'Ready for a check' ?></span><div class="meta-row"><span>Last run</span><strong><?= $lastTimestamp > 0 ? $escape(gmdate('M j, Y · H:i', $lastTimestamp)) . ' UTC' : 'No checks yet' ?></strong></div></div></aside></section>
<div class="value-strip"><div><strong>Measured on the host</strong><small>Runtime-visible resource and speed samples</small></div><div><strong>Sent to TheHostBoy</strong><small>Results can appear on the provider comparison</small></div><div><strong>Rate limited</strong><small>One check per installation every <?= $escape($config['cooldownSeconds']) ?> seconds</small></div></div>
<?php if ($message !== ''): ?><p class="message" role="status"><?= $escape($message) ?></p><?php endif; ?>
<section class="panel"><div class="section-heading"><div><h2>Test environment</h2><p>Account details associated with this measurement.</p></div></div><div class="detail-grid"><div class="detail"><small>Provider</small><strong><?= $escape($config['provider']) ?></strong></div><div class="detail"><small>Plan</small><strong><?= $escape($config['plan']) ?></strong></div><div class="detail"><small>Region</small><strong><?= $escape($config['region']) ?></strong></div><div class="detail"><small>Runtime &amp; setup</small><strong><?= $escape($config['configuration']) ?></strong></div></div></section>
<section class="panel"><div class="section-heading"><div><h2>Latest performance check</h2><p>Point-in-time samples from the hosted account.</p></div><?php if ($lastTimestamp > 0): ?><div class="latest-time"><?= $escape(gmdate('M j, Y · H:i:s', $lastTimestamp)) ?> UTC</div><?php endif; ?></div>
<?php if ($lastTimestamp > 0 && $lastMetrics): ?><div class="metric-grid"><div class="metric good"><strong><?= $escape(number_format((float) $lastMetrics['hashMs'], 2)) ?> ms</strong><small>SHA-256 sample</small></div><div class="metric"><strong><?= isset($lastMetrics['diskMs']) ? $escape(number_format((float) $lastMetrics['diskMs'], 2)) . ' ms' : 'Unavailable' ?></strong><small>Temporary file read/write</small></div><div class="metric"><strong><?= isset($lastMetrics['memoryLimitBytes']) ? $escape(number_format((float) $lastMetrics['memoryLimitBytes'] / 1048576, 0)) . ' MiB' : 'Unknown' ?></strong><small>PHP memory limit</small></div><div class="metric"><strong>PHP <?= $escape($lastMetrics['phpVersion'] ?? 'Unknown') ?></strong><small>Runtime version</small></div>
<?php if (isset($lastMetrics['mysqlStatus'])): ?><div class="metric"><strong><?= $escape(ucfirst((string) $lastMetrics['mysqlStatus'])) ?></strong><small>MySQL connectivity check</small></div><div class="metric"><strong><?= isset($lastMetrics['mysqlQueryMs']) ? $escape(number_format((float) $lastMetrics['mysqlQueryMs'], 2)) . ' ms' : 'Unavailable' ?></strong><small>Connect and SELECT 1</small></div><?php endif; ?>
<?php if (isset($lastMetrics['actions']['compression1MiB'])): $action = $lastMetrics['actions']['compression1MiB']; ?><div class="metric"><strong><?= $escape(number_format((float) $action['durationMs'], 2)) ?> ms</strong><small>1 MiB compression · <?= $escape(number_format((int) $action['outputBytes'])) ?> byte output</small></div><?php endif; ?>
<?php if (isset($lastMetrics['actions']['fileIo4MiB'])): $action = $lastMetrics['actions']['fileIo4MiB']; ?><div class="metric"><strong><?= $escape(number_format((float) $action['writeMs'], 2)) ?> / <?= $escape(number_format((float) $action['readMs'], 2)) ?> ms</strong><small>4 MiB temporary file write / read</small></div><?php endif; ?></div><?php else: ?><p class="empty-state"><?= $lastTimestamp > 0 ? 'The latest run did not include saved metric details.' : 'No checks have run yet. A run records the PHP version, resource limits, CPU and storage samples, and any scheduled extra probes.' ?></p><?php endif; ?>
<?php if ($config['mode'] === 'form'): ?><div class="actions"><form method="post"><button class="run" type="submit">Run a fresh check</button></form></div><?php elseif ($config['mode'] === 'auto'): ?><div class="actions"><p class="auto-note">This page runs a check on load, subject to the configured cooldown.</p></div><?php endif; ?>
</section><p class="foot">These measurements are point-in-time samples, not an uptime guarantee. Checks are rate limited for this installation. <a href="https://thehostboy.com/">Back to TheHostBoy</a></p></main></body></html>
