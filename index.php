<?php
declare(strict_types=1);

header('Cache-Control: no-store, max-age=0');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'none'; img-src https://thehostboy.com; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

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
$providerSlug = strtolower(trim((string) preg_replace('/[^a-z0-9]+/i', '-', (string) $config['provider']), '-'));
if ($providerSlug === '') $providerSlug = 'hosting';
$providerDetailsUrl = 'https://thehostboy.com/providers/' . rawurlencode($providerSlug) . '/';
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#fff8ed">
<title><?= $escape($config['provider']) ?> hosting check · <?= $escape($config['brand']) ?></title>
<style>
:root{color-scheme:light;--ink:#102e2c;--muted:#52615f;--coral:#df5b4c;--coral-dark:#bd4438;--teal:#073f40;--cream:#fff8ed;--paper:#fffdf9;--line:#eadfd2;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);background:#fffaf2}*{box-sizing:border-box}body{margin:0;background:linear-gradient(180deg,#fff3e5 0,#fffaf3 340px,#fffaf3 100%);min-height:100vh}.topbar{height:62px;background:var(--cream);border-bottom:1px solid #efe3d5}.topbar-inner{width:min(820px,calc(100% - 36px));height:100%;margin:auto;display:flex;align-items:center;justify-content:space-between;gap:18px}.brand{display:flex;align-items:center;gap:8px;text-decoration:none;font-size:22px;font-weight:850;letter-spacing:-1px;white-space:nowrap}.brand img{width:36px;height:36px;object-fit:contain}.brand span{color:var(--coral)}.provider-link{color:var(--teal);font-size:13px;font-weight:750;text-decoration:none}.provider-link:hover{text-decoration:underline}.provider-link span{color:var(--coral);padding-left:3px}.page{width:min(680px,calc(100% - 32px));margin:0 auto;padding:38px 0 48px}.eyebrow{margin:0 0 7px;color:#a64437;font-size:11px;font-weight:800;letter-spacing:2px;text-transform:uppercase}.page h1{margin:0;color:var(--ink);font-size:clamp(32px,7vw,44px);line-height:1.08;letter-spacing:-1.8px}.subtitle{margin:9px 0 22px;color:var(--muted);font-size:14px}.card{overflow:hidden;border:1px solid var(--line);border-radius:16px;background:var(--paper);box-shadow:0 6px 20px #57422b10}.card-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:15px 18px;border-bottom:1px solid var(--line)}.card-head h2{margin:0;font-size:17px;letter-spacing:-.3px}.status{padding:5px 9px;border-radius:18px;background:#e5f2e4;color:#28552b;font-size:11px;font-weight:800;white-space:nowrap}.status.failed{background:#ffebe3;color:#a64437}.status.pending{background:#f4eddb;color:#705b2d}.card-body{padding:18px}.context{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:0 0 18px}.context div{min-width:0;padding:10px 11px;border:1px solid var(--line);border-radius:10px;background:#fffaf2}.context dt{color:var(--muted);font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.06em}.context dd{margin:3px 0 0;font-size:13px;font-weight:700;overflow-wrap:anywhere}.latest{display:flex;align-items:baseline;justify-content:space-between;gap:12px;margin:0 0 10px}.latest h3{margin:0;font-size:14px}.latest time{color:var(--muted);font-size:11px;text-align:right}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:8px}.metric{min-width:0;padding:11px;border:1px solid var(--line);border-radius:10px;background:#fff}.metric strong{display:block;margin-bottom:3px;font-size:17px;line-height:1.2;overflow-wrap:anywhere}.metric small{display:block;color:var(--muted);font-size:10px;line-height:1.35}.metric.good{background:#f1f7ec;border-color:#d9e9d4}.empty{margin:0;padding:13px;border-radius:10px;background:#fff8ed;color:var(--muted);font-size:13px}.message{margin:0 0 14px;padding:11px 12px;border:1px solid #ecd4b7;border-radius:10px;background:#fff4e3;color:#3f4642;font-size:13px}.run{display:flex;width:100%;align-items:center;justify-content:center;min-height:45px;margin-top:17px;padding:0 16px;border:0;border-radius:10px;background:var(--coral);color:#fff;font:750 14px system-ui,sans-serif;cursor:pointer}.run:hover{background:var(--coral-dark)}.auto-note{margin:17px 0 0;color:var(--muted);font-size:12px;text-align:center}.fineprint{margin:14px 2px 0;color:var(--muted);font-size:11px;text-align:center}.fineprint a{color:var(--teal);font-weight:700;text-decoration:none}.fineprint a:hover{text-decoration:underline}
@media(max-width:520px){.topbar{height:56px}.topbar-inner{width:calc(100% - 28px)}.brand{font-size:20px}.brand img{width:32px;height:32px}.provider-link{font-size:12px}.page{padding-top:25px}.card-head{padding:13px 14px}.card-body{padding:14px}.context{grid-template-columns:repeat(2,minmax(0,1fr))}.latest{align-items:flex-start;flex-direction:column;gap:2px}.latest time{text-align:left}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}}
</style>
</head>
<body>
<header class="topbar"><div class="topbar-inner"><a class="brand" href="https://thehostboy.com/" aria-label="TheHostBoy"><img src="https://thehostboy.com/hostboy-face-mark.png" alt="">TheHost<span>Boy</span></a><a class="provider-link" href="<?= $escape($providerDetailsUrl) ?>">Provider details<span aria-hidden="true">↗</span></a></div></header>
<main class="page">
<p class="eyebrow">Live hosting check · PHP</p>
<h1><?= $escape($config['provider']) ?></h1>
<p class="subtitle">A quick, real-world sample from this hosting account. Results are sent to TheHostBoy for comparison.</p>
<section class="card" aria-labelledby="check-title">
<div class="card-head"><h2 id="check-title"><?= $escape($config['plan']) ?></h2><?php $displayStatus = (string) ($state['status'] ?? ''); $statusClass = in_array($displayStatus, ['rejected', 'error'], true) ? 'failed' : ($displayStatus === 'running' ? 'pending' : ''); ?><span class="status <?= $statusClass ?>"><?= $lastTimestamp > 0 ? $escape(ucfirst($displayStatus !== '' ? $displayStatus : 'unknown')) : 'Ready' ?></span></div>
<div class="card-body">
<?php if ($message !== ''): ?><p class="message" role="status"><?= $escape($message) ?></p><?php endif; ?>
<dl class="context"><div><dt>Region</dt><dd><?= $escape($config['region']) ?></dd></div><div><dt>Runtime</dt><dd><?= $escape($config['configuration']) ?></dd></div><div><dt>Last run</dt><dd><?= $lastTimestamp > 0 ? $escape(gmdate('M j, Y H:i', $lastTimestamp)) . ' UTC' : 'No checks yet' ?></dd></div></dl>
<div class="latest"><h3>Latest results</h3><?php if ($lastTimestamp > 0): ?><time><?= $escape(gmdate('M j, Y · H:i:s', $lastTimestamp)) ?> UTC</time><?php endif; ?></div>
<?php if ($lastTimestamp > 0 && $lastMetrics): ?><div class="metrics"><div class="metric good"><strong><?= $escape(number_format((float) $lastMetrics['hashMs'], 2)) ?> ms</strong><small>SHA-256 sample</small></div><div class="metric"><strong><?= isset($lastMetrics['diskMs']) ? $escape(number_format((float) $lastMetrics['diskMs'], 2)) . ' ms' : 'Unavailable' ?></strong><small>Temporary file read/write</small></div><div class="metric"><strong><?= isset($lastMetrics['memoryLimitBytes']) ? $escape(number_format((float) $lastMetrics['memoryLimitBytes'] / 1048576, 0)) . ' MiB' : 'Unknown' ?></strong><small>PHP memory limit</small></div><div class="metric"><strong>PHP <?= $escape($lastMetrics['phpVersion'] ?? 'Unknown') ?></strong><small>Runtime version</small></div>
<?php if (isset($lastMetrics['mysqlStatus'])): ?><div class="metric"><strong><?= $escape(ucfirst((string) $lastMetrics['mysqlStatus'])) ?></strong><small>MySQL connection</small></div><div class="metric"><strong><?= isset($lastMetrics['mysqlQueryMs']) ? $escape(number_format((float) $lastMetrics['mysqlQueryMs'], 2)) . ' ms' : 'Unavailable' ?></strong><small>SELECT 1 timing</small></div><?php endif; ?>
<?php if (isset($lastMetrics['actions']['compression1MiB'])): $action = $lastMetrics['actions']['compression1MiB']; ?><div class="metric"><strong><?= $escape(number_format((float) $action['durationMs'], 2)) ?> ms</strong><small>1 MiB compression</small></div><?php endif; ?>
<?php if (isset($lastMetrics['actions']['fileIo4MiB'])): $action = $lastMetrics['actions']['fileIo4MiB']; ?><div class="metric"><strong><?= $escape(number_format((float) $action['writeMs'], 2)) ?> / <?= $escape(number_format((float) $action['readMs'], 2)) ?> ms</strong><small>4 MiB file write / read</small></div><?php endif; ?></div><?php else: ?><p class="empty"><?= $lastTimestamp > 0 ? 'No metric details were saved for the latest run.' : 'No check has run yet. Run one to see the current PHP and hosting resources.' ?></p><?php endif; ?>
<?php if ($config['mode'] === 'form'): ?><form method="post"><button class="run" type="submit">Run a fresh check</button></form><?php elseif ($config['mode'] === 'auto'): ?><p class="auto-note">This page runs a check on load, subject to the configured cooldown.</p><?php endif; ?>
</div></section>
<p class="fineprint">One check per installation every <?= $escape($config['cooldownSeconds']) ?> seconds. Results are point-in-time samples, not an uptime guarantee.</p>
</main></body></html>
