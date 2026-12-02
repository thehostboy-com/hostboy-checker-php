<?php
declare(strict_types=1);

header('Cache-Control: no-store, max-age=0');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'none'; img-src 'self' https://thehostboy.com; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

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
$attemptPath = $privateDir . '/latest-attempt.json';
$attemptLockPath = $privateDir . '/latest-attempt.lock';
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
$readAttempt = static function () use ($attemptPath): array {
    $data = @file_get_contents($attemptPath);
    $attempt = is_string($data) ? json_decode($data, true) : null;
    return is_array($attempt) ? $attempt : [];
};
$saveAttempt = static function (array $attempt) use ($privateDir, $attemptPath, $attemptLockPath, $config): bool {
    $lock = @fopen($attemptLockPath, 'c+');
    if ($lock === false || !flock($lock, LOCK_EX)) {
        if (is_resource($lock)) fclose($lock);
        return false;
    }
    $temporary = false;
    try {
        $previousData = @file_get_contents($attemptPath);
        $previous = is_string($previousData) ? json_decode($previousData, true) : null;
        $sequence = (int) ($attempt['sequence'] ?? 0);
        if (is_array($previous) && (int) ($previous['sequence'] ?? 0) > $sequence) return true;
        // Keep only a fixed, secret-free diagnostic shape. This file is overwritten on every trigger.
        $record = [
            'attemptedAt' => (int) ($attempt['attemptedAt'] ?? time()),
            'sequence' => $sequence,
            'status' => in_array($attempt['status'] ?? '', ['running', 'accepted', 'rejected', 'error', 'rate_limited', 'busy'], true) ? $attempt['status'] : 'error',
            'stage' => in_array($attempt['stage'] ?? '', ['starting', 'lock', 'cooldown', 'state', 'benchmark', 'actions', 'report'], true) ? $attempt['stage'] : 'starting',
            'httpStatus' => is_int($attempt['httpStatus'] ?? null) && $attempt['httpStatus'] >= 100 && $attempt['httpStatus'] <= 599 ? $attempt['httpStatus'] : null,
            'requestId' => is_string($attempt['requestId'] ?? null) && preg_match('/^[a-f0-9]{32}$/', $attempt['requestId']) ? $attempt['requestId'] : null,
            'apiError' => null,
        ];
        if (is_string($attempt['apiError'] ?? null)) {
            $safeError = str_replace((string) $config['checkerKey'], '[redacted]', $attempt['apiError']);
            $safeError = preg_replace('/[^A-Za-z0-9 .,;:()_\/-]/', '', $safeError) ?? '';
            $safeError = trim(substr($safeError, 0, 180));
            $record['apiError'] = $safeError !== '' ? $safeError : null;
        }
        $encoded = json_encode($record, JSON_THROW_ON_ERROR);
        $temporary = @tempnam($privateDir, '.attempt-');
        if ($temporary === false) return false;
        if (@file_put_contents($temporary, $encoded, LOCK_EX) !== strlen($encoded)) return false;
        @chmod($temporary, 0600);
        return @rename($temporary, $attemptPath);
    } finally {
        if (is_string($temporary) && is_file($temporary)) @unlink($temporary);
        flock($lock, LOCK_UN);
        fclose($lock);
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

function phpEnvironmentMetrics(): array
{
    $extensions = ['curl', 'gd', 'intl', 'mbstring', 'mysqli', 'pdo_mysql', 'soap', 'sodium', 'xml', 'zip'];
    $availability = [];
    foreach ($extensions as $extension) {
        $availability[$extension] = function_exists('extension_loaded') ? extension_loaded($extension) : null;
    }

    $opcache = 'unknown';
    if (!extension_loaded('Zend OPcache')) {
        $opcache = 'unavailable';
    } elseif (!function_exists('opcache_get_status')) {
        $opcache = 'restricted';
    } else {
        $status = @opcache_get_status(false);
        if (is_array($status) && is_bool($status['opcache_enabled'] ?? null)) {
            $opcache = $status['opcache_enabled'] ? 'enabled' : 'disabled';
        } elseif ((string) @ini_get('opcache.enable') === '0') {
            $opcache = 'disabled';
        } elseif ($status === false) {
            $opcache = 'restricted';
        }
    }
    return [
        'phpPeakMemoryBytes' => function_exists('memory_get_peak_usage') ? memory_get_peak_usage() : null,
        'opcacheStatus' => $opcache,
        'extensionAvailability' => $availability,
    ];
}

function phpSyntheticAction(): ?array
{
    $started = hrtime(true);
    try {
        $rows = [];
        for ($i = 0; $i < 2000; $i++) {
            $rows[] = ['id' => $i, 'score' => ($i * 17) % 997, 'label' => 'hostboy'];
        }
        $encoded = json_encode($rows, JSON_THROW_ON_ERROR);
        $decoded = json_decode($encoded, true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($decoded) || count($decoded) !== 2000) return null;
        usort($decoded, static fn(array $left, array $right): int => ($left['score'] <=> $right['score']) ?: ($left['id'] <=> $right['id']));
        if (!isset($decoded[0]['score'], $decoded[1999]['score']) || $decoded[0]['score'] > $decoded[1999]['score']) return null;
        return ['durationMs' => (hrtime(true) - $started) / 1000000, 'items' => 2000];
    } catch (Throwable) {
        return null;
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
    $attempt = ['attemptedAt' => time(), 'sequence' => hrtime(true), 'status' => 'running', 'stage' => 'starting'];
    $saveAttempt($attempt);
    $lock = @fopen($lockPath, 'c+');
    if ($lock === false) {
        $message = 'The check could not start because its run-lock file is unavailable.';
        $saveAttempt(array_merge($attempt, ['status' => 'error', 'stage' => 'lock']));
    } elseif (!flock($lock, LOCK_EX | LOCK_NB)) {
        fclose($lock);
        $message = 'A check is already running. Please wait and refresh.';
        $saveAttempt(array_merge($attempt, ['status' => 'busy', 'stage' => 'lock']));
    } else {
        $state = $lastRun();
        $lastStarted = (int) ($state['startedAt'] ?? 0);
        $remaining = $config['cooldownSeconds'] - (time() - $lastStarted);
        if ($lastStarted > 0 && $remaining > 0) {
            $message = 'A check ran recently. Try again in ' . $remaining . ' seconds.';
            $saveAttempt(array_merge($attempt, ['status' => 'rate_limited', 'stage' => 'cooldown']));
        } else {
            $actionSchedule = is_array($state['actionSchedule'] ?? null) ? $state['actionSchedule'] : [];
            $now = time();
            $actionsDue = [];
            if ($now - (int) ($actionSchedule['compression1MiB'] ?? 0) >= 3600) $actionsDue['compression1MiB'] = $now;
            if ($now - (int) ($actionSchedule['fileIo4MiB'] ?? 0) >= 21600) $actionsDue['fileIo4MiB'] = $now;
            if ($mysqlConfig['enabled'] && $now - (int) ($actionSchedule['mysql'] ?? 0) >= 3600) $actionsDue['mysql'] = $now;
            if ($now - (int) ($actionSchedule['phpSynthetic'] ?? 0) >= 21600) $actionsDue['phpSynthetic'] = $now;
            $state = ['startedAt' => $now, 'status' => 'running', 'actionSchedule' => $actionSchedule];
            if (!$saveState($state)) {
                $message = 'The check could not start because its rate-limit state is unavailable.';
                $saveAttempt(array_merge($attempt, ['status' => 'error', 'stage' => 'state']));
            } else try {
                $attempt['stage'] = 'benchmark';
                $saveAttempt($attempt);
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
                $attempt['stage'] = 'actions';
                $saveAttempt($attempt);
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
                if (in_array('phpSynthetic', $allowedActions, true)) {
                    $synthetic = phpSyntheticAction();
                    if ($synthetic !== null) $actions['phpSynthetic'] = $synthetic;
                }
                $phpMetrics = phpEnvironmentMetrics();
                $requestId = bin2hex(random_bytes(16));
                $attempt['stage'] = 'report';
                $attempt['requestId'] = $requestId;
                $attempt['httpStatus'] = null;
                $saveAttempt($attempt);
                $payload = json_encode([
                    'runtime' => 'php', 'schemaVersion' => 1,
                    'version' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION,
                    'suite' => 'hostboy-v1', 'requestId' => $requestId, 'hashMs' => $hashMs,
                    'diskMs' => $diskMs, 'memoryLimitBytes' => memoryLimitBytes(), 'availableParallelism' => null,
                    'phpPeakMemoryBytes' => $phpMetrics['phpPeakMemoryBytes'], 'opcacheStatus' => $phpMetrics['opcacheStatus'],
                    'extensionAvailability' => $phpMetrics['extensionAvailability'],
                    'mysqlStatus' => $mysqlMetrics['mysqlStatus'], 'mysqlQueryMs' => $mysqlMetrics['mysqlQueryMs'],
                    'actionReservationId' => $actionReservationId, 'actions' => (object) $actions,
                ], JSON_THROW_ON_ERROR);
                $context = stream_context_create(['http' => [
                    'method' => 'POST',
                    'header' => "Authorization: Bearer {$config['checkerKey']}\r\nContent-Type: application/json\r\n",
                    'content' => $payload, 'timeout' => 10, 'follow_location' => 0, 'ignore_errors' => true,
                ]]);
                $accepted = false;
                $lastHttpStatus = null;
                $lastApiError = null;
                for ($reportAttempt = 0; $reportAttempt < 3; $reportAttempt++) {
                    $response = @file_get_contents($config['reportUrl'], false, $context);
                    $headers = $http_response_header ?? [];
                    $status = 0;
                    if (preg_match('/^HTTP\/\S+ (\d{3})\b/', $headers[0] ?? '', $matches)) $status = (int) $matches[1];
                    $lastHttpStatus = $status > 0 ? $status : $lastHttpStatus;
                    if ($status >= 400 && $status < 500 && is_string($response) && strlen($response) <= 4096) {
                        $responseData = json_decode($response, true);
                        if (is_array($responseData) && is_string($responseData['error'] ?? null)) {
                            $lastApiError = $responseData['error'];
                        }
                    }
                    if ($status === 201 && $response !== false) { $accepted = true; break; }
                    if (($status >= 400 && $status < 500) || $reportAttempt === 2) break;
                    usleep((int) (250000 * (2 ** $reportAttempt)));
                }
                $runMetrics = ['phpVersion' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION, 'hashMs' => $hashMs,
                    'diskMs' => $diskMs, 'memoryLimitBytes' => memoryLimitBytes(), 'actions' => $actions] + $mysqlMetrics + $phpMetrics;
                $state = ['startedAt' => time(), 'status' => $accepted ? 'accepted' : 'rejected', 'metrics' => $runMetrics, 'actionSchedule' => $actionSchedule];
                $message = $accepted ? 'Check complete. TheHostBoy accepted the report.' : 'The check ran, but the report was not accepted.';
                $attempt['status'] = $accepted ? 'accepted' : 'rejected';
                $attempt['httpStatus'] = $lastHttpStatus;
                $attempt['apiError'] = $accepted ? null : $lastApiError;
                $saveAttempt($attempt);
            } catch (Throwable $error) {
                $state = ['startedAt' => time(), 'status' => 'error', 'actionSchedule' => $actionSchedule];
                $message = 'The check failed. Please try again after the cooldown.';
                $attempt['status'] = 'error';
                $attempt['httpStatus'] = null;
                $saveAttempt($attempt);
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
$latestReportUrl = preg_replace('~/reports$~', '/reports/latest', (string) $config['reportUrl']);
if (is_string($latestReportUrl) && $latestReportUrl !== $config['reportUrl']) {
    $latestContext = stream_context_create(['http' => [
        'method' => 'GET',
        'header' => "Authorization: Bearer {$config['checkerKey']}\r\nAccept: application/json\r\n",
        'timeout' => 4,
        'follow_location' => 0,
        'ignore_errors' => true,
    ]]);
    $latestResponse = @file_get_contents($latestReportUrl, false, $latestContext, 0, 32769);
    $latestHeaders = $http_response_header ?? [];
    if (preg_match('/^HTTP\/\S+ 200\\b/', $latestHeaders[0] ?? '') && is_string($latestResponse) && strlen($latestResponse) <= 32768) {
        $latestData = json_decode($latestResponse, true);
        $apiReport = is_array($latestData) && is_array($latestData['report'] ?? null) ? $latestData['report'] : null;
        if (is_array($apiReport) && isset($apiReport['receivedAt'])) {
            if (is_string($apiReport['version'] ?? null)) $apiReport['phpVersion'] = $apiReport['version'];
            $lastMetrics = $apiReport;
            $lastTimestamp = strtotime((string) $apiReport['receivedAt']) ?: $lastTimestamp;
            // MySQL is also an hourly action. Retain its latest completed result between runs.
            $mysqlAction = $apiReport['actions']['mysql'] ?? null;
            if (is_array($mysqlAction) && is_string($mysqlAction['status'] ?? null)) {
                $lastMetrics['mysqlStatus'] = $mysqlAction['status'];
                $lastMetrics['mysqlQueryMs'] = $mysqlAction['queryMs'] ?? null;
            }
        }
    }
}
$actionSampleLabel = static function (array $metrics, string $action): string {
    $timestamp = $metrics['actionObservedAt'][$action] ?? null;
    $time = is_string($timestamp) ? strtotime($timestamp) : false;
    return $time !== false ? 'Last sampled ' . gmdate('M j, Y H:i', $time) . ' UTC' : 'No completed sample yet';
};
$latestAttempt = $readAttempt();
$attemptStatus = (string) ($latestAttempt['status'] ?? '');
$attemptStage = (string) ($latestAttempt['stage'] ?? '');
$attemptHttpStatus = is_int($latestAttempt['httpStatus'] ?? null) ? $latestAttempt['httpStatus'] : null;
$attemptExplanation = match (true) {
    $attemptStatus === 'accepted' => 'The report API accepted this check.',
    $attemptStatus === 'rejected' && in_array($attemptHttpStatus, [401, 403], true) => 'The API rejected the checker key or installation authorization.',
    $attemptStatus === 'rejected' && $attemptHttpStatus === 404 => 'The report endpoint was not found. Check the configured API URL.',
    $attemptStatus === 'rejected' && in_array($attemptHttpStatus, [400, 422], true) => 'The API rejected the report data or runtime. See the API detail below and share the request ID if it is unclear.',
    $attemptStatus === 'rejected' && $attemptHttpStatus === 429 => 'The API rate limited this report. Wait before running another check.',
    $attemptStatus === 'rejected' && $attemptHttpStatus >= 500 => 'The API returned a server error. Share the request ID with support.',
    $attemptStatus === 'rejected' && $attemptHttpStatus !== null => 'The API returned an unexpected HTTP status. Share the request ID with support.',
    $attemptStatus === 'rejected' => 'No HTTP response was received. Check outbound HTTPS, endpoint reachability, and timeouts.',
    $attemptStatus === 'rate_limited' => 'This installation is still inside its local cooldown.',
    $attemptStatus === 'busy' => 'Another check was already running when this attempt started.',
    $attemptStatus === 'error' && $attemptStage === 'lock' => 'The run-lock file could not be opened. Check private-directory permissions.',
    $attemptStatus === 'running' && $attemptStage === 'report' => 'The attempt stopped while waiting for the report API response.',
    $attemptStatus === 'running' => 'The attempt stopped before report submission, during the recorded stage.',
    $attemptStatus === 'error' && $attemptStage === 'report' => 'A PHP error interrupted report submission. Share the request ID with support.',
    $attemptStatus === 'error' => 'A PHP error interrupted the check during the recorded stage.',
    default => 'Run a check to create the first diagnostic record.',
};
$attemptTimestamp = (int) ($latestAttempt['attemptedAt'] ?? 0);
$providerSlug = strtolower(trim((string) preg_replace('/[^a-z0-9]+/i', '-', (string) $config['provider']), '-'));
if ($providerSlug === '') $providerSlug = 'hosting';
$providerDetailsUrl = 'https://thehostboy.com/providers/' . rawurlencode($providerSlug) . '/';
$versionFile = __DIR__ . '/version.txt';
$checkerVersion = is_file($versionFile) ? trim((string) file_get_contents($versionFile)) : '';
if ($checkerVersion === '' || !preg_match('/^[A-Za-z0-9][A-Za-z0-9._+-]{0,31}$/', $checkerVersion)) $checkerVersion = 'unknown';
$runtimeLabel = (string) $config['configuration'];
foreach (preg_split('/\s*;\s*/', $runtimeLabel) ?: [] as $runtimeSegment) {
    if (stripos($runtimeSegment, 'runtime') !== false) {
        $runtimeLabel = trim($runtimeSegment);
        break;
    }
}
if (strcasecmp($runtimeLabel, 'PHP web runtime') === 0) $runtimeLabel = 'PHP (web runtime)';
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#fff8ed">
<title><?= $escape($config['provider']) ?> hosting check · <?= $escape($config['brand']) ?></title>
<style>
:root{color-scheme:light;--ink:#102e2c;--muted:#52615f;--coral:#df5b4c;--coral-dark:#bd4438;--teal:#073f40;--cream:#fff8ed;--paper:#fffdf9;--line:#eadfd2;--peach:#fff0e1;font:15px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);background:#fffaf2}*{box-sizing:border-box}body{margin:0;min-height:100vh;background:linear-gradient(180deg,#fff1e1 0,#fff8ef 46%,#fffaf5 100%)}.svg-defs{position:absolute;width:0;height:0;overflow:hidden}.topbar{height:64px;background:#fff8ef;border-bottom:1px solid #eddfcf}.topbar-inner{width:min(1194px,calc(100% - 86px));height:100%;margin:auto;display:flex;align-items:center;justify-content:space-between;gap:18px}.brand{display:flex;align-items:center;gap:0;color:var(--ink);text-decoration:none;font-size:24px;font-weight:850;letter-spacing:-1.2px;white-space:nowrap}.brand img{width:40px;height:40px;margin-right:9px;object-fit:contain}.brand span{color:var(--coral)}.provider-link{color:var(--teal);font-size:13px;font-weight:750;text-decoration:none}.provider-link:hover{text-decoration:underline}.provider-link span{color:var(--coral);padding-left:4px}.page{width:min(1216px,calc(100% - 64px));margin:0 auto;padding:0 0 35px}.hero{position:relative;z-index:2;display:grid;grid-template-columns:minmax(0,1fr) minmax(350px,46%);align-items:center;width:100vw;margin-left:calc((100% - 100vw)/2);height:209px;min-height:209px;margin-bottom:0;overflow:visible;border-radius:0;background:radial-gradient(ellipse at 77% 78%,#fbdcc0 0,transparent 43%),linear-gradient(100deg,#fff1e1 0,#fff3e6 57%,#ffe8d2 100%)}.hero:before,.hero:after{position:absolute;z-index:0;content:"";border-radius:50%;background:#f7d9bc55}.hero:before{width:280px;height:115px;right:19%;bottom:0}.hero:after{width:170px;height:90px;right:1%;top:24px}.hero{overflow:hidden}.hero-copy{position:relative;z-index:2;align-self:start;padding:33px 0 0 44px}.eyebrow{display:flex;align-items:center;gap:14px;margin:0 0 10px;font-size:11px;font-weight:850;letter-spacing:3px;text-transform:uppercase}.eyebrow:after{width:44px;height:3px;border-radius:2px;background:var(--coral);content:""}.hero h1{max-width:690px;margin:0;color:var(--ink);font-size:clamp(30px,3.5vw,43px);font-weight:850;line-height:1.06;letter-spacing:-1.8px}.hero h1 em{color:var(--coral);font-style:normal}.hero-copy p:last-child{max-width:620px;margin:12px 0 0;color:#465653;font-size:15px}.mascot{position:absolute;z-index:1;right:5%;bottom:0;display:flex;width:46%;height:209px;align-items:flex-end;justify-content:center}.hero-copy:after{position:absolute;z-index:3;top:-16px;left:calc(min(60vw,760px) - 44px);width:45px;height:54px;content:"";transform:rotate(-18deg);background:linear-gradient(var(--coral),var(--coral)) 8px 12px/3px 18px no-repeat,linear-gradient(var(--coral),var(--coral)) 28px 2px/3px 20px no-repeat,linear-gradient(var(--coral),var(--coral)) 35px 32px/3px 16px no-repeat}.foliage{position:absolute;z-index:0;bottom:0;width:130px;height:112px}.foliage svg{display:block;width:100%;height:100%}.foliage-left{left:8.5%}.foliage-right{right:-2%}.mascot img{display:block;width:min(100%,530px);height:100%;object-fit:contain;object-position:center bottom;filter:drop-shadow(0 8px 9px #433b2810)}.dashboard{display:grid;grid-template-columns:minmax(280px,327px) minmax(0,1fr);gap:14px;align-items:stretch}.provider-card,.results-card{border:1px solid var(--line);border-radius:17px;background:#fffdfa;box-shadow:0 5px 18px #54402b0c}.provider-card{display:flex;min-height:556px;flex-direction:column;padding:20px 20px 17px}.provider-top{display:flex;align-items:center;gap:13px;min-height:80px;padding-bottom:16px;border-bottom:1px solid #eee3d8}.provider-mark{display:grid;place-items:center;flex:none;width:78px;height:54px}.provider-mark svg{width:72px;height:50px;overflow:visible}.provider-name{min-width:0}.provider-name h2{margin:0;font-size:22px;font-weight:850;line-height:1.1;letter-spacing:-.7px;overflow-wrap:anywhere}.provider-name a{display:inline-flex;align-items:center;margin-top:7px;color:var(--coral-dark);font-size:12px;font-weight:700;text-decoration:underline;text-underline-offset:2px}.facts{margin:3px 0 12px}.fact{display:grid;grid-template-columns:48px minmax(0,1fr);align-items:center;gap:12px;min-height:74px;padding:8px 0;border-bottom:1px solid #eee6dc}.fact:last-child{border-bottom:0}.fact-icon{display:grid;place-items:center;width:38px;height:38px;color:var(--coral)}.fact-icon svg{width:29px;height:29px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}.fact-copy small{display:block;color:var(--muted);font-size:11px;font-weight:650}.fact-copy strong{display:block;margin-top:1px;font-size:14px;line-height:1.25;overflow-wrap:anywhere}.status{display:inline-flex;align-items:center;gap:6px;width:max-content;padding:4px 9px;border-radius:20px;background:#e6f6df;color:#24622f;font-size:12px;font-weight:800}.status:before{display:inline-grid;place-items:center;width:16px;height:16px;border-radius:50%;background:#349348;color:white;content:"✓";font-size:11px}.status.ready{background:#edf0ee;color:#52615f}.status.ready:before{background:#87928e;content:"·"}.status.failed{background:#ffebe3;color:#a64437}.status.failed:before{background:var(--coral);content:"!"}.status.pending{background:#f6efd9;color:#705b2d}.status.pending:before{background:#c59a36;content:"…"}.run{display:flex;width:100%;align-items:center;justify-content:center;gap:10px;min-height:49px;margin-top:9px;padding:0 14px;border:0;border-radius:10px;background:var(--coral);color:#fff;font:750 15px system-ui,sans-serif;cursor:pointer;box-shadow:0 3px 0 #bd4438}.run:hover{background:var(--coral-dark)}.run svg{width:21px;height:21px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}.cooldown{display:flex;align-items:center;justify-content:center;gap:7px;margin-top:auto;padding:9px 8px;border-radius:9px;background:#fff0e1;color:#694f3a;font-size:12px;font-weight:650}.cooldown svg{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.8}.message{margin:0 0 12px;padding:10px;border:1px solid #ecd4b7;border-radius:9px;background:#fff4e3;color:#3f4642;font-size:13px}.results-card{min-height:556px;padding:34px 24px 23px}.results-heading{display:flex;align-items:center;gap:14px;margin-bottom:42px}.gauge{display:grid;place-items:center;flex:none;width:56px;height:56px;border-radius:14px;background:#fff0e2;color:var(--coral)}.gauge svg{width:34px;height:34px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}.results-heading h2{margin:0;font-size:23px;font-weight:850;letter-spacing:-.6px}.results-heading p{margin:2px 0 0;color:var(--muted);font-size:13px}.results-heading time{margin-left:auto;color:var(--muted);font-size:11px;text-align:right}.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:13px 15px}.metric{display:flex;min-width:0;min-height:160px;flex-direction:column;align-items:flex-start;justify-content:space-between;padding:15px 16px;border:1px solid #efdfd2;border-radius:15px;background:linear-gradient(145deg,#fff7ef,#fff2e7)}.metric-top{display:flex;flex-direction:column;align-items:flex-start;gap:7px}.metric-icon{display:grid;place-items:center;flex:none;width:39px;height:39px;border-radius:11px;background:#ffeddd;color:var(--coral)}.metric-icon svg{width:25px;height:25px;fill:none;stroke:currentColor;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}.metric-label{font-size:13px;font-weight:700}.metric strong{display:block;width:100%;margin-top:9px;font-size:24px;font-weight:850;line-height:1.08;letter-spacing:-.7px;overflow-wrap:anywhere}.metric small{display:block;margin-top:4px;color:var(--muted);font-size:11px;line-height:1.25}.metric.mysql{grid-column:span 1}.metric.wide{grid-column:span 2}.empty{display:flex;min-height:280px;align-items:center;justify-content:center;padding:20px;border:1px dashed #e7cbb4;border-radius:13px;background:#fff9f3;color:var(--muted);font-size:14px;text-align:center}.empty-state{display:flex;flex-direction:column;align-items:center;gap:7px}.empty-state strong{color:var(--ink);font-size:17px}.empty-state svg{width:40px;height:40px;color:var(--coral);fill:none;stroke:currentColor;stroke-width:1.8}.footnote{margin:15px 2px 0;color:var(--muted);font-size:11px;text-align:center}.checker-version{white-space:nowrap;color:#7a8581}
@media(max-width:900px){.topbar-inner,.page{width:min(720px,calc(100% - 34px))}.page{padding-top:14px}.hero{z-index:auto;width:auto;height:auto;margin-left:0;grid-template-columns:minmax(0,1fr) 39%;min-height:170px;margin-bottom:13px;overflow:hidden;border-radius:18px}.hero-copy{align-self:center;padding:20px 0 22px 14px}.mascot{position:relative;right:auto;bottom:auto;width:auto;height:170px}.hero h1{font-size:clamp(29px,5vw,38px)}.mascot{height:170px}.mascot img{height:195px}.dashboard{grid-template-columns:260px minmax(0,1fr);gap:10px}.provider-card{min-height:0;display:block;padding:16px}.results-card{min-height:0;padding:18px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.metric{min-height:112px}.metric strong{font-size:21px}}
@media(max-width:640px){.foliage{width:54px;height:46px}.topbar{height:57px}.topbar-inner,.page{width:calc(100% - 28px)}.brand{font-size:21px}.brand img{width:35px;height:35px}.page{padding-top:13px}.hero{grid-template-columns:minmax(0,1fr) 36%;min-height:142px;margin-bottom:10px;border-radius:13px}.hero-copy{padding:17px 0 17px 12px}.eyebrow{gap:8px;margin-bottom:8px;font-size:9px;letter-spacing:2px}.eyebrow:after{width:27px}.hero h1{font-size:clamp(25px,7vw,34px);letter-spacing:-1.2px}.hero-copy p:last-child{max-width:340px;margin-top:7px;font-size:12px;line-height:1.35}.mascot{height:145px;margin-right:-8px}.mascot img{width:145%;max-width:none;height:160px;object-position:center bottom}.dashboard{grid-template-columns:1fr;gap:10px}.provider-card{padding:13px 15px 12px}.provider-top{min-height:57px;padding-bottom:11px}.provider-mark{width:58px;height:43px}.provider-mark svg{width:54px;height:40px}.provider-name h2{font-size:19px}.facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));column-gap:12px;margin:3px 0 7px}.fact{grid-template-columns:32px minmax(0,1fr);gap:7px;min-height:55px;padding:6px 0}.fact-icon{width:29px;height:29px}.fact-icon svg{width:24px;height:24px}.fact-copy small{font-size:9px}.fact-copy strong{font-size:11px}.run{min-height:44px;margin-top:5px;font-size:14px}.cooldown{margin-top:8px;padding:7px;font-size:11px}.results-card{padding:14px}.results-heading{gap:9px;margin-bottom:13px}.gauge{width:42px;height:42px;border-radius:11px}.gauge svg{width:28px;height:28px}.results-heading h2{font-size:19px}.results-heading p{font-size:11px}.results-heading time{max-width:115px;font-size:9px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.metric{min-height:94px;padding:10px;border-radius:12px}.metric-top{gap:7px}.metric-icon{width:31px;height:31px;border-radius:9px}.metric-icon svg{width:20px;height:20px}.metric-label{font-size:10px}.metric strong{margin-top:8px;font-size:18px;letter-spacing:-.4px}.metric small{font-size:9px}.metric.wide{grid-column:span 2}.empty{min-height:160px}.footnote{font-size:9px}}
@media(max-width:380px){.hero{grid-template-columns:minmax(0,1fr) 31%;min-height:135px}.hero h1{font-size:25px}.hero-copy p:last-child{font-size:11px}.mascot img{width:165%}.facts{column-gap:8px}.metric strong{font-size:16px}}
@media(min-width:901px){.results-card{padding:30px 14px 23px 29px}.results-heading{gap:20px;margin-bottom:30px}.gauge{width:64px;height:64px}.hero h1{font-size:48px}.provider-card{padding:12px 20px 17px}.provider-top{min-height:88px}.facts{margin-top:6px}.run{min-height:51px}.cooldown{padding:13px 8px}.metrics{grid-template-columns:repeat(12,minmax(0,1fr));gap:22px 15px}.metric:nth-child(-n+4){grid-column:span 3}.metric:nth-child(n+5){grid-column:span 4}.metric.wide{grid-column:span 4}.metric-label{font-size:16px}.metric strong{font-size:28px}.metric small{font-size:12px}.results-heading h2{font-size:28px}.results-heading p{font-size:15px}}
@media(max-width:900px){.metric:nth-child(n){grid-column:span 1}.metric.wide{grid-column:span 2}}
.metric-status{display:inline-block!important;width:auto!important;margin-top:4px!important;padding:4px 9px;border-radius:999px;background:#e5f2e4;color:#28552b;font-size:12px!important;letter-spacing:0}.metric-status.failed{background:#ffebe3;color:#a64437}.metric-status.pending{background:#f4eddb;color:#705b2d}.attempt-log{margin:-25px 0 20px;padding:10px 13px;border:1px solid #efdfd2;border-radius:10px;background:#fff8f1;color:var(--muted);font-size:12px}.attempt-log summary{color:var(--teal);font-weight:750;cursor:pointer}.attempt-log p{margin:7px 0 0}.attempt-log code{font-size:11px;overflow-wrap:anywhere}
.extension-list{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}.extension-list span{padding:4px 7px;border:1px solid #eddfd2;border-radius:999px;background:#fffdf9;font-size:11px;color:var(--muted)}
</style>
</head>
<body>
<svg class="svg-defs" aria-hidden="true" xmlns="http://www.w3.org/2000/svg">
<symbol id="i-infinity" viewBox="0 0 96 48"><path d="M31 12C18 12 8 22 8 30s9 13 18 10c8-3 16-17 25-24 9-7 20-6 28 1 8 7 11 15 4 21-7 6-17 4-24-2L31 12Z" fill="none" stroke="#7441d5" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/></symbol>
<symbol id="i-server" viewBox="0 0 32 32"><rect x="4" y="5" width="24" height="9" rx="2"/><rect x="4" y="18" width="24" height="9" rx="2"/><path d="M9 9h.01M9 22h.01M14 9h9M14 22h9"/></symbol>
<symbol id="i-layers" viewBox="0 0 32 32"><path d="m16 4 12 7-12 7L4 11l12-7Z"/><path d="m4 16 12 7 12-7M4 21l12 7 12-7"/></symbol>
<symbol id="i-check" viewBox="0 0 32 32"><path d="M16 4 27 8v8c0 7-4.5 11-11 14C9.5 27 5 23 5 16V8l11-4Z"/><path d="m11 16 3.5 3.5L21 13"/></symbol>
<symbol id="i-code" viewBox="0 0 32 32"><path d="m11 7-8 9 8 9M21 7l8 9-8 9M18 4l-4 24"/></symbol>
<symbol id="i-pin" viewBox="0 0 32 32"><path d="M26 13c0 7-10 16-10 16S6 20 6 13a10 10 0 1 1 20 0Z"/><circle cx="16" cy="13" r="3"/></symbol>
<symbol id="i-gauge" viewBox="0 0 32 32"><path d="M5 23a12 12 0 1 1 22 0M9 22h14M16 17l6-7"/><circle cx="16" cy="17" r="1.5"/></symbol>
<symbol id="i-fingerprint" viewBox="0 0 32 32"><path d="M16 5a10 10 0 0 0-10 10c0 5-1 8-2 10M16 9a6 6 0 0 0-6 6c0 6-1 10-3 13M16 13a2 2 0 0 0-2 2c0 6-.5 10-2 13M16 5a10 10 0 0 1 10 10c0 4 .5 8 2 11M16 9a6 6 0 0 1 6 6c0 5 1 9 2 11"/></symbol>
<symbol id="i-file" viewBox="0 0 32 32"><path d="M8 4h10l7 7v17H8zM18 4v8h7M12 18h9M12 22h9"/></symbol>
<symbol id="i-chip" viewBox="0 0 32 32"><rect x="7" y="7" width="18" height="18" rx="3"/><path d="M12 2v5m8-5v5m-8 18v5m8-5v5M2 12h5m-5 8h5m18-8h5m-5 8h5"/></symbol>
<symbol id="i-php" viewBox="0 0 32 32"><ellipse cx="16" cy="16" rx="14" ry="9"/><path d="M7 19l2-8h4l-1 3h2l1-3h3l-2 8h-3l1-3h-2l-1 3H7Zm12 0 2-8h4l-1 3h2l1-3h2l-2 8h-3l1-3h-2l-1 3h-3Z"/></symbol>
<symbol id="i-db" viewBox="0 0 32 32"><ellipse cx="16" cy="7" rx="11" ry="4"/><path d="M5 7v18c0 2 5 4 11 4s11-2 11-4V7M5 16c0 2 5 4 11 4s11-2 11-4M5 24c0 2 5 4 11 4s11-2 11-4"/></symbol>
<symbol id="i-folder" viewBox="0 0 32 32"><path d="M3 9a2 2 0 0 1 2-2h8l3 4h11a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9Z"/></symbol>
<symbol id="i-clock" viewBox="0 0 32 32"><circle cx="16" cy="16" r="12"/><path d="M16 9v8l5 3"/></symbol>
<symbol id="i-refresh" viewBox="0 0 32 32"><path d="M27 12a12 12 0 0 0-21-4L3 11m0-7v7h7M5 20a12 12 0 0 0 21 4l3-3m0 7v-7h-7"/></symbol>
</svg>
<header class="topbar"><div class="topbar-inner"><a class="brand" href="https://thehostboy.com/" aria-label="TheHostBoy"><img src="https://thehostboy.com/hostboy-face-mark.png" alt="">TheHost<span>Boy</span></a></div></header>
<main class="page">
<section class="hero" aria-labelledby="hero-title"><div class="hero-copy"><p class="eyebrow">Hosting checker</p><h1 id="hero-title">A live check of <em><?= $escape($config['provider']) ?></em></h1><p>Real, on-demand performance and environment test for this hosting plan.</p></div><div class="mascot" aria-hidden="true"><span class="foliage foliage-left"><svg viewBox="0 0 170 130"><path fill="#c4d1a4" d="M82 128C71 88 48 55 24 35c1 37 17 70 58 93Zm2-1C73 79 78 41 95 8c18 37 16 77-11 119Zm2-1c8-38 34-70 68-91-5 38-26 71-68 91Z"/><path fill="none" stroke="#a9b982" stroke-width="3" stroke-linecap="round" d="M83 129c-3-35-23-67-58-91m58 91c-7-46-2-84 12-118m-12 118c14-38 38-68 71-91"/></svg></span><span class="foliage foliage-right"><svg viewBox="0 0 170 130"><path fill="#bacb97" d="M83 129C72 83 51 44 29 22c-1 42 15 79 54 107Zm1 0C76 78 88 35 111 4c12 42 5 86-27 125Zm2-1c11-42 39-70 74-89-8 38-32 68-74 89Z"/><path fill="none" stroke="#a5b87d" stroke-width="3" stroke-linecap="round" d="M84 129C78 83 57 47 32 23m52 106c-4-47 4-87 27-124m-26 123c16-39 45-67 73-88"/></svg></span><img src="assets/hostboy-checker-mascot.png" alt=""></div></section>
<div class="dashboard">
<aside class="provider-card" aria-label="Hosting account details">
<?php if ($message !== ''): ?><p class="message" role="status"><?= $escape($message) ?></p><?php endif; ?>
<div class="provider-top"><div class="provider-mark" aria-hidden="true"><svg><use href="#<?= strcasecmp(trim((string) $config['provider']), 'InfinityFree') === 0 ? 'i-infinity' : 'i-server' ?>"></use></svg></div><div class="provider-name"><h2><?= $escape($config['provider']) ?></h2><a href="<?= $escape($providerDetailsUrl) ?>">Provider details ↗</a></div></div>
<div class="facts"><div class="fact"><div class="fact-icon"><svg><use href="#i-layers"></use></svg></div><div class="fact-copy"><small>Plan</small><strong><?= $escape($config['plan']) ?></strong></div></div>
<div class="fact"><div class="fact-icon"><svg><use href="#i-check"></use></svg></div><div class="fact-copy"><small>Status</small><?php $displayStatus = (string) ($state['status'] ?? ''); $statusClass = $lastTimestamp <= 0 ? 'ready' : (in_array($displayStatus, ['rejected', 'error'], true) ? 'failed' : ($displayStatus === 'running' ? 'pending' : '')); ?><span class="status <?= $statusClass ?>"><?= $lastTimestamp > 0 ? $escape(ucfirst($displayStatus !== '' ? $displayStatus : 'unknown')) : 'Ready' ?></span></div></div>
<div class="fact"><div class="fact-icon"><svg><use href="#i-code"></use></svg></div><div class="fact-copy"><small>Runtime</small><strong title="<?= $escape($config['configuration']) ?>"><?= $escape($runtimeLabel) ?></strong></div></div>
<div class="fact"><div class="fact-icon"><svg><use href="#i-pin"></use></svg></div><div class="fact-copy"><small>Region</small><strong><?= $escape($config['region']) ?></strong></div></div></div>
<?php if ($config['mode'] === 'form'): ?><form method="post"><button class="run" type="submit"><svg aria-hidden="true"><use href="#i-refresh"></use></svg>Run a fresh check</button></form><?php elseif ($config['mode'] === 'auto'): ?><p class="message">This page runs a check on load.</p><?php endif; ?>
<div class="cooldown"><svg aria-hidden="true"><use href="#i-clock"></use></svg>Cooldown: <?= $escape($config['cooldownSeconds']) ?> seconds</div>
</aside>
<section class="results-card" aria-labelledby="results-title"><div class="results-heading"><span class="gauge"><svg aria-hidden="true"><use href="#i-gauge"></use></svg></span><div><h2 id="results-title">Latest run results</h2><p>Live measurements from the most recent check.</p></div><?php if ($lastTimestamp > 0): ?><time><?= $escape(gmdate('M j, Y · H:i:s', $lastTimestamp)) ?> UTC</time><?php endif; ?></div>
<details class="attempt-log"><summary>Latest attempt diagnostics<?php if ($attemptTimestamp > 0): ?> · <?= $escape(gmdate('M j, Y H:i:s', $attemptTimestamp)) ?> UTC<?php endif; ?></summary><p><?= $escape($attemptExplanation) ?></p><?php if ($attemptStatus !== ''): ?><p>Status: <strong><?= $escape($attemptStatus) ?></strong> · Stage: <strong><?= $escape($attemptStage) ?></strong><?php if ($attemptHttpStatus !== null): ?> · HTTP <?= $escape($attemptHttpStatus) ?><?php endif; ?></p><?php endif; ?><?php if (is_string($latestAttempt['apiError'] ?? null) && $latestAttempt['apiError'] !== ''): ?><p>API detail: <code><?= $escape($latestAttempt['apiError']) ?></code></p><?php endif; ?><?php if (is_string($latestAttempt['requestId'] ?? null)): ?><p>Request ID: <code><?= $escape($latestAttempt['requestId']) ?></code></p><?php endif; ?></details>
<?php if ($lastTimestamp > 0 && $lastMetrics): ?><div class="metrics">
<div class="metric"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-fingerprint"></use></svg></span><span class="metric-label">SHA-256</span></div><div><strong><?= $escape(number_format((float) $lastMetrics['hashMs'], 2)) ?> ms</strong><small>Hash sample</small></div></div>
<div class="metric"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-file"></use></svg></span><span class="metric-label">Temp file</span></div><div><strong><?= isset($lastMetrics['diskMs']) ? $escape(number_format((float) $lastMetrics['diskMs'], 2)) . ' ms' : 'Unavailable' ?></strong><small>Read and write</small></div></div>
<div class="metric"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-chip"></use></svg></span><span class="metric-label">PHP memory limit</span></div><div><strong><?= isset($lastMetrics['memoryLimitBytes']) ? $escape(number_format((float) $lastMetrics['memoryLimitBytes'] / 1048576, 0)) . ' MiB' : 'Unknown' ?></strong><small>Configured script limit</small></div></div>
<div class="metric"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-chip"></use></svg></span><span class="metric-label">Peak PHP memory</span></div><div><strong><?= isset($lastMetrics['phpPeakMemoryBytes']) ? $escape(number_format((float) $lastMetrics['phpPeakMemoryBytes'] / 1048576, 2)) . ' MiB' : 'Unknown' ?></strong><small>Script allocation; not total host RAM</small></div></div>
<div class="metric"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-php"></use></svg></span><span class="metric-label">OPcache</span></div><div><strong><?= $escape(ucfirst((string) ($lastMetrics['opcacheStatus'] ?? 'unknown'))) ?></strong><small>Host visibility may be restricted</small></div></div>
<div class="metric wide"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-code"></use></svg></span><span class="metric-label">Common PHP extensions</span></div><?php $extensions = is_array($lastMetrics['extensionAvailability'] ?? null) ? $lastMetrics['extensionAvailability'] : []; ?><div class="extension-list"><?php foreach (['curl', 'gd', 'intl', 'mbstring', 'mysqli', 'pdo_mysql', 'soap', 'sodium', 'xml', 'zip'] as $extension): $available = $extensions[$extension] ?? null; ?><span><?= $escape($extension) ?>: <?= $available === true ? 'available' : ($available === false ? 'unavailable' : 'unknown') ?></span><?php endforeach; ?></div><small>Unknown means the host did not expose the result.</small></div>
<div class="metric"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-php"></use></svg></span><span class="metric-label">PHP</span></div><div><strong><?= $escape($lastMetrics['phpVersion'] ?? 'Unknown') ?></strong><small>Runtime version</small></div></div>
<?php $mysqlState = (string) ($lastMetrics['mysqlStatus'] ?? ''); $mysqlStatusClass = $mysqlState === 'failed' ? 'failed' : ($mysqlState === 'connected' ? '' : 'pending'); ?><div class="metric mysql"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-db"></use></svg></span><span class="metric-label">MySQL</span></div><div><strong class="metric-status <?= $mysqlStatusClass ?>"><?= $mysqlState !== '' ? $escape(ucfirst($mysqlState)) : 'Not run yet' ?></strong><small><?= isset($lastMetrics['mysqlQueryMs']) ? $escape(number_format((float) $lastMetrics['mysqlQueryMs'], 2)) . ' ms · SELECT 1' : 'Connection probe' ?><?= is_array($lastMetrics['actions']['mysql'] ?? null) ? ' · ' . $escape($actionSampleLabel($lastMetrics, 'mysql')) : '' ?></small></div></div>
<?php $compressionAction = $lastMetrics['actions']['compression1MiB'] ?? null; ?><div class="metric"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-layers"></use></svg></span><span class="metric-label">Compression</span></div><div><strong><?= is_array($compressionAction) ? $escape(number_format((float) $compressionAction['durationMs'], 2)) . ' ms' : 'Not run yet' ?></strong><small><?= is_array($compressionAction) ? $escape($actionSampleLabel($lastMetrics, 'compression1MiB')) : 'Hourly probe' ?></small></div></div>
<?php $fileIoAction = $lastMetrics['actions']['fileIo4MiB'] ?? null; ?><div class="metric wide"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-folder"></use></svg></span><span class="metric-label">File I/O</span></div><div><strong><?= is_array($fileIoAction) ? $escape(number_format((float) $fileIoAction['writeMs'], 2)) . ' / ' . $escape(number_format((float) $fileIoAction['readMs'], 2)) . ' ms' : 'Not run yet' ?></strong><small><?= is_array($fileIoAction) ? $escape($actionSampleLabel($lastMetrics, 'fileIo4MiB')) : 'Six-hour probe' ?></small></div></div>
<?php $syntheticAction = $lastMetrics['actions']['phpSynthetic'] ?? null; ?><div class="metric wide"><div class="metric-top"><span class="metric-icon"><svg><use href="#i-layers"></use></svg></span><span class="metric-label">Synthetic PHP workload</span></div><div><strong><?= is_array($syntheticAction) ? $escape(number_format((float) $syntheticAction['durationMs'], 2)) . ' ms' : 'Not run yet' ?></strong><small><?= is_array($syntheticAction) ? $escape($actionSampleLabel($lastMetrics, 'phpSynthetic')) . ' · fixed 2,000 item JSON and sort task' : 'Fixed 2,000 item JSON and sort task · six-hour limit' ?></small><small>Synthetic microbenchmark; not a measure of normal site traffic.</small></div></div>
</div><?php else: ?><div class="empty"><div class="empty-state"><svg aria-hidden="true"><use href="#i-gauge"></use></svg><strong>No check results yet</strong><span>Run a fresh check to see this hosting plan’s measurements.</span></div></div><?php endif; ?>
</section></div>
<p class="footnote">Measurements are point-in-time samples and may vary between runs. <span class="checker-version">PHP checker v<?= $escape($checkerVersion) ?></span></p>
</main></body></html>
