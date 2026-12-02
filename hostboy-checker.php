<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

function memoryLimitBytes(): ?float
{
    $limit = ini_get('memory_limit');
    if (!preg_match('/^(\d+)\s*([KMG]?)$/i', (string) $limit, $parts)) {
        return null;
    }
    $factor = ['' => 1, 'K' => 1024, 'M' => 1048576, 'G' => 1073741824];
    return (float) $parts[1] * $factor[strtoupper($parts[2])];
}

function phpEnvironmentMetrics(): array
{
    $extensions = [];
    foreach (['curl', 'gd', 'intl', 'mbstring', 'mysqli', 'pdo_mysql', 'soap', 'sodium', 'xml', 'zip'] as $name) {
        $extensions[$name] = function_exists('extension_loaded') ? extension_loaded($name) : null;
    }
    $opcache = 'unknown';
    if (!extension_loaded('Zend OPcache')) $opcache = 'unavailable';
    elseif (!function_exists('opcache_get_status')) $opcache = 'restricted';
    else {
        $status = @opcache_get_status(false);
        if (is_array($status) && is_bool($status['opcache_enabled'] ?? null)) $opcache = $status['opcache_enabled'] ? 'enabled' : 'disabled';
        elseif ((string) @ini_get('opcache.enable') === '0') $opcache = 'disabled';
        elseif ($status === false) $opcache = 'restricted';
    }
    return ['phpPeakMemoryBytes' => function_exists('memory_get_peak_usage') ? memory_get_peak_usage() : null,
        'opcacheStatus' => $opcache, 'extensionAvailability' => $extensions];
}

function diskTiming(string $block): ?float
{
    $file = @tempnam(sys_get_temp_dir(), 'hostboy-');
    if ($file === false) {
        return null;
    }
    try {
        $start = hrtime(true);
        if (@file_put_contents($file, $block) !== strlen($block) || @file_get_contents($file) === false) {
            return null;
        }
        return (hrtime(true) - $start) / 1000000;
    } finally {
        @unlink($file);
    }
}

function dueActions(string $endpoint, string $key): array
{
    $directory = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'hostboy-actions-' . hash('sha256', $endpoint . $key);
    if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) return [];
    $lock = @fopen($directory . '/lock', 'c');
    if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
        if (is_resource($lock)) fclose($lock);
        return [];
    }
    try {
        $statePath = $directory . '/state.json';
        $state = json_decode((string) @file_get_contents($statePath), true);
        if (!is_array($state)) $state = [];
        $now = time();
        $due = [];
        if ($now - (int) ($state['compression1MiB'] ?? 0) >= 3600) $due['compression1MiB'] = $now;
        if ($now - (int) ($state['fileIo4MiB'] ?? 0) >= 21600) $due['fileIo4MiB'] = $now;
        if ($now - (int) ($state['phpSynthetic'] ?? 0) >= 21600) $due['phpSynthetic'] = $now;
        return $due;
    } finally { flock($lock, LOCK_UN); fclose($lock); }
}

function saveActionSchedule(string $endpoint, string $key, array $actions): void
{
    if (!$actions) return;
    $directory = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . 'hostboy-actions-' . hash('sha256', $endpoint . $key);
    if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) return;
    $lock = @fopen($directory . '/lock', 'c');
    if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) { if (is_resource($lock)) fclose($lock); return; }
    try {
        $path = $directory . '/state.json';
        $state = json_decode((string) @file_get_contents($path), true);
        if (!is_array($state)) $state = [];
        foreach ($actions as $action) $state[$action] = time();
        $temporary = @tempnam($directory, '.state-');
        if ($temporary === false) return;
        try {
            if (@file_put_contents($temporary, json_encode($state, JSON_THROW_ON_ERROR), LOCK_EX) === false) return;
            @chmod($temporary, 0600);
            @rename($temporary, $path);
        } finally { if (is_file($temporary)) @unlink($temporary); }
    } finally { flock($lock, LOCK_UN); fclose($lock); }
}

function actionMetrics(array $allowed): array
{
    $actions = [];
    if (in_array('compression1MiB', $allowed, true) && function_exists('gzencode')) {
        $sample = str_repeat('a', 1048576);
        $started = hrtime(true);
        $compressed = @gzencode($sample, 6, FORCE_GZIP);
        $duration = (hrtime(true) - $started) / 1000000;
        if (is_string($compressed)) $actions['compression1MiB'] = ['durationMs' => $duration, 'inputBytes' => strlen($sample), 'outputBytes' => strlen($compressed)];
    }
    if (in_array('fileIo4MiB', $allowed, true)) {
        $file = @tempnam(sys_get_temp_dir(), 'hostboy-action-');
        if ($file !== false) {
            try {
                $handle = @fopen($file, 'wb+');
                if ($handle === false) return $actions;
                try {
                    $chunk = str_repeat('a', 65536);
                    $complete = true;
                    $started = hrtime(true);
                    for ($i = 0; $i < 64; $i++) {
                        if (@fwrite($handle, $chunk) !== strlen($chunk)) { $complete = false; break; }
                    }
                    $writeMs = (hrtime(true) - $started) / 1000000;
                    if (!@rewind($handle)) $complete = false;
                    $started = hrtime(true);
                    $readBytes = 0;
                    while ($complete && !feof($handle)) {
                        $part = @fread($handle, 65536);
                        if (!is_string($part) || $part === '') { if (!feof($handle)) $complete = false; break; }
                        $readBytes += strlen($part);
                    }
                    $readMs = (hrtime(true) - $started) / 1000000;
                } finally {
                    fclose($handle);
                }
                if ($complete && $readBytes === 4194304) {
                    $actions['fileIo4MiB'] = ['writeMs' => $writeMs, 'readMs' => $readMs, 'bytes' => $readBytes];
                }
            } finally { @unlink($file); }
        }
    }
    return $actions;
}

function phpSyntheticAction(): ?array
{
    $started = hrtime(true);
    try {
        $rows = [];
        for ($i = 0; $i < 2000; $i++) $rows[] = ['id' => $i, 'score' => ($i * 17) % 997, 'label' => 'hostboy'];
        $decoded = json_decode(json_encode($rows, JSON_THROW_ON_ERROR), true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($decoded) || count($decoded) !== 2000) return null;
        usort($decoded, static fn(array $a, array $b): int => ($a['score'] <=> $b['score']) ?: ($a['id'] <=> $b['id']));
        if (($decoded[0]['score'] ?? PHP_INT_MAX) > ($decoded[1999]['score'] ?? -1)) return null;
        return ['durationMs' => (hrtime(true) - $started) / 1000000, 'items' => 2000];
    } catch (Throwable) { return null; }
}

function phpEnvironmentMetrics(): array
{
    $extensions = [];
    foreach (['curl', 'gd', 'intl', 'mbstring', 'mysqli', 'pdo_mysql', 'soap', 'sodium', 'xml', 'zip'] as $name) {
        $extensions[$name] = function_exists('extension_loaded') ? extension_loaded($name) : null;
    }
    $opcache = 'unknown';
    if (!extension_loaded('Zend OPcache')) $opcache = 'unavailable';
    elseif (!function_exists('opcache_get_status')) $opcache = 'restricted';
    else {
        $status = @opcache_get_status(false);
        if (is_array($status) && is_bool($status['opcache_enabled'] ?? null)) $opcache = $status['opcache_enabled'] ? 'enabled' : 'disabled';
        elseif ((string) @ini_get('opcache.enable') === '0') $opcache = 'disabled';
        elseif ($status === false) $opcache = 'restricted';
    }
    return ['phpPeakMemoryBytes' => function_exists('memory_get_peak_usage') ? memory_get_peak_usage() : null,
        'opcacheStatus' => $opcache, 'extensionAvailability' => $extensions];
}

function reserveActions(string $endpoint, string $key, array $requested): array
{
    if (!$requested) return [null, []];
    $actionUrl = preg_replace('~/reports$~', '/actions', $endpoint);
    if (!is_string($actionUrl) || $actionUrl === $endpoint) return [null, []];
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

try {
    $key = getenv('HOSTBOY_CHECKER_KEY');
    $endpoint = getenv('HOSTBOY_REPORT_URL');
    $url = $endpoint ? parse_url($endpoint) : false;
    $scheme = $url['scheme'] ?? '';
    if (!$key || empty($url['host']) || isset($url['user']) || isset($url['pass']) || isset($url['fragment']) || ($scheme !== 'https' &&
        !($scheme === 'http' && $url['host'] === '127.0.0.1'))) {
        throw new RuntimeException('Configure an HTTPS report URL and checker key');
    }
    $block = str_repeat('a', 1048576);
    try { $due = dueActions($endpoint, $key); } catch (Throwable) { $due = []; }
    [$reservationId, $allowedActions] = reserveActions($endpoint, $key, array_keys($due));
    saveActionSchedule($endpoint, $key, $allowedActions);
    $start = hrtime(true);
    for ($i = 0; $i < 32; $i++) {
        hash('sha256', $block, true);
    }
    $hashMs = (hrtime(true) - $start) / 1000000;
    $actions = actionMetrics($allowedActions);
    if (in_array('phpSynthetic', $allowedActions, true) && ($synthetic = phpSyntheticAction()) !== null) $actions['phpSynthetic'] = $synthetic;
    $environment = phpEnvironmentMetrics();
    $payload = json_encode([
        'runtime' => 'php',
        'schemaVersion' => 1,
        'version' => PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION,
        'suite' => 'hostboy-v1',
        'requestId' => bin2hex(random_bytes(16)),
        'actionReservationId' => $reservationId,
        'hashMs' => $hashMs,
        'diskMs' => diskTiming($block),
        'memoryLimitBytes' => memoryLimitBytes(),
        'phpPeakMemoryBytes' => $environment['phpPeakMemoryBytes'],
        'opcacheStatus' => $environment['opcacheStatus'],
        'extensionAvailability' => $environment['extensionAvailability'],
        'availableParallelism' => null,
        'actions' => $actions,
    ], JSON_THROW_ON_ERROR);
    $context = stream_context_create(['http' => [
        'method' => 'POST',
        'header' => "Authorization: Bearer {$key}\r\nContent-Type: application/json",
        'content' => $payload,
        'timeout' => 10,
        'follow_location' => 0,
        'ignore_errors' => true,
    ]]);
    for ($attempt = 0; $attempt < 3; $attempt++) {
        $result = @file_get_contents($endpoint, false, $context);
        $headers = function_exists('http_get_last_response_headers') ? http_get_last_response_headers() : ($http_response_header ?? []);
        $status = 0;
        if (preg_match('/^HTTP\/\S+ (\d{3})\b/', $headers[0] ?? '', $matches)) {
            $status = (int) $matches[1];
        }
        if ($status === 201 && $result !== false) {
            break;
        }
        if (($status >= 400 && $status < 500) || $attempt === 2) {
            throw new RuntimeException($status ? 'Report rejected (HTTP ' . $status . ')' : 'TheHostBoy report was not accepted');
        }
        usleep((int) (250000 * (2 ** $attempt)));
    }
    echo "TheHostBoy report accepted\n";
} catch (Throwable $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(1);
}
