<?php

declare(strict_types=1);

namespace TheHostBoy\ShipperFtps;

use ShipperCli\Contracts\DeploymentProviderInterface;
use Symfony\Component\Process\Process;

final class FtpsProvider implements DeploymentProviderInterface
{
    private string $lastError = '';

    /** @param array<string, mixed> $config */
    public function __construct(private readonly array $config = [])
    {
    }

    public function validate(object $project, object $profile): array
    {
        $errors = [];
        $target = $this->targetFor($profile);
        foreach (['host', 'username', 'password', 'remote_path'] as $required) {
            if (! isset($target[$required]) || ! is_string($target[$required]) || $target[$required] === '') {
                $errors[] = "FTPS target is missing a valid {$required}";
            }
        }

        $host = $target['host'] ?? null;
        if (is_string($host) && ! preg_match('/\A(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\d{1,3}(?:\.\d{1,3}){3})\z/', $host)) {
            $errors[] = 'FTPS host must be a hostname or IPv4 address';
        }

        $port = $target['port'] ?? null;
        if (! is_int($port) && !(is_string($port) && ctype_digit($port))) {
            $errors[] = 'FTPS port must be an integer from 1 to 65535';
        } elseif ((int) $port < 1 || (int) $port > 65535) {
            $errors[] = 'FTPS port must be an integer from 1 to 65535';
        }

        foreach (['username', 'password'] as $credential) {
            $value = $target[$credential] ?? null;
            if (is_string($value) && (str_contains($value, "\n") || str_contains($value, "\r"))) {
                $errors[] = "FTPS {$credential} contains an unsupported line break";
            }
        }

        $remotePath = $target['remote_path'] ?? null;
        if (is_string($remotePath) && ! $this->validRemotePath($remotePath)) {
            $errors[] = 'FTPS remote_path must be an absolute path without traversal segments';
        }

        if (! method_exists($project, 'path') || ! is_string($project->path()) || ! is_dir($project->path())) {
            $errors[] = 'Project path must resolve to a local directory';
        }

        $files = $target['files'] ?? null;
        if (! is_array($files) || $files === []) {
            $errors[] = 'FTPS target must define a non-empty files allowlist';
        } else {
            foreach ($files as $file) {
                if (! is_string($file) || ! $this->validRelativePath($file)) {
                    $errors[] = 'FTPS files must be safe relative paths without traversal segments';
                    break;
                }
            }
        }

        return $errors;
    }

    public function plan(object $project, object $profile): array
    {
        $target = $this->targetFor($profile);
        $files = is_array($target['files'] ?? null) ? array_values($target['files']) : [];
        $endpoint = (string) ($target['host'] ?? 'unknown').':'.(string) ($target['port'] ?? 'unknown');

        return [
            'provider' => $this->getName(),
            'project' => method_exists($project, 'name') ? $project->name() : 'checker',
            'profile' => method_exists($profile, 'name') ? $profile->name() : 'production',
            'branch' => method_exists($profile, 'branch') ? $profile->branch() : 'unknown',
            'path' => method_exists($project, 'path') ? $project->path() : '.',
            'target' => $endpoint,
            'remote_path' => (string) ($target['remote_path'] ?? 'unknown'),
            'files' => $files,
            'actions' => [
                'Connect using explicit TLS (FTPS)',
                'Upload only the configured file allowlist',
                'Keep existing remote files and private configuration intact',
            ],
        ];
    }

    public function apply(object $project, object $profile): bool
    {
        $errors = $this->validate($project, $profile);
        if ($errors !== []) {
            $this->lastError = implode('; ', $errors);

            return false;
        }

        $target = $this->targetFor($profile);
        $root = rtrim((string) $project->path(), DIRECTORY_SEPARATOR);
        $host = (string) $target['host'];
        $port = (int) $target['port'];
        $remotePath = rtrim((string) $target['remote_path'], '/');
        $netrcPath = tempnam(sys_get_temp_dir(), 'shipper-ftps-');
        if ($netrcPath === false) {
            $this->lastError = 'Unable to create a private temporary credential file';

            return false;
        }

        try {
            if (! chmod($netrcPath, 0600)) {
                throw new \RuntimeException('Unable to restrict temporary credential file permissions');
            }
            $netrc = sprintf(
                "machine %s login %s password %s\n",
                $host,
                $this->quoteNetrc((string) $target['username']),
                $this->quoteNetrc((string) $target['password']),
            );
            if (file_put_contents($netrcPath, $netrc, LOCK_EX) === false) {
                throw new \RuntimeException('Unable to write the private temporary credential file');
            }

            foreach ($target['files'] as $relativePath) {
                $localPath = $root.DIRECTORY_SEPARATOR.str_replace('/', DIRECTORY_SEPARATOR, $relativePath);
                if (! is_file($localPath) || ! is_readable($localPath)) {
                    throw new \RuntimeException("Allowlisted deployment file is missing or unreadable: {$relativePath}");
                }

                $urlPath = implode('/', array_map('rawurlencode', explode('/', $remotePath.'/'.$relativePath)));
                $url = sprintf('ftp://%s:%d/%s', $host, $port, ltrim($urlPath, '/'));
                $process = new Process([
                    'curl',
                    '--silent',
                    '--show-error',
                    '--fail',
                    '--ftp-pasv',
                    '--ssl-reqd',
                    '--ftp-create-dirs',
                    '--connect-timeout', '20',
                    '--max-time', '90',
                    '--retry', '2',
                    '--retry-delay', '2',
                    '--retry-connrefused',
                    '--netrc-file', $netrcPath,
                    '--upload-file', $localPath,
                    $url,
                ]);
                $process->setTimeout(100);
                $process->run();

                if (! $process->isSuccessful()) {
                    throw new \RuntimeException("FTPS upload failed for {$relativePath} (curl exit {$process->getExitCode()})");
                }
            }

            $this->lastError = '';

            return true;
        } catch (\Throwable $exception) {
            $this->lastError = $exception->getMessage();

            return false;
        } finally {
            if (is_file($netrcPath)) {
                @unlink($netrcPath);
            }
        }
    }

    public function destroy(object $project, object $profile): bool
    {
        $this->lastError = 'FTPS provider intentionally does not delete remote sites or files';

        return false;
    }

    public function getName(): string
    {
        return 'ftps';
    }

    public function getLastError(): string
    {
        return $this->lastError;
    }

    /** @return array<string, mixed> */
    private function targetFor(object $profile): array
    {
        $targets = $this->config['targets'] ?? null;
        $targetId = method_exists($profile, 'get') ? $profile->get('target') : null;

        if (! is_array($targets) || ! is_string($targetId) || ! isset($targets[$targetId]) || ! is_array($targets[$targetId])) {
            return [];
        }

        return $targets[$targetId];
    }

    private function validRemotePath(string $path): bool
    {
        if (! str_starts_with($path, '/') || str_contains($path, "\n") || str_contains($path, "\r")) {
            return false;
        }

        return $this->validPathSegments($path, true);
    }

    private function validRelativePath(string $path): bool
    {
        return $path !== '' && ! str_starts_with($path, '/') && $this->validPathSegments($path, false);
    }

    private function validPathSegments(string $path, bool $allowRoot): bool
    {
        if (! preg_match('~\A[A-Za-z0-9._/-]+\z~', $path) || str_contains($path, '//')) {
            return false;
        }

        foreach (explode('/', $path) as $segment) {
            if ($segment === '..' || $segment === '.') {
                return false;
            }
        }

        return $allowRoot || $path !== '';
    }

    private function quoteNetrc(string $value): string
    {
        if (str_contains($value, "\n") || str_contains($value, "\r")) {
            throw new \RuntimeException('Credentials cannot contain line breaks');
        }

        return '"'.str_replace(['\\', '"'], ['\\\\', '\\"'], $value).'"';
    }
}
