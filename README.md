# TheHostBoy checker for PHP

Measures a bounded SHA-256 workload, temporary-file read/write timing, PHP memory limit and script-accounted peak memory, OPcache visibility/status, common PHP extension availability, and PHP runtime version. A fixed-size synthetic JSON/sort action is rate limited separately by the API.

## Requirements

- PHP CLI 8.0 or newer with `random_bytes`, `hrtime`, and HTTPS stream support
- HTTPS access to your TheHostBoy instance

No Composer packages are required. Run from CLI; the script returns 404 if invoked through a web request.

## Community checker setup

Create an account and checker installation on TheHostBoy, verify a domain you control, and copy the one-time key. Use the community report endpoint:

```sh
export HOSTBOY_REPORT_URL='https://HOSTBOY_DOMAIN/api/v1/community/reports'
export HOSTBOY_CHECKER_KEY='YOUR_INSTALLATION_KEY'
php hostboy-checker.php
```

The report URL and key are provided by TheHostBoy. Keep the key private; it allows submissions for this installation. To run periodically, configure both environment variables in the hosting account's cron environment and schedule `php /absolute/path/hostboy-checker.php`. Do not commit a key or a `.env` file.

The script sends a report at most once per run, retries bounded transient failures, times out requests, and does not follow redirects. Every run measures a small hash and temporary-file sample; gzip compression of 1 MiB runs at most hourly, and 4 MiB file read/write runs every six hours. The PHP synthetic JSON encode/decode and sort workload is capped at 2,000 items and has its own six-hour API cooldown. It is labeled synthetic and is not representative of normal website traffic. PHP reports script-accounted peak memory (not total host RAM), OPcache state, and common extension availability; restrictions or hidden values remain marked unknown or restricted. The API reserves optional actions before they run; local cooldowns are saved only after a grant, and the API enforces them across checker processes. The checker performs local CPU and temporary-storage work; it does not scan site files or collect visitor data.

The default endpoint for a user-contributed installation is `/api/v1/community/reports`. Provider-authorized installations use the exact report URL supplied by an administrator. Community results are labeled self-reported and kept out of provider plan rankings.

## Shared-host web checker

Both PHP checker entry points submit peak PHP script allocation (not total host RAM), OPcache state, and availability of common extensions. Values hidden by host restrictions remain unknown or restricted. The API reserves the fixed-size synthetic JSON encode/decode and sort task (exactly 2,000 items) no more than once every six hours. The result is labeled synthetic and does not represent normal site traffic.

`index.php` adds a branded, user-initiated web check for PHP shared hosting without CLI or cron. Copy `index.php`, `version.txt`, and the `assets/` directory into the site root, and the configured `config.php` into `.hostboy-private/`. The page identifies itself as the PHP checker and reads its visible version from `version.txt`; update that file when releasing a new checker version. Keep that directory protected by the supplied deny-all `.htaccess` file. The config returns 404 if requested directly and is loaded only by `index.php`.

Set `mode` to `form` to show a Run a fresh check button, or `auto` to run on page load. The shared installation cooldown defaults to 60 seconds and cannot be configured below 60 seconds. The page shows the last run and its PHP version, hash timing, temporary-file timing, memory limit, and optional MySQL check result. “Latest attempt diagnostics” shows the current stage, HTTP status, request ID, and a short API validation message when the API returns one. That message is restricted to a bounded 4xx `error` field, stripped to safe characters, and has the checker key redacted; response bodies and credentials are never stored. The private `.hostboy-private/latest-attempt.json` record is overwritten for each attempt and contains no keys or credentials. Empty optional action measurements are sent as a JSON object, as required by the report API schema. Additional probes run only after the API grants a single-use reservation: 1 MiB gzip compression hourly, 4 MiB temporary file read/write every six hours, and the optional MySQL probe hourly. The API enforces these per-key cooldowns across checker instances. Enable the `mysql` config and fill in the host, port, database, username, and password to run a read-only `SELECT 1` check. Set the connect and read timeouts between 1 and 15 seconds. MySQL TLS is not configured, so use this only with a provider-controlled private database endpoint. Credentials stay in the protected config and are never sent to TheHostBoy; reports contain only the connection status and elapsed time. The check uses `mysqli` when that PHP extension is available and reports unavailable otherwise. Every accepted sample is sent to `reportUrl` using `checkerKey`; the key is never sent to the browser. The `.hostboy-private` directory must contain the supplied deny-all `.htaccess` file because it stores the last-run state and lock.

The CLI checker remains available as `hostboy-checker.php`. Across the Node, Python, shell, and PHP CLI repos, configuration uses the same `HOSTBOY_REPORT_URL` and `HOSTBOY_CHECKER_KEY` environment variables; the web page uses the equivalent keys in its private PHP config.


## Automated deployments

Deployment setup and secret names are documented in [deployment targets](docs/deployment-targets.md). ShipperCLI’s FTPS provider deploys the InfinityFree checker after changes reach `main`; a separate SFTP workflow remains available for future SFTP targets. The deployment uploads only the public checker files and leaves its private configuration in place.
