# Automated deployment targets

`.github/workflows/deploy-sftp.yml` runs after pushes to `main` and can also be started manually. It fans out to every target listed in the GitHub Actions repository variable `SFTP_DEPLOY_TARGETS_JSON`. Only target `id` and public display `name` belong in that JSON; connection and path details belong in GitHub Actions secrets.

Example repository variable:

```json
[{"id":"SHARED_STAGE","name":"Shared hosting staging"}]
```

For each target ID, add these repository or organization-level Actions secrets:

- `DEPLOY_<ID>_SFTP_HOST`
- `DEPLOY_<ID>_SFTP_PORT`
- `DEPLOY_<ID>_SFTP_USERNAME`
- `DEPLOY_<ID>_SFTP_PRIVATE_KEY` (a dedicated deployment key)
- `DEPLOY_<ID>_SFTP_KNOWN_HOSTS` (pinned host key; do not use `ssh-keyscan` at deploy time)
- `DEPLOY_<ID>_SFTP_REMOTE_PATH`

The reusable workflow uploads only `index.php`, `version.txt`, and `assets/hostboy-checker-mascot.png`. The remote root must already contain `.hostboy-private/config.php` and its deny-all `.htaccess`; deployment does not touch either file or delete remote files. The `assets` directory is created if missing. A failed/missing secret fails the target job rather than printing secret values.

For local tools, `.deploy-secrets.local.env` is ignored by Git and restricted to the current user. It stores the local FTPS deployment values; do not put production values in tracked files.

## ShipperCLI and InfinityFree

InfinityFree's FTP endpoint uses explicit FTPS, not SFTP. Its support administrator has clarified that reasonable automated FTP uploads from GitHub Actions are allowed. This repository provides a small ShipperCLI FTPS provider and deploys on pushes to `main` through `.github/workflows/deploy-shipper-ftps.yml`. See [ShipperCLI GitHub Actions](https://shippercli.com/docs/github_actions), [ShipperCLI provider catalog](https://shippercli.com/providers), and [InfinityFree automation policy clarification](https://forum.infinityfree.com/t/using-github-actions-for-automatic-upload-to-infinityfree/111008).

Configure these repository Actions secrets: `HOSTBOY_FTPS_HOST`, `HOSTBOY_FTPS_PORT`, `HOSTBOY_FTPS_USERNAME`, `HOSTBOY_FTPS_PASSWORD`, and `HOSTBOY_FTPS_REMOTE_PATH`. Keep the remote path and all connection values secret. The provider requires TLS, uses bounded retries and timeouts, uploads only the allowlisted public files, and never deletes remote files or touches `.hostboy-private/config.php` or its deny-all `.htaccess`.

The same provider can be extended with additional named targets and Shipper profiles. Keep target IDs and display names in tracked configuration; place each target's credentials and destination path in GitHub Actions secrets. The separate SFTP matrix workflow remains available for hosts that support pinned SFTP.
