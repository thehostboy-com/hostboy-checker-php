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

For local tools, `.deploy-secrets.local.env` is ignored by Git and restricted to the current user. It is a blank template because no compatible SFTP target credentials have been provided. Do not put production values in tracked files.

## ShipperCLI and InfinityFree compatibility

ShipperCLI’s public workflow describes deployments through installed provider integrations, and its cPanel provider expects cPanel API access. Its published provider catalog does not document a generic SFTP service. See [ShipperCLI GitHub Actions](https://shippercli.com/docs/github_actions), [provider catalog](https://shippercli.com/providers), and [cPanel configuration](https://shippercli.com/providers/cpanel/configuration).

InfinityFree documents FTP over TLS, not SFTP, and its support administrator says the FTP service is for site administration rather than automated uploads. Keep InfinityFree as a manually updated test target; do not add it to `SFTP_DEPLOY_TARGETS_JSON`. See [InfinityFree FTP/SFTP guidance](https://forum.infinityfree.com/t/unable-to-ftp-for-new-account-and-domain/120145/2) and [automation policy clarification](https://forum.infinityfree.com/t/connection-is-closed-by-foreign-host/74457).

When a future provider offers an allowed SFTP deployment account, add only its display name and ID to the repository variable, then place the corresponding connection values in repository or organization-level Actions secrets. For ShipperCLI-managed providers, wire a separate provider-specific Shipper workflow only after the target and provider capability are confirmed.
