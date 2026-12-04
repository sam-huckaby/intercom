# Household-initiated signed updates

Both Ed25519 and ML-DSA-65 signatures are required. Checking a feed never starts
installation; a locally authenticated household administrator must approve it.

## Publisher setup

On supported Node 24.14+:

```sh
npm run build
node server/dist/publisher.js keygen /private/path/intercom-release.json
```

Keep the private dual-key JSON off Cloudflare, household gateways and source
control. Install only its `.pub` trust JSON on gateways through trusted host setup.

Build on the target Linux architecture, bump code/package versions, use a strictly
increasing release sequence, review the changelog, then:

```sh
node server/dist/publisher.js pack \
  /private/path/intercom-release.json \
  https://releases.example.com/intercom-VERSION-linux-arm64.tar.gz \
  4 /path/to/CHANGELOG.txt /path/to/output
```

The tarball contains built code and production dependencies. Upload its exact
bytes and signed `release.json`; published artifacts are immutable.
The manifest binds version, sequence, protocol 4, Node major 24, database schema 1,
platform, exact size and SHA-256. No database conversion is implemented.

## Managed installation

Use `deploy/intercom-managed.service` instead of the ordinary gateway service.
Set `INTERCOM_RELEASE_FEED` and `INTERCOM_RELEASE_PUBLIC_KEY_FILE`.
The unprivileged service user owns private data/update directories; the public
trust file should be root-owned/read-only.

For Docker, set the feed and `INTERCOM_RELEASE_KEY_PATH`, then use
`compose.yaml` plus `compose.managed.yaml`. Persist both volumes. No Docker socket
or root access is required. Without the supervisor, leave `INTERCOM_UPDATE_DIR`
unset so installation remains disabled.

The supervisor independently verifies signatures, sequence, platform,
checksum/size, disk space and safe extraction. It stops the gateway, snapshots
SQLite, journals activation, and checks candidate health in maintenance mode.
Failure restores code and database. Interrupted activation recovers on startup.
Message attempts interrupted by an update are never automatically resent.

Keep off-device backups and monitor recovery-snapshot storage. Atomic file
renames do not establish a filesystem-wide power-loss transaction. Physical Pi
power-loss behavior remains untested.

The supervisor is a separate process, not a separate security principal. Its
bootstrap and trust files are installed through host administration. Signatures
prove publisher identity, not code safety.
