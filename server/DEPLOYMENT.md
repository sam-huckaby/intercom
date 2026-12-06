# Deployment

## Hardware

Use a 64-bit Raspberry Pi OS installation on a Pi with a reliable power supply.
An Ethernet-connected Pi 3/4/5 is a straightforward starting point. A Zero 2 W
needs separate validation for memory/throughput and Wi-Fi reliability.
Use a high-endurance card or SSD. Test real power-loss recovery before gifting
an appliance.

Reserve the gateway's address using DHCP on the router. Devices must be on a
network without client isolation; guest Wi-Fi often blocks access.

## Native service

Install Node.js 24.14+ within Node 24, with native modern WebCrypto support, and copy the project to `/opt/intercom`.
Create an unprivileged `intercom` user and a private writable data directory
`/var/lib/intercom`. Install/build:

```sh
cd /opt/intercom
npm ci
npm run build
```

Adapt [`deploy/intercom.service`](deploy/intercom.service), install it using your
normal system administration process, and enable it with systemd. It binds to
loopback by default. Serve it through a local HTTPS reverse proxy.

### One-command Git updates on the server

Once this updater has been committed/pushed and pulled into the server checkout,
run as the **checkout owner**, not with `sudo npm`:

```sh
cd /opt/intercom
npm run update:server
```

The first time only, you need a manual `git pull --ff-only` to obtain this
new script. Since that pull makes Git already current before the updater runs,
use `npm run update:server -- --rebuild` for the first installation. Thereafter
use just `npm run update:server` without a preceding manual pull. `--rebuild`
also supports deliberately rebuilding an already-current, active installation;
it still performs all preflight/backup checks before stopping and rebuilding.

The command defaults to branch `main`, service `intercom.service`, data directory
`/var/lib/intercom`, and private root-owned backups under `/var/backups/intercom`.
It derives the checkout from the script location and verifies the running unit's
working directory and process command match that checkout. Node 24.14+ within
Node 24, Git, systemd, sudo, and the usual GNU coreutils/tar are required. The
checkout/build directories must be writable by the caller; npm needs build/dev
dependencies and access to its package registry. The branch must track the
same-named branch on a remote. No commit, push or live update is performed merely
by adding the script to the repository.

The updater:

1. Takes a per-repository update lock; refuses dirty/untracked changes, another
   branch, local commits ahead of upstream, or divergent history.
2. Fetches and pins one upstream commit **before downtime**. If already current,
   exits without sudo, a build or service restart (unless `--rebuild` is explicit).
3. Uses your normal sudo prompt to inspect the running process privately, confirms
   its actual SQLite database is within the configured data directory, checks
   existing local health and backup free space, and refuses managed/wrapper
   services. It never prints process environment variables.
4. Stops only `intercom.service` and verifies it is inactive with no main PID.
   Backs up the **entire stopped data directory** (including any SQLite WAL/SHM
   sidecars) and the previous compiled runtime to a new private snapshot directory.
5. Fast-forwards to the pinned commit, runs `npm ci --include=dev` and
   `npm run build` **without sudo**, then starts the gateway.
6. Requires an active systemd service and a successful local `/api/health` response
   (protocol 4/schema 1), retrying startup for approximately 30 seconds. Prints the
   installed commit and recovery-snapshot path on success.

Preflight-only mode:

```sh
npm run update:server -- --check
```

This fetches remote refs, inspects the service and disk, and may create/secure the
backup root directory, but does **not** stop, snapshot, merge, install, build or
restart. Like the update command, it exits early when Git is already current.
Combine `--check --rebuild` to check an already-current active installation.
An inactive/broken deployment still needs the manual recovery procedure below.

If your installation intentionally uses different paths or branch names, set
these in the shell running the updater (not in the gateway's environment file):

```sh
INTERCOM_UPDATE_BRANCH=main \
INTERCOM_UPDATE_DATA_DIR=/var/lib/intercom \
INTERCOM_UPDATE_BACKUP_DIR=/var/backups/intercom \
npm run update:server
```

The data directory must be dedicated, outside the checkout, and contain the
running process's actual `INTERCOM_DB`. Backups must be outside both checkout and
data directories; resolved symlinks must not overlap. Health uses IPv4 loopback
and the running gateway's `PORT` (default 3210). This command does not support the
managed updater, containers, or a systemd unit that wraps the gateway in npm/shell.
It changes no nginx, DNS, VPN, firewall, service-unit or credential configuration.

#### Backup retention and failed updates

Each snapshot contains:

- `data.tar`: complete stopped data directory, including private keys, sessions,
  identities and message history.
- `runtime.tar`: previous `server/dist` and package manifests/lockfile.
- `release.json`: old/candidate commits, checkout/data paths, unit and timestamp.

Snapshots remain root-owned inside a mode-700 directory. They are **not encrypted**
or off-device backups. After a successful startup health check, the updater keeps
**three completed snapshots** for this checkout/data directory: the new snapshot
and the two newest previous ones. Older matching snapshots are deleted. This
also recognizes completed snapshots from the original updater.

Cleanup only touches timestamped updater directories with matching `release.json`
metadata and exactly the three expected regular files. Manual backups, symlinks,
unrecognized contents and incomplete snapshots are left untouched. Failed
updates never trigger retention. If cleanup fails, a prominent warning reports
that more than three may remain; the healthy gateway is not stopped.

Space for a **fourth snapshot is temporarily needed** before successful cleanup.
The free-space check still runs before downtime; insufficient space aborts
without deleting recovery copies. Failed/incomplete snapshots may require
manual review and cleanup, so this is a normal-success count limit, not a hard
disk-byte cap. Keep off-device copies separately if desired and monitor disk
space.

If backup/pre-merge checks fail, the untouched previous runtime is requested to
start again. If the merge, dependency install, build, start or health check fails,
the candidate is stopped and the service is **left stopped**, with the snapshot
and previous commit reported. It never automatically resets Git, discards work,
restores a database, or claims rollback succeeded. An interrupted process or
power failure may leave a lock at the Git common directory's
`intercom-server-update.lock`. Before removing that single file, verify no
updater/build is running and inspect the service and snapshot; the lock alone is
not evidence of a safe deployment.

To recover after code has changed, first stop `intercom.service`. Inspect
`release.json`, the service journal (`sudo journalctl -u intercom.service -n 80`),
and the checkout. Preserve the current data directory before any restore. An
operator can either fix/build the intended commit and start it, or restore the
previous commit's code/dependencies/runtime **with its matching data snapshot**.
If source was manually pulled before running `--rebuild`, the recorded previous
commit describes that checkout, not necessarily the previously running binary;
inspect `runtime.tar` and the prior deployment history before choosing rollback
code/dependencies.
For database recovery, restore the full `data.tar` into a clean dedicated
directory with the original ownership/modes, never over stale WAL/SHM files.
`runtime.tar` does not contain `node_modules`, so a rollback also needs the
matching dependency install. Validate health after starting. Do not use a blind
`git reset --hard`, and do not run this updater concurrently with manual updates.

Environment variables:

| Variable | Default | Meaning |
| --- | --- | --- |
| `INTERCOM_HOST` | `127.0.0.1` | Bind address |
| `PORT` | `3210` | Listen port |
| `INTERCOM_DB` | `data/gateway.sqlite` | Database path relative to server cwd |
| `INTERCOM_PUBLIC_ORIGIN` | unset | Exact administrator/test-browser origin; HTTP LAN or private HTTPS |
| `INTERCOM_SECURE_COOKIES` | `false` | Set `true` behind HTTPS |
| `INTERCOM_RELEASE_FEED` | unset | Signed release feed HTTPS URL |
| `INTERCOM_RELEASE_PUBLIC_KEY_FILE` | unset | Host-installed dual Ed25519 + ML-DSA-65 public trust JSON |
| `INTERCOM_UPDATE_DIR` | unset | Private managed-updater state/requests directory |
| `INTERCOM_ALLOW_LOCAL_HTTP` | `false` | Permit HTTP **loopback only** for relay/release tests |
| `INTERCOM_TEST_MESSENGER` | `false` | Enable LAN-only browser test enrollment |

Plain LAN HTTP is supported under an explicit trusted-network assumption.
Device RPC uses signed challenge-response sessions, not bearer tokens.
Message contents and administrator credentials/cookies are visible to LAN
interception. Do not expose the gateway publicly.

Private HTTPS remains recommended for administrator access where available.
Reuse an existing proxy/certificate rather than install another proxy.
Example for a standalone installation:

```caddyfile
intercom.home.arpa {
    tls internal
    reverse_proxy 127.0.0.1:3210
}
```

Configure LAN DNS for the chosen hostname and explicitly trust your local CA on
each client. Android apps may need a network-security configuration to trust a
user-installed local CA; never bypass certificate verification. A real domain
with locally resolved DNS and DNS-challenge certificates is another option.
Set `INTERCOM_PUBLIC_ORIGIN` to the exact HTTPS origin and
`INTERCOM_SECURE_COOKIES=true`. The proxy must preserve the original Host header.
The service intentionally does not trust arbitrary forwarded headers.
The old browser WebSocket/passkey routes no longer exist. If using foreground
long-poll change requests, allow HTTP response timeouts above 30 seconds.
Administrator cookies are always Secure on a configured HTTPS origin.

VPN clients must resolve/reach the same hostname and trust its certificate.
Local devices need no Worker. Phone gateway enrollment supplies a scoped relay
configuration for roaming; it never shares household enrollment credentials.
Local messaging works before any Worker is configured.

Home-server ingress is a hard boundary: preserve Cloudflare One VPN-gated private
Cloudflared routing only. No public application tunnel, public DNS pointing to
the home's IPv4/IPv6 addresses, or router forwarding. Verify existing wildcard
tunnel rules and IPv6 exposure before any separately approved deployment.
Relay connections are outbound and cannot proxy arbitrary HTTP to the server.

## Container

From the project root:

```sh
docker compose up --build -d
docker compose logs gateway
```

The supplied compose file publishes only to host loopback, suitable for a host
HTTPS reverse proxy. It uses a named persistent volume and an unprivileged
runtime user. The container image supports platforms provided by `node:24-bookworm-slim`
(target **linux/arm64** for Pi OS 64-bit). An ARM64 container build and startup/API/UI
smoke test have passed on Docker Desktop; physical Pi hardware and power-loss
behavior have not been validated.

After configuring a proxy, set the public origin and secure cookies in compose.
Do not delete the volume when updating.

## Storage, backup, and recovery

The SQLite database contains message bodies, original attachment bytes, archived
receipt state, permission overrides, administrator sessions and gateway private keys.
Keep the directory private and use encrypted disks/backups where possible.
WAL files are part of a live database.

Use **Storage → Create household backup** for a consistent online SQLite snapshot.
Download it and protect it: it contains household private keys and authentication
data as well as the archive. The exported copy stays in `data/exports` until
deliberately removed by the host administrator.

Alternatively stop the gateway and copy the entire data directory. Do not copy
only the main `.sqlite` file while it is running. Restoring is host administration:
stop the service, preserve the current directory, restore a consistent database
snapshot without stale `-wal`/`-shm` sidecars, then restart.

**Storage** reports available disk space. Content retention defaults to forever.
An administrator can set a period, then explicitly prune eligible content after
delivery, cancellation or expiration. Individual content purge is also available
through the administrator storage API and cancels pending delivery.
Identifiers/hashes/receipt/audit metadata remain, and pending messages are protected.
Pruning does not remove historical backups and may not shrink the SQLite file.
Monitor backups and disk usage. A full disk rejects new archival writes.

## Cross-household transport

See [FEDERATION.md](FEDERATION.md). Enroll each independent Worker membership
through **Connected households**, then exchange scoped invitations, share devices,
and configure directional permissions on both sides. The switchboard forwards
live only; no R2 payload storage, cloud inbox or deferred message queue exists.
See [BROWSER.md](BROWSER.md) for the opt-in LAN test messenger; replacement devices
start fresh rather than recovering the old identity.

No inbound gateway endpoint or port forwarding is involved. Local messaging
continues when the relay is unavailable. Cloudflare resources are **not** created
by starting the gateway.

## Managed updates

See [UPDATES.md](UPDATES.md). Native Linux deployments can use
`deploy/intercom-managed.service` **instead of** `intercom.service`. Create
`/var/lib/intercom-updates` owned by the unprivileged service user, install the
dual public trust JSON in `/etc/intercom/publisher.pub`, and set the HTTPS feed URL in the
root-owned `/etc/intercom/gateway.env`.

Container users can use `compose.managed.yaml` as an optional overlay after
setting the documented release-feed/public-key environment variables.
Never run the normal and managed services against the same database concurrently.

The initial supervisor is a small bootstrap component, separate from downloaded
application releases. It runs as the same unprivileged household service user,
not root; this is process separation, **not** an OS security sandbox between the
gateway and updater. Root-owned/read-only trust files must stay outside writable
release directories. Updating the supervisor itself is explicit host maintenance.

For manual updates: stop, back up, install/build, restart. Restore the matching
snapshot when recovering from a failed installation.
