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
