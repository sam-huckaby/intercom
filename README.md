# Intercom · protocol 4

First native client: [Android / Echo Show build and setup](client/android/README.md).

A private, local-first household intercom server. Local devices send through
their home gateway. Optional relay memberships connect explicitly approved
households and personal phone gateways.

```text
Local:       device → home gateway → device
Other home:  device → home gateway → encrypted live relay → other gateway → device
Phone away:  phone gateway ↔ encrypted live relay ↔ approved home gateway
```

- No Worker is required for local setup or messaging.
- LAN traffic can be plaintext, but devices mutually authenticate and sign requests/responses.
- Relay traffic uses hybrid ML-KEM-768/X25519 HPKE and Ed25519 + ML-DSA-65 signatures.
- Gateways own mandatory archives. The relay stores control metadata, never payloads.
- All devices have durable pending delivery: 24 hours by default, administrator configurable.
- Phones check when opened. No APNs/FCM, shared notification service, or background polling.
- Each physical phone enrolls separately with each household. Administrator approval is mandatory.
- No identity recovery/history transfer to replacements; revoke and enroll afresh.
- Browser administration and an opt-in, server-enforced LAN-only test messenger.

**Native phone/device apps are deferred.** Their background behavior, local persistence,
and native PQ support are not verified by the server simulator tests.

This is a preproduction clean build. Old development clients/databases are unsupported;
there are no compatibility aliases or migrations. Existing database files are not deleted.

## Local testing

Use Node 24.14+ within Node 24:

```sh
cd ~/development/intercom
npm ci
npm run build
INTERCOM_DB=data/protocol4-test.sqlite \
INTERCOM_PUBLIC_ORIGIN=http://localhost:3210 \
INTERCOM_TEST_MESSENGER=true npm start
```

Open `http://localhost:3210`, use the printed setup token, and create your household.
Open `/test-messenger` in another tab, enter a device name, and tap **Request access**.
The gateway address is already filled in. Under **Devices** in the administrator
panel, refresh pending enrollments, enter the six-digit code shown on that test
device, and approve it. Then tap **Connect after approval** on the test device.
There is no invitation JSON to copy or paste.
Pair a second test tab to send messages between them. Use **Check for messages**;
the test messenger does not poll. Closing a test tab loses its keys: revoke it.

For another computer/phone on a **trusted LAN**, bind specifically to your Mac's
LAN IPv4 address using `INTERCOM_HOST`, and set `INTERCOM_PUBLIC_ORIGIN` to the
matching `http://IP:3210`. Do not expose that listener publicly. Plain HTTP exposes
message contents and administrator credentials to LAN interception. A private
HTTPS proxy is optional and recommended for administration where available.

```sh
npm run check
npm test
npm exec -w @intercom/gateway -- playwright install chromium
npm run test:e2e
npm run relay:build
```

All test databases, Worker instances and identities are isolated. Tests neither
deploy nor contact your home server.

## Guides

- [Exact device and message API](server/API.md)
- [LAN test messenger](server/BROWSER.md)
- [Federation and phone enrollment](server/FEDERATION.md)
- [Deployment and persistence](server/DEPLOYMENT.md)
- [Security boundaries](server/SECURITY.md)
- [Signed updates](server/UPDATES.md)

No home-server deployment or Cloudflare provisioning is implied by a successful
build. Home-server ingress must remain private and Cloudflare One VPN-gated:
no public origin DNS, port forwarding, or public application tunnel.
