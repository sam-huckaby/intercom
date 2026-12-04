# Optional gateway federation · protocol 4

Local setup and messaging require **no Worker**. Each optional membership requires
a Worker HTTPS origin and enrollment credentials. Local devices use their home
gateway; native phones have independent household-specific gateway identities
and may connect through the relay when roaming.

## Friend groups

Each Worker deployment has one bounded SQLite-backed `Switchboard` Durable Object
for at most 50 enrolled gateways. It accepts hibernating gateway WebSockets and
forwards frames in memory only. SQLite holds identities, one-use tickets, replay
nonces, bounded sponsorship/enrollment grants and fixed-cardinality authentication rate counters. WebSocket attachments
hold routing/traffic counters, never content.

No R2 binding, payload mailbox, deferred delivery, client cookies, or client
authentication brokerage exists. The Wrangler `migrations` field contains only
the initial platform-required SQLite Durable Object class declaration.

## Configuration

Set the private `ENROLLMENT_CODE` secret, then deploy when explicitly approved:

```sh
npm exec -w @intercom/relay -- wrangler secret put ENROLLMENT_CODE
npm exec -w @intercom/relay -- wrangler deploy
```

Gateway setup does not provision cloud resources. A local Worker can use the
committed `.dev.vars.example`; development permits loopback HTTP only when
`INTERCOM_ALLOW_LOCAL_HTTP=true`.

In **Connected households**:

1. Add a Worker URL, local group label, published name, group alias and enrollment code.
2. Exchange invitation and response codes privately within that same group.
3. Compare fingerprints independently.
4. Share devices explicitly, refresh policy on both gateways, and configure
   directional routes on both sides.

Every membership gets separate public gateway keys/IDs, device aliases, peers
and permissions. A source gateway's directory can combine destinations for its
own authorized devices, but never publishes another group's directory to peers.
There is no automatic group bridging. Revocation does not delete archives.

## Handoff between households

1. Commit the source archive, retaining failed/uncertain attempts for review.
2. Exchange authenticated policies with the available peer and verify mutual authorization.
3. Forward authenticated, encrypted chunks through the live switchboard.
4. Recheck destination authorization/deadline and commit its archive/audit.
5. Return acceptance; source records the confirmed result.

Native MLKEM768-X25519 HPKE plus mandatory Ed25519 and ML-DSA-65 signatures protect
inter-gateway sessions. Clocks must be synchronized. The application framing has
not received an independent cryptographic audit.

### Encrypted wire framing

Normative schemas are in `src/live/session.ts`; binary fields use base64url and
all transcript/AAD encodings use canonical JSON. Suite:
`intercom-v4/MLKEM768-X25519/HKDF-SHA256/AES256GCM/Ed25519+MLDSA65`.

| Frame | Fields besides `kind` |
| --- | --- |
| `hello` | `suite,id,from,to,expires,key,signature:{ed,pq}` |
| `answer` | `id,key,enc,signature:{ed,pq}` |
| `finish` | `id,enc,signature:{ed,pq}` |
| `chunk` | `id,stream,index,total,deadline,data` |
| `credit` | `id,stream,index,data` |

`key` is the suite's serialized fresh recipient public key; `enc` is an HPKE
encapsulation. Both signatures are required. Hello signs its unsigned object.
Answer signs `[suite,hello,unsignedAnswer,null]`; finish signs
`[suite,hello,unsignedAnswer,finish.enc]`. Hello includes its signature in those
later transcripts. Responder→initiator HPKE info is `[suite,hello,null,null]`;
initiator→responder info is `[suite,hello,unsignedAnswer,null]`.

Chunk AAD is `[suite,sessionId,senderId,recipientId,stream,index,total,deadline]`.
Plaintext is a bounded slice of canonical
`{type:"request"|"response",id:<RPC UUID>,body,ok?:boolean}`.
Responses use `ok` to distinguish transport/business-dispatch errors.
Approved phone application replies additionally contain
`{protocol:4,requestId,ok,result? ,error?}` with the same error contract as LAN.

Chunks are at most 48 KiB plaintext, streams at most 12 MiB/300 chunks, aggregate
partial inbound streams at most 16 MiB, with bounded admission queues and requests.
Senders transmit at most **eight chunks** before waiting for authenticated credit
for the window's final index. Credit encrypts empty plaintext using AAD
`[suite,sessionId,senderId,recipientId,"credit",stream,index]`.
Credit shares the direction's serialized AEAD sequence, cannot be forged/replayed,
and is **not** archival acceptance or device delivery. This prevents configurable
large attachments from overrunning queues without increasing them.

Each handoff has an authenticated deadline (maximum 30 seconds); ordinary household
handoffs default to ten seconds. Sessions expire after five minutes. Partial
streams and sessions are never persisted/resumed after disconnect.

An offline destination gateway cannot accept handoff. An accepted message can
remain on that gateway for an offline local device until its delivery deadline.
Reconnection never automatically retries a new inter-household handoff.
Explicit retries use the same ID/content, deduplicated per peer and source.
An ambiguous operation reports `DELIVERY_UNCONFIRMED`, never definite non-delivery.
Interrupted attempts become unconfirmed on gateway startup.

Attachments default to 2 MiB, administrator-configurable up to 8 MiB; the smaller
household limit applies. Streams, sessions, concurrent operations,
incoming buffers and authenticated deadlines are bounded.

## Personal phone gateways

Create a **Phone gateway** invitation under Devices, selecting a membership.
The QR pins the household LAN signing key and relay identity fingerprint.
Relay fingerprints are SHA-384 of the canonical validated identity card, displayed
as lowercase hexadecimal grouped in four-character blocks separated by spaces.
Phones use separate LAN signing keys and dual-signature relay identities for each
household. Enrollment proves possession of all keys and requires administrator
code comparison/approval. There is no recovery or transfer to replacement devices.
Phone visibility/sending defaults to denied. At approval the administrator selects
the local devices it may exchange messages with; individual visibility and sending
directions can subsequently be edited under Permissions.

For remote enrollment, retrieve the signed sponsorship grant/card using
`POST /v4/phone/invitation {invitationId,secret}`. Verify the pinned fingerprint.
Then `POST /v4/phone/enroll {card,grant,time,nonce,signature}`:
the phone's dual proof signs canonical
`["intercom-v4/phone-enroll", relayOrigin, card, unsignedGrant, time, nonce]`.
The grant is household-signed; its one-use provisional membership lasts only
until the invitation deadline. It can route only to that sponsoring gateway.
It cannot read messages before household approval.

Over an encrypted `SecureEndpoint` connection, provisional phones may submit
`{op:"device.enroll",body:<the device enrollment body>}`. The household binds
membership, caller identity and invitation scope before recording the pending
request. Poll approval through a new authenticated application request after
administrator confirmation; `directory.list` returns the approved `deviceId`.

Approved phones send `{protocol:4,requestId,operation,body}` inside the existing
encrypted/authenticated RPC transport; no plaintext LAN session or redundant LAN
signature is required on that path. Operations have the same semantics as the LAN
API. Phone scope cannot relay/bridge to other households. Foreground clients can
use change waits; close/suspend the relay connection when backgrounded.

A sleeping phone is **not** an unavailable household gateway. Each approved
sending household archives its own pending deliveries and serves them when the
phone next connects. No APNs/FCM, shared push service, wake-up promises or cloud
message queue. Default delivery expiration is 24 hours. A phone opened after
expiration does not automatically receive those expired messages.

## Administrator API

Under `/api/admin/federation`:

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | Memberships, peers, fingerprints, connection state |
| POST | `/memberships` | `{origin,label,name,alias,enrollmentCode}` |
| POST | `/memberships/:id/connect` | Enable/connect |
| POST | `/memberships/:id/disable` | Disconnect |
| POST | `/invitations` | `{membershipId}` |
| POST | `/accept` | `{membershipId,code}` |
| PUT | `/sharing` | `{peerId,deviceIds}` |
| PUT | `/aliases` | `{membershipId,deviceId,name}` |
| PUT | `/routes` | `{peerId,localId,remoteId,send,receive}` |
| POST | `/peers/:id/revoke` | Block peer |
| POST | `/sync` | Optional `{membershipId}`; metadata only |
| GET | `/messages?after=0` | Archive pages |
| GET | `/archive/:seq/media` | Unambiguous archived-row attachment |

## Usage protection

No five-second polling or idle SQL writes. Protocol ping/pong does not wake the
Durable Object. Frames are limited to 96,000 UTF-8 bytes, 1,200 frames and 64 MiB
per gateway/minute; slow receivers close at 2 MiB buffered output.

Anonymous HTTP rate state has fixed cardinality, with a 5,000/day/group admission
budget, 300/minute/group and 40/minute/IP-hash-slot limits. Enrolled gateways also
have a 30/minute ticket limit. Hash slots can collide: these are conservative
abuse guards, not fair per-IP quotas or guaranteed availability.

Cloudflare account-wide limits remain shared across memberships/deployments.
Production CPU, SQL rows and duration must be measured in separately approved
staging. Free-plan capacity is not guaranteed. Local messaging survives cloud
outages/exhaustion.
