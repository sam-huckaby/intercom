# Protocol 4 server contract

Clean replacement: no support for previous endpoints, clients, or schemas.
The database has one initial schema (`user_version=1`, `settings.protocol=4`);
older development databases require a **new path**, not migration.

## Encoding

UTF-8 JSON, RFC 8785/JCS canonicalization for signed material, unpadded canonical
base64url for device/relay binary fields, UUID identifiers, integer Unix milliseconds.
Unknown schema fields, duplicate keys, nonfinite numbers, invalid Unicode and
JSON nesting beyond 32 levels are rejected. Signed payloads use named contexts.

LAN keys are Ed25519: SPKI DER public keys and PKCS8 DER private keys. Private
keys never leave the client. Public-key fingerprints are lowercase SHA-256 hex
of SPKI bytes. Relay identities additionally require ML-DSA-65.

## Administrator endpoints

Administrator APIs require the household login cookie, JSON and
`X-Intercom-Request: 1`. Same-origin restrictions apply. Administrator sessions
expire after 12 hours. Plain HTTP administration assumes a trusted LAN.

| Method | Path | Body / purpose |
| --- | --- | --- |
| POST | `/api/setup` | `{token,household,password}`; first setup only |
| POST | `/api/admin/login` | `{password}` |
| POST | `/api/admin/logout` | `{}` |
| GET | `/api/admin/devices` | Public device metadata, never private keys |
| POST | `/api/admin/devices/invitations` | `{scope:"device"\|"phone"\|"lan-test",membershipId?}` |
| GET | `/api/admin/devices/enrollments` | Pending names, pairing method and deadlines; address-pairing codes are redacted |
| POST | `/api/admin/devices/enrollments/:id/approve` | `{code,deviceIds?}`; compare first; selected local devices for phone access |
| DELETE | `/api/admin/devices/enrollments/:id` | Reject an unapproved enrollment |
| POST | `/api/admin/devices/:id/revoke` | Revoke identity and cancel pending deliveries |
| GET/PUT | `/api/admin/delivery-policy` | Policy below |
| GET/PUT | `/api/admin/permissions` | Directional `{sourceId,destinationId,allowed,visible?}` |
| POST | `/api/admin/messages/cancel` | `{id,sourceId,peerId?,direction?}`; remote direction `in` or `out` |
| GET | `/api/admin/messages?after=0&limit=50` | Local archive metadata and retained text |
| GET | `/api/admin/messages/:id/media?sourceId=…` | Archived attachment |
| GET | `/api/admin/audit?after=0&limit=50` | Audit pages |
| GET | `/api/admin/messaging/profile` | `{id,name}`; `id` is null until configured |
| PUT | `/api/admin/messaging/profile` | `{name}`; trimmed, 1–80 characters; stable conversation identity |
| POST | `/api/admin/messaging/send` | `{id,destinationId,text}`; caller-generated UUID, text only, active local recipient |
| GET | `/api/admin/messaging/messages?after=0&limit=100` | Admin conversation history; no implicit read receipts |
| POST | `/api/admin/messaging/acknowledge` | `{id,sourceId}`; explicitly mark available incoming message delivered and opened |
| POST | `/api/admin/storage/purge` | `{confirm:true,archive:"local"\|"remote",seq}` |

Gateway messaging uses one persistent server-owned `scope:"admin"` device row,
created only by explicit profile save or send. The existing protocol-4 database
schema is unchanged. It has no signing private key, cannot authenticate through
`/api/v4/session`, cannot be revoked, and cannot be federated. It is visible and
allowed in both directions to all active local endpoints (including phones).
Ordinary device-to-device permissions are unaffected. Permission overrides
involving the gateway messaging identity are rejected, rather than accepted and
silently ignored. Sending/receiving still uses normal archival, source-scoped
deduplication, capacity limits, expiry and receipt processing.

Invitations expire after ten minutes and are single-use. Phone invitations require
a configured relay membership; LAN-test invitations require `INTERCOM_TEST_MESSENGER=true`.
Scopes are server-held, never trusted from client submissions.
Phone peers default to no local visibility or sending permission. Approval may
select active non-test local devices, granting both directions explicitly.
Visibility and sending can then be changed separately; hidden destinations also
reject sends. Local non-phone devices are visible/allowed by default.

## Enrollment

Device endpoints require JSON and `X-Intercom-Request: 4`.

### Address-only local pairing (default)

No administrator-created invitation, QR code, secret, or JSON paste is needed.
Enter the gateway IP/domain in the client, request access, then enter the client's
six-digit code in the **trusted gateway administrator UI**. After that UI accepts
the code, explicitly continue on the client to check approval and connect.
An address or self-signed bootstrap response alone does **not** authenticate a
gateway. Do not automatically trust an unsolicited "approved" bootstrap response.
Plain HTTP assumes a trusted LAN and does not protect downloaded browser code.

The two automatic requests implement a nonce commit/reveal exchange:

1. Generate a fresh Ed25519 key, request UUID and 32-byte `clientNonce`. Persist
   them before sending anything. Set `commitment` to lowercase SHA-256 hex of
   canonical `["intercom-v4/pairing-commitment", clientNonceBase64url]`.
2. `POST /api/v4/pairing/request`:
   `{protocol:4,requestId,name,publicKey,capabilities,scope,commitment,signature}`.
   The signature covers the unsigned body under `intercom-v4/pairing-request`.
   Scope is only `device` or opt-in `lan-test`; phone/relay fields are forbidden.
3. Verify the provisional gateway's `intercom-v4/pairing-offer` signature.
   The signed offer is `{protocol:4,pairingId,gatewayId,gatewayPublicKey,request,
   serverNonce,expiresAt,signature}`. Check the entire echoed request, IDs,
   32-byte nonce, and deadline (at most ten minutes). Persist this **exact** offer
   and provisional gateway key **before revealing the client nonce**. An offer
   must not change on retry.
4. `POST /api/v4/pairing/confirm`:
   `{pairingId,offerHash,clientNonce,signature}`, where `offerHash` is SHA-256 hex
   of the canonical **complete signed offer** and the signature covers the
   unsigned confirmation under `intercom-v4/pairing-confirm`.
5. Verify `intercom-v4/pairing-answer`:
   `{protocol:4,enrollmentId,gatewayId,gatewayPublicKey,offer,clientNonce,
   expiresAt,code,signature}`. Check all bindings. Recompute the code from
   SHA-256(canonical answer without `signature` and `code`): first 12 hex digits,
   modulo 1,000,000, padded to six digits. Display it on the requesting device.
   `enrollmentId` MUST equal the offer's `pairingId`; deadlines and identities
   MUST equal the offer, and unknown answer fields MUST be rejected. All code
   inputs are fixed before nonce reveal—there is no new server-chosen salt/ID.
6. The administrator selects that pending device and **types its displayed code**.
   The admin enrollment list intentionally returns `code:null,method:"address"`;
   it does not show a convenient code that could bypass this human verification.
   Existing invitation enrollments return `method:"invitation"` and their code.
7. After trusted human approval, use the existing signed `/enrollment-status`
   endpoint below, retain `deviceId`, and use normal signed LAN sessions.

The hidden client nonce prevents a substituted gateway choosing its offer after
learning that nonce to grind a matching short code. This remains a human-verified
short authentication string, **not a password, bearer token, or encryption key**.
Its custom composition still requires independent security review.

Identical request/confirmation retries return the same offer/answer, not new codes.
Clients must retain staged keys/nonces/offers across a lost response; changed
replays are rejected. Offers are memory-only, bounded to 100, expire in ten
minutes and admit at most 20 new requests/minute globally, in addition to per-IP
authentication rate limits. A server restart during the exchange requires an
explicit fresh pairing attempt, not silent replacement of an enrolled identity.
Five incorrect administrator code attempts lock that pending request until it
expires or is rejected. `DELETE /api/admin/devices/enrollments/:id` rejects an
unapproved request; replaying its confirmation never recreates it.

There are no new background timers or idle database writes. Existing protocol-4
databases use their existing invite/enrollment tables without replacement or
schema migration. This is a local device HTTP operation, never exposed through
the encrypted relay enrollment dispatcher. Public ingress remains prohibited.

### Invitation-based enrollment (phones and optional local QR flow)

The QR/manual invitation pins the gateway's LAN public key/fingerprint and, for
phones, its relay identity fingerprint. Do not put secrets in query strings.
Compact phone QRs omit large relay cards/signatures: retrieve them using
`POST /v4/phone/invitation` on the relay with `{invitationId,secret}`, then verify
the gateway card against the QR fingerprint. LAN bootstrap can use
`POST /api/v4/invitation` with the same body; its response is gateway-signed.

`POST /api/v4/enroll`:

```json
{
  "invitationId": "<UUID>",
  "secret": "<invitation secret>",
  "name": "Kitchen",
  "publicKey": "<Ed25519 SPKI>",
  "capabilities": {
    "composeText": true, "captureAudio": false,
    "captureImage": false, "captureVideo": false,
    "displayText": true, "displayImages": true,
    "playAudio": true, "playVideo": true
  },
  "clientNonce": "<32 random bytes>",
  "signature": "<Ed25519 signature>"
}
```

Signature input is canonical `["intercom-v4/enrollment", unsignedBody]`.
Phones also provide `relayCard` and `relayProof:{ed,pq}`; both relay signatures
cover canonical `["intercom-v4/enrollment-relay", bodyWithoutEitherProof]`.
The LAN signature then covers the body including `relayProof`.

The 202 response is signed under `intercom-v4/enrollment-answer`. It contains
the complete request, a fresh server nonce, gateway identity/key, enrollment ID,
expiration and a six-digit comparison code. The code is the first 12 hexadecimal
digits of SHA-256(canonical transcript), modulo 1,000,000, padded to six digits.
The transcript excludes the code and response signature.

No device authority exists before administrator confirmation. Manual/remote users
must compare codes through a trusted channel. Six digits are not an encryption key.

`POST /api/v4/enrollment-status` accepts `{enrollmentId,challenge,signature}`,
signed under `intercom-v4/enrollment-status`. Its signed answer echoes the fresh
challenge and reports `approved`/`deviceId`. Retain the returned identity locally;
the enrollment status resource expires with the invitation.

## LAN authentication

1. `POST /api/v4/session/challenge`: `{deviceId,challenge}` (32 random bytes).
2. Verify the gateway-signed transcript (`intercom-v4/handshake-answer`): protocol,
   suite, LAN transport, both identities/fingerprints, both fresh challenges,
   session ID and 30-second expiration.
3. `POST /api/v4/session/confirm`: `{sessionId,signature}` over that transcript
   under `intercom-v4/handshake-confirm`.
4. Verify `intercom-v4/session-ready`; session lifetime is 15 minutes.

Sessions are memory-only, bounded to 256, and invalid after restart, expiry or
revocation. Reauthenticate automatically; no administrator intervention is needed.

`POST /api/v4/rpc`:

```json
{
  "protocol": 4,
  "sessionId": "<UUID>",
  "sequence": 1,
  "requestId": "<fresh attempt UUID>",
  "operation": "message.send",
  "body": {
    "id": "<logical message UUID>",
    "destination": {"deviceId": "<UUID>", "peerId": "<optional approved peer UUID>"},
    "text": "Dinner is ready"
  },
  "signature": "<signature>"
}
```

Sign canonical `["intercom-v4/request", envelopeWithoutSignature]`.
Sequences strictly increase within each direction, max safe JS integer.
Responses use `intercom-v4/response`, bind session/request IDs, and have their own
monotonic sequence and either `ok:true,result` or `ok:false,error`.
Clients must verify signatures, contexts, identifiers and replay state before use.
There are no reusable LAN bearer tokens.

## Operations

| Operation | Body |
| --- | --- |
| `directory.list` | `{}` |
| `message.send` | `{id,destination:{deviceId,peerId?},text?,attachment?}` |
| `inbox.list` | `{cursor?,limit?}`; eligible pending deliveries only |
| `message.get` | `{id,sourceId,peerId?}` |
| `attachment.get` | `{id,sourceId,peerId?,offset?}` |
| `message.acknowledge` | `{id,sourceId,peerId?,status:"delivered"\|"opened"}` |
| `message.cancel` | `{id,sourceId,peerId?}` |
| `message.status` | `{id,sourceId,peerId?}` |
| `changes.list` | `{cursor?,limit?,reset?,waitMs?}` |
| `device.preferences` | `{openedReceipts:boolean}` |
| `device.disconnect` | `{}`; permanently revoke this household connection |

Source identity always comes from authentication. Remote references are scoped to
an approved peer/membership. Phone and LAN-test scopes cannot forward to remote
households. LAN-test devices cannot communicate with phone peers.

Pages contain `items,cursor,hasMore`; limits default 50/max 100. Cursors are
opaque, signed, operation/device/gateway-scoped and expire after seven days.
Only the latest 100,000 change records are retained. Stale/tampered cursors return
`RESYNC_REQUIRED`. Resync pending inbox from its beginning and statuses of known
outgoing IDs, using `changes.list {reset:true}` as a new change watermark **before**
the snapshot requests. Deduplicate overlaps. Deadlines can elapse without a write;
clients must evaluate deadlines/recheck known statuses, not rely only on change events.
Foreground clients can set `waitMs` up to 25,000 for commit-driven long polling
without periodic SQL writes. Use a 30-second relay RPC timeout/deadline for those
requests; the server clips waits to the remaining handoff deadline. Close waits
when backgrounded; the test messenger checks manually.

## Delivery and idempotency

Local acceptance means durable archival at the household gateway. Remote household
acceptance means both gateways archived it. A sleeping phone's sending household
retains its pending delivery; it does not need the phone online to accept.
An unavailable *household* gateway fails promptly; retries require explicit action.
No cloud payload queue exists.

Valid locally submitted messages rejected by destination policy are archived as
rejected review copies, never put in the recipient inbox. Malformed/unauthenticated,
oversized, out-of-scope or full-storage requests cannot promise archival.

Message IDs are source-scoped across local/remote sends. Exact retries return the
existing result; altered content/destination returns `MESSAGE_ID_CONFLICT`.
New attempts have fresh request IDs, not new message IDs. Canceled/expired IDs
cannot restart delivery. Tombstones survive content purges.

Delivery is `pending`, `delivered`, `opened`, `canceled` or `expired`. Render
“Delivering…” for one minute, then “Delivery unconfirmed”; expiration keeps that
label and adds an in-app detail that attempts stopped. No push notifications.
Delivered requires local persistence of the entire payload and acknowledgment;
opened additionally requires a visible message in an open conversation and is
optional per device. Neither downloading nor gateway acceptance counts as delivery.

Cancellation/expiration stop new retrieval, not erase downloaded copies or archives.
Late acknowledgments from still-authorized recipients may establish delivery.
Remote cancellation while the destination gateway is offline is **unconfirmed**,
requires explicit retry, and must not be represented as a successful recall.
Status reconciliation and retrieval of already accepted pending deliveries may
happen automatically on reconnect; new sends/cancellations may not.

Signed error bodies use `{code,acceptance:"rejected"\|"unconfirmed",retry:"explicit"}`.
Timeouts never prove rejection, and new failures cannot erase earlier confirmed
acceptance/delivery or ambiguity from previous attempts.

## Attachments and limits

One attachment: `{mime,base64,size,sha256}`. `base64` is **base64url**, `size` is
decoded bytes, and `sha256` is lowercase hex. Both are verified before archival.
Types: JPEG/PNG/WebP, audio MPEG/MP4/OGG/WAV, video MP4/WebM. No transcoding.
Downloads are 48 KiB chunks `{offset,total,sha256,data}`.

Default policy:
`{deliveryHours:24,attachmentBytes:2097152,archiveBytes:1073741824,pendingMessages:10000}`.
Administrator limits: delivery 24–8760 hours, attachment 0–8 MiB, archive content
1024 bytes–1 TiB, pending count 1–100,000. Remote limit is the smaller household
limit, advertised in policy/directory and rechecked at acceptance. Lowering a limit
does not invalidate accepted messages. No truncation/resizing.

Archive quota counts retained text/attachment bytes, not total SQLite/audit/backup
disk usage. Monitor physical disk too. Full capacity returns `STORAGE_FULL`.
Retention defaults forever; administrator pruning/purge removes content, never
identity/receipt/deduplication tombstones. Purging locally owned pending content
cancels its delivery. Purging an outgoing remote archive cannot cancel the other
gateway's copy; request remote cancellation separately. A purged unsuccessful
outgoing message cannot be retried to resurrect its removed content.
