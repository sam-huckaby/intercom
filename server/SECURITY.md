# Protocol 4 security boundaries

## LAN and enrollment

LAN encryption is optional by explicit product decision. Contents, names,
administrator credentials/cookies and traffic metadata are readable on HTTP.
Native devices pin gateway keys through address pairing/code entry or QR
invitations/code comparison and use
Ed25519 mutual challenge-response plus signed requests/responses. Signatures
provide integrity/authenticity, **not confidentiality**, availability, or proof
that a connection is physically inside the home. An attacker can relay traffic.
Never select plaintext merely because an arbitrary IP answers.

Invitations are random, short-lived and one-use. Approval binds exact enrollment
keys; no authority before administrator confirmation. Six-digit comparison codes
are not encryption secrets. Relay identities also prove both private keys.
Each household connection has independent identity; no recovery/identity transfer.
Revoke old identities and enroll replacements as new devices.

Address-only pairing never establishes trust from an address or a bootstrap
self-signature. The client commits a hidden random nonce, verifies and retains
the exact signed gateway offer, then reveals its nonce with proof of possession.
Every short-code transcript field (including the enrollment ID) is fixed by that
offer before reveal; clients reject unknown fields or changed offers/IDs instead
of permitting a post-reveal code-grinding salt. The administrator must enter the
code shown on the device in their independently trusted admin UI. The user only
continues on the device after that UI accepts the code. An unsolicited bootstrap
"approved" response is not a substitute for this human step. See [API](API.md).

Pairing offers expire in ten minutes, are globally/per-IP rate limited and have
bounded admission. Pending requests grant no device/session/directory authority.
Five incorrect admin code attempts lock a request; failures are counted from
durable security audit events, so gateway restarts cannot reset this limit.
Admins can reject requests without authorizing them. No public ingress or relay
enrollment route is added. This custom short-code composition is preproduction
and has not received an independent cryptographic security review.

The LAN browser messenger is a trusted-network test tool, not protection against
malicious HTTP JavaScript distribution. Its server-enforced scope cannot use
federation or phone destinations. There is no passkey or bearer-token client path.
HTTPS administration remains preferable where available.

## Relay

All gateway relay payloads use pinned hybrid ML-KEM-768/X25519 HPKE,
HKDF-SHA256/AES-256-GCM and both Ed25519 + ML-DSA-65 signatures. Fresh KEM keys,
mutually signed transcripts, AEAD ordering/context/deadlines, replay rejection
and bounded streams are required. Unsupported runtimes fail closed.
HTTPS to Cloudflare does not replace this end-to-end layer.

Phones are sponsored gateway members restricted to their individual household;
they never receive group enrollment secrets or another household's directory.
Unapproved sponsored identities may only request enrollment. Memberships have
independent keys/aliases/policies and never automatically bridge.

The relay stores control metadata: identities, sponsorship/short-lived enrollment
grants, replay nonces, tickets and bounded rate counters. It never persists message,
attachment, ciphertext queue, or RPC-result payloads. Timing/size/IP/routing metadata
remain visible. No claim is made about provider-level capture.

The custom handshake/framing is **not independently audited**. Regression tests
are not cryptographic certification. Native phone PQ support remains unverified.

## Delivery and storage

Household administrators intentionally can read archives. Both household gateways
archive before confirmed remote acceptance. Sleeping phones depend on each
sending household's durable pending delivery. No APNs/FCM or background push service.
Cancellation/expiration/revocation cannot erase downloaded copies; valid late
acknowledgments may confirm delivery. Never turn uncertainty into definite failure.

Archives/backups are plaintext at rest unless host encryption is enabled.
Host administrators can alter archives/audit logs. Protect keys, disks and backups.
Logical quota excludes database metadata/backups; monitor physical space.
Content purges preserve identity/idempotency tombstones.

Software updates require publisher Ed25519 and ML-DSA-65 signatures plus
administrator approval. Protect read-only trust files; the updater is process
separation, not an OS sandbox from the gateway.

## Deployment boundary

Never expose the household server to public internet traffic. Preserve the
existing Cloudflare One VPN-gated private Cloudflared ingress. No public
origin DNS (IPv4 or IPv6), public application tunnel, or router port forwarding.
Gateways connect **outbound** to relay Workers; those Workers must not proxy
arbitrary HTTP into the household network.
