# Protocol 4 native SDK conformance

Authoritative wire contracts: [LAN/API](../../server/API.md) and
[relay](../../server/FEDERATION.md). SDK version `0.3.0`; wire version `4`.
There is no legacy protocol, identity recovery, automatic new-send retry, or
cancellation replay.

## Shared contract, independent implementations

Java, Kotlin and Swift each implement enrollment, session state, relay framing,
delivery ledger and operations themselves. Kotlin does **not** depend on the
Java SDK. Shared primitives are Bouncy Castle/JCS on JVM; CryptoKit on Apple.

`fixtures.json` contains **public test identities/private seeds**, never production
credentials. `generate-fixtures.ts --write` explicitly replaces them using the
server's actual crypto implementation. Ordinary tests never regenerate fixtures.
`verify-probes.ts` checks native-generated signatures and ciphertext with Node.

The fixture gate checks:

- UTF-16 property ordering, Unicode preservation, escaping, safe integer encoding;
- duplicate/escaped-duplicate keys, lone surrogates, trailing JSON rejection;
- exact SPKI DER Ed25519 and ML-DSA-65 keys and context-bound signing bytes;
- both mandatory relay signatures, not one signature as a fallback;
- X-Wing KEM ID `0x647a`, HPKE HKDF-SHA256/AES256GCM, seed/public/encapsulation
  serialization, information and associated data in both directions.

Swift intentionally implements the **integer-only protocol profile**: all current
protocol number fields are safe integers. It rejects fractional values, including
unknown fractional metadata, instead of pretending to implement full ECMAScript
floating-point JCS. Its parser retains object properties as pairs so Swift's
Unicode-normalizing dictionary equality cannot collapse distinct JSON keys.
The JVM libraries use RFC 8785 JCS plus explicit UTF-8, surrogate and depth checks.

`envelopes.schema.json` is a structural reference for signed LAN RPC packets;
cryptographic verification, context, session/request binding, monotonically
increasing sequences, time limits and operation-specific validation remain
mandatory. JSON Schema cannot verify those properties.

## Persistence invariants

1. Each application/household has distinct identity and journal stores.
2. Commit a prepared logical ID/content before its first network attempt.
3. Fresh attempt/request IDs do not change that logical ID.
4. Save **all** verified attachment bytes and ledger entry atomically before ACK.
5. A failed commit prevents ACK; a lost ACK can be sent again after reopening.
6. Payload eviction requires confirmed ACK and retains digest/reference tombstones.
7. Preserve acceptance/delivery/opening evidence, and prior uncertain attempts.
8. Cancel records requested/result/unconfirmed evidence; never replay an intent.
9. Change-watermark reset precedes inbox/status resync. Resync never resends.
10. Suspending closes foreground transports; reconnect must be explicit.

The supplied encrypted snapshots are bounded to 64 MiB, deliberately not an
unbounded media archive. Hosts can provide transactional database/blob stores
implementing the same durable snapshot interface. A single writer owns each store.
Keep long-term media separately under application retention policy; eviction of
SDK payloads does not delete gateway archives or deduplication evidence.

## Validation harnesses

`test-gateway.ts` creates isolated in-memory households on loopback. Test
administrator approval uses a random, process-local capability endpoint defined
**only in this harness**, never a server route. Relay mode starts the existing
Worker locally with disposable metadata. Each language gets a separate gateway
and relay so repeated stress transfers do not exceed production traffic limits.

Relay tests deliberately use an unreachable LAN origin, require remote sponsorship,
verify lack of authority before approval, close the phone while enqueueing, fetch
5 MiB over encrypted chunks, send/retry, acknowledge and observe foreground changes.
They never deploy, provision cloud resources, contact household servers, use a
physical phone, or run production clients.

The simulator script creates an iPhone 12 Pro simulator, runs headless executables,
and shuts down/deletes **only that simulator**, including on failure.
