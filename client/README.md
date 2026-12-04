# Native protocol SDKs · 0.3.0 / protocol 4

Independent **Java**, **Kotlin**, and **Swift** libraries. Kotlin has no dependency
on the Java SDK. A first text-only [Android client](android/README.md) now uses the
Kotlin SDK; it remains a development build. No Music changes, cloud deployment,
publishing or physical-device installation have been performed.

See [conformance/persistence contract](protocol/README.md),
[server API](../server/API.md), and [federation](../server/FEDERATION.md).
Test results and remaining release gates: [validation record](VALIDATION.md).

## Supported API

Each SDK exposes `IntercomClient` with enrollment/code verification, approval
checking, explicit connection, directory, prepare/send/same-ID retry,
receive/persist/acknowledge, status, cancellation, optional opened receipts,
foreground change observation, resynchronization, suspension and revocation.
Local devices use `requestPairing(gatewayAddress, name, allowPlaintextLan)`—no
invitation JSON. The IP/domain is enough: bare addresses default to HTTPS, or
HTTP port 3210 with explicit trusted-LAN opt-in. Explicit URL ports are retained.
Phone/relay gateways still use the existing sponsored invitation flow.
`Journal.outbox` exposes durable outgoing content/status/cancellation evidence;
`cachedMessages` and `evictPayload` manage received payloads without erasing
deduplication tombstones. Status label helpers implement the one-minute
“Delivering…” → “Delivery unconfirmed” rule without notifications.

- Java: `CompletableFuture`, `Listener`, `AutoCloseable` observation.
- Kotlin: suspend functions and a cold `Flow`; cancel collection on background.
- Swift: async/await and `AsyncThrowingStream`; terminate it on background.

UI, conversations, actual media capture/playback, sounds, long-term media storage,
cache eviction and permission prompts belong to the host application.
Enrollment currently advertises text composition and media display/playback,
with capture flags disabled; these flags do not capture/transcode anything.
Kotlin address pairing additionally accepts `DeviceCapabilities`; the Android
text-only app disables media display/playback rather than advertising missing UI.

## Identity and storage integration

Provide **two different durable stores per application/household**: identity and
journal. Do not reuse either across households or share them with another app.
`MemoryBlobStore` / `BlobStore.Memory` are test-only. The supplied encrypted
file stores accept a host-managed AES-256 key and atomically commit bounded
snapshots. Failed storage commits never produce delivery ACKs.

- Android: generate a nonexportable AES key in Android Keystore; use private
  app files, disable/exclude backup, and enable core-library desugaring.
- Apple: keep the encryption key in a nonsynchronizing, **ThisDeviceOnly**
  Keychain item. Put snapshots in private Application Support. The supplied
  file store applies complete file protection and excludes snapshots from backup.
- Custom stores must offer durable atomic replacement and single-writer ownership.
  Never restore an old identity automatically from cloud backup.

Encrypted snapshots have a **64 MiB** bound. Evict acknowledged SDK payloads under
host cache policy; preserve tombstones. Gateways retain the authoritative archives.
Filesystem/key-store failures propagate; full local storage stops receipt ACKs.

Address pairing displays a six-digit code that the administrator must enter in
their **trusted gateway UI**. Only after that UI accepts it should the application
let the user explicitly continue with approval checking/connection. Bootstrap
keys are provisional; never infer gateway trust from an address or automatically
accept an unsolicited approval. The SDK persists a nonce commitment and exact
signed offer before revealing the nonce, and resumes the same pending identity
when `requestPairing` is explicitly retried after a lost response. A changed offer
fails closed. Invitation pairing alternatively uses a QR/manual gateway pin.
Retain approval IDs
before the enrollment-status invitation expires. Reinstall/key loss means fresh
keys and approval, not identity recovery or permission/history transfer.

## Example lifecycle

Java (from a worker thread or async application lifecycle; never block Android UI):

```java
Journal journal = new Journal(durableJournalStore);
IntercomClient client = new IntercomClient(durableIdentityStore, journal);
// Once: requestPairing(address, name, allowPlaintextLan), show returned code.
// After trusted admin code entry, explicitly checkEnrollment()/connect().
// Phone relay invitation flow: beginEnrollment(invitation, name).
client.connect()
    .thenCompose(ignored -> client.receivePendingMessages())
    .thenAccept(messages -> { /* Render already-persisted content. */ });
// UI Send: prepareMessage(...), then send(prepared). Retry only on user action.
// Background: client.suspendConnection(); final disposal: client.close().
```

Kotlin:

```kotlin
val journal = Journal.open(durableJournalStore)
val client = IntercomClient.open(durableIdentityStore, journal)
client.connect()
val messages = client.receivePendingMessages()
// In a foreground lifecycle-bound coroutine:
client.observeChanges().collect { change -> /* Refresh UI. */ }
// Cancel collection and call suspendConnection() when backgrounded.
```

Swift:

```swift
let journal = try await Journal(store: durableJournalStore)
let client = try await IntercomClient(identityStore: durableIdentityStore,
                                     journal: journal)
try await client.connect()
let messages = try await client.receivePendingMessages()
// Foreground task only:
for try await change in await client.observeChanges() { /* Refresh UI. */ }
// Background: await client.suspendConnection()
```

Never infer “not sent” from an unsigned HTTP failure, timeout or disconnect.
Retain the prepared logical ID and journal evidence. Reconnecting/resyncing
does not replay new sends or cancellations. `cancel` is not a guaranteed recall
and cannot erase recipients' downloaded copies. Call `markOpened` only after
actually displaying a persisted message in its open conversation.

LAN HTTP requires explicit invitation opt-in and trusted-LAN assumptions.
Android/iOS host networking policy must also allow it; TLS is never bypassed.
Relay HTTPS and mandatory hybrid/PQ encryption have no downgrade path. A separate,
explicit **loopback-only test option** exists for local Worker harnesses.
The SDK prefers LAN at `connect`, then an approved phone relay; it never retries
an ambiguous send on another route automatically. Reconnect explicitly to switch.

## Build and validate

Requirements: Node 24.14+, root `npm ci`, JDK 17; Swift 6.2/Xcode with OS-26
CryptoKit APIs. Gradle wrapper 8.11.1 has a pinned distribution checksum.
Its wrapper JAR was verified against Gradle's published SHA-256
`2db75c40782f5e8ba1fc278a5574bab070adccb2d21ca5a6e5ed840888448046`.
JVM dependency versions are pinned and locked. Apple has no third-party dependencies.

From `client/`:

```sh
bash test.sh                  # JVM checks, LAN/relay integration, Node verification
# Optional full local toolchain pass:
ANDROID_HOME="$HOME/Library/Android/sdk" bash test.sh --swift --android

# Individual checks:
bash gradlew :java:test :kotlin:test :java:probe :kotlin:probe
npm run test:lan
npm run test:relay
npm run test:swift:lan
npm run test:swift:relay
```

After native probes, from the repository root:

```sh
node_modules/.bin/tsx client/protocol/verify-probes.ts \
  client/java/build/probe.json client/kotlin/build/probe.json \
  client/swift/verification/probe.json
```

Optional Android **build/dex-only**, nonlaunchable harness (no device install/UI):

```sh
ANDROID_HOME="$HOME/Library/Android/sdk" bash gradlew \
  -PandroidCompatibility :android-compatibility:assembleDebug
```

Java bytecode targets Java 8; Kotlin targets JVM 1.8. Android baseline is API 28
with desugaring (`desugar_jdk_libs:2.1.5`). Cryptography uses Bouncy Castle 1.87
lightweight APIs, never a global Android provider replacement. Dependencies have
no native `.so`/ABI requirement; this is **not** proof of 32-bit device behavior.
Swift requires iOS 26+ (or macOS 26+) for CryptoKit PQ support. The required
iPhone 12 Pro/user-reported iOS 27.2.1 has not been physically tested. On this
macOS-15 development host, use the temporary iOS simulator harness, not a native
`swift test` run that cannot load the newer system CryptoKit.

## Readiness boundaries

Local cryptographic interoperability, gateway workflows, relay stress transfer,
and Android compilation are verified by the included harnesses. This remains
**preproduction**: physical Android 9/32-bit and iPhone testing, release/minifier
validation, real background lifecycle/keystore behavior, fault injection on actual
filesystems, independent security review and production usage measurements remain.
The custom relay framing is not independently audited.

No APNs, FCM, background polling, shared identity broker or cloud payload queue.
Suspended phones fetch when opened; their approved sending households retain
pending messages. Keep home-server ingress behind the existing private VPN path.
