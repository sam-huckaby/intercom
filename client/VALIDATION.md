# Native SDK validation · 2026-12-04

This is a preproduction validation record, not a security certification or a
claim of physical-device compatibility.

Initial SDK combined run **passed**:
`ANDROID_HOME=… bash client/test.sh --swift --android`.
This includes **14 JVM unit tests**, six isolated native gateway/relay workflows,
Swift-6 package/simulator compilation, Android build/dex, and Node verification
of all three native crypto outputs. Generated verification outputs were removed
after validation; the fixtures, source tests, lockfiles and reproducible harnesses
remain.

## Address-only pairing follow-up

The combined SDK run passed again after adding address-only pairing:
**16 JVM unit tests**, all three native address-pairing LAN workflows (including
lost confirmation responses and resuming the same keys after client reopening),
all three existing relay workflows, Swift-6 package/simulator compilation,
Android API-28 build/dex, and Node crypto verification. Root verification passed:
**47 gateway tests**, **two browser tests** at desktop/mobile widths, application
build and both server/Worker TypeScript checks.

The browser now needs only its prefilled gateway address and device name; admins
enter the device's code, not a code supplied by the admin list. Tests cover
unapproved authority, nonce/offer/proof substitution, exact-retry idempotency,
scope restriction, expiration, persistent five-attempt lockout and rejection.
The offer/enrollment ID and all other code inputs are fixed before nonce reveal.
New gateway trust still requires a trusted human confirmation, not an address or
unsolicited approval response. Existing databases were neither migrated nor
replaced; phone/relay sponsorship is unchanged.

The regression run also exposed an existing one-millisecond disagreement among
remote archival, acceptance and expiration timestamps. Those values now share
the exact same captured stored timestamp; the original exact retention test
passes without weakening its assertion.

## Established locally

### First Android application

#### First signed Android release candidate

Prepared `com.samhuckaby.intercom` **0.3.0 / code 1** with its own RSA-4096
release certificate (public pin in `android/publishing/intercom-release.json`).
The original `family.intercom.android` Portal installation is untouched; new
debug builds use `com.samhuckaby.intercom.debug`.

The exact non-debuggable, API-28-minimum release APK passed signature/alignment/
package checks, seven release projection unit tests, both SDK JVM suites,
release lint (no errors), and the full disposable API-30 ARM64 emulator
messaging/persistence smoke test at 960×480 and 1280×800. The shared publisher's
29 tests and both release dry-runs passed. Its local app manifest registers the
permanent Intercom certificate without changing existing app identities.

Publication is **not yet complete**: the publisher's SSH endpoint rejected
non-interactive authentication. No server manifest was installed, no live index
was changed, and no publication receipt was created. See `android/RELEASE.md`
for the authenticated terminal commands to complete publication. The owner
reports the physical Portal debug build works; the exact signed release has not
been installed on a physical device, and no 32-bit Echo Show runtime test has
been performed.

The native [Android client](android/README.md) builds and dexes with min SDK 28,
target/compile SDK 35. Seven app projection unit tests and the SDK JVM tests pass.
Android lint reports no errors (English-string localization and deliberately
pinned dependency-version warnings remain).

A read-only Android 11/API-30 ARM64 emulator passed the native composer
instrumentation test (Enter once, Shift+Enter newline, soft-keyboard Send,
and no premature sending during IME composition). A disposable in-memory
gateway/emulator smoke test passed address/code pairing, text-only advertised
capabilities, signed send/receive, delivery acknowledgments, conversation search,
sent times, queued-message retrieval after reopening, encrypted file/Keystore persistence across process death and
960×480/1280×800 layouts. These are **not** physical Echo Show/API-28/ARM32 tests.

The app uses separate no-backup encrypted stores, explicit retry, foreground-only
observation, and no attachment controls. No production server, database, Music app,
physical device, or cloud resource was changed. Physical-device, release signing,
storage-pressure and accessibility validation remain outstanding.

- Independent Java/Kotlin JVM protocol implementations and Swift package.
- Bidirectional Node interoperability: Ed25519 SPKI, ML-DSA-65 SPKI/dual
  signatures, X-Wing hybrid HPKE seed/public/encapsulation encodings and AAD.
- Public, test-only shared fixtures; negative Unicode/duplicate-key/context/
  signature/tampering checks.
- Real isolated gateway enrollment, lack of authority before administrator
  approval, fresh signed sessions, signed RPC and directory.
- Send acceptance, same-logical-ID retry, complete attachment verification,
  failed-persistence prevention of delivery ACK, delivery/opened receipts.
- Journal reopening, retained deduplication after payload eviction, cancellation
  without resurrection, resynchronization and permanent household revocation.
- Remote phone sponsorship/approval against a **local-only** Worker, retrieval
  after phone suspension, 5 MiB attachments with encrypted eight-chunk credits,
  outgoing relay send/retry and foreground change observation.
- Encrypted snapshot round trips and rejection of modified authentication tags.
- Android API-28 debug build/dex with Java 17/desugaring and both SDKs together.
- Gateway regression suite: **41 passed**, including the new signed inbox
  attachment metadata regression. Both existing server/Worker TypeScript checks
  and the SDK harness TypeScript check passed.

## Environment

- Node 24.14.1, Homebrew JDK 17, Gradle wrapper 8.11.1.
- Xcode 26.3, Swift 6.2 toolchain, installed iOS 26.3 simulator runtime.
- macOS host is 15.7.9, which cannot execute the OS-26 CryptoKit APIs natively.
  Swift runtime tests use disposable iPhone 12 Pro **simulators**, not a physical
  iPhone. The simulator is shut down and removed by the harness.
- Android compile SDK 35, min SDK 28, AGP 8.7.3, `desugar_jdk_libs` 2.1.5.
  The build harness has no launchable component and was not installed.

## Important findings

1. SDK integration exposed missing `media_bytes` in local inbox metadata. Signed
   attachment-bearing inbox responses could fail canonicalization. Fixed the
   local inbox query and added a gateway regression.
2. A combined stress test exceeded the existing 1,200-frame/minute admission
   limit on its shared home socket. Each language now gets a separate disposable
   household/relay. **Production admission limits were not raised.**
3. Kotlin must allow an already-sent stream's final credit to finish after its
   response resolves; canceling that internal sender could invalidate an
   otherwise healthy connection. Stale readers/senders are also prevented from
   closing a replacement connection.
4. Android Keystore encryption must let the provider generate the GCM nonce,
   rather than supplying an IV to a randomized-encryption-required key.
5. Swift simulator compilation uses Swift 6 concurrency checking, matching the
   package's language mode; actors still require explicit serialization across
   awaited protocol/storage operations.

## Still unverified / release gates

- Android 9/API 28 **runtime**, 32-bit ARM memory/performance, Keystore,
  filesystem durability and real background/foreground lifecycle behavior.
- Required physical iPhone 12 Pro/user-reported iOS 27.2.1, actual Keychain/data
  protection behavior and current toolchain/device compatibility.
- Minified Android release consumer, packaging/signing/distribution, upgrade
  lifecycle, UI accessibility and actual media capture/playback integrations.
- Broad malicious-peer/fuzz/clock-skew/disconnection stress, native OS process
  death and power-loss testing, large archive/ledger growth measurements.
- Independent review of cryptographic composition, custom relay framing,
  JSON/canonicalization and persistence/security boundaries.
- Production Cloudflare Free usage and long-term resource measurements.

No production UI, Music modification, publishing, physical installation,
home-server deployment, Cloudflare provisioning, public ingress or existing
database migration was performed.
