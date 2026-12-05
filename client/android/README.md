# Intercom for Android · first client

Native Kotlin, text-only household messenger. Minimum Android **9 / API 28**;
no Play services, WebView, push, background service, or background network polling.
The APK has no native `.so` dependencies and is intended for 32-bit ARM Echo Shows
as well as ARM64 Android devices. Physical Echo Show compatibility is **not yet
verified**.

## Build / sideload

For the signed Huckaby Apps release, see [RELEASE.md](RELEASE.md).

From `client/`, with JDK 17 and Android SDK 35 installed:

```sh
ANDROID_HOME="$HOME/Library/Android/sdk" bash gradlew -PandroidApp \
  :android:assembleDebug :android:testDebugUnitTest :android:lintDebug
```

APK: `android/build/outputs/apk/debug/android-debug.apk`

New debug builds use `com.samhuckaby.intercom.debug`; the permanent release
package is `com.samhuckaby.intercom`. Both have launcher label **Intercom**.
The original Portal test APK used `family.intercom.android` and remains a
separate installation. Its identity/history are not transferred to the release.

To install on a device **you select**, after connecting it with ADB:

```sh
adb -s YOUR_DEVICE_SERIAL install -r android/build/outputs/apk/debug/android-debug.apk
adb -s YOUR_DEVICE_SERIAL shell am start -n com.samhuckaby.intercom.debug/family.intercom.android.MainActivity
```

This is a debug-signed development build, not a published or production-signed
release. Keep the same package/signing key for upgrades. Uninstalling/clearing app data
loses the identity and local history; it requires fresh administrator approval.

## Setup and use

1. Enter the private gateway IP/domain and a device name.
2. HTTPS is the default. For a trusted HTTP LAN gateway, explicitly enable
   **Use HTTP on my trusted private network**. Bare HTTP addresses use port 3210;
   enter another port if needed. Never disable certificate validation or expose
   the gateway publicly. Android connecting to `localhost` means the Android
   device itself, not your development computer.
3. Tap **Request access**. In the independently trusted gateway admin Devices
   screen, enter the six-digit code displayed by this device and approve it.
4. Tap **Continue after approval** on the device. There is no JSON invitation,
   automatic enrollment approval check, or relay/phone setup.

Lost pairing responses retain the same staged keys. **Retry request** resumes
them. If pairing expires or the gateway restarts mid-exchange, **Start a new
request** explicitly discards only the unapproved identity. It cannot replace an
enrolled device.

The home screen lists visible devices, most recently active conversations first,
with case-insensitive name filtering. Select any approved device to start talking.
**Refresh** updates the device directory on demand. Retained conversations with
unavailable devices remain readable but cannot be sent to.

The conversation header shows the other device's name. Messages are chronological,
newest at the bottom, with a date/time on each. The send time is the gateway's
archival time where known; unsent messages use the locally recorded preparation
time. Scroll up to read without jumping to the newest incoming message.

**Enter sends; Shift+Enter inserts a newline.** Soft keyboards expose Send where
supported; the visible Send button always works. Drafts save locally after a
short typing pause and on leaving the screen. No attachment button, capture,
playback, opened receipts, sounds, or notifications are included. Enrollment
advertises text-only capabilities. Unexpected received media is retained by the
SDK and shown as an unsupported-media notice, not silently played or discarded.

## Delivery and storage

- Incoming messages are persisted by the SDK before delivery acknowledgments.
- Each send is durably prepared before transmission. Interrupted/uncertain sends
  retain their logical ID; **Retry** is a user action, never an automatic replay.
  Accepted messages wait for receipts; they are not resent as new messages.
- After a minute, undelivered sends show **Delivery unconfirmed**, not a fabricated
  failure. Resume/reconnect reconciles accepted message statuses.
- Foreground change observation stops when the Activity stops. Opening again
  reconnects and retrieves pending deliveries. **Reconnect** is explicit after
  connection failure; draft text and retained history remain available offline.
- Separate encrypted identity, SDK journal, and UI metadata files live in
  `noBackupFilesDir`, encrypted with a nonexportable Android Keystore AES-256 key.
  Backup/device transfer is excluded. Missing encryption keys fail closed rather
  than silently replacing an existing identity.
- History is **local retained history**, not a gateway archive download. A fresh
  installation cannot backfill previously acknowledged messages. Snapshots are
  bounded to 64 MiB; this first version has no history deletion/media cache UI.
  Storage failure stops new durable receipt acknowledgments rather than erasing
  history.

## Validation

```sh
# Pure conversation projection, sorting, search, status/retry tests:
ANDROID_HOME="$HOME/Library/Android/sdk" bash gradlew -PandroidApp \
  :android:testDebugUnitTest :android:lintDebug

# Keyboard behavior on a running emulator:
ANDROID_HOME="$HOME/Library/Android/sdk" ANDROID_SERIAL=emulator-5580 \
  bash gradlew -PandroidApp :android:connectedDebugAndroidTest

# Fresh disposable emulator ONLY (installs the app, alters its temporary screen
# size/density/keyboard setting, and uses a disposable in-memory gateway):
../node_modules/.bin/tsx android/smoke-test.ts emulator-5580

# Test the exact signed first release on a fresh disposable emulator:
../node_modules/.bin/tsx android/smoke-test.ts emulator-5580 --release
```

The smoke test refuses physical-device serials and refuses preexisting private
app state. Use a disposable/read-only emulator, not a personal AVD with saved
Intercom data. It verifies pairing, signed bidirectional messaging, hardware Enter,
receipts, search, encrypted storage/identity across process death, queued delivery
while closed, and 960×480/1280×800 layouts. Screenshots are written under
`android/build/screenshots/`. The native keyboard test verifies Shift+Enter,
single-send Enter, soft-keyboard Send, and IME composition handling.

The local emulator is Android 11 / API 30 ARM64, **not API 28 or ARM32**.
Remaining gates include physical Echo Show install/runtime, keyboard/vendor
behavior, memory/crypto performance, power-loss/storage pressure, longer histories,
accessibility/font scaling, API-35 edge-to-edge runtime, and production signing/
release optimization. No live gateway/database, Music app, physical device,
Cloudflare resources, or app-store listing is changed by these tests.
