# Android releases through Huckaby Apps

## 0.3.1 / code 2 — clock-skew correction

Pairing offers, handshake answers and session-ready responses now allow up to
five seconds of positive clock skew beyond their advertised maximum lifetimes.
Expired responses are still rejected; signatures, transcript bindings, pinned
keys and replay checks are unchanged. Larger discrepancies produce a date/time
diagnostic rather than a generic binding error. Sessions renew five seconds
early so a slightly slow device clock cannot extend gateway session lifetime.
This is bounded skew tolerance, not support for arbitrarily incorrect clocks.

The signed APK passed SDK/Android release unit tests, release lint, signature,
alignment and shared-publisher validation. Regression tests cover an 800 ms
offset (including pairing through its comparison code), both directions of
session clock skew, expired/overlong lifetimes and invalid signature contexts.
Installed in place on Echo Show 5 `G0911B0594851729`, without clearing app data
or submitting a pairing request. Publication to Huckaby Apps is separate.

## Permanent identity

- App: **Intercom**
- Package: `com.samhuckaby.intercom`
- First release: **0.3.0**, version code **1**
- Minimum Android: **9 / API 28**
- Namespace/launcher class: `family.intercom.android.MainActivity`
- No native libraries or Google Play services dependency.
- Non-debuggable; deliberately unminified for the first validated release.

The release installs separately from the original `family.intercom.android`
Portal debug app and new `com.samhuckaby.intercom.debug` builds. Enroll each
installation independently; local history/identity are not transferred.
Do not uninstall the debug app or revoke it until the release is working.

## Signing and recovery

The permanent APK signing identity is distinct from the F-Droid repository key:

| Item | Location / identity |
| --- | --- |
| PKCS#12 keystore (mode 600) | `~/.android/intercom-release.p12` |
| Key alias | `intercom-release` |
| Keychain service | `com.samhuckaby.intercom.release-signing` |
| Keychain account | `intercom-release` |
| Public certificate SHA-256 | `7630830c8e5d34e756e6b8b3a5904f19f4423c94c5e4756a7a6319923e832faa` |
| Public local pin | `publishing/intercom-release.json` |
| Publisher registry | `~/development/app-store/publisher/apps.json` |

The key is RSA 4096, valid for 10,000 days. `INTERCOM_RELEASE_KEYSTORE` may point
to a restored copy; its public certificate must still match the registry.
Passwords pass from Keychain to apksigner via an environment variable and are
never printed, written to the source tree, or sent to the publisher server.

**Back up both the keystore and its password to an encrypted off-device
backup/password manager.** This document is not such a backup. Find the
service/account above in Keychain Access; never commit credentials. Losing
the key prevents normal in-place updates of this package. Setup refuses to
silently replace an existing key or a previously pinned signing identity.

## Build only

From `client/`, with JDK 17, Node 24 and the Android SDK installed:

```sh
# Only for first-time signing setup (or verification of an existing setup):
python3 android/publishing/setup_signing.py

bash android/build-release.sh --version-code 1 --version-name 0.3.0
```

The build runs both SDK JVM test suites, Android release unit tests, lint and
assembly. It aligns, signs, verifies the package/signer/minimum SDK/non-debuggable
state using the shared publisher, and produces:

```text
android/app/build/outputs/apk/release/com.samhuckaby.intercom_1.apk
android/app/build/outputs/apk/release/com.samhuckaby.intercom_1.apk.sha256
```

This standard handoff path is separate from the Gradle module's unsigned build
output under `android/build/`. Use the **signed package-named APK**, not the
unsigned APK. The script refuses to overwrite an existing signed artifact;
use that exact APK for retries instead of rebuilding the same version code.
Preserve signed artifacts/checksums/receipts before cleaning any build directories.

## Register and publish

The shared publisher already has a local Intercom registry entry. Installing it
on Ubuntu requires the owner's normal SSH/sudo authentication:

```sh
bash ~/development/app-store/publisher/deploy.sh --manifest-only
```

The manifest-only update preserves existing app signing identities, repository
identity and existing catalog metadata; it does not touch Intercom's gateway,
nginx, Music application files or any installed device apps.

From `client/`:

```sh
bash android/publish-release.sh --check-server
bash android/publish-release.sh --apk android/app/build/outputs/apk/release/com.samhuckaby.intercom_1.apk --dry-run
bash android/publish-release.sh --apk android/app/build/outputs/apk/release/com.samhuckaby.intercom_1.apk
```

For future releases, let the shared publisher select the next version code:

```sh
bash android/publish-release.sh --version 0.3.1 --dry-run
bash android/publish-release.sh --version 0.3.1
```

The first dry-run makes no changes. Publication uploads the signed APK through
SSH to the existing helper, regenerates/signs the F-Droid repository, and verifies
the published HTTPS index and signed entry against the SSH receipt.

Successful publication creates a local `.publish.json` receipt beside the APK
and a server receipt at `/srv/fdroid-admin/release-history/com.samhuckaby.intercom_1.json`.
If publication is interrupted, retry the **exact same APK** with `--apk`.
Never replace its bytes under the same published version code.

## Install

After publication, refresh repositories in **Huckaby Apps**, find **Intercom**,
and install it. Enter your gateway's private HTTPS hostname, or its private LAN
IP with explicit HTTP opt-in if the LAN device API listener is configured.
Approve the release app's fresh six-digit code in the existing gateway admin.

Physical Portal testing of the debug build was reported successful by the owner.
The signed release still needs a physical-device install/upgrade test.
32-bit Echo Show hardware, long-term storage pressure and power-loss recovery
remain separate validation gates. No device installation is implied by building
or publishing.
