#!/usr/bin/env bash
# SDK-only harness: no app UI, no physical device, no signing account.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/swift/verification"
mkdir -p "$out"
sdk="$(xcrun --sdk iphonesimulator --show-sdk-path)"
export SDKROOT="$sdk"
# Test the iOS-26 crypto APIs on the installed 26.x simulator. This does not
# claim physical iPhone/iOS-27 validation or lower the shipping package target.
xcrun swiftc -swift-version 6 -parse-as-library -emit-library -emit-module -module-name Intercom \
  -target arm64-apple-ios26.0-simulator -sdk "$sdk" \
  "$root"/swift/Sources/Intercom/*.swift -o "$out/libIntercom.dylib" \
  -emit-module-path "$out/Intercom.swiftmodule"
xcrun swiftc -swift-version 6 -parse-as-library -target arm64-apple-ios26.0-simulator -sdk "$sdk" \
  -I "$out" -L "$out" -lIntercom -Xlinker -rpath -Xlinker @executable_path \
  "$root/swift/Sources/IntercomProbe/Probe.swift" -o "$out/IntercomProbe"
codesign --force --sign - "$out/libIntercom.dylib" "$out/IntercomProbe"
if [[ -n "${1:-}" ]]; then
  xcrun swiftc -swift-version 6 -parse-as-library -target arm64-apple-ios26.0-simulator -sdk "$sdk" \
    -I "$out" -L "$out" -lIntercom -Xlinker -rpath -Xlinker @executable_path \
    "$root/swift/Tests/IntegrationProbe.swift" -o "$out/IntegrationProbe"
  codesign --force --sign - "$out/IntegrationProbe"
fi
device=""
cleanup() {
  if [[ -n "$device" ]]; then
    xcrun simctl shutdown "$device" >/dev/null 2>&1 || true
    xcrun simctl delete "$device" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT
device="$(xcrun simctl create "Intercom SDK test $(uuidgen)" com.apple.CoreSimulator.SimDeviceType.iPhone-12-Pro "${INTERCOM_SIM_RUNTIME:-com.apple.CoreSimulator.SimRuntime.iOS-26-3}")"
xcrun simctl boot "$device"
xcrun simctl bootstatus "$device" -b
xcrun simctl spawn "$device" "$out/IntercomProbe" "$root/protocol/fixtures.json" "$out/probe.json"
if [[ -n "${1:-}" ]]; then
  xcrun simctl spawn "$device" "$out/IntegrationProbe" "$1"
fi
