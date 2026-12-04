#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
npm run check
bash gradlew :java:test :kotlin:test :java:probe :kotlin:probe --no-daemon
npm run test:lan
npm run test:relay
probes=(java/build/probe.json kotlin/build/probe.json)
for option in "$@"; do
  case "$option" in
    --swift)
      swift build --package-path swift
      npm run test:swift:lan
      npm run test:swift:relay
      probes+=(swift/verification/probe.json)
      ;;
    --android)
      bash gradlew -PandroidCompatibility :android-compatibility:assembleDebug --no-daemon
      ;;
    *) echo "Unknown test option: $option" >&2; exit 2 ;;
  esac
done
../node_modules/.bin/tsx protocol/verify-probes.ts "${probes[@]}"
