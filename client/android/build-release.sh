#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
client_dir=$(cd -- "$script_dir/.." && pwd)
gradle_args=(-PandroidApp --no-daemon)
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version-code)
      [[ $# -ge 2 ]] || { printf 'Missing --version-code value\n' >&2; exit 2; }
      gradle_args+=("-PintercomVersionCode=$2"); shift 2 ;;
    --version-name)
      [[ $# -ge 2 ]] || { printf 'Missing --version-name value\n' >&2; exit 2; }
      gradle_args+=("-PintercomVersionName=$2"); shift 2 ;;
    --help|-h)
      printf 'Usage: build-release.sh [--version-code INTEGER] [--version-name VERSION]\n'; exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done
export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
if [[ -z "${JAVA_HOME:-}" && -x /opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home/bin/java ]]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home
fi
keystore="${INTERCOM_RELEASE_KEYSTORE:-$HOME/.android/intercom-release.p12}"
[[ -f "$keystore" && ! -L "$keystore" ]] || { printf 'Run python3 android/publishing/setup_signing.py first.\n' >&2; exit 1; }
publisher="${HUCKABY_PUBLISHER_DIR:-$HOME/development/app-store/publisher}"
[[ -f "$publisher/release_common.py" ]] || { printf 'Shared publisher not found; set HUCKABY_PUBLISHER_DIR.\n' >&2; exit 1; }
tools=$(python3 -c 'import sys,os; sys.path.insert(0,sys.argv[1]); from publish_release import build_tools; print(build_tools(os.environ))' "$publisher")
bash "$client_dir/gradlew" -p "$client_dir" "${gradle_args[@]}" \
  :java:test :kotlin:test :android:testReleaseUnitTest :android:lintRelease :android:assembleRelease
unsigned="$script_dir/build/outputs/apk/release/android-release-unsigned.apk"
version_code=$("$tools/aapt" dump badging "$unsigned" | python3 -c 'import re,sys; print(re.search(r"versionCode=\x27(\d+)\x27",sys.stdin.read()).group(1))')
# The shared publisher's standard artifact handoff, independent of Gradle layout.
destination="$script_dir/app/build/outputs/apk/release"
mkdir -p "$destination"
apk="$destination/com.samhuckaby.intercom_${version_code}.apk"
[[ ! -e "$apk" ]] || { printf 'Refusing to overwrite signed artifact: %s. Preserve it and use --apk for retries.\n' "$apk" >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/intercom-sign.XXXXXX")
trap 'unset INTERCOM_RELEASE_PASSWORD; rm -f -- "$work/aligned.apk" "$work/signed.apk" "$work/signed.apk.idsig"; rmdir -- "$work"' EXIT
"$tools/zipalign" -P 16 -f 4 "$unsigned" "$work/aligned.apk"
export INTERCOM_RELEASE_PASSWORD
INTERCOM_RELEASE_PASSWORD=$(security find-generic-password -a intercom-release -s com.samhuckaby.intercom.release-signing -w)
"$tools/apksigner" sign --ks "$keystore" --ks-key-alias intercom-release \
  --ks-pass env:INTERCOM_RELEASE_PASSWORD --key-pass env:INTERCOM_RELEASE_PASSWORD \
  --v4-signing-enabled false --out "$work/signed.apk" "$work/aligned.apk"
unset INTERCOM_RELEASE_PASSWORD
"$tools/apksigner" verify --verbose --print-certs "$work/signed.apk"
"$tools/zipalign" -c -P 16 4 "$work/signed.apk"
python3 "$publisher/release_common.py" --manifest "$publisher/apps.json" \
  --package com.samhuckaby.intercom --apk "$work/signed.apk" --tools "$tools"
# Never replace an existing version's bytes, even if another build raced us.
python3 - "$work/signed.apk" "$apk" <<'PY'
import shutil,sys
with open(sys.argv[1],"rb") as source, open(sys.argv[2],"xb") as destination:
    shutil.copyfileobj(source,destination)
PY
shasum -a 256 "$apk" > "$apk.sha256"
printf '\nSigned APK: %s\nChecksum: %s.sha256\n' "$apk" "$apk"
