#!/bin/sh
# apk.sh: build the Android host app (android/host, PLAN.md step 6) offline, from the Gradle
# and plugins already in the Gradle cache; nothing is downloaded. The APK lands in
# android/host/build/outputs/apk/debug/zune-host-debug.apk.
set -e
cd "$(dirname "$0")/../android/host"
gradle=$(ls -d "$HOME"/.gradle/wrapper/dists/gradle-9.5.1-bin/*/gradle-9.5.1/bin/gradle | head -1)
export ANDROID_HOME="${ANDROID_HOME:-$LOCALAPPDATA/Android/Sdk}"
exec "$gradle" --offline --console=plain -q assembleDebug "$@"
