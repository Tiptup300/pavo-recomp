#!/bin/sh
# apk.sh: build the Android host app (android/host, PLAN.md step 6) offline, from the Gradle
# and plugins already in the Gradle cache; nothing is downloaded. The APK lands in
# android/host/build/outputs/apk/debug/zune-host-debug.apk.
#
# No part of the firmware goes in (1072): the APK carries the recompiled program (the
# bring-up program decomp/link/zrun, tools/zlink.py, as lib/arm64-v8a/libzrun.so, so Android
# unpacks it where an app may run it), zfirm (tools/zfirm.py, lib/arm64-v8a/libzfirm.so: the
# program that makes the firmware's files on the phone from the owner's own PavoBaseline.cab),
# image.txt (where the images go: addresses and sizes) and the recipe (tools/recipe.py: what to
# make and each piece's SHA-1), with a stamp that changes when any of them does (Firmware.kt
# makes the files again then). And the app's own native library, libzscreen.so (tools/zscreen.py:
# the frames' way to the screen, 1047). Before Gradle runs, every staged file is checked
# against the firmware's: none may be one of them. Staged in android/host/build/firmware (ignored).
set -e
root="$(cd "$(dirname "$0")/.." && pwd)"
stage="$root/android/host/build/firmware"
link="$root/decomp/link"
for f in zrun image.txt image.bin fills.txt; do
    [ -f "$link/$f" ] || { echo "apk.sh: no $link/$f (run tools/zlink.py)"; exit 1; }
done
rm -rf "$stage"
mkdir -p "$stage/jniLibs/arm64-v8a" "$stage/assets/firmware"
cp "$link/zrun" "$stage/jniLibs/arm64-v8a/libzrun.so"
python "$root/tools/zscreen.py" "$stage/jniLibs/arm64-v8a/libzscreen.so"   # the frames' way to the screen (1047)
python "$root/tools/zfirm.py" "$stage/jniLibs/arm64-v8a/libzfirm.so"   # the firmware's files, made on the phone (1072)
cp "$link/image.txt" "$stage/assets/firmware/"
python "$root/tools/recipe.py" "$stage/assets/firmware/recipe.txt"
(cd "$stage/assets/firmware" &&
    cat image.txt recipe.txt "$stage/jniLibs/arm64-v8a/libzrun.so" | cksum | cut -d' ' -f1 > stamp)
python "$root/tools/recipe.py" --check "$stage"   # nothing staged is the firmware's
cd "$root/android/host"
gradle=$(ls -d "$HOME"/.gradle/wrapper/dists/gradle-9.5.1-bin/*/gradle-9.5.1/bin/gradle | head -1)
export ANDROID_HOME="${ANDROID_HOME:-$LOCALAPPDATA/Android/Sdk}"
exec "$gradle" --offline --console=plain -q assembleDebug "$@"
