#!/bin/sh
# apk.sh: build the Android host app (android/host, PLAN.md step 6) offline, from the Gradle
# and plugins already in the Gradle cache; nothing is downloaded. The APK lands in
# android/host/build/outputs/apk/debug/zune-host-debug.apk.
#
# The firmware goes in from outside git, staged in android/host/build/firmware (ignored):
# the bring-up program decomp/link/zrun (tools/zlink.py) as lib/arm64-v8a/libzrun.so, so
# Android unpacks it where an app may run it, and as assets the images (image.txt,
# image.bin) and the firmware's own files (extracted/NK/files, extracted/EXT/files), with
# a stamp that changes when any of them does (Firmware.kt copies them out again then). And the
# app's own native library, libzscreen.so (tools/zscreen.py: the frames' way to the screen, 1047).
set -e
root="$(cd "$(dirname "$0")/.." && pwd)"
stage="$root/android/host/build/firmware"
link="$root/decomp/link"
for f in zrun image.txt image.bin; do
    [ -f "$link/$f" ] || { echo "apk.sh: no $link/$f (run tools/zlink.py)"; exit 1; }
done
rm -rf "$stage"
mkdir -p "$stage/jniLibs/arm64-v8a" "$stage/assets/firmware/Windows"
cp "$link/zrun" "$stage/jniLibs/arm64-v8a/libzrun.so"
python "$root/tools/zscreen.py" "$stage/jniLibs/arm64-v8a/libzscreen.so"   # the frames' way to the screen (1047)
cp "$link/image.txt" "$link/image.bin" "$stage/assets/firmware/"
cp "$root/extracted/NK/files/." "$root/extracted/EXT/files/." "$stage/assets/firmware/Windows/" -r
python "$root/tools/splash.py" "$stage/assets/firmware/splash.png"   # the loading screen's bar (Screen.kt)
(cd "$stage/assets/firmware" && ls Windows > files.txt &&
    cat image.txt image.bin "$stage/jniLibs/arm64-v8a/libzrun.so" | cksum | cut -d' ' -f1 > stamp &&
    ls -l Windows | cksum | cut -d' ' -f1 >> stamp)
cd "$root/android/host"
gradle=$(ls -d "$HOME"/.gradle/wrapper/dists/gradle-9.5.1-bin/*/gradle-9.5.1/bin/gradle | head -1)
export ANDROID_HOME="${ANDROID_HOME:-$LOCALAPPDATA/Android/Sdk}"
exec "$gradle" --offline --console=plain -q assembleDebug "$@"
