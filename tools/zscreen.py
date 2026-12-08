"""zscreen: build the host app's libzscreen.so (1047: android/host/src/main/c/zscreen.c, the
app's side of the frames that stay on the graphics chip) with the NDK's clang, for the
app's minimum Android (33). tools/apk.sh stages it beside libzrun.so.

    python tools/zscreen.py OUT.so
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixc  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "android", "host", "src", "main", "c", "zscreen.c")


def main():
    if len(sys.argv) != 2:
        print(__doc__.strip())
        return 2
    out = sys.argv[1]
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    r = fixc.clang([fixc.tool("clang"), "--target=aarch64-linux-android33", "-shared", "-fPIC", "-O2", "-Wall",
                    "-Werror", "-o", out, SOURCE, "-Wl,--no-undefined", "-landroid", "-lnativewindow", "-llog"])
    if r.returncode:
        print(f"zscreen: the build failed\n{r.stderr[-3000:]}{r.stdout[-1000:]}")
        return 1
    print(f"zscreen: {os.path.relpath(out, ROOT)} ({os.path.getsize(out)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
