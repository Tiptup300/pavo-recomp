"""zfirm: build the host app's libzfirm.so (1072: android/host/src/main/c/zfirm.c, the program
that makes the firmware's files on the phone from the owner's own PavoBaseline.cab) with the
NDK's clang. A program, not a library: tools/apk.sh stages it beside libzrun.so, where Android
unpacks it so the app may run it.

    python tools/zfirm.py OUT
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixc  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "android", "host", "src", "main", "c", "zfirm.c")


def main():
    if len(sys.argv) != 2:
        print(__doc__.strip())
        return 2
    out = sys.argv[1]
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    r = fixc.clang([fixc.tool("clang"), "--target=aarch64-linux-android33", "-O2", "-Wall", "-Werror",
                    "-o", out, SOURCE])
    if r.returncode:
        print(f"zfirm: the build failed\n{r.stderr[-3000:]}{r.stdout[-1000:]}")
        return 1
    print(f"zfirm: {os.path.relpath(out, ROOT)} ({os.path.getsize(out)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
