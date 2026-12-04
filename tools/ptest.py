"""Build tests/printf_test.c with android/shim/printf.c and run it on the emulator (started
headless if it isn't running, and stopped again then).

    python tools/ptest.py
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu  # noqa: E402
import fixc  # noqa: E402

ROOT = fixc.ROOT
OUT = os.path.join(ROOT, "decomp", "link", "printf_test")


def main():
    cmd = [fixc.tool("clang"), fixc.TARGET, "-O2", "-Wall", "-Werror", "-Wno-deprecated-non-prototype",
           "-I" + os.path.join(ROOT, "android", "runtime"), "-I" + os.path.join(ROOT, "android", "shim"),
           "-o", OUT, os.path.join(ROOT, "tests", "printf_test.c"), os.path.join(ROOT, "android", "shim", "printf.c")]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode:
        sys.exit(p.stdout + p.stderr)
    started = emu.start(print)
    emu.adb("push", OUT, "/data/local/tmp/printf_test")
    print(emu.adb("shell", "chmod 755 /data/local/tmp/printf_test && /data/local/tmp/printf_test").strip())
    if started:
        emu.stop(print)


if __name__ == "__main__":
    main()
