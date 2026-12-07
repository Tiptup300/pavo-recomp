"""apptest: the host app (android/host) loads and runs the firmware on the emulator.

    python tools/apptest.py [--link] [--seconds N] [--taps FILE] [--keep]

Builds the APK (tools/zlink.py first with --link, then tools/apk.sh), starts the headless
emulator (tools/emu.py), puts scantest's tagged test songs in /sdcard/Music and has
MediaStore scan them, installs the app with the music permission granted, and with --taps
puts FILE in the app's firmware root as taps.txt (android/shim/touch.c). Then starts the
app, which scans the library and starts zrun (Firmware.kt), waits N seconds (default 90),
and reads the run's output (files/run/zrun.log) and frames back with run-as: the output
to decomp/link/app.log with a summary as tools/zrun.py prints it, the frames to
decomp/link/frames/ as PNG pictures. The emulator stops again unless --keep or it was
already running."""
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu  # noqa: E402
import scantest  # noqa: E402
import zrun  # noqa: E402

ROOT = scantest.ROOT
PKG = scantest.PKG
OUT = zrun.OUT


def run_as(*args):
    return emu.adb("shell", "run-as", PKG, *args)


def pull(name, local):
    """files/run/NAME out of the app (run-as reads the app's files; exec-out keeps bytes)."""
    with open(local, "wb") as f:
        subprocess.run([emu.ADB, "-s", emu.DEVICE, "exec-out", "run-as", PKG, "cat", f"files/run/{name}"],
                       stdout=f, check=False)


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    if "-h" in args or "--help" in args:
        print(__doc__)
        return 0
    seconds = int(args[args.index("--seconds") + 1]) if "--seconds" in args else 90
    taps = args[args.index("--taps") + 1] if "--taps" in args else None
    if "--link" in args:
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "zlink.py")], check=True,
                       stdout=subprocess.DEVNULL)
    subprocess.run(["sh", os.path.join(ROOT, "tools", "apk.sh")], check=True)
    folder = tempfile.mkdtemp()
    scantest.make(folder)
    started = emu.start()
    try:
        zrun.sdcard_ready()
        for f, *_ in scantest.SONGS:
            emu.adb("push", os.path.join(folder, f), f"/sdcard/Music/{f}")
        emu.adb("shell", "content", "call", "--uri", "content://media/", "--method", "scan_volume",
                "--arg", "external_primary")
        for _ in range(60):                  # the package service comes a little after boot
            if "package:" in emu.adb("shell", "pm", "path", "android"):
                break
            time.sleep(2)
        print(emu.adb("install", "-r", "-g", scantest.APK).strip())
        if taps:
            emu.adb("push", taps, "/data/local/tmp/taps.txt")
            print(emu.adb("shell", f"run-as {PKG} sh -c 'mkdir -p files/zfs && cp /data/local/tmp/taps.txt files/zfs/'").strip())
        emu.adb("logcat", "-c")
        emu.adb("shell", "am", "start", "-W", "-n", f"{PKG}/.MainActivity")
        time.sleep(seconds)
        print(emu.adb("logcat", "-d", "-s", "zune:I").strip())
        names = run_as("ls", "files/run").split()
        emu.adb("shell", "am", "force-stop", PKG)
        log = os.path.join(OUT, "app.log")
        pull("zrun.log", log)
        d = os.path.join(OUT, "frames")
        os.makedirs(d, exist_ok=True)
        for old in os.listdir(d):
            os.remove(os.path.join(d, old))
        frames = []
        for n in sorted(n for n in names if n.endswith(".ppm")):
            local = os.path.join(d, n)
            pull(n, local)
            zrun.png(local, local[:-4] + ".png")
            os.remove(local)
            frames.append(n[:-4] + ".png")
    finally:
        shutil.rmtree(folder, ignore_errors=True)
        if started and "--keep" not in args:
            emu.stop()
    with open(log, encoding="utf-8", errors="replace") as f:
        lines = zrun.symbolize(f.read().splitlines())
    with open(log, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    zrun.summary(lines, 1)
    if frames:
        print(f"apptest: {len(frames)} frames in decomp/link/frames: {' '.join(frames)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
