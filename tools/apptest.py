"""apptest: the host app (android/host) loads and runs the firmware on the emulator.

    python tools/apptest.py [--link] [--no-build] [--seconds N] [--taps FILE | --live FILE] [--gestures] [--video [--two]] [--keep]

Builds the APK (tools/zlink.py first with --link, then tools/apk.sh; --no-build installs the
one built last) and stops Gradle's daemons (they hold about a gigabyte, which the emulator
needs: a run with them up ran the PC out of memory), starts the headless
emulator (tools/emu.py), puts scantest's tagged test songs in /sdcard/Music and has
MediaStore scan them, installs the app with the music permission granted, and with --taps
puts FILE in the app's firmware root as taps.txt (android/shim/touch.c). Then starts the
app, which scans the library and starts zrun (Firmware.kt), waits N seconds (default 90),
and reads the run's output (files/run/zrun.log) and frames back with run-as: the output
to decomp/link/app.log with a summary as tools/zrun.py prints it, the frames to
decomp/link/frames/ as PNG pictures. The emulator stops again unless --keep or it was
already running.

--live FILE plays a tap script (android/taps/, the format touch.c reads) through Android
instead: once the app shows the firmware's screen (Screen.kt logs where), each line becomes
an `input` tap, swipe or key event on the app's window, so the touches take the app's way
in (Screen.kt, the pipe, touch.c's live()). Before each line, and at the end, a screenshot
of the emulator goes to decomp/link/frames/live-NN.png.

--video puts a 95 s test video with sound in /sdcard/Movies/Trips (the videos page's one
series; with --two also scantest's 3 s "Harbor at Dusk", so the series opens its list of
two); in a --live script, `key home` sends the app to the background and `front` brings
it back; `shell CMD` runs a command on the emulator (`shell cmd uimode night yes`: the
activity made again). When the app stops answering, Android's report (the threads' stacks)
goes to decomp/link/app.anr.

--gestures turns on Android's gesture navigation first (the phone's: back is a swipe in from
a side edge, which `input swipe` from x 0 or 271 makes)."""
import glob
import os
import re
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
FW = 408   # the firmware's screen width (Firmware.WIDTH, 1041): the taps' x is in its pixels


def stop_gradle():
    """Gradle's daemons out of memory before the emulator starts (apk.sh leaves them up)."""
    home = os.path.expanduser("~/.gradle/wrapper/dists")
    found = glob.glob(os.path.join(home, "gradle-*-bin", "*", "gradle-*", "bin", "gradle"))
    jdk = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "jdk17")
    if found and os.path.isdir(jdk):
        subprocess.run(["sh", found[0], "--stop"], env=dict(os.environ, JAVA_HOME=jdk),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def run_as(*args):
    return emu.adb("shell", "run-as", PKG, *args)


def pull(name, local):
    """files/run/NAME out of the app (run-as reads the app's files; exec-out keeps bytes)."""
    with open(local, "wb") as f:
        subprocess.run([emu.ADB, "-s", emu.DEVICE, "exec-out", "run-as", PKG, "cat", f"files/run/{name}"],
                       stdout=f, check=False)


KEYEVENTS = {"home": "KEYCODE_HOME", "back": "KEYCODE_BACK", "play": "KEYCODE_MEDIA_PLAY_PAUSE", "volup": "KEYCODE_VOLUME_UP",
             "voldown": "KEYCODE_VOLUME_DOWN"}


def screenshot(path):
    with open(path, "wb") as f:
        subprocess.run([emu.ADB, "-s", emu.DEVICE, "exec-out", "screencap", "-p"], stdout=f, check=False)


def settle(quiet=40, most=300):
    """Waits until System UI has kept its process for QUIET seconds. While the emulator boots
    under load, Android kills and restarts System UI when it stops answering, and System UI
    runs the window transitions: an app opened meanwhile may never get its window shown (a
    black screen that no tap reaches, then "no focused window" for a key, 2026-12-08)."""
    last, since, start = None, time.time(), time.time()
    while time.time() - start < most:
        pid = (emu.adb("shell", "pidof", "com.android.systemui") or "").strip()
        if pid != last:
            last, since = pid, time.time()
        elif pid and time.time() - since >= quiet:
            print(f"apptest: System UI settled after {int(time.time() - start)} s")
            return
        time.sleep(3)
    print("apptest: System UI never settled")


def focused(seconds=30):
    """Whether the app's window gets the focus (shown and taking keys) within SECONDS."""
    for _ in range(seconds):
        if PKG in (emu.adb("shell", "dumpsys window | grep mCurrentFocus") or ""):
            return True
        time.sleep(1)
    print("apptest: the app's window never got the focus (System UI restarted meanwhile?)")
    return False


def live(script, seconds, d):
    """Plays SCRIPT through `input` on the app's window, once it shows the screen."""
    at = None
    for _ in range(seconds):
        m = re.search(r"screen: shown at (\d+) (\d+) (\d+) (\d+)", emu.adb("logcat", "-d", "-s", "zune:I"))
        if m:
            at = [int(v) for v in m.groups()]
            break
        time.sleep(1)
    if not at:
        print("apptest: the app never showed the screen")
        return []
    left, top, w, h = at
    print(f"apptest: the screen is at {left},{top}, {w}x{h}")

    fh = round(FW * h / w)   # the firmware's screen height (Firmware.height: the phone's shape)

    def pt(x, y):   # a y past the bottom is the screen's last line (Android's gesture strip there)
        return str(left + int(x) * w // FW), str(top + min(int(y), fh - 1) * h // fh)

    shots = []
    with open(script, encoding="utf-8") as f:
        for line in f:
            words = line.split("#")[0].split()
            if len(words) < 2:
                continue
            time.sleep(int(words[0]) / 1000)
            name = f"live-{len(shots) + 1:02d}.png"
            screenshot(os.path.join(d, name))
            shots.append(name)
            what, rest = words[1], words[2:]
            if what == "snap" or what == "tree":
                continue
            if what == "drag":
                ms = rest[4] if len(rest) > 4 else "300"
                emu.adb("shell", "input", "swipe", *pt(rest[0], rest[1]), *pt(rest[2], rest[3]), ms)
            elif what == "probe":   # the app's layers, windows and input, and the touches zrun got so far
                sf = emu.adb("shell", "dumpsys", "SurfaceFlinger", "--list")
                print("apptest: layers:", [l for l in sf.splitlines() if "zune" in l.lower()])
                base = os.path.join(d, name[:-4])
                for kind, cmd in (("sf", "dumpsys SurfaceFlinger"), ("window", "dumpsys window windows"),
                                  ("input", "dumpsys input")):
                    with open(f"{base}-{kind}.txt", "w", encoding="utf-8", newline="\n") as f:
                        f.write(emu.adb("shell", cmd) or "")
                win = emu.adb("shell", "dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'")
                print("apptest: focus:", " | ".join(l.strip() for l in win.splitlines()))
                print("apptest: touches so far:", emu.adb(
                    "shell", f"run-as {PKG} sh -c \"grep -c 'touch: down' files/run/zrun.log\"").strip())
            elif what == "front":   # the app back in front (after key home)
                emu.adb("shell", "am", "start", "-n", f"{PKG}/.MainActivity")
            elif what == "shell":   # a command on the emulator (a dark-mode switch: the activity made again)
                print("apptest: shell:", " ".join(rest), (emu.adb("shell", " ".join(rest)) or "").strip())
            elif what == "key":
                emu.adb("shell", "input", "keyevent", KEYEVENTS.get(rest[0], rest[0]))
            else:
                emu.adb("shell", "input", "tap", *pt(what, rest[0]))
    time.sleep(3)
    name = f"live-{len(shots) + 1:02d}.png"
    screenshot(os.path.join(d, name))
    return shots + [name]


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    if "-h" in args or "--help" in args:
        print(__doc__)
        return 0
    seconds = int(args[args.index("--seconds") + 1]) if "--seconds" in args else 90
    taps = args[args.index("--taps") + 1] if "--taps" in args else None
    script = args[args.index("--live") + 1] if "--live" in args else None
    if "--link" in args:
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "zlink.py")], check=True,
                       stdout=subprocess.DEVNULL)
    if "--no-build" not in args:
        subprocess.run(["sh", os.path.join(ROOT, "tools", "apk.sh")], check=True)
        stop_gradle()
    folder = tempfile.mkdtemp()
    scantest.make(folder)
    started = emu.start()
    try:
        zrun.sdcard_ready()
        for f, *_ in scantest.SONGS:
            emu.adb("push", os.path.join(folder, f), f"/sdcard/Music/{f}")
        scantest.push_podcasts(folder)   # three episodes of two podcasts, four parts of two audiobooks
        if "--video" in args:   # a 95 s video with sound (zrun's test video), the series Trips
            emu.adb("shell", "mkdir -p /sdcard/Movies/Trips")
            emu.adb("push", os.path.join(OUT, "songs", "v1.mp4"), "/sdcard/Movies/Trips/v1.mp4")
            if "--two" in args:   # and scantest's 3 s video: the series opens its list (1043)
                emu.adb("push", os.path.join(folder, scantest.VIDEO), "/sdcard/Movies/Trips/v2.mp4")
        emu.adb("shell", "content", "call", "--uri", "content://media/", "--method", "scan_volume",
                "--arg", "external_primary")
        for _ in range(60):                  # the package service comes a little after boot
            if "package:" in emu.adb("shell", "pm", "path", "android"):
                break
            time.sleep(2)
        print(emu.adb("install", "-r", "-g", scantest.APK).strip())
        # the firmware file, as the first run's picker leaves it (1072: Firmware.cab): the app
        # unpacks it at start instead of asking
        emu.adb("push", os.path.join(ROOT, "firmware", "hd-pavo-4.5-109", "PavoBaseline.cab"),
                "/data/local/tmp/firmware.cab", timeout=600)
        print(emu.adb("shell", f"run-as {PKG} sh -c 'mkdir -p files && cp /data/local/tmp/firmware.cab files/firmware.cab'").strip())
        # the frames as pictures in files/run (android/shim/egl.c frames_on), as under zrun.py
        print(emu.adb("shell", f"run-as {PKG} sh -c 'mkdir -p files/zfs && touch files/zfs/frames'").strip())
        if taps:
            emu.adb("push", taps, "/data/local/tmp/taps.txt")
            print(emu.adb("shell", f"run-as {PKG} sh -c 'mkdir -p files/zfs && cp /data/local/tmp/taps.txt files/zfs/'").strip())
        if "--gestures" in args:
            print(emu.adb("shell", "cmd", "overlay", "enable-exclusive", "--category",
                          "com.android.internal.systemui.navbar.gestural").strip())
            time.sleep(5)   # SystemUI takes the new navigation a moment after
        emu.adb("logcat", "-c")
        d = os.path.join(OUT, "frames")
        os.makedirs(d, exist_ok=True)
        for old in os.listdir(d):
            os.remove(os.path.join(d, old))
        emu.adb("shell", "svc", "power", "stayon", "true")   # the display sleeps after a minute
        emu.adb("shell", "input", "keyevent", "KEYCODE_WAKEUP")
        settle()
        emu.adb("shell", "am", "start", "-W", "-n", f"{PKG}/.MainActivity")
        focused()
        frames = live(script, seconds, d) if script else []
        if not script:
            time.sleep(seconds)
        print(emu.adb("logcat", "-d", "-s", "zune:I").strip())
        with open(os.path.join(OUT, "app.logcat"), "w", encoding="utf-8", newline="\n") as f:
            f.write(emu.adb("logcat", "-d"))   # all of it, for a run that went wrong
        print("apptest: Download/Zune:", emu.adb("shell", "ls", "-l", "/sdcard/Download/Zune").strip())  # Report.kt
        anr = emu.adb("shell", "dumpsys", "dropbox", "--print", "data_app_anr") or ""
        if PKG in anr:   # the app stopped answering: Android's report, with the threads' stacks
            with open(os.path.join(OUT, "app.anr"), "w", encoding="utf-8", newline="\n") as f:
                f.write(anr)
            print("apptest: the app stopped answering (Android's report in decomp/link/app.anr)")
        names = run_as("ls", "files/run").split()
        emu.adb("shell", "am", "force-stop", PKG)
        log = os.path.join(OUT, "app.log")
        pull("zrun.log", log)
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
