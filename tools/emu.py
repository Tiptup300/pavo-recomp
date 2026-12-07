"""The headless Android emulator (docs/testing.md): start it if it isn't running, stop it
(python tools/emu.py start|stop).

Start it only after the builds: builds and the emulator never share the PC's memory
(NEXT.md's memory rules)."""
import os
import subprocess
import time

SDK = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk")
ADB = os.path.join(SDK, "platform-tools", "adb.exe")
DEVICE = os.environ.get("ZT_DEVICE", "emulator-5584")
EMULATOR = [os.path.join(SDK, "emulator", "emulator.exe"), "-avd", "headless36", "-no-window", "-no-audio",
            "-no-boot-anim", "-read-only", "-no-snapshot-save", "-port", "5584",
            # guest RAM below the AVD's 2048 MB: the PC (13.9 GB, shared with other
            # programs) ran short with it, and the tests are small
            "-memory", os.environ.get("ZT_EMU_MEMORY", "1536")]


def adb(*args, timeout=None):
    r = subprocess.run([ADB, "-s", DEVICE, *args], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout)
    return r.stdout + r.stderr


def running():
    r = subprocess.run([ADB, "devices"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return DEVICE in r.stdout


def start(say=print):
    """Start the headless emulator unless it's running; True if this started it."""
    if running():
        return False
    subprocess.Popen(EMULATOR, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    adb("wait-for-device")
    for _ in range(120):
        if adb("shell", "getprop", "sys.boot_completed").strip() == "1":
            say("emulator started (headless)")
            return True
        time.sleep(5)
    say("  the emulator didn't finish booting in 10 minutes")
    return True


def stop(say=print):
    adb("emu", "kill")
    say("emulator stopped")


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["stop"]:
        stop()
    elif sys.argv[1:] == ["start"]:
        start()
    else:
        print("usage: python tools/emu.py start|stop")
