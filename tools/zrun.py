"""zrun: run the linked first slice on the Android emulator (bring-up, PLAN.md step 7).

    python tools/zrun.py [--no-link] [--timeout SECONDS] [--keep] [--taps FILE] [--library FILE] [--trace N] [--again]

  1. tools/zlink.py (unless --no-link): links decomp/link/zrun and writes the images;
  2. starts the headless emulator if it isn't running (tools/emu.py), after the build;
  3. pushes zrun, image.txt and image.bin to /data/local/tmp/zrun and runs it (again when
     the emulator's ARM translator sits where an image goes, as tools/ztest.py does),
     stopping it after --timeout seconds (default 120). The firmware's file system root is
     /data/local/tmp/zfs ($ZFS, android/shim/files.c): its Windows folder holds the firmware's
     own files (extracted/NK/files and extracted/EXT/files), pushed once per emulator
     boot; everything else there is emptied before each run, so each run starts alike,
     with the empty flash volumes Flash and Flash2; --taps puts FILE there as taps.txt,
     the touches to play (android/shim/touch.c: lines of WAIT X Y [HOLD]); --library puts
     FILE there as library.tsv, the songs to put in the library (android/shim/library.c),
     and pushes each song's file to its path when decomp/link/songs/ has a file of that
     name, once /sdcard takes files (some time after a fresh boot; the emulator is wiped
     at each boot; `ffmpeg -f lavfi -i sine=440:d=20 a.mp3`
     makes one);
     --again keeps everything there from the last run (its database, library.ids: a
     second start, as the app's next start on the phone);
     --trace N logs the draws of gemstone's frame N (android/shim/gles.c) and saves that
     frame as gemstone-s3-traceN; the environment variable ZRUN_ENV adds settings to the
     run's (ZRUN_ENV=ZDSHOWTRACE=1: android/shim/dshow.c logs the indirect calls that
     follow a song's end);
  4. writes the whole output to decomp/link/run.log and prints a summary: the stubs hit,
     in order, and how the run ended, with each frame of a fault or stop as a function
     name, its module and its original address;
  5. fetches the frames the EGL shim saved (android/shim/egl.c: P-sS-NNNN.ppm and
     P-sS-last.ppm per process and window surface, in the run's folder) into
     decomp/link/frames/ as PNG pictures;
  6. stops the emulator again if it started it, unless --keep.
"""
import collections
import os
import re
import struct
import subprocess
import sys
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu  # noqa: E402
import fixc  # noqa: E402
import zlink  # noqa: E402

ROOT = fixc.ROOT
OUT = os.path.join(ROOT, "decomp", "link")
DIR = "/data/local/tmp/zrun"
FS = "/data/local/tmp/zfs"
# The flash volumes, empty at the start of each run (a factory-fresh device):
# HKLM\Software\Microsoft\Zune\Directories names Flash (OsPartition) and Flash2
# (DataPartition), and zconfig_serv waits for both to be mounted.
VOLUMES = ("Flash", "Flash2")
WINDOWS = [os.path.join(ROOT, "extracted", part, "files") for part in ("NK", "EXT")]
FRAME = re.compile(r"^zrun: (pc|lr|at) (?:lib)?zrun(?:\.so)?\+0x([0-9a-f]+) \[([^@\]]+)@([0-9a-f]+)\]$")


def names_by_module():
    """{C function name: {module: original address}} over the slice's headers."""
    out = collections.defaultdict(dict)
    for m in zlink.SLICE:
        for a, (name, _, _) in zlink.functions(zlink.header(m)).items():
            out[name].setdefault(m, a)
    return out


def symbolize(lines):
    """Each frame line gets the C function it's in (llvm-symbolizer over decomp/link/zrun)
    and, through the headers, the module and original address."""
    frames = [(i, FRAME.match(l)) for i, l in enumerate(lines)]
    frames = [(i, f) for i, f in frames if f]
    if not frames:
        return lines
    # A return address points after the call; the call itself is 4 bytes back.
    addrs = [int(f.group(2), 16) - (0 if f.group(1) == "pc" else 4) for _, f in frames]
    r = subprocess.run([fixc.tool("llvm-symbolizer"), f"--obj={os.path.join(OUT, 'zrun')}", "--functions=linkage",
                        "--no-inlines"], input="\n".join(hex(a) for a in addrs) + "\n", capture_output=True,
                       text=True)   # on stdin: thousands of hits lines overflow a command line
    syms = [b.split("\n")[0] for b in r.stdout.strip().split("\n\n")]
    known = names_by_module()
    out = list(lines)
    for (i, f), sym in zip(frames, syms):
        hint = f.group(3)
        mods = known.get(sym, {})
        if hint in mods:
            where = f"{hint} @{mods[hint]:08x}"
        elif len(mods) == 1:
            m, a = next(iter(mods.items()))
            where = f"{m} @{a:08x}"
        elif mods:
            where = "one of " + ", ".join(sorted(mods))
        else:
            where = "runtime or shim"
        out[i] = f"zrun: {f.group(1)} {sym} ({where}) zrun+0x{f.group(2)}"
    return out


def push_windows():
    """The Windows folder on the device: the firmware's files, pushed when the count differs."""
    files = sorted(n for d in WINDOWS for n in os.listdir(d))
    mark = f"{len(files)} files"
    if emu.adb("shell", f"cat {FS}/Windows/.pushed 2>/dev/null").strip() == mark:
        return
    emu.adb("shell", f"rm -rf {FS}/Windows && mkdir -p {FS}/Windows")
    for d in WINDOWS:
        emu.adb("push", d + "/.", f"{FS}/Windows/", timeout=600)
    emu.adb("shell", f"echo '{mark}' > {FS}/Windows/.pushed")
    print(f"zrun: pushed the Windows folder ({mark})")


def sdcard_ready(tries=60):
    """Wait until shared storage takes files: on a fresh boot /sdcard is mounted some time
    after sys.boot_completed, and a push before that fails (the songs then don't open)."""
    for _ in range(tries):
        if emu.adb("shell", "mkdir -p /sdcard/Music && touch /sdcard/Music/.zrun && echo ok").strip().endswith("ok"):
            return
        time.sleep(2)
    print("zrun: /sdcard never took a file")


def run_device(timeout, taps=None, library=None, trace=None, again=False):
    emu.adb("shell", f"rm -rf {DIR} && mkdir -p {DIR}")
    for name in ("zrun", "image.txt", "image.bin"):
        emu.adb("push", os.path.join(OUT, name), f"{DIR}/{name}")
    push_windows()
    if again:
        emu.adb("shell", f"rm -f {FS}/taps.txt")
    else:
        emu.adb("shell", f"find {FS} -mindepth 1 -maxdepth 1 ! -name Windows -exec rm -rf {{}} +"
                f" && mkdir -p {' '.join(FS + '/' + v for v in VOLUMES)}")
    if taps:
        emu.adb("push", taps, f"{FS}/taps.txt")
    if library:
        emu.adb("push", library, f"{FS}/library.tsv")
        sdcard_ready()
        pushed = set()
        with open(library, encoding="utf-8") as f:
            for line in f:
                field = line.rstrip("\r\n").split("\t")
                song = os.path.join(OUT, "songs", os.path.basename(field[7])) if len(field) >= 8 else ""
                files = [(song, field[7] if len(field) >= 8 else "")]
                if len(field) >= 10 and field[9]:    # the album's art and thumbnails
                    files += [(os.path.join(OUT, "songs", os.path.basename(field[9]) + end), field[9] + end)
                              for end in (".jpg", ".thumb.jpg", ".tiny.jpg")]
                for here, there in files:
                    if not line.startswith("#") and os.path.isfile(here) and here not in pushed:
                        pushed.add(here)
                        out = emu.adb("push", here, there)
                        if "pushed" not in out:
                            print(f"zrun: {there} didn't push: {out.strip()}")
    env = f"ZGLTRACE={trace} " if trace else ""
    env += os.environ.get("ZRUN_ENV", "") + " " if os.environ.get("ZRUN_ENV") else ""
    cmd = f"cd {DIR} && chmod 755 zrun && {env}ZFS={FS} timeout {timeout} ./zrun . 2>&1; echo zrun: exit=$?"
    for attempt in range(10):
        text = emu.adb("shell", cmd, timeout=timeout + 60)
        if "address range taken" not in text:
            break
    return text.replace("\r\n", "\n").splitlines(), attempt + 1


def png(ppm, out):
    """A binary PPM (P6, 8 bits) as a PNG, with the standard library only."""
    with open(ppm, "rb") as f:
        data = f.read()
    fields, pos = [], 0
    while len(fields) < 4:
        m = re.compile(rb"\s*(#[^\n]*\n\s*)*(\S+)").match(data, pos)
        fields.append(m.group(2))
        pos = m.end()
    w, h = int(fields[1]), int(fields[2])
    pixels = data[pos + 1:pos + 1 + 3 * w * h]
    raw = b"".join(b"\0" + pixels[3 * w * y:3 * w * (y + 1)] for y in range(h))

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    with open(out, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def fetch_frames():
    """The frames the run saved, as decomp/link/frames/*.png; their names."""
    names = emu.adb("shell", f"ls {DIR} 2>/dev/null").split()
    names = [n for n in names if n.endswith(".ppm")]
    d = os.path.join(OUT, "frames")
    os.makedirs(d, exist_ok=True)
    for old in os.listdir(d):
        os.remove(os.path.join(d, old))
    for n in names:
        local = os.path.join(d, n)
        emu.adb("pull", f"{DIR}/{n}", local)
        png(local, local[:-4] + ".png")
        os.remove(local)
    return [n[:-4] + ".png" for n in sorted(names)]


def summary(lines, launches):
    stubs = [l.split()[2].split("(")[0] for l in lines if l.startswith("zrt: stub ")]
    print(f"zrun: {launches} launch(es); {len(stubs)} stubs hit, in order: {' '.join(stubs) or '-'}")
    for l in lines:
        if l.startswith(("zrun: ", "zrt: ")) and not l.startswith(("zrun: loaded", "zrt: stub ")):
            print("  " + l)


def main():
    args = sys.argv[1:]
    timeout = int(args[args.index("--timeout") + 1]) if "--timeout" in args else 120
    if "--no-link" not in args:
        r = subprocess.run([sys.executable, os.path.join(fixc.HERE, "zlink.py")], capture_output=True, text=True)
        print("zlink: " + (r.stdout.strip().splitlines() or ["no output"])[-1])
        if r.returncode:
            print(r.stdout[-3000:] + r.stderr[-3000:])
            sys.exit(1)
    started = emu.start()
    try:
        taps = args[args.index("--taps") + 1] if "--taps" in args else None
        library = args[args.index("--library") + 1] if "--library" in args else None
        trace = args[args.index("--trace") + 1] if "--trace" in args else None
        lines, launches = run_device(timeout, taps, library, trace, "--again" in args)
        frames = fetch_frames()
    finally:
        if started and "--keep" not in args:
            emu.stop()
    lines = symbolize(lines)
    with open(os.path.join(OUT, "run.log"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    summary(lines, launches)
    if frames:
        print(f"zrun: {len(frames)} frames in decomp/link/frames: {' '.join(frames)}")


if __name__ == "__main__":
    main()
