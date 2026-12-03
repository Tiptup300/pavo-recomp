"""zrun: run the linked first slice on the Android emulator (bring-up, PLAN.md step 7).

    python tools/zrun.py [--no-link] [--timeout SECONDS] [--keep]

  1. tools/zlink.py (unless --no-link): links decomp/link/zrun and writes the images;
  2. starts the headless emulator if it isn't running (tools/emu.py), after the build;
  3. pushes zrun, image.txt and image.bin to /data/local/tmp/zrun and runs it (again when
     the emulator's ARM translator sits where an image goes, as tools/ztest.py does),
     stopping it after --timeout seconds (default 120);
  4. writes the whole output to decomp/link/run.log and prints a summary: the stubs hit,
     in order, and how the run ended, with each frame of a fault or stop as a function
     name, its module and its original address;
  5. stops the emulator again if it started it, unless --keep.
"""
import collections
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu  # noqa: E402
import fixc  # noqa: E402
import zlink  # noqa: E402

ROOT = fixc.ROOT
OUT = os.path.join(ROOT, "decomp", "link")
DIR = "/data/local/tmp/zrun"
FRAME = re.compile(r"^zrun: (pc|lr|at) zrun\+0x([0-9a-f]+) \[([^@\]]+)@([0-9a-f]+)\]$")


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
                        "--no-inlines"] + [hex(a) for a in addrs], capture_output=True, text=True)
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
        out[i] = f"zrun: {f.group(1)} {sym} ({where})"
    return out


def run_device(timeout):
    emu.adb("shell", f"rm -rf {DIR} && mkdir -p {DIR}")
    for name in ("zrun", "image.txt", "image.bin"):
        emu.adb("push", os.path.join(OUT, name), f"{DIR}/{name}")
    cmd = f"cd {DIR} && chmod 755 zrun && timeout {timeout} ./zrun . 2>&1; echo zrun: exit=$?"
    for attempt in range(10):
        text = emu.adb("shell", cmd, timeout=timeout + 60)
        if "address range taken" not in text:
            break
    return text.replace("\r\n", "\n").splitlines(), attempt + 1


def summary(lines, launches):
    stubs = [l.split()[2].split("(")[0] for l in lines if l.startswith("zrt: stub ")]
    print(f"zrun: {launches} launch(es); {len(stubs)} stubs hit, in order: {' '.join(stubs) or '-'}")
    for l in lines:
        if l.startswith(("zrun: ", "zrt: stop")) and not l.startswith("zrun: loaded"):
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
        lines, launches = run_device(timeout)
    finally:
        if started and "--keep" not in args:
            emu.stop()
    lines = symbolize(lines)
    with open(os.path.join(OUT, "run.log"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    summary(lines, launches)


if __name__ == "__main__":
    main()
