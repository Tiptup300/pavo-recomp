"""One round of the fix-and-test cycle for a set of modules, with a short report.

    python tools/round.py [MODULE ...] [--no-rename] [--no-orig] [--resume] [--budget SECONDS] [--build-only]

Default modules: the slice (zd3d.dll xmllite.dll xuidll.dll gemstone.exe and the services
zconfig_serv.dll zam_serv.dll zmedia_serv.dll zhud_serv.dll).
  1. tools/rename.ps1 -Fix over all of them, again until ZuneFixProtos changes nothing
     in any module (at most 5 runs: modules feed each other through results_used files);
  2. tools/fixc.py MODULE --obj for every module, then tools/zlink.py when the whole
     slice was built (the slice linked as one program, step 4d);
  3. only then the emulator (tools/emu.py: docs/testing.md's headless command), if it isn't running:
     builds and the emulator never share the PC's memory (NEXT.md's memory rules); it's
     stopped again at the end if this started it;
  4. tools/emu_orig.sh MODULE (the original side, read-only);
  5. tools/ztest.py MODULE (build, run, compare), which reports the functions whose
     result changed since the previous compare (status.txt / status.prev.txt).
--rename-pass MODULE ... is step 1's one run alone, its exit status 3 when ZuneFixProtos
changed anything (tools/build.sh runs it a module at a time, so each call stays short).
--build-only stops after step 2 (tools/build.sh: the C fixed and linked, no emulator).
Prints one or two lines per step and module; the full output goes to decomp/round.log.

The round keeps its progress in decomp/round.state (built, then one "tested MODULE" line per
module). --resume skips what's done there. --budget SECONDS ends the round cleanly before
the next module once that much time has passed, leaving the emulator running, and prints
"round: unfinished"; run it again with --resume until it prints "round: done". So each
call stays short (a background job left running between turns can be stopped for memory).
"""
import os
import re
import subprocess
import sys
import time

import emu

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
SLICE = ["zd3d.dll", "xmllite.dll", "xuidll.dll", "gemstone.exe", "zconfig_serv.dll", "zam_serv.dll",
         "zmedia_serv.dll", "zhud_serv.dll"]
BASH = r"C:\Program Files\Git\bin\bash.exe"
# ZuneFixProtos summary counters that mean it changed the program this run.
CHANGES = ("params", "returns", "passed", "unpassed", "globals", "pops", "tails")
LOG = open(os.path.join(ROOT, "decomp", "round.log"), "a" if "--resume" in sys.argv else "w", encoding="utf-8")
STATE = os.path.join(ROOT, "decomp", "round.state")


def state():
    return open(STATE, encoding="utf-8").read().split("\n") if os.path.exists(STATE) else []


def mark(line):
    with open(STATE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def run(cmd):
    """Run a command, log all of its output, return it."""
    LOG.write(f"\n$ {' '.join(cmd)}\n")
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    LOG.write(p.stdout + p.stderr)
    LOG.flush()
    if p.returncode:
        say(f"  exit {p.returncode} from {' '.join(cmd[:3])}; see decomp/round.log")
    return p.stdout + p.stderr


def say(line):
    print(line, flush=True)
    LOG.write(line + "\n")


def rename_pass(modules, n=1):
    """One rename.ps1 -Fix run over the modules: how many changes ZuneFixProtos made, or None
    when a module gave no summary."""
    out = run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
               f"& '{os.path.join(HERE, 'rename.ps1')}' -Fix -Modules {','.join(modules)}"])
    # rename.ps1 prints one line per module (its logs are UTF-16).
    lines = {l.split(" : ", 1)[0]: l for l in out.splitlines() if " : " in l}
    total, parts = 0, []
    for m in modules:
        text = lines.get(m, "").replace(" | ", "\n")
        for bad in re.findall(r"^.*(?:REJECT|RESET|SCRIPT ERROR|ERROR REPORT).*$", text, re.M)[:3]:
            say(f"  {m}: {bad}")
        s = re.search(r"ZuneFixProtos: \S+ (params=.*?) \(GhidraScript\)", text)
        if not s:
            say(f"  {m}: no ZuneFixProtos summary from rename.ps1")
            return None
        counts = dict(re.findall(r"(\w+)=(\d+)", s.group(1)))
        changed = {k: int(counts[k]) for k in CHANGES if int(counts.get(k, 0))}
        total += sum(changed.values())
        if changed:
            parts.append(m + " " + " ".join(f"{k}={v}" for k, v in changed.items()))
        for line in re.findall(r"ZuneFixProtos: (\S+ @\S+ typed void, but .*?) \(GhidraScript\)", text):
            say(f"  {m}: {line}")
    say(f"rename -Fix run {n}: " + ("; ".join(parts) if parts else "nothing changed"))
    return total


def rename(modules):
    for n in range(1, 6):
        total = rename_pass(modules, n)
        if not total:
            return
    say("  still changing after 5 runs")


def main():
    argv = sys.argv[1:]
    budget = None
    if "--budget" in argv:
        i = argv.index("--budget")
        budget = float(argv[i + 1])
        del argv[i:i + 2]
    args = [a for a in argv if not a.startswith("--")]
    flags = {a for a in argv if a.startswith("--")}
    if flags - {"--no-rename", "--no-orig", "--resume", "--build-only", "--rename-pass"}:
        sys.exit(__doc__)
    if "--rename-pass" in flags:             # tools/build.sh: one run, exit 3 if anything changed
        total = rename_pass(args or SLICE)
        sys.exit(1 if total is None else 3 if total else 0)
    modules = args or SLICE
    if "--resume" not in flags and os.path.exists(STATE):
        os.remove(STATE)
    done = state()
    t0 = time.monotonic()
    if "built" not in done:
        if "--no-rename" not in flags:
            rename(modules)
        for m in modules:
            out = run([sys.executable, os.path.join(HERE, "fixc.py"), m, "--obj"])
            errs = re.search(r"(\d+) errors left", out)
            obj = re.search(r"object: .*?\((\d+ bytes, \d+ functions)", out)
            say(f"{m}: fixc {errs.group(0) if errs else 'gave no error count'}"
                + (f", object {obj.group(1)}" if obj else ", no object"))
        if set(SLICE) <= set(modules):
            out = run([sys.executable, os.path.join(HERE, "zlink.py")])
            say("zlink: " + (out.strip().splitlines() or ["no output"])[-1])
        mark("built")
    if "--build-only" in flags:
        say("round: built")
        return
    if emu.start(say):
        mark("emulator")
    for m in modules:
        if f"tested {m}" in done:
            continue
        if budget is not None and time.monotonic() - t0 > budget:
            left = [x for x in modules if f"tested {x}" not in state()]
            say(f"round: unfinished, {len(left)} modules left ({' '.join(left)}); run again with --resume")
            return
        if "--no-orig" not in flags:
            out = run([BASH, os.path.join(HERE, "emu_orig.sh").replace("\\", "/"), m])
            t = re.search(r"trials=(\d+) in (\d+s)", out)
            say(f"  original side: {t.group(1)} trials in {t.group(2)}" if t else "  original side: no summary")
        out = run([sys.executable, os.path.join(HERE, "ztest.py"), m])
        for line in out.splitlines():
            if line.startswith("  ") or "Traceback" in line or "Error" in line:
                say(line.replace(f"; details in decomp\\{m}\\test\\diff.txt", ""))
        mark(f"tested {m}")
    if "emulator" in state():
        emu.stop(say)
    say("round: done")


if __name__ == "__main__":
    main()
