"""hits: count which of a module's functions run (a diagnostic for zrun).

    python tools/hits.py MODULE        instrument MODULE's object for the next zlink
    python tools/hits.py --restore     put every instrumented object back

fixc keeps each piece's fixed IR (decomp/<m>/fixed/parts/*.ll). Each function there gets
clang's entry hook (the attribute -finstrument-functions sets), the pieces compile again
into decomp/<m>/fixed/hits/, and their join replaces decomp/<m>/fixed/<m>.o, the
original kept as <m>.o.plain. android/shim/hits.c counts the calls; egl.c prints the
busiest functions at a process's 4th and 8th frame (zrun.py names them).
"""
import glob
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixc  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK = '"instrument-function-entry-inlined"="__cyg_profile_func_enter"'


def instrument(m):
    fixed = os.path.join(ROOT, "decomp", m, "fixed")
    out = os.path.join(fixed, "hits")   # not in parts/, which fixc clears
    os.makedirs(out, exist_ok=True)
    objs = []
    for ll in sorted(glob.glob(os.path.join(fixed, "parts", "*.ll"))):
        with open(ll, encoding="utf-8") as f:
            text = f.read()
        # function attribute groups are the ones with a frame-pointer setting
        text = re.sub(r'^(attributes #\d+ = \{)(.*"frame-pointer".*)$', lambda g: g.group(1) + " " + HOOK + g.group(2),
                      text, flags=re.M)
        # the hook takes each function's own address, which libzslice.so can't do for an
        # export another module could override: protected (still exported, not preemptible)
        text = re.sub(r"^define (dso_local )?(?!internal|private)", "define dso_local protected ", text, flags=re.M)
        hl = os.path.join(out, os.path.basename(ll))
        with open(hl, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        o = hl[:-3] + ".o"
        r = subprocess.run([fixc.tool("clang"), fixc.TARGET, "-O2", "-ffp-contract=off", "-c", "-o", o, hl],
                           capture_output=True, text=True)
        if r.returncode:
            sys.exit(f"hits: {os.path.basename(ll)}: failed\n" + r.stderr[-2000:])
        os.remove(hl)
        objs.append(o)
        print(f"hits: {os.path.basename(ll)}", flush=True)
    obj = os.path.join(fixed, m + ".o")
    if not os.path.exists(obj + ".plain"):
        shutil.copy2(obj, obj + ".plain")
    r = subprocess.run([fixc.tool("ld.lld"), "-r", "-o", obj] + objs, capture_output=True, text=True)
    if r.returncode:
        sys.exit("hits: join failed\n" + r.stderr[-2000:])
    print(f"hits: {os.path.relpath(obj, ROOT)} instrumented ({len(objs)} pieces); run zlink, then zrun")


def restore():
    for plain in glob.glob(os.path.join(ROOT, "decomp", "*", "fixed", "*.o.plain")):
        os.replace(plain, plain[:-len(".plain")])
        print(f"hits: {os.path.relpath(plain[:-len('.plain')], ROOT)} restored")


if __name__ == "__main__":
    if sys.argv[1:] == ["--restore"]:
        restore()
    elif len(sys.argv) == 2:
        instrument(sys.argv[1])
    else:
        sys.exit(__doc__)
