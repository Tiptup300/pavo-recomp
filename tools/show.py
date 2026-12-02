"""Everything about one function for reading a test difference, in one place.

    python tools/show.py MODULE NAME|ADDRESS [--asm]

Prints the function's entries in decomp/<module>/test/diff.txt and status.txt, then its
fixed C (decomp/<module>/fixed/<module>.c); with --asm also the original ARM code
(tools/dis.py). A NAME may leave out its namespaces (WriteCharEntity).
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))


def main():
    args = [a for a in sys.argv[1:] if a != "--asm"]
    if len(args) != 2:
        sys.exit(__doc__)
    module, want = args
    base = os.path.join(ROOT, "decomp", module)
    c = open(os.path.join(base, "fixed", module + ".c"), encoding="utf-8").read()
    heads = list(re.finditer(r"^// ([0-9a-f]{8}) (\S+)$", c, re.M))
    hits = [h for h in heads if want.lower().lstrip("0x") == h.group(1).lstrip("0")
            or h.group(2) == want or h.group(2).endswith("__" + want)]
    if len(hits) != 1:
        sys.exit(f"{len(hits)} functions match {want}: {' '.join(h.group(2) for h in hits[:8])}")
    h = hits[0]
    addr, name = h.group(1), h.group(2)
    i = heads.index(h)
    body = c[h.start():heads[i + 1].start() if i + 1 < len(heads) else len(c)]

    test = os.path.join(base, "test")
    for f in ("status.txt",):
        p = os.path.join(test, f)
        if os.path.exists(p):
            for line in open(p, encoding="utf-8"):
                if line.startswith(addr + " "):
                    print(f"status: {line.split()[-1]}")
    p = os.path.join(test, "diff.txt")
    if os.path.exists(p):
        entry, shown = [], False
        for line in open(p, encoding="utf-8"):
            if line.startswith("== "):
                entry = [line] if line.startswith(f"== {addr} ") else []
            elif entry:
                entry.append(line)
            if entry and line.startswith("== "):
                shown = True
            if entry:
                sys.stdout.write(line)
        if not shown:
            print("no entry in diff.txt")
    print()
    sys.stdout.write(body.rstrip() + "\n")
    if "--asm" in sys.argv:
        print(flush=True)
        subprocess.run([sys.executable, os.path.join(HERE, "dis.py"), module, name])


if __name__ == "__main__":
    main()
