"""Everything about one function for reading a test difference, in one place.

    python tools/show.py MODULE NAME|ADDRESS [--asm]

Prints the function's entries in decomp/<module>/test/diff.txt and status.txt, then its
fixed C (decomp/<module>/fixed/<module>.c); with --asm also the original ARM code
(tools/dis.py). A NAME may leave out its namespaces (WriteCharEntity).
"""
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
ROOT = os.path.normpath(os.path.join(HERE, ".."))


def words(test, addr, most=16):
    """The words each differing trial wrote differently, as orig / rebuilt (hex and float);
    '--' is a byte that side didn't write."""
    import ztest
    orig, new = ztest.parse(os.path.join(test, "orig.txt")), ztest.parse(os.path.join(test, "rebuilt.txt"))
    for (fn, seed), o in sorted(orig.items()):
        n = new.get((fn, seed))
        if fn != addr or n is None or isinstance(o["writes"], tuple) or isinstance(n["writes"], tuple):
            continue
        ws = sorted({a & ~3 for a in set(o["writes"]) | set(n["writes"])
                     if o["writes"].get(a) != n["writes"].get(a)})
        if not ws:
            continue
        print(f"seed {seed}: {len(ws)} words written differently")
        for w in ws[:most]:
            cols = []
            for side in (o, n):
                bs = [side["writes"].get(w + i) for i in range(4)]
                text = "".join(b or "--" for b in reversed(bs))
                if None not in bs:
                    f = struct.unpack("<f", bytes(int(b, 16) for b in bs))[0]
                    text += f" ({f:.7g})"
                cols.append(text)
            print(f"  {w:08x}  {cols[0]:<24} {cols[1]}")
        if len(ws) > most:
            print(f"  and {len(ws) - most} more")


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
        else:
            words(test, addr)
    print()
    sys.stdout.write(body.rstrip() + "\n")
    if "--asm" in sys.argv:
        print(flush=True)
        subprocess.run([sys.executable, os.path.join(HERE, "dis.py"), module, name])


if __name__ == "__main__":
    main()
