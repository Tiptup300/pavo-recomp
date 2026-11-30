"""Write extracted/ordinals.tsv: "<dll lowercase>\t<ordinal>\t<name>" for every named
export of every module, so Ghidra can turn Ordinal_N imports into real names."""
import os

from inventory import load_modules

HERE = os.path.dirname(os.path.abspath(__file__))

if __name__ == "__main__":
    out = os.path.join(HERE, "..", "extracted", "ordinals.tsv")
    n = 0
    with open(out, "w") as fh:
        for key, m in sorted(load_modules().items()):
            for o, name in sorted(m["pe"].exports().items()):
                if name:
                    fh.write(f"{key}\t{o}\t{name}\n")
                    n += 1
    print(f"{n} named exports -> {out}")
