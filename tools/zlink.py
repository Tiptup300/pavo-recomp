"""zlink: link the first slice's module objects into one program (step 4d).

Per module, in decomp/<module>/link/:
  ztab.c, ztab.o   the module's call table: each function's original address -> its C
                   function (thunks resolved to their target), sorted, with the image range
                   and the entry point, as `const struct z_mod z_mod_<id>`
                   (android/runtime/zrt.h). ztest builds the same table.
  <module>.o       fixed/<module>.o + ztab.o, where
                   - an export whose address Ghidra named differently (identical functions
                     folded into one, a thunk) becomes an alias of the function there,
                   - an import from outside the slice is renamed shim_<Name>,
                   - every symbol is made local except the exports and z_mod_<id>, so two
                     modules' functions of the same name can't meet.
Then, in decomp/link/:
  imports.txt      the shim's import list: each import from outside the slice, its return
                   class, the modules that import it, and whether it has a shim yet
  shim_gen.c       a stub for each import that android/shim/ doesn't define as
                   shim_<Name> (it logs its name once and returns 0), and z_mod_shim: one
                   made-up address per import (0xf0000000 + 16 * i, as in the tests) for
                   the loader to put in the import slots
  zmods.c          the module tables z_call searches
  slice.o          the four modules joined
  libzslice.so     slice.o + shim_gen + zmods + android/runtime, linked with --no-undefined:
                   nothing is missing
Before linking it checks that each cross-module import's prototype agrees with the
exporter's (return and each parameter: integer, pointer, float, double, 8-byte integer),
because on arm64 a float and an integer travel in different registers.

usage: python tools/zlink.py
"""
import glob
import os
import re
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixc  # noqa: E402
from pe import PE  # noqa: E402

HERE, ROOT = fixc.HERE, fixc.ROOT
SLICE = ("zd3d.dll", "xmllite.dll", "xuidll.dll", "gemstone.exe")
RUNTIME = os.path.join(ROOT, "android", "runtime")
SHIM = os.path.join(ROOT, "android", "shim")
OUT = os.path.join(ROOT, "decomp", "link")
SHIM_BASE = 0xf0000000
PROTO = re.compile(r"^(.*?)\b(\w+)\((.*)\); // @([0-9a-f]+)$", re.M)
THUNK = re.compile(r"^#define (\w+) (\w+) // @([0-9a-f]+)$", re.M)
IMPORT = re.compile(r"^(.*?)\b(\w+)\((.*)\);$")


def mod_id(module):
    return re.sub(r"\W", "_", module.rsplit(".", 1)[0].lower())


def header(module):
    with open(os.path.join(ROOT, "decomp", module, "fixed", module + ".h"), encoding="utf-8") as f:
        return f.read()


def functions(h):
    """{address: (name, return type, parameters)} for the module's own functions."""
    out = {}
    for ret, name, params, addr in PROTO.findall(h):
        out.setdefault(int(addr, 16), (name, ret.strip(), params))
    return out


def entries(h):
    """[(address, C function)] sorted: every function, and every thunk (a #define naming
    another function) mapped to the function it stands for."""
    fns = functions(h)
    names = {v[0] for v in fns.values()}
    alias = {name: target for name, target, _ in THUNK.findall(h)}
    table = {a: v[0] for a, v in fns.items()}
    for name, target, addr in THUNK.findall(h):
        seen = set()
        while target in alias and target not in names and target not in seen:
            seen.add(target)
            target = alias[target]
        if target in names:
            table.setdefault(int(addr, 16), target)
    return sorted(table.items())


def imports(h):
    """{name: (return type, parameters)} declared in the header's function section without
    an address: the module's imports (every one in its PE import table)."""
    sec = h[h.index("\n// functions"):h.index("\n// globals")]
    out = {}
    for line in sec.split("\n"):
        if "// @" in line or not line.endswith(");") or line.startswith(("#", "//")):
            continue
        m = IMPORT.match(line)
        if m:
            out[m.group(2)] = (m.group(1).strip(), m.group(3))
    return out


def split_params(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
            continue
        depth += ch in "(["
        depth -= ch in ")]"
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return [p for p in out if p not in ("...", "void")]


def cls(t):
    """How a value of type t travels on arm64: v(oid), p(ointer), f(loat), d(ouble),
    l(ong: 8-byte integer) or i(nteger)."""
    t = t.strip()
    if t in ("void", ""):
        return "v"
    if "P32" in t or "*" in t:
        return "p"
    if re.search(r"\bfloat\b", t):
        return "f"
    if re.search(r"\bdouble\b", t):
        return "d"
    if re.search(r"(?:8|longlong|long long|int64_t|uint64_t)\b", t):
        return "l"
    return "i"


def param_type(p):
    m = re.match(r"(.*?)\b\w+\s*((?:\[[^\]]*\])*)$", p)
    return m.group(1) if m and m.group(1).strip() else p


def reg(t):
    """cls, with pointers as integers: a 32-bit pointer and a 32-bit integer travel alike."""
    c = cls(t)
    return "i" if c == "p" else c


def shape(ret, params):
    return reg(ret) + "(" + "".join(reg(param_type(p)) for p in split_params(params)) + ")"


def run(cmd, what):
    r = fixc.clang(cmd)
    if r.returncode:
        print(f"  {what}: failed\n{r.stderr[-3000:]}{r.stdout[-1000:]}")
        sys.exit(1)
    return r.stdout


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def table_c(module, h, pe):
    """The module's call table as C (needs only zrt.h: the functions are declared bare)."""
    ents = entries(h)
    used = sorted({n for _, n in ents})
    lines = [f"// generated by tools/zlink.py from decomp/{module}/fixed/{module}.h",
             '#include "zrt.h"', ""]
    lines += [f"void {n}(void);" for n in used]
    lines += ["", "static const struct z_ent tab[] = {"]
    lines += [f"    {{0x{a:08x}u, (z_fn *){n}}}," for a, n in ents]
    lo = pe.image_base
    entry = lo + pe.entry if pe.entry else 0
    lines += ["};", "",
              f'const struct z_mod z_mod_{mod_id(module)} = {{"{module}", 0x{lo:08x}u, 0x{lo + pe.image_size:08x}u, '
              f"0x{entry:08x}u, tab, sizeof tab / sizeof tab[0]}};", ""]
    return "\n".join(lines), len(ents)


def shim_defined():
    """Names android/shim/ defines as shim_<Name>."""
    out = set()
    for path in glob.glob(os.path.join(SHIM, "**", "*.c"), recursive=True):
        with open(path, encoding="utf-8") as f:
            out |= set(re.findall(r"^[\w\s\*]*?\bshim_(\w+)\s*\([^;]*$", f.read(), re.M))
    return out


STUB_RET = {"v": "void", "f": "float", "d": "double"}


def main():
    mods = list(SLICE)
    heads = {m: header(m) for m in mods}
    pes = {m: PE(os.path.join(ROOT, "extracted", "EXT", "pe", m)) for m in mods}
    by_lower = {m.lower(): m for m in mods}

    # Exports: name -> (module, C function at its address).
    exports = {}
    aliases = defaultdict(list)          # module -> [(export, C function)]
    for m in mods:
        table = dict(entries(heads[m]))
        for name, va in pes[m].export_addrs().items():
            fn = table.get(va & ~1)
            if fn is None:
                print(f"  {m}: export {name} at 0x{va:08x} has no function in the table")
                sys.exit(1)
            exports[name] = (m, fn)
            if fn != name:
                aliases[m].append((name, fn))

    # Imports: from a slice module (checked against the export) or from the shim.
    shim = defaultdict(lambda: {"ret": set(), "by": set()})
    rename = defaultdict(list)
    disagree = []
    ncross = 0
    protos = {m: {n: (r, p) for n, r, p in functions(heads[m]).values()} for m in mods}
    for m in mods:
        imps = imports(heads[m])
        from_slice = set()
        for dll, syms in pes[m].imports():
            src = by_lower.get(dll.lower())
            if src:
                from_slice |= {s for s in syms if isinstance(s, str)}
        for name, (ret, params) in sorted(imps.items()):
            if name in from_slice:
                ncross += 1
                src, fn = exports[name]
                er, ep = protos[src][fn]
                a, b = shape(ret, params), shape(er, ep)
                if a != b:
                    disagree.append(f"{m} imports {name} as {a}, {src} defines {fn} as {b}")
            else:
                shim[name]["ret"].add(cls(ret))
                shim[name]["by"].add(m)
                rename[m].append(name)
    if disagree:
        print("  cross-module imports that disagree with the export (fix by rule first):")
        for d in disagree:
            print("   ", d)
        sys.exit(1)

    # The shim's import list and generated stubs.
    have = shim_defined()
    names = sorted(shim)
    lines = ["// generated by tools/zlink.py: a stub per shim import android/shim/ doesn't define,",
             "// and z_mod_shim, the made-up addresses for import slots", '#include "zrt.h"', ""]
    listing = ["# the shim's import list (tools/zlink.py): name, return class, importers, state"]
    nstub = 0
    for name in names:
        rets = {"i" if r in "pl" else r for r in shim[name]["ret"]}
        if len(rets) > 1:
            print(f"  {name}: importers disagree on the return class ({sorted(shim[name]['ret'])})")
            sys.exit(1)
        r = rets.pop()
        state = "shim" if name in have else "stub"
        listing.append(f"{name}\t{r}\t{','.join(sorted(shim[name]['by']))}\t{state}")
        if name in have:
            continue
        nstub += 1
        rt = STUB_RET.get(r, "uint64_t")
        body = f'z_stub("{name}", &seen_{name});' + ("" if r == "v" else " return 0;")
        lines.append(f"static int seen_{name}; {rt} shim_{name}(void) {{ {body} }}")
    lines += ["", *[f"void shim_{n}(void);" for n in names if n in have], "",
              "static const struct z_ent tab[] = {"]
    lines += [f"    {{0x{SHIM_BASE + 16 * i:08x}u, (z_fn *)shim_{n}}}," for i, n in enumerate(names)]
    lines += ["};", f'const struct z_mod z_mod_shim = {{"shim", 0x{SHIM_BASE:08x}u, '
              f"0x{SHIM_BASE + 16 * len(names):08x}u, 0, tab, sizeof tab / sizeof tab[0]}};", ""]
    write(os.path.join(OUT, "shim_gen.c"), "\n".join(lines))
    write(os.path.join(OUT, "imports.txt"), "\n".join(listing) + "\n")
    ids = [mod_id(m) for m in mods] + ["shim"]
    write(os.path.join(OUT, "zmods.c"), "// generated by tools/zlink.py\n#include \"zrt.h\"\n"
          + "".join(f"extern const struct z_mod z_mod_{i};\n" for i in ids)
          + "const struct z_mod *const z_mods[] = {" + ", ".join(f"&z_mod_{i}" for i in ids) + ", 0};\n")

    cc = [fixc.tool("clang"), fixc.TARGET, "-O2", "-w", "-I" + RUNTIME]
    objcopy, lld = fixc.tool("llvm-objcopy"), fixc.tool("ld.lld")
    objs = []
    for m in mods:
        d = os.path.join(ROOT, "decomp", m, "link")
        text, n = table_c(m, heads[m], pes[m])
        write(os.path.join(d, "ztab.c"), text)
        run(cc + ["-c", "-o", os.path.join(d, "ztab.o"), os.path.join(d, "ztab.c")], f"{m} table")
        joined = os.path.join(d, m + ".r.o")
        run([lld, "-r", "-o", joined, os.path.join(ROOT, "decomp", m, "fixed", m + ".o"), os.path.join(d, "ztab.o")]
            + [f"--defsym={e}={fn}" for e, fn in aliases[m]], f"{m} join")
        write(os.path.join(d, "rename.txt"), "".join(f"{n} shim_{n}\n" for n in rename[m]))
        keep = [e for e, (em, _) in exports.items() if em == m] + [f"z_mod_{mod_id(m)}"]
        write(os.path.join(d, "keep.txt"), "".join(k + "\n" for k in keep))
        out = os.path.join(d, m + ".o")
        run([objcopy, f"--redefine-syms={os.path.join(d, 'rename.txt')}",
             f"--keep-global-symbols={os.path.join(d, 'keep.txt')}", joined, out], f"{m} symbols")
        os.remove(joined)
        objs.append(out)
        print(f"{m}: {n} addresses in z_mod_{mod_id(m)}, {len(keep) - 1} exports ({len(aliases[m])} aliases), "
              f"{len(rename[m])} shim imports")

    slice_o = os.path.join(OUT, "slice.o")
    run([lld, "-r", "-o", slice_o] + objs, "slice join")
    gen = []
    for c in (os.path.join(OUT, "shim_gen.c"), os.path.join(OUT, "zmods.c"), os.path.join(RUNTIME, "zrt.c")):
        o = os.path.join(OUT, os.path.basename(c)[:-2] + ".o")
        run(cc + ["-c", "-o", o, c], os.path.basename(c))
        gen.append(o)
    so = os.path.join(OUT, "libzslice.so")
    run([fixc.tool("clang"), fixc.TARGET, "-shared", "-o", so, slice_o] + gen + ["-Wl,--no-undefined", "-lm"],
        "libzslice.so")
    print(f"slice: {ncross} cross-module imports agree with their exports; {len(names)} shim imports "
          f"({len(names) - nstub} with a shim, {nstub} stubs); {os.path.relpath(so, ROOT)} "
          f"({os.path.getsize(so)} bytes) links with nothing undefined")


if __name__ == "__main__":
    main()
