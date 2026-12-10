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
  image.txt, image.bin
                   the four images as the loader maps them (android/runtime/zload.c):
                   "start size offset prot" per block (the PE headers, each section; w
                   for writable sections), with every import slot filled as WinCE's loader
                   would: an import from a slice module gets the export's address, any
                   other its z_mod_shim address (COREDLL imports by ordinal are named
                   through extracted/ordinals.tsv)
  imports.txt      the shim's import list: each import from outside the slice, its return
                   class, the modules that import it, and whether it has a shim yet
  shim_gen.c       a stub for each import that android/shim/ doesn't define as
                   shim_<Name> (it logs its name once and returns 0), and z_mod_shim: one
                   made-up address per import (0xf0000000 + 16 * i, as in the tests) for
                   the loader to put in the import slots
  zmods.c          the module tables z_call searches, and z_exports: every module's
                   exports by name (the shim's device manager finds a service's XXX_Init
                   and the rest there), and z_deps: which module imports which (zrun
                   attaches each process's DLLs)
  slice.o          the four modules joined
  libzslice.so     slice.o + shim_gen + zmods + android/shim + android/runtime, linked with
                   --no-undefined: nothing is missing (libm, Android's EGL and GLES 2, OpenSL ES, the media NDK,
                   the hardware buffers of libnativewindow)
  zrun             the same, with android/runtime/zrun.c's main: the bring-up program
                   (tools/zrun.py runs it)
Each module's call table also maps the C++ this-adjusting thunks (`sub r0, r0, #n` or
`add r0, r0, #n` then `b function`, or for an n too big for one immediate `mov r12, #hi;
orr r12, r12, #lo; sub/add r0, r0, r12; b function`: vtable entries for a base class at offset n, which have
no .pdata entry, so Ghidra makes no function of them) to an arm64 twin, `sub w0, w0, #n`
then `b` the function's C, which leaves every other argument as it was.
Each module's call table also maps its import thunks (the 12-byte stubs that jump through
an import slot, from graph.json) to the import, since code takes their address too.
Before linking it checks that each cross-module import's prototype agrees with the
exporter's (return and each parameter: integer, pointer, float, double, 8-byte integer),
because on arm64 a float and an integer travel in different registers.

usage: python tools/zlink.py
"""
import glob
import json
import os
import struct
import re
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixc  # noqa: E402
from pe import PE  # noqa: E402

HERE, ROOT = fixc.HERE, fixc.ROOT
SLICE = ("zd3d.dll", "xmllite.dll", "xuidll.dll", "gemstone.exe", "zconfig_serv.dll", "zam_serv.dll",
         "zmedia_serv.dll", "zhud_serv.dll")
RUNTIME = os.path.join(ROOT, "android", "runtime")
SHIM = os.path.join(ROOT, "android", "shim")
OUT = os.path.join(ROOT, "decomp", "link")
SHIM_BASE = 0xf0000000
PROTO = re.compile(r"^(.*?)\b(\w+)\((.*)\); // @([0-9a-f]+)$", re.M)
THUNK = re.compile(r"^#define (\w+) (\w+) // @([0-9a-f]+)$", re.M)
IMPORT = re.compile(r"^(.*?)\b(\w+)\((.*)\);$")
# How the header names the imports Ghidra demangles (census.graph_name's list, with the
# header's spelling of the array forms).
DEMANGLED = {"??2@YAPAXI@Z": "operator_new", "??3@YAXPAX@Z": "operator_delete",
             "??_U@YAPAXI@Z": "operator_new__", "??_V@YAXPAX@Z": "operator_delete__"}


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


def header_name(raw):
    """The header's name for an import the PE names raw."""
    if raw in DEMANGLED:
        return DEMANGLED[raw]
    m = re.match(r"^\?(\w+)@@", raw)
    return m.group(1) if m else raw


_ordinals = {}


def ordinal_name(dll, n):
    if not _ordinals:
        with open(os.path.join(ROOT, "extracted", "ordinals.tsv"), encoding="utf-8") as f:
            for line in f:
                d, o, name = line.rstrip("\n").split("\t")
                _ordinals[(d, int(o))] = name
    return _ordinals.get((dll.lower(), n))


def slots(pe):
    """[(import slot address, DLL, header name)] for every import of the PE file."""
    out = []
    rva, size = pe.dirs[1] if len(pe.dirs) > 1 else (0, 0)
    while size:
        ilt, _, _, name, iat = struct.unpack("<5I", pe.read(rva, 20))
        if not name:
            break
        dll, t, slot = pe.cstr(name), ilt or iat, pe.image_base + iat
        while pe.u32(t):
            v = pe.u32(t)
            raw = ordinal_name(dll, v & 0xFFFF) if v & 0x80000000 else pe.cstr(v + 2)
            out.append((slot, dll, header_name(raw) if raw else f"Ordinal_{v & 0xFFFF}"))
            t, slot = t + 4, slot + 4
        rva += 20
    return out


def import_thunks(module, slot_names):
    """{address: header name} for the module's import thunks (graph.json: a thunk whose
    call is external, and whose data reference is its import slot)."""
    with open(os.path.join(ROOT, "decomp", module, "graph.json"), encoding="utf-8") as f:
        g = json.load(f)
    out = {}
    for a, fn in g["functions"].items():
        if fn["thunk"] and fn["calls"] and fn["calls"][0].startswith("ext:"):
            names = {slot_names[int(d, 16)] for d in fn["data"] if int(d, 16) in slot_names}
            if len(names) == 1:
                out[int(a, 16)] = names.pop()
    return out


def image_blocks(pe, fill):
    """[(address, bytes, prot)]: the PE headers and each section as loaded, with the import
    slots in fill ({address: value}) written in."""
    e = struct.unpack_from("<I", pe.raw, 0x3C)[0]
    nhead = struct.unpack_from("<I", pe.raw, e + 24 + 60)[0]
    out = [(pe.image_base, bytearray(pe.raw[:nhead]), "r")]
    for s in pe.sections:
        data = bytearray(pe.raw[s["rawptr"]:s["rawptr"] + min(s["vsize"] or s["rawsize"], s["rawsize"])])
        out.append((pe.image_base + s["rva"], data, "w" if s["flags"] & 0x80000000 else "r"))
    for slot, value in fill.items():
        for a, data, _ in out:
            if a <= slot and slot + 4 <= a + len(data):
                struct.pack_into("<I", data, slot - a, value)
                break
        else:
            raise SystemExit(f"zlink: import slot 0x{slot:08x} lies in no section")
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


def arm_imm(word):
    """The value of an ARM data-processing instruction's rotated 8-bit immediate."""
    rot, imm = (word >> 8 & 15) * 2, word & 0xff
    return (imm >> rot | imm << (32 - rot)) & 0xffffffff


def adjustor_thunks(pe, table):
    """{address: (delta, C function)}: each `sub/add r0, r0, #n; b target` pair in the
    executable sections that isn't a function already and whose target is ({address: C
    function} table), with the change to `this` (-n or +n)."""
    out = {}
    for s in pe.sections:
        if not s["flags"] & 0x20000000:         # IMAGE_SCN_MEM_EXECUTE
            continue
        data = pe.read(s["rva"], s["vsize"])
        words = struct.unpack(f"<{len(data) // 4}I", data[:len(data) // 4 * 4])
        for i in range(len(words) - 1):
            w, a = words[i], pe.image_base + s["rva"] + 4 * i
            if w & 0xfffff000 in (0xe2400000, 0xe2800000) and words[i + 1] & 0xff000000 == 0xea000000:
                n, sub, at = arm_imm(w), w & 0xfffff000 == 0xe2400000, 1
            elif (w & 0xfffff000 == 0xe3a0c000 and i + 3 < len(words) and words[i + 1] & 0xfffff000 == 0xe38cc000
                  and words[i + 2] in (0xe040000c, 0xe080000c) and words[i + 3] & 0xff000000 == 0xea000000):
                n, sub, at = arm_imm(w) | arm_imm(words[i + 1]), words[i + 2] == 0xe040000c, 3
            else:
                continue
            b = words[i + at]
            off = (b & 0xffffff) - (1 << 24 if b & 0x800000 else 0)
            target = (a + 4 * at + 8 + 4 * off) & 0xffffffff
            if a in table or target not in table or not 0 < n < 0x10000:
                continue
            out[a] = (-n if sub else n, table[target])
    return out


def table_c(module, h, pe, thunks):
    """The module's call table as C (needs only zrt.h: the functions are declared bare),
    with the import thunks ({address: import name}) mapped to the import and the
    this-adjusting thunks to their arm64 twins."""
    ents = dict(entries(h))
    adjust = adjustor_thunks(pe, ents)
    for a, name in thunks.items():
        ents.setdefault(a, name)
    used = sorted(set(ents.values()))
    for a in adjust:
        ents[a] = f"zthunk_{a:08x}"
    ents = sorted(ents.items())
    lines = [f"// generated by tools/zlink.py from decomp/{module}/fixed/{module}.h",
             '#include "zrt.h"', ""]
    lines += [f"void {n}(void);" for n in used]
    for a, (d, fn) in sorted(adjust.items()):
        op = "sub" if d < 0 else "add"
        arg = f"#{abs(d)}" if abs(d) < 4096 else "w16"
        load = "" if abs(d) < 4096 else f"mov w16, #{abs(d)}\\n\\t"
        lines.append(f'__attribute__((naked)) static void zthunk_{a:08x}(void) '
                     f'{{ __asm__("{load}{op} w0, w0, {arg}\\n\\tb {fn}"); }}')
    lines += ["", "static const struct z_ent tab[] = {"]
    lines += [f"    {{0x{a:08x}u, (z_fn *){n}}}," for a, n in ents]
    lo = pe.image_base
    entry = lo + pe.entry if pe.entry else 0
    lines += ["};", "",
              f'const struct z_mod z_mod_{mod_id(module)} = {{"{module}", 0x{lo:08x}u, 0x{lo + pe.image_size:08x}u, '
              f"0x{entry:08x}u, tab, sizeof tab / sizeof tab[0], {int(pe.is_dll)}}};", ""]
    return "\n".join(lines), len(ents)


def shim_defined():
    """Names android/shim/ defines as shim_<Name>."""
    out = set()
    for path in glob.glob(os.path.join(SHIM, "**", "*.c"), recursive=True):
        with open(path, encoding="utf-8") as f:
            out |= set(re.findall(r"\bshim_(\w+)\s*\([^;{}]*\)\s*\{", f.read()))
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
    # Imports the code never calls, only points at (zmedia_serv's vtables hold _purecall):
    # no prototype in the header, but the slot still needs a shim address.
    for m in mods:
        imps = imports(heads[m])
        for _, dll, name in slots(pes[m]):
            if name not in imps and not by_lower.get(dll.lower()):
                shim[name]["ret"].add("i")
                shim[name]["by"].add(m)
                if name not in rename[m]:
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
        body = f'z_stub("{name}", &seen_{name}, a, b, c, d);' + ("" if r == "v" else " return 0;")
        lines.append(f"static int seen_{name}; {rt} shim_{name}(uint64_t a, uint64_t b, uint64_t c, uint64_t d) "
                     f"{{ {body} }}")
    lines += ["", *[f"void shim_{n}(void);" for n in names if n in have], "",
              "static const struct z_ent tab[] = {"]
    lines += [f"    {{0x{SHIM_BASE + 16 * i:08x}u, (z_fn *)shim_{n}}}," for i, n in enumerate(names)]
    lines += ["};", f'const struct z_mod z_mod_shim = {{"shim", 0x{SHIM_BASE:08x}u, '
              f"0x{SHIM_BASE + 16 * len(names):08x}u, 0, tab, sizeof tab / sizeof tab[0], 0}};", ""]
    write(os.path.join(OUT, "shim_gen.c"), "\n".join(lines))
    write(os.path.join(OUT, "imports.txt"), "\n".join(listing) + "\n")
    ids = [mod_id(m) for m in mods] + ["shim", "host", "dshow", "tailor"]   # z_mod_host: android/shim/imaging.c, z_mod_dshow: dshow.c, z_mod_tailor: android/runtime/zload.c
    exps = "".join(f'    {{"{m}", "{name}", 0x{va:08x}u}},\n'
                   for m in mods for name, va in sorted(pes[m].export_addrs().items(), key=lambda e: e[1]))
    deps = "".join(f'    {{"{m}", "{by_lower[d.lower()]}"}},\n'
                   for m in mods for d, _ in pes[m].imports() if d.lower() in by_lower)
    write(os.path.join(OUT, "zmods.c"), "// generated by tools/zlink.py\n#include \"zrt.h\"\n"
          + "".join(f"extern const struct z_mod z_mod_{i};\n" for i in ids)
          + "const struct z_mod *const z_mods[] = {" + ", ".join(f"&z_mod_{i}" for i in ids) + ", 0};\n"
          + "const struct z_export z_exports[] = {\n" + exps + "    {0, 0, 0}};\n"
          + "const struct z_dep z_deps[] = {\n" + deps + "    {0, 0}};\n")

    # The images, with every import slot filled, and each module's import thunks.
    shim_addr = {n: SHIM_BASE + 16 * i for i, n in enumerate(names)}
    blocks, thunks, nslots, fills = [], {}, 0, []
    for m in mods:
        imps, fill, slot_names = imports(heads[m]), {}, {}
        for slot, dll, name in slots(pes[m]):
            src = by_lower.get(dll.lower())
            if name not in imps and (src or name not in shim):
                print(f"  {m}: import slot 0x{slot:08x} ({dll} {name}) names no import in the header")
                sys.exit(1)
            fill[slot] = pes[src].export_addrs()[name] if src else shim_addr[name]
            slot_names[slot] = name
        nslots += len(fill)
        fills += sorted(fill.items())
        thunks[m] = import_thunks(m, slot_names)
        blocks += image_blocks(pes[m], fill)
    with open(os.path.join(OUT, "image.bin"), "wb") as bin_, \
            open(os.path.join(OUT, "image.txt"), "w", encoding="utf-8", newline="\n") as txt:
        for a, data, prot in blocks:
            txt.write(f"{a:08x} {len(data):x} {bin_.tell():x} {prot}\n")
            bin_.write(data)
    # what the phone needs to make image.bin itself from the owner's firmware (tools/recipe.py,
    # android/host/src/main/c/zfirm.c): the modules in order, and each import slot's value
    write(os.path.join(OUT, "fills.txt"), "".join(f"module {m}\n" for m in mods)
          + "".join(f"fill {slot:08x} {value:08x}\n" for slot, value in fills))

    cc = [fixc.tool("clang"), fixc.TARGET, "-O2", "-fPIC", "-w", "-I" + RUNTIME]
    objcopy, lld = fixc.tool("llvm-objcopy"), fixc.tool("ld.lld")
    objs = []
    for m in mods:
        d = os.path.join(ROOT, "decomp", m, "link")
        text, n = table_c(m, heads[m], pes[m], thunks[m])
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
        print(f"{m}: {n} addresses in z_mod_{mod_id(m)} ({len(thunks[m])} import thunks, "
              f"{text.count('zthunk_') // 2} this-adjusting thunks), {len(keep) - 1} exports "
              f"({len(aliases[m])} aliases), {len(rename[m])} shim imports")

    slice_o = os.path.join(OUT, "slice.o")
    run([lld, "-r", "-o", slice_o] + objs, "slice join")
    gen = []
    sources = [os.path.join(OUT, "shim_gen.c"), os.path.join(OUT, "zmods.c"), os.path.join(RUNTIME, "zrt.c"),
               os.path.join(RUNTIME, "zload.c")]
    sources += sorted(glob.glob(os.path.join(SHIM, "**", "*.c"), recursive=True))
    for c in sources + [os.path.join(RUNTIME, "zrun.c")]:
        o = os.path.join(OUT, "obj", os.path.relpath(c, ROOT).replace(os.sep, "_")[:-2] + ".o")
        os.makedirs(os.path.dirname(o), exist_ok=True)
        # hand-written code (android/) compiles without a warning; run's output shows any
        mine = os.path.relpath(c, ROOT).startswith("android")
        flags = [x for x in cc if x != "-w"] + ["-Wall", "-Werror", "-Wno-deprecated-non-prototype"] if mine else cc
        run(flags + ["-c", "-o", o, c], os.path.basename(c))
        gen.append(o)
    so = os.path.join(OUT, "libzslice.so")
    run([fixc.tool("clang"), fixc.TARGET, "-shared", "-o", so, slice_o] + gen[:-1] + ["-Wl,--no-undefined", "-lm", "-ldl", "-lEGL", "-lGLESv2", "-lOpenSLES", "-laaudio", "-lmediandk", "-lnativewindow"],
        "libzslice.so")
    exe = os.path.join(OUT, "zrun")
    run([fixc.tool("clang"), fixc.TARGET, "-o", exe, slice_o] + gen + ["-lm", "-ldl", "-lEGL", "-lGLESv2", "-lOpenSLES", "-laaudio", "-lmediandk", "-lnativewindow"], "zrun")
    print(f"slice: {ncross} cross-module imports agree with their exports; {len(names)} shim imports "
          f"({len(names) - nstub} with a shim, {nstub} stubs); {nslots} import slots filled in "
          f"{os.path.relpath(os.path.join(OUT, 'image.bin'), ROOT)}; {os.path.relpath(so, ROOT)} "
          f"({os.path.getsize(so)} bytes) links with nothing undefined; {os.path.relpath(exe, ROOT)} built")


if __name__ == "__main__":
    main()
