"""fixc: make Ghidra's exported C build for arm64 Android under the arena model (step 4b).

Reads decomp/<module>/<module>.{c,h} (ZuneExportC) and writes the fixed copies to
decomp/<module>/fixed/ (gitignored like the rest of decomp/). The export itself is never
edited: every fix is a script rule that reruns after each re-export. docs/arena.md has
the model; in short, firmware addresses are real addresses in the low 4 GB, and every
pointer the firmware C knows about is 32-bit (`T * P32`, clang's __ptr32 __uptr).

Text rules, in order (each says why):
  wchar_t -> wchar16       WinCE's wchar_t is 16-bit; Android's is 32-bit
  long -> int32_t,         long was 32-bit on the original target, 64-bit on arm64
  unsigned long -> uint32_t  (long long stays)
  size_t -> size32         32-bit too, and the system headers define their own
  struct order             a struct holding another by value comes after it (header)
  string literals          Ghidra prints the text of a string the code points at; the
                           code needs its address, found by searching the module image
  (*X)(args)               a call through a firmware pointer becomes Z_CALL(X)(args):
                           the value is an ARM address, mapped to a C function (step 4d)
  FUN_x as a value         becomes its original address ((code * P32)0x...): what the
                           firmware stores is the ARM address, never a host address
  T *                      every pointer type becomes T * P32: slots in memory are 4
                           bytes as on the Zune, and casts from int never sign-extend
  extern T DAT_x           a global becomes the memory at its own address
  -Wint-conversion sites   (--check) clang names each pointer/32-bit-value mix and the
                           exact expression; it gets an explicit cast

--check compiles the fixed C with the Android NDK's clang (-fsyntax-only, target
aarch64-linux-android, -fms-extensions) after adding the casts, and prints what's left,
grouped by kind with the most common names and sample lines.
--obj (implies --check) also builds decomp/<module>/fixed/<module>.o: C to LLVM IR, then
every load and store through a 32-bit pointer gets an explicit addrspacecast to a normal
pointer first, because the AArch64 backend miscompiles narrow stores through
addrspace(271) (a 2-byte store comes out as a 4-byte `str`; see docs/findings.md), then
IR to object code.

usage: python tools/fixc.py MODULE [MODULE ...] [--check] [--obj] [--samples N]
"""
import argparse
import collections
import glob
import os
import re
import struct
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
TARGET = "--target=aarch64-linux-android29"

RULES = [
    (re.compile(r"\bwchar_t\b"), "wchar16"),
    (re.compile(r"\bunsigned long\b(?!\s+long\b)"), "uint32_t"),
    (re.compile(r"(?<!unsigned )(?<!long )\blong\b(?!\s+long\b)"), "int32_t"),
    (re.compile(r"\bsize_t\b"), "size32"),
]
STRUCT = re.compile(r"^struct (\w+) \{\n.*?^\};\n", re.M | re.S)
TYPEDEF_STRUCT = re.compile(r"^typedef struct (\w+) (\w+)[,;]", re.M)
FIELD = re.compile(r"^\s+(?:struct )?(\w+) \w+(?:\[\d+\])*;", re.M)
TYPEDEF_NAME = re.compile(r"^typedef\b[^;]*?\b(\w+)(?:\[\d+\])*;", re.M)
TYPEDEF_EXTRA = re.compile(r",\s*\**\s*(\w+)")
TYPEDEF_FN = re.compile(r"^typedef\s+[^;(]*?\b(\w+)\s*\([^;]*\);", re.M)   # function types
C_TYPES = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
           "bool", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t",
           "uint32_t", "uint64_t", "uintptr_t"}
STAR = re.compile(r"\b(?:(struct|union|enum)\s+)?([A-Za-z_]\w*)(\s*)(\*+)")
LIT = re.compile(r'(L?)"((?:[^"\\\n]|\\.)*)"')
PROTO = re.compile(r"\b(\w+)\(.*; // @([0-9a-f]+)$", re.M)
THUNK = re.compile(r"^#define (\w+) \w+ // @([0-9a-f]+)$", re.M)
EXTERN = re.compile(r"^extern (.+?); // @([0-9a-f]+)(.*)$", re.M)
WORD = re.compile(r"(&?)\b([A-Za-z_]\w*)\b(?!\s*\()")
ESC = {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "f": "\f", "v": "\v",
       "0": "\0", "\\": "\\", "\"": "\"", "'": "'", "?": "?"}

KINDS = [
    ("void-result", re.compile(r"from incompatible type 'void'|operand of type 'void'")),
    ("undeclared", re.compile(r"undeclared (?:identifier|function|library function)")),
    ("int-pointer", re.compile(r"\[-Wint-conversion\]")),
    ("fn-pointer", re.compile(r"\[-Wincompatible-function-pointer-types\]")),
]
DIAG = re.compile(r"^(.*?):(\d+):(\d+):((?:\{\d+:\d+-\d+:\d+\})*):? error: (.*)$")
CAST_TO = re.compile(r"(?:assigning to|to parameter of type|initializing|with result type) '([^']*)'")


def tool(name):
    nd = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "ndk")
    found = sorted(glob.glob(os.path.join(nd, "*", "toolchains", "llvm", "prebuilt", "*", "bin", name + ".exe")))
    if not found:
        raise SystemExit(f"fixc: no NDK {name} under {nd}")
    return found[-1]


# ---- text rules ---------------------------------------------------------------------

def fix_text(text, counts):
    for i, (rx, new) in enumerate(RULES):
        text, n = rx.subn(new, text)
        counts[i] += n
    return text


def order_structs(text):
    """Move each struct body after the structs it holds by value."""
    alias = {t: s for s, t in TYPEDEF_STRUCT.findall(text)}
    alias.update({s: s for s in alias.values()})
    found = list(STRUCT.finditer(text))
    if not found:
        return text, 0
    blocks = {m.group(1): m.group(0) for m in found}
    names = [m.group(1) for m in found]
    done, order = set(), []

    def visit(n, stack=()):
        if n in done or n in stack:
            return
        for field in FIELD.findall(blocks[n]):
            dep = alias.get(field)
            if dep in blocks and dep != n:
                visit(dep, stack + (n,))
        done.add(n)
        order.append(n)
    for n in names:
        visit(n)
    # All bodies go after the last typedef (fields may use any typedef), before the functions.
    text = STRUCT.sub("", text)
    at = text.index("\n// functions")
    moved = sum(1 for a, b in zip(names, order) if a != b)
    return text[:at] + "\n" + "".join(blocks[n] + "\n" for n in order) + text[at:], moved


def type_names(*texts):
    names = set(C_TYPES)
    for t in texts:
        for m in TYPEDEF_NAME.finditer(t):
            names.add(m.group(1))
            names.update(TYPEDEF_EXTRA.findall(m.group(0)))
        names.update(TYPEDEF_FN.findall(t))
    names.discard("z_fn")   # Z_CALL's result is a host function pointer
    return names


def p32(text, types):
    """Every pointer type T * becomes T * P32 (comments and # lines are left alone)."""
    n = 0

    def star(m, line):
        nonlocal n
        if not (m.group(1) or m.group(2) in types):
            return m.group(0)
        n += len(m.group(4))
        nxt = line[m.end():m.end() + 1]
        stars = " ".join("* P32" for _ in m.group(4))
        return m.group(0)[:m.start(4) - m.start()] + stars + (" " if nxt[:1].isalnum() or nxt == "_" else "")

    out = []
    for line in text.split("\n"):
        if line.lstrip().startswith(("//", "#", "/*")):
            out.append(line)
            continue
        code, sep, comment = line.partition(" // ")
        code = STAR.sub(lambda m: star(m, code), code)
        if code.startswith("typedef"):   # typedef struct X X, *PX;
            code = re.sub(r",\s*(\*+)(?=\w)", lambda m: ", " + " ".join("* P32" for _ in m.group(1)) + " ", code)
        out.append(code + sep + comment)
    return "\n".join(out), n


def match_paren(text, i):
    depth = 0
    for j in range(i, min(len(text), i + 4000)):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    return -1


def calls(text):
    """(*X)(args) -> Z_CALL(X)(args), nested ones too."""
    out, i, n = [], 0, 0
    while True:
        j = text.find("(*", i)
        if j < 0:
            out.append(text[i:])
            return "".join(out), n
        k = match_paren(text, j)
        # the arguments may start on the next line, after deep indentation
        if k > 0 and re.compile(r"\s*\(").match(text, k + 1):
            inner, m = calls(text[j + 2:k])
            out.append(text[i:j] + "Z_CALL(" + inner + ")")
            n += 1 + m
            i = k + 1
        else:
            out.append(text[i:j + 2])
            i = j + 2


def fn_values(text, addr):
    """A function name not being called becomes its original address."""
    n = 0

    def word(m):
        nonlocal n
        a = addr.get(m.group(2))
        if a is None:
            return m.group(0)
        line = text[text.rfind("\n", 0, m.start()) + 1:m.start()].lstrip()
        if line.startswith(("//", "#", "/*")):
            return m.group(0)
        n += 1
        return f"((code *)0x{a}u)"   # the pointer rule makes it code * P32
    # whole text: Ghidra wraps long signatures, so "NAME" and "(" can be on two lines
    return WORD.sub(word, text), n


# ---- string literals ----------------------------------------------------------------

def image(module):
    """{virtual address: bytes} for each section of the module's PE file."""
    found = glob.glob(os.path.join(ROOT, "extracted", "*", "pe", module))
    if not found:
        return {}
    d = open(found[0], "rb").read()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    n, opt = struct.unpack_from("<H", d, pe + 6)[0], struct.unpack_from("<H", d, pe + 20)[0]
    base = struct.unpack_from("<I", d, pe + 24 + 28)[0]
    out = {}
    for i in range(n):
        vsize, va, rsize, raw = struct.unpack_from("<IIII", d, pe + 24 + opt + 40 * i + 8)
        out[base + va] = d[raw:raw + min(vsize or rsize, rsize)]
    return out


def unescape(s):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            e = s[i + 1]
            if e == "x":
                m = re.match(r"[0-9a-fA-F]+", s[i + 2:])
                out.append(chr(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
                continue
            out.append(ESC.get(e, e))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def literals(text, img):
    found = missing = 0

    def lit(m):
        nonlocal found, missing
        wide = m.group(1) == "L"
        try:
            s = unescape(m.group(2))
            data = s.encode("utf-16-le") + b"\0\0" if wide else s.encode("latin-1") + b"\0"
        except (UnicodeEncodeError, AttributeError):
            missing += 1
            return m.group(0)
        for va, blob in img.items():
            k = blob.find(data)
            while k >= 0 and wide and k % 2:
                k = blob.find(data, k + 1)
            if k >= 0:
                found += 1
                return f"(({'wchar16' if wide else 'char'} *)0x{va + k:x}u)"   # P32 added later
        missing += 1
        return m.group(0)
    out = []
    for line in text.split("\n"):
        out.append(line if line.startswith("#") else LIT.sub(lit, line))
    return "\n".join(out), found, missing


# ---- globals ------------------------------------------------------------------------

def globals_to_macros(text):
    n = 0

    def ext(m):
        nonlocal n
        d = re.match(r"^(.*?)\b(\w+)((?:\[\d+\])*)$", m.group(1))
        if not d:
            return m.group(0)
        n += 1
        t, name, dims = d.group(1).strip(), d.group(2), d.group(3)
        ptr = f"({t} (*){dims})" if dims else f"({t} *)"
        return f"#define {name} (*{ptr}0x{m.group(2)}UL) // @{m.group(2)}{m.group(3)}"
    return EXTERN.sub(ext, text), n


# ---- the fix ------------------------------------------------------------------------

def fix(module):
    src = os.path.join(ROOT, "decomp", module)
    out = os.path.join(src, "fixed")
    os.makedirs(out, exist_ok=True)
    counts = [0] * len(RULES)
    with open(os.path.join(src, module + ".h"), encoding="utf-8") as f:
        h = fix_text(f.read(), counts)
    with open(os.path.join(src, module + ".c"), encoding="utf-8") as f:
        c = fix_text(f.read(), counts)
    with open(os.path.join(HERE, "ghidra.h"), encoding="utf-8") as f:
        types = type_names(f.read(), h)
    h, moved = order_structs(h)
    addr = {n: a for n, a in PROTO.findall(h)}
    addr.update({n: a for n, a in THUNK.findall(h)})
    c, lit_ok, lit_missing = literals(c, image(module))
    c, n_calls = calls(c)
    c, n_fn = fn_values(c, addr)
    h, n_h = p32(h, types)
    c, n_c = p32(c, types)
    h, n_glob = globals_to_macros(h)
    for ext, text in ((".h", h), (".c", c)):
        with open(os.path.join(out, module + ext), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print(f"{module}: decomp/{module}/fixed/  wchar_t {counts[0]}, long {counts[1] + counts[2]}, "
          f"size_t {counts[3]}, structs moved {moved}, literals {lit_ok} (not found {lit_missing}), "
          f"Z_CALL {n_calls}, function values {n_fn}, pointer types {n_h + n_c}, globals {n_glob}")
    return os.path.join(out, module + ".c")


# ---- compiling ----------------------------------------------------------------------

def diagnose(cfile):
    cmd = [tool("clang"), TARGET, "-fsyntax-only", "-ferror-limit=0", "-w", "-fms-extensions",
           "-fdiagnostics-print-source-range-info", "-fno-caret-diagnostics", "-I" + HERE, cfile]
    err = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace").stderr
    out = []
    for line in err.splitlines():
        m = DIAG.match(line)
        if m:
            ranges = [tuple(map(int, r)) for r in re.findall(r"\{(\d+):(\d+)-(\d+):(\d+)\}", m.group(4))]
            out.append((m.group(1), int(m.group(2)), int(m.group(3)), ranges, m.group(5)))
    return out


def add_casts(cfile, errs):
    """Wrap each -Wint-conversion expression in a cast to the type clang expected."""
    edits = collections.defaultdict(list)
    for path, ln, col, ranges, msg in errs:
        m = CAST_TO.search(msg)
        if "[-Wint-conversion]" not in msg or not m or not ranges or os.path.abspath(path) != os.path.abspath(cfile):
            continue
        l1, c1, l2, c2 = ranges[-1]
        if l1 == l2:
            edits[l1].append((c1, c2, m.group(1)))
    if not edits:
        return 0
    with open(cfile, encoding="utf-8") as f:
        lines = f.read().split("\n")
    n = 0
    for ln, es in edits.items():
        line, last = lines[ln - 1], 10 ** 9
        for c1, c2, t in sorted(es, reverse=True):
            if c2 > last:   # overlaps an edit already made on this line: next pass
                continue
            # clang prints the pointee of a 32-bit pointer as "__uptr __ptr32 T"
            t = re.sub(r"^(?:(?:__uptr|__ptr32|__sptr)\s+)+", "", t)
            t = t if "__ptr32" in t or "P32" in t else t.replace("*", "* P32")
            line = line[:c1 - 1] + f"({t})(uintptr_t)(" + line[c1 - 1:c2 - 1] + ")" + line[c2 - 1:]
            last = c1
            n += 1
        lines[ln - 1] = line
    with open(cfile, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    return n


def kind_of(path, msg):
    for k, rx in KINDS:
        if rx.search(msg):
            return k
    return "header" if path.endswith(".h") else "other"


def check(cfile, samples):
    casts = 0
    for _ in range(6):
        errs = diagnose(cfile)
        n = add_casts(cfile, errs)
        casts += n
        if not n:
            break
    by_kind = collections.defaultdict(list)
    for path, ln, col, ranges, msg in errs:
        by_kind[kind_of(path, msg)].append((path, ln, msg))
    total = sum(len(v) for v in by_kind.values())
    print(f"  casts added {casts}; {total} errors left")
    lines = {}
    for k, es in sorted(by_kind.items(), key=lambda kv: -len(kv[1])):
        names = collections.Counter(re.sub(r"_[0-9a-f]{6,8}$", "_*", nm)
                                    for _, _, msg in es for nm in re.findall(r"'([^']*)'", msg)[:1])
        print(f"  {k:12} {len(es):5}  " + ", ".join(f"{nm} {c}" for nm, c in names.most_common(6)))
        for path, ln, msg in es[:samples]:
            if path not in lines:
                with open(path, encoding="utf-8", errors="replace") as f:
                    lines[path] = f.read().split("\n")
            print(f"      {os.path.basename(path)}:{ln}: {msg[:120]}")
            print(f"        {lines[path][ln - 1].strip()[:120]}")
    return total


AS = "ptr addrspace(271) "
MEMOP = re.compile(r"^(\s*)(?:%[\w.]+ = )?(store|load|atomicrmw|cmpxchg) ")
MEMINTR = re.compile(r"@llvm\.mem(?:set|cpy|move)(?:\.inline)?(?:\.p\d+)+\.i\d+")


def ir_operand_end(s, i):
    depth = 0
    for j in range(i, len(s)):
        ch = s[j]
        if ch in "([<{":
            depth += 1
        elif ch in ")]>}":
            if depth == 0:
                return j
            depth -= 1
        elif ch == "," and depth == 0:
            return j
    return len(s)


def irfix(text):
    """Give every load/store/atomic/memset/memcpy through addrspace(271) a normal pointer."""
    declared = {m.group(0) for m in MEMINTR.finditer(text) if ".p271" not in m.group(0)}
    out, n, left = [], 0, 0
    for line in text.split("\n"):
        m = MEMOP.match(line)
        if m and AS in line:
            # The address operand. store <ty> <val>, ptr X / load <ty>, ptr X: after the
            # first top-level comma. atomicrmw [volatile] <op> ptr X / cmpxchg ... ptr X:
            # the first ptr operand. (A 32-bit pointer stored as a value is left alone.)
            if m.group(2) in ("store", "load"):
                k = ir_operand_end(line, m.end()) + 2
            else:
                k = line.find(" ptr ", m.end()) + 1
            if not line.startswith(AS, k):
                out.append(line)
                continue
            end = ir_operand_end(line, k + len(AS))
            tmp = f"%zas.{n}"
            out.append(f"{m.group(1)}{tmp} = addrspacecast {AS}{line[k + len(AS):end]} to ptr")
            out.append(line[:k] + "ptr " + tmp + line[end:])
            n += 1
            continue
        mi = MEMINTR.search(line)
        if mi and AS in line:
            name = mi.group(0).replace(".p271", ".p0")
            if line.startswith("declare"):   # the same intrinsic on normal pointers
                if name not in declared:
                    declared.add(name)
                    out.append(line.replace(mi.group(0), name).replace(AS, "ptr "))
                continue
            args = line[mi.end():]
            # attributes may hold numbers in parentheses: dereferenceable(9)
            found = list(re.finditer(r"ptr addrspace\(271\) ((?:[^,()]|\(\d+\))*?)(%[\w.]+)(?=[,)])", args))
            if len(found) != args.count(AS):   # an operand this can't parse
                left += 1
                out.append(line)
                continue
            indent = re.match(r"\s*", line).group(0)
            for a in found:
                out.append(f"{indent}%zas.{n} = addrspacecast {AS}{a.group(2)} to ptr")
                args = args.replace(a.group(0), f"ptr {a.group(1)}%zas.{n}", 1)
                n += 1
            out.append(line[:mi.start()] + name + args)
            continue
        out.append(line)
    return "\n".join(out), n, left


def build(cfile):
    ll = cfile[:-2] + ".ll"
    obj = cfile[:-2] + ".o"
    # Ghidra's C reads one memory as several types, relies on wrapping arithmetic, and
    # may touch address 0: no strict aliasing, -fwrapv, keep null checks.
    cc = [tool("clang"), TARGET, "-O2", "-w", "-fms-extensions", "-fno-strict-aliasing", "-fwrapv",
          "-fno-delete-null-pointer-checks", "-I" + HERE]
    r = subprocess.run(cc + ["-S", "-emit-llvm", "-o", ll, cfile], capture_output=True, text=True)
    if r.returncode:
        print("  IR: failed\n" + r.stderr[-2000:])
        return
    with open(ll, encoding="utf-8") as f:
        text, n, left = irfix(f.read())
    with open(ll, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    r = subprocess.run([tool("clang"), TARGET, "-O2", "-c", "-o", obj, ll], capture_output=True, text=True)
    if r.returncode:
        print("  object: failed\n" + r.stderr[-2000:])
        return
    fns = len(re.findall(r"^define ", text, re.M))
    print(f"  object: {os.path.relpath(obj, ROOT)} ({os.path.getsize(obj)} bytes, {fns} functions); "
          f"{n} memory ops through 32-bit pointers recast" + (f"; {left} mem intrinsics NOT recast" if left else ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("modules", nargs="+")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--obj", action="store_true")
    ap.add_argument("--samples", type=int, default=1)
    a = ap.parse_args()
    for m in a.modules:
        cfile = fix(m)
        if a.check or a.obj:
            left = check(cfile, a.samples)
            if a.obj and not left:
                build(cfile)


if __name__ == "__main__":
    main()
