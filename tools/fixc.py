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
import json
import os
import re
import struct
import subprocess
import sys

import memcap

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
TARGET = "--target=aarch64-linux-android29"
# The Zune's compiler (MSVC) made plain char signed (the ARM code loads it with LDRSB);
# clang makes it unsigned on arm64 Linux. Every compile of firmware C uses this.
SIGNED_CHAR = "-fsigned-char"

RULES = [
    (re.compile(r"\bwchar_t\b"), "wchar16"),
    (re.compile(r"\bunsigned long\b(?!\s+long\b)"), "uint32_t"),
    (re.compile(r"(?<!unsigned )(?<!long )\blong\b(?!\s+long\b)"), "int32_t"),
    (re.compile(r"\bsize_t\b"), "size32"),
    # Ghidra's 3-byte integers (a value it knows has 24 bits, in a 4-byte slot) come out
    # as a plain int, which keeps the fourth byte: FUN_41855a90 hashed it in.
    (re.compile(r"^typedef (unsigned )?int\s+(u?int3);", re.M), r"typedef \1_BitInt(24) \2;"),
]
STRUCT = re.compile(r"^(?:struct|union) (\w+) \{\n.*?^\};\n", re.M | re.S)
TYPEDEF_STRUCT = re.compile(r"^typedef (?:struct|union) (\w+) (\w+)[,;]", re.M)
FIELD = re.compile(r"^\s+(?:struct |union )?(\w+) \w+(?:\[\d+\])*;", re.M)
TYPEDEF_NAME = re.compile(r"^typedef\b[^;]*?\b(\w+)(?:\[\d+\])*;", re.M)
TYPEDEF_EXTRA = re.compile(r",\s*\**\s*(\w+)")
TYPEDEF_FN = re.compile(r"^typedef\s+[^;(]*?\b(\w+)\s*\([^;]*\);", re.M)   # function types
C_TYPES = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
           "bool", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t",
           "uint32_t", "uint64_t", "uintptr_t"}
# "T * *" too: Ghidra's library prototypes space the stars (wcstol's wchar_t * * _EndPtr)
STAR = re.compile(r"\b(?:(struct|union|enum)\s+)?([A-Za-z_]\w*)(\s*)(\*(?:\s*\*)*)")
LIT = re.compile(r'(L?)"((?:[^"\\\n]|\\.)*)"(?: /\*@([0-9a-f]+)\*/)?')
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


def clang(cmd):
    """Run a compile under memcap's 3 GB cap: a runaway compile fails on its own instead of
    taking the PC's memory (13.9 GB, shared with the emulator and other use)."""
    r, peak = memcap.run(cmd, 3000)
    if r.returncode and peak >= 2900:
        r.stderr += f"\n(fixc: stopped at the 3 GB memory cap, peak {peak} MB)"
    return r


# ---- text rules ---------------------------------------------------------------------

def fix_text(text, counts):
    for i, (rx, new) in enumerate(RULES):
        text, n = rx.subn(new, text)
        counts[i] += n
    return text


def order_structs(text):
    """Move each struct and union body after the ones it holds by value."""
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
            names.update(re.findall(r"\b(\w+)\s*,", m.group(0))[:1])   # typedef struct X X, *PX;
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
        k = m.group(4).count("*")
        n += k
        nxt = line[m.end():m.end() + 1]
        stars = " ".join("* P32" for _ in range(k))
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
            # typedef R (*NAME)(...): a function pointer is a 4-byte slot too (WNDCLASSW's
            # lpfnWndProc; a 64-bit one moved every field after it).
            code, k = re.subn(r"^(typedef\b[^(]*\(\s*)\*(\s*\w+\s*\)\s*\()", r"\1* P32 \2", code)
            n += k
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


def match_bracket(text, i):
    depth = 0
    for j in range(i, min(len(text), i + 4000)):
        if text[j] in "([":
            depth += 1
        elif text[j] in ")]":
            depth -= 1
            if depth == 0:
                return j
    return -1


PRIMARY = re.compile(r"[A-Za-z_]\w*|0x[0-9a-fA-F]+[uUlL]*|\d[\w.]*|'(?:[^'\\]|\\.)*'|L?\"(?:[^\"\\]|\\.)*\"")


def operand_end(text, i, types):
    """The end of the unary expression starting at i (what a cast applies to)."""
    ws = re.compile(r"\s*")
    i = ws.match(text, i).end()
    while True:   # prefix operators and casts
        if text.startswith(("++", "--"), i):
            i = ws.match(text, i + 2).end()
        elif text[i] in "*&-!~+":
            i = ws.match(text, i + 1).end()
        elif text[i] == "(":
            j = match_bracket(text, i)
            words = re.findall(r"[A-Za-z_]\w*", text[i + 1:j])
            if words and words[0] in types | {"struct", "union", "enum"} and \
                    re.fullmatch(r"[\w\s*]+", text[i + 1:j]):
                i = ws.match(text, j + 1).end()   # a cast
            else:
                i = j + 1
                break
        else:
            i = PRIMARY.match(text, i).end()
            break
    while True:   # postfix (Ghidra may wrap a call's arguments onto the next line)
        j = ws.match(text, i).end()
        if text.startswith(("[", "("), j):
            i = match_bracket(text, j) + 1
        elif text.startswith("->", i) or (text.startswith(".", i) and text[i + 1:i + 2].isalpha()):
            i = PRIMARY.match(text, i + (2 if text[i] == "-" else 1)).end()
        elif text.startswith(("++", "--"), i):
            i += 2
        else:
            return i


def struct_casts(text, structs):
    """(S)x with S a struct or union: C has no such conversion, so Ghidra means the same
    bytes, a bit cast (ZuneExportC marks most; this catches the rest)."""
    if not structs:
        return text, 0
    pat = re.compile(r"(?<![\w)\]])\((" + "|".join(map(re.escape, sorted(structs))) + r")\)(?=\s*[\w(*&-]|\s*$)")
    out, n = [], 0
    for line in text.split("\n"):
        if not line.lstrip().startswith(("//", "#")) and "sizeof" not in line:
            line, k = pat.subn(r"(__bits \1)", line)
            n += k
        out.append(line)
    return "\n".join(out), n


def bitcasts(text, types):
    """(__bits T)x, the same bits seen as another type (ZuneExportC marks the CAST ops
    between float and non-float types), becomes __builtin_bit_cast(T, x); (__lowbits T)x,
    the low bytes of a wider value as a T (a SUBPIECE with a float on either side), becomes
    ZLOWBITS(T, x) (ghidra.h). Innermost first, so an operand's own casts are already
    rewritten."""
    n = 0
    while True:
        i = max(text.rfind("(__bits "), text.rfind("(__lowbits "))
        if i < 0:
            return text, n
        low = text.startswith("(__lowbits ", i)
        j = text.index(")", i)
        k = operand_end(text, j + 1, types)
        operand = text[j + 1:k].strip()
        t = text[i + (11 if low else 8):j].strip()
        text = text[:i] + (f"ZLOWBITS({t}, {operand})" if low else f"__builtin_bit_cast({t}, {operand})") + text[k:]
        n += 1


INVENTED = re.compile(r"^(\s+(?!return\b)[A-Za-z_][\w\s*]*?\s\**)((?:in|extraout|unaff)_\w+);$", re.M)


def zero_invented(text):
    """Ghidra's invented variables (in_r0, extraout_r3, in_fpscr) are never set. Most are
    dead values from predicated ARM instructions, but reading an uninitialized local is
    undefined in C, which the optimizer may exploit: they start at 0."""
    return INVENTED.subn(r"\1\2 = 0;", text)


RAW_REG = re.compile(r"\bregister0x[0-9a-f]{8}\b")


def raw_registers(text):
    """register0x00000054 is a register Ghidra couldn't name or follow (0x54 is sp, when
    a large frame defeats its stack tracking). Declared as 0 so it compiles; a use then
    faults instead of reading garbage, and --check counts these functions."""
    n = 0
    parts = re.split(r"(\n// [0-9a-f]{8} )", text)
    for p in range(0, len(parts), 2):
        regs = sorted(set(RAW_REG.findall(parts[p])))
        if regs:
            decls = "".join(f"\n  undefined4 {r} = 0;" for r in regs)
            parts[p] = re.sub(r"^\{$", lambda m: "{" + decls, parts[p], count=1, flags=re.M)
            n += len(regs)
    return "".join(parts), n


SLOT_NAME = re.compile(r"^(\w*?(?:Stack_|local_))([0-9a-f]+)$")


def whole_slots(text):
    """_iStack_34 = x: Ghidra's 8-byte store over the 4-byte local iStack_34 and the one
    above it (Stack_30). C locals aren't laid out like the original frame, so the store is
    split into the two locals, byte for byte."""
    n = 0
    parts = re.split(r"(\n// [0-9a-f]{8} )", text)
    for p in range(0, len(parts), 2):
        body = parts[p]
        decl = dict((v, t) for t, v in re.findall(r"^\s+([A-Za-z_][\w\s*]*?)\s\**(\w+);$", body, re.M))

        def store(m):
            nonlocal n
            x, expr, indent = m.group(2), m.group(3), m.group(1)
            s = SLOT_NAME.match(x)
            if x not in decl or "_" + x in decl or not s or decl[x].strip() not in ("int", "uint", "undefined4", "float"):
                return m.group(0)
            kind, off = s.group(1)[-6:], int(s.group(2), 16) - 4   # "Stack_" or "local_"
            above = [v for v in decl if (t := SLOT_NAME.match(v)) and t.group(1).endswith(kind)
                     and t.group(2) == f"{off:x}"]
            n += 1
            hi = f" __builtin_memcpy(&{above[0]}, (char *)&z_w + 4, 4);" if above else ""
            return (f"{indent}{{ undefined8 z_w = {expr}; __builtin_memcpy(&{x}, &z_w, 4);{hi} }}")
        parts[p] = re.sub(r"^(\s*)_(\w+) = (.*);$", store, body, flags=re.M)
    return "".join(parts), n


FRAME_DECL = re.compile(r"^(\s+)(?!return\b)([A-Za-z_][\w\s*]*?\s\**)((?:[a-z]*Stack_|local_)([0-9a-f]+))"
                        r"((?:\s*\[\d+\])*);$", re.M)


def decl_block(body):
    """(start, end) of the declarations Ghidra prints first in a function body: from the
    line after "{" to the blank line that ends them."""
    start = body.find("\n{\n")
    if start < 0:
        return 0, 0
    start += 3
    end = body.find("\n  \n", start)
    return start, (end + 1 if end >= 0 else start)


LOCAL_DECL = re.compile(r"^\s+(?!return\b)[A-Za-z_][\w\s*]*?\s\**(\w+)(?:\s*\[\d+\])*(?: = 0)?;\n", re.M)


def unused_locals(text):
    """Delete local declarations the function never uses. Ghidra can declare a huge unused
    stack array: gemstone's FUN_00041238 (three 636-byte structs by value) has
    auStack_7ffffffc[536870425], FUN_0004a4cc auStackY_7ffffffe[2147482474]. Such a 2 GB
    local (or a 2 GB z_frame around it) made clang run out of memory zero-filling it."""
    n = 0
    parts = re.split(r"(\n// [0-9a-f]{8} )", text)
    for p in range(0, len(parts), 2):
        body = parts[p]
        start, end = decl_block(body)
        code = body[end:]
        dead = [m for m in LOCAL_DECL.finditer(body, start, end)
                if not re.search(r"\b" + m.group(1) + r"\b", code)]
        for m in reversed(dead):
            body = body[:m.start()] + body[m.end():]
        parts[p] = body
        n += len(dead)
    return "".join(parts), n


def frames(text):
    """Locals at their original stack offsets. Ghidra names a stack local after its
    offset below the entry sp (local_2c is sp-0x2c, auStack_34 is sp-0x34), and the code
    may use neighbours as one buffer: GetValue passes &local_2c to a callee that fills
    local_2c, local_28 and local_24. Separate C locals needn't be adjacent, so in every
    function that takes a stack local's address (or has a stack array), the stack locals
    become views into one frame buffer, z_frame, laid out as on the Zune."""
    n_fn = n_var = 0
    parts = re.split(r"(\n// [0-9a-f]{8} )", text)
    for p in range(0, len(parts), 2):
        body = parts[p]
        # only the declarations: "return uStack_8;" has the same shape (it was taken for
        # one, and the frame rule deleted the return: xmllite's FUN_417e1d4c and others)
        decls = [m for m in FRAME_DECL.finditer(body, *decl_block(body))]
        if not decls:
            continue
        names = {m.group(3) for m in decls}
        taken = any(m.group(5) for m in decls) or any(
            re.search(r"&\s*" + v + r"\b|ZPIECE3?\([^,]*,\s*" + v + r"\b", body) for v in names)
        if not taken:
            continue
        size = (max(int(m.group(4), 16) for m in decls) + 7) & ~7
        top = size + 16   # room above the deepest local's offset, in case one is larger than its slot
        for m in reversed(decls):
            body = body[:m.start()] + body[m.end() + 1:]   # the declaration and its newline
        first = decls[0]
        body = body[:first.start()] + f"{first.group(1)}uint8_t z_frame[{top}] __attribute__((aligned(8)));\n" + \
            body[first.start():]
        for m in decls:
            t, v, off, dims = m.group(2).strip(), m.group(3), int(m.group(4), 16), m.group(5).replace(" ", "")
            view = f"(*({t} (*){dims})(z_frame + {size - off}))" if dims else f"(*({t} *)(z_frame + {size - off}))"
            decl_at = body.index("z_frame[")
            head, rest = body[:decl_at], body[decl_at:]
            body = head + re.sub(r"(?<![\w.>])" + v + r"\b", lambda _: view, rest)
            n_var += 1
        parts[p] = body
        n_fn += 1
    return "".join(parts), n_fn, n_var


def switch_defaults(text):
    """Ghidra sometimes prints a switch's default case only as its label,
    "switchD_417d2b04__default:", with no C "default:". A value outside the cases then
    leaves the switch in C, where the original went to the default code (xmllite's
    Reader::GetProperty returned E_NOTIMPL). The label gets a "default:"."""
    lines, n = text.split("\n"), 0
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*)switchD_\w+__default:$", line)
        if not m:
            continue
        ind = len(m.group(1))
        for j in range(i - 1, -1, -1):
            s = lines[j]
            if re.match(r"^\s*default:", s) and len(s) - len(s.lstrip()) == ind:
                break
            if re.match(r"^\s*switch\s*\(", s) and len(s) - len(s.lstrip()) <= ind:   # case labels sit at the switch's indent
                lines[i] = f"{m.group(1)}default:\n{line}"
                n += 1
                break
    return "\n".join(lines), n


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


def import_thunks(module):
    """{import name: address of the module's import thunk} from graph.json. Code that
    takes an import's address (zmedia_serv's wc.lpfnWndProc = DefWindowProcW) loads its
    thunk's: the 12-byte stub that jumps through the import slot, which zlink maps to the
    shim. In C the bare name would be the host function, a 64-bit pointer."""
    path = os.path.join(ROOT, "decomp", module, "graph.json")
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        g = json.load(f)
    out = {}
    for a, fn in g["functions"].items():
        ext = [c for c in fn.get("calls", []) if c.startswith("ext:")]
        if fn.get("thunk") and len(ext) == 1:
            out.setdefault(ext[0].split("::")[-1], f"{int(a, 16):08x}")
    return out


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
        if m.group(3):   # ZuneExportC gave the address the code uses (the text can repeat)
            found += 1
            return f"(({'wchar16' if wide else 'char'} *)0x{m.group(3)}u)"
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
        # a 32-bit pointer, so &DAT_x + i wraps at 4 GB as on the Zune (a native pointer
        # took xuidll's &DAT_41801958 + (n - 1) * 0x40 above 4 GB for a negative n)
        ptr = f"({t} (* P32){dims})" if dims else f"({t} * P32)"
        return f"#define {name} (*{ptr}0x{m.group(2)}U) // @{m.group(2)}{m.group(3)}"
    return EXTERN.sub(ext, text), n


# ---- the owner's changes ------------------------------------------------------------

# Changes the owner asked for in what the firmware's code does, not fixes of Ghidra's C:
# (module, the function, its text in Ghidra's C, what it becomes, why). Each text must be
# there once, in that function, or the fix stops: a new export of the module is checked
# again by hand. Data the firmware reads (its menus, its scenes) changes at load time
# instead (android/runtime/zload.c, tailor()).
TAILOR = [
    # 1049: gemstone's loop (FUN_0001ff98) shows a drawn frame (FUN_0001c888) only once 16
    # ms have passed since the last (+0xc0, the tick count at XuiRenderPresent): at most
    # 62.5 frames a second, uneven on the Pixel 7's 90 Hz screen. 11 ms: up to 90.
    ("gemstone.exe", "FUN_0001ff98",
     """    if ((*(int *)(param_1 + 0xac) != 0) && (dwMilliseconds < 0x10)) {
      DVar3 = GetTickCount();
      uVar8 = DVar3 - *(int *)(param_1 + 0xc0);
      if (0xf < uVar8) {
        uVar8 = 0x10;
      }
      if (dwMilliseconds <= (uint32_t)(0x10 - uVar8)) {
        dwMilliseconds = 0x10 - uVar8;
      }
    }
""",
     """    if ((*(int *)(param_1 + 0xac) != 0) && (dwMilliseconds < 0xb)) {
      DVar3 = GetTickCount();
      uVar8 = DVar3 - *(int *)(param_1 + 0xc0);
      if (0xa < uVar8) {
        uVar8 = 0xb;
      }
      if (dwMilliseconds <= (uint32_t)(0xb - uVar8)) {
        dwMilliseconds = 0xb - uVar8;
      }
    }
""",
     "1049: frames up to 90 a second"),
    # 1062: Smart DJ's start (FUN_00050410) shows "Smart DJ is picking music..." (string
    # 0x13b) as a HUD notice of kind 4 (FUN_00072db8, zhud_serv request 0xe), its handle
    # at +0xac; the mix is made at once from the phone's songs (android/shim/smartdj.c),
    # so the notice only flashes. Without it the start goes on as after a shown one: the
    # wait's end dismisses +0xac (FUN_00072954) and the scene's "notice gone" (FUN_00050a48,
    # which cancels the mix) matches no handle. Its three other callers start op 0x10041,
    # which the stand-in refuses, so they show their failure (0x150), never 0x13b.
    ("gemstone.exe", "FUN_00050410",
     """  pwVar2 = (wchar_t *)FUN_0001c3e0(0x13b);
  puVar3 = (undefined1 *)
           FUN_00072db8(*(undefined4 *)(param_1 + 4),pwVar2,4,1,0,(undefined4 *)(param_1 + 0xac));
""",
     """  puVar3 = (undefined1 *)0x0;               /* 1062: no "picking music" notice */
""",
     "1062: no \"Smart DJ is picking music\" notice"),
]


def tailor(module, text):
    for m, fn, was, now, why in TAILOR:
        if m != module:
            continue
        start = re.search(rf"^// [0-9a-f]{{8}} {fn}\n", text, re.M)
        end = start and re.search(r"^// [0-9a-f]{8} ", text[start.end():], re.M)
        if not start:
            sys.exit(f"{module}: tailor: no {fn}")
        body = text[start.end():start.end() + end.start()] if end else text[start.end():]
        # Ghidra numbers its locals (uVar8, DVar3) by what else the function holds, which
        # can differ from one export to the next (a fresh build's, 1072): a local's name in
        # the text stands for whichever local is there, the same one at each place.
        locals_ = list(dict.fromkeys(re.findall(r"\b[a-zA-Z]{1,2}Var\d+\b", was)))
        pattern, seen = re.escape(was), set()
        def local(m):
            i = locals_.index(m.group(0))
            if i in seen:
                return f"(?P=v{i})"
            seen.add(i)
            return rf"(?P<v{i}>[a-zA-Z]{{1,2}}Var\d+)"
        pattern = re.sub(r"\b[a-zA-Z]{1,2}Var\d+\b", local, pattern)
        found = list(re.finditer(pattern, body))
        if len(found) != 1:
            sys.exit(f"{module}: tailor: {fn} has its text {len(found)} times ({why})")
        names = {t: found[0].group(f"v{i}") for i, t in enumerate(locals_)}
        new = re.sub(r"\b[a-zA-Z]{1,2}Var\d+\b", lambda m: names.get(m.group(0), m.group(0)), now)
        text = text[:start.end()] + body[:found[0].start()] + new + body[found[0].end():] + text[start.end() + len(body):]
        print(f"{module}: tailor: {fn}: {why}")
    return text


# ---- the fix ------------------------------------------------------------------------

def fix(module):
    src = os.path.join(ROOT, "decomp", module)
    out = os.path.join(src, "fixed")
    os.makedirs(out, exist_ok=True)
    counts = [0] * len(RULES)
    with open(os.path.join(src, module + ".h"), encoding="utf-8") as f:
        h = fix_text(f.read(), counts)
    with open(os.path.join(src, module + ".c"), encoding="utf-8") as f:
        c = fix_text(tailor(module, f.read()), counts)
    with open(os.path.join(HERE, "ghidra.h"), encoding="utf-8") as f:
        types = type_names(f.read(), h)
    h, moved = order_structs(h)
    addr = {n: a for n, a in PROTO.findall(h)}
    addr.update({n: a for n, a in THUNK.findall(h)})
    for n, a in import_thunks(module).items():
        addr.setdefault(n, a)
    c, lit_ok, lit_missing = literals(c, image(module))
    c, n_calls = calls(c)
    c, n_fn = fn_values(c, addr)
    h, n_h = p32(h, types)
    c, n_c = p32(c, types)
    c, n_sc = struct_casts(c, {t for _, t in TYPEDEF_STRUCT.findall(h)})
    c, n_bits = bitcasts(c, types)
    c, n_slots = whole_slots(c)
    c, n_unused = unused_locals(c)
    c, n_frames, n_framed = frames(c)
    c, n_default = switch_defaults(c)
    c, n_zero = zero_invented(c)
    c, n_raw = raw_registers(c)
    n_zero += n_raw
    h, n_glob = globals_to_macros(h)
    for ext, text in ((".h", h), (".c", c)):
        with open(os.path.join(out, module + ext), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print(f"{module}: decomp/{module}/fixed/  wchar_t {counts[0]}, long {counts[1] + counts[2]}, "
          f"size_t {counts[3]}, structs moved {moved}, literals {lit_ok} (not found {lit_missing}), "
          f"Z_CALL {n_calls}, function values {n_fn}, pointer types {n_h + n_c}, bit casts {n_bits}, "
          f"slot stores {n_slots}, unused locals {n_unused}, frames {n_frames} ({n_framed} locals), switch defaults {n_default}, "
          f"invented variables zeroed {n_zero}, globals {n_glob}")
    return os.path.join(out, module + ".c")


# ---- compiling ----------------------------------------------------------------------

def diagnose(cfile):
    cmd = [tool("clang"), TARGET, SIGNED_CHAR, "-fsyntax-only", "-ferror-limit=0", "-w", "-fms-extensions",
           "-fdiagnostics-print-source-range-info", "-fno-caret-diagnostics", "-I" + HERE,
           "-I" + os.path.dirname(os.path.dirname(os.path.abspath(cfile))), cfile]
    err = clang(cmd).stderr
    out = []
    for line in err.splitlines():
        m = DIAG.match(line)
        if m:
            ranges = [tuple(map(int, r)) for r in re.findall(r"\{(\d+):(\d+)-(\d+):(\d+)\}", m.group(4))]
            out.append((m.group(1), int(m.group(2)), int(m.group(3)), ranges, m.group(5)))
    return out


INDIRECTION = "indirection requires pointer operand"


def add_casts(cfile, errs):
    """Wrap each -Wint-conversion expression (and each code address passed for a function
    pointer) in a cast to the type clang expected. And an integer Ghidra dereferences: it
    can type a local undefined4 and still print *local, when a call override's undefined4
    parameter took &local (zmedia_serv's FUN_41a44ddc, *local_2c + 0xc for a vtable): that
    operand becomes a 32-bit pointer to an undefined4, Ghidra's 4-byte slot."""
    with open(cfile, encoding="utf-8") as f:
        text = f.read()
    starts = [0]
    for line in text.split("\n"):
        starts.append(starts[-1] + len(line) + 1)
    edits = []
    for path, ln, col, ranges, msg in errs:
        if not ranges or os.path.abspath(path) != os.path.abspath(cfile):
            continue
        l1, c1, l2, c2 = ranges[-1]   # the range may span lines (wrapped arguments)
        if INDIRECTION in msg:
            # the caret is on the '*'; inside a macro argument (Z_CALL) the range is the
            # whole macro call, so the operand is read from the text: a group or a name
            s = starts[ln - 1] + col - 1
            if text[s:s + 1] != "*":
                continue
            s += 1
            while text[s:s + 1] == " ":
                s += 1
            if text[s:s + 1] == "(":
                depth, e = 0, s
                while e < len(text):
                    depth += {"(": 1, ")": -1}.get(text[e], 0)
                    e += 1
                    if depth == 0:
                        break
            else:
                m = re.match(r"\w+", text[s:])
                if not m:
                    continue
                e = s + m.end()
            edits.append((s, e, "undefined4 * P32"))
            continue
        m = CAST_TO.search(msg)
        fixable = "[-Wint-conversion]" in msg or "[-Wincompatible-function-pointer-types]" in msg
        if not fixable or not m:
            continue
        edits.append((starts[l1 - 1] + c1 - 1, starts[l2 - 1] + c2 - 1, m.group(1)))
    n, last = 0, len(text) + 1
    for s, e, t in sorted(set(edits), reverse=True):
        if e > last:   # overlaps an edit already made: next pass
            continue
        # clang prints the pointee of a 32-bit pointer as "__uptr __ptr32 T"
        t = re.sub(r"^(?:(?:__uptr|__ptr32|__sptr)\s+)+", "", t)
        t = t if "__ptr32" in t or "P32" in t else t.replace("*", "* P32")
        text = text[:s] + f"({t})(uintptr_t)(" + text[s:e] + ")" + text[e:]
        last = s
        n += 1
    if n:
        with open(cfile, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    return n


WARN = re.compile(r"^(.*?):(\d+):(\d+):((?:\{\d+:\d+-\d+:\d+\})*):? warning: (.*)$")
FLOAT_CONV = re.compile(r"turns floating-point number into integer: '(float|double)' to '([^']+)'")
FLOAT_PROMO = re.compile(r"increases floating-point precision: 'float' to 'double'")


def float_bits(cfile):
    """Ghidra passes a float where a firmware prototype (locked to raw integers, arena.md)
    or a slot takes an "undefined4" and prints no cast, since undefined fits any type; C
    converts the value (gemstone's FUN_00087cb0 passed -1.8e-9 to FUN_000879cc as 0). Each
    implicit float-to-integer conversion clang reports becomes the float's bits, and so
    does a float passed through Z_CALL (an unprototyped call, where C would pass a double).
    Returns (bit casts made, promotions left alone)."""
    cmd = [tool("clang"), TARGET, SIGNED_CHAR, "-fsyntax-only", "-ferror-limit=0", "-fms-extensions",
           "-Wno-everything", "-Wfloat-conversion", "-Wdouble-promotion",
           "-fdiagnostics-print-source-range-info", "-fno-caret-diagnostics", "-I" + HERE,
           "-I" + os.path.dirname(os.path.dirname(os.path.abspath(cfile))), cfile]
    err = clang(cmd).stderr
    with open(cfile, encoding="utf-8") as f:
        text = f.read()
    starts = [0]
    for line in text.split("\n"):
        starts.append(starts[-1] + len(line) + 1)
    edits, skipped = [], 0
    for line in err.splitlines():
        m = WARN.match(line)
        if not m or os.path.abspath(m.group(1)) != os.path.abspath(cfile):
            continue
        ranges = [tuple(map(int, r)) for r in re.findall(r"\{(\d+):(\d+)-(\d+):(\d+)\}", m.group(4))]
        if not ranges:
            continue
        l1, c1, l2, c2 = ranges[0]   # the converted expression (then the operator, if any)
        s, e = starts[l1 - 1] + c1 - 1, starts[l2 - 1] + c2 - 1
        conv = FLOAT_CONV.search(m.group(5))
        if conv:
            bits = "uint64_t" if conv.group(1) == "double" else "uint32_t"
            edits.append((s, e, f"({conv.group(2)})__builtin_bit_cast({bits}, (", "))"))
        elif FLOAT_PROMO.search(m.group(5)):
            stmt = text[text.rfind(";", 0, s) + 1:s]
            if "Z_CALL(" in stmt and text[:s].rstrip()[-1:] in "(,":
                edits.append((s, e, "__builtin_bit_cast(uint32_t, (", "))"))
            else:
                skipped += 1
    n, last = 0, len(text) + 1
    for s, e, pre, post in sorted(set(edits), reverse=True):
        if e > last:   # overlaps an edit already made: next pass
            continue
        text = text[:s] + pre + text[s:e] + post + text[e:]
        last = s
        n += 1
    if n:
        with open(cfile, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    return n, skipped


def kind_of(path, msg):
    for k, rx in KINDS:
        if rx.search(msg):
            return k
    return "header" if path.endswith(".h") else "other"


def check(cfile, samples):
    # Piece by piece: clang -fsyntax-only on gemstone's whole file took over 6 GB.
    parts = pieces(cfile)
    casts, errs, fbits, fleft = 0, [], 0, 0
    for p in parts:
        for _ in range(6):
            perr = diagnose(p)
            n = add_casts(p, perr)
            casts += n
            if not n:
                break
        made = 0
        for _ in range(4):
            n, fleft_p = float_bits(p)
            made += n
            if not n:
                break
        fbits += made
        fleft += fleft_p
        perr = diagnose(p) if made else perr
        errs += perr
    join(cfile, parts)
    print(f"  floats passed as bits {fbits}" + (f" (float-to-double promotions left {fleft})" if fleft else ""))
    errs = list(dict.fromkeys((os.path.abspath(path), ln, col, tuple(r), msg) for path, ln, col, r, msg in errs))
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
    hazards(cfile, parts)
    return total


# Variables Ghidra invents for a value it couldn't trace. They compile, but hold garbage.
HAZARDS = [
    ("register read before set", re.compile(r"\bin_(?:r\d+|lr|r12|s\d+|d\d+)\b")),
    ("caller's stack read", re.compile(r"\bin_stack_[0-9a-f]+\b")),
    ("call result in extra register", re.compile(r"\bextraout_\w+\b")),
    ("register kept across a call", re.compile(r"\bunaff_\w+\b")),
    ("raw register (lost stack tracking)", RAW_REG),
]


DECL = re.compile(r"\s+(?!return\b)[A-Za-z_][\w\s*]*?\s\**\w+(?: = 0)?;$")   # a local's declaration


def hazards(cfile, parts):
    """Count the functions that use each kind of invented variable (declarations aside)."""
    with open(cfile, encoding="utf-8") as f:
        text = f.read()
    funcs = re.split(r"\n// [0-9a-f]{8} ", text)
    found = []
    for name, pat in HAZARDS:
        n = sum(1 for body in funcs
                if any(pat.search(ln) and not DECL.match(ln) for ln in body.split("\n")))
        if n:
            found.append(f"{name} {n}")
    # A non-void function that falls off its end: Ghidra lost the return value, as with
    # a result set by conditional instructions (moveq r0, #0; ldrne r0, [sp]) in xmllite.
    n = 0
    for p in parts:
        cmd = [tool("clang"), TARGET, SIGNED_CHAR, "-fsyntax-only", "-ferror-limit=0", "-Wno-everything", "-Wreturn-type",
               "-fms-extensions", "-I" + HERE, "-I" + os.path.dirname(cfile), p]
        err = clang(cmd).stderr
        n += len(re.findall(r"warning: non-void function does not return a value", err))
    if n:
        found.append(f"return value lost {n}")
    print("  silent hazards (functions): " + (", ".join(found) if found else "none"))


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
            # a constant address: the same number as a normal pointer
            args = re.sub(r"ptr addrspace\(271\) ((?:[^,()]|\(\d+\))*?)inttoptr \(i32 (-?\d+) to ptr addrspace\(271\)\)",
                          lambda c: f"ptr {c.group(1)}inttoptr (i64 {int(c.group(2)) & 0xffffffff} to ptr)", args)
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


GEP = re.compile(r"^(\s*)(%[\w.]+) = getelementptr((?: inbounds| nuw| nusw| inrange\([^)]*\))*) (.*)$")


def irwrap(text):
    """Addresses in a local array wrap at 32 bits, as on ARM.

    "buf[len - 2]" with an unsigned 32-bit len of 0 is 4 bytes below buf on the Zune (the
    address wraps mod 2**32); arm64 zero-extends the index and lands about 8 GB above
    (gemstone's FUN_0006abf8 crashed at 0x21eff9096). P32 pointers already wrap, their
    arithmetic being 32-bit; locals are native pointers. Firmware stacks are in the arena
    below 4 GB (docs/arena.md), so a GEP on a local (an alloca, or a GEP of one) with a
    zero-extended index keeps the low 32 bits of its result."""
    out, n = [], 0
    local, zext = set(), set()
    for line in text.split("\n"):
        if line.startswith("define "):
            local, zext = set(), set()
        m = re.match(r"\s*(%[\w.]+) = (alloca|zext i32) ", line)
        if m:
            (local if m.group(2) == "alloca" else zext).add(m.group(1))
        g = GEP.match(line)
        if g:
            ops = g.group(4)
            base = re.search(r", ptr (%[\w.]+)", ops)
            if base and base.group(1) in local:
                local.add(g.group(2))
                idx = re.findall(r"\bi64 (%[\w.]+)", ops[base.end():])
                if any(i in zext for i in idx):
                    ind, r, tmp = g.group(1), g.group(2), f"%zw.{n}"
                    out += [f"{ind}{tmp} = getelementptr {ops}",
                            f"{ind}{tmp}.i = ptrtoint ptr {tmp} to i64",
                            f"{ind}{tmp}.m = and i64 {tmp}.i, 4294967295",
                            f"{ind}{r} = inttoptr i64 {tmp}.m to ptr"]
                    n += 1
                    continue
        out.append(line)
    return "\n".join(out), n


FCVT = re.compile(r"^(\s*)(%[\w.]+) = call (i(\d+)) @llvm\.fpto[su]i\.sat\.i\d+\.(\w+)\((\w+) ([^)]+)\)")


def irfcvt(text):
    """Floating-point to integer conversions as the ARM's VFP did them.

    Ghidra's p-code has one conversion, TRUNC, a signed one: VCVT.S32 is a TRUNC, and
    VCVT.U32 becomes "(uint)(0.0f < x) * (int)x". So a cast of a float in its C, even to
    an unsigned type, means VCVT.S32, which saturates to the int range (NaN gives 0);
    C's "(uint)x" of a negative x is undefined and arm64's FCVTZU gives 0 (xuidll's
    FUN_41850ab4 divides and converts a count). clang's -fno-strict-float-cast-overflow
    makes each cast a saturating llvm.fpto[su]i.sat; each becomes a signed one, and a
    narrower one keeps the low bits of the 32-bit result, as the ARM code's STRB/STRH did."""
    out, n, used = [], 0, set()
    for line in text.split("\n"):
        if re.match(r"declare \S+ @llvm\.fpto[su]i\.sat\.", line):
            continue
        m = FCVT.match(line)
        if not m:
            out.append(line)
            continue
        ind, res, ty, bits, suffix, fty, x = m.groups()
        w = max(int(bits), 32)
        name = f"llvm.fptosi.sat.i{w}.{suffix}"
        used.add(f"declare i{w} @{name}({fty})")
        if w == int(bits):
            out.append(f"{ind}{res} = call {ty} @{name}({fty} {x})")
        else:
            out.append(f"{ind}%zfc.{n} = call i{w} @{name}({fty} {x})")
            out.append(f"{ind}{res} = trunc i{w} %zfc.{n} to {ty}")
        n += 1
    return "\n".join(out + sorted(used)), n


SHIFT = re.compile(r"^(\s*)(%[\w.]+) = (shl|lshr|ashr)((?: nuw| nsw| exact)*) (i(\d+)) ([^,]+), (%[\w.]+)$")


def irshifts(text):
    """Shifts by a variable amount, as the ARM code and Ghidra's p-code meant them.

    An ARM shift by a register takes the amount from its low byte, so 32 or more gives
    0 (or the sign, for ASR), and p-code's shifts are defined the same way. In C (and
    LLVM), an amount of the width or more is undefined, and arm64 takes it modulo the
    width. Each one becomes a shift chosen only when the amount is below the width."""
    out, n = [], 0
    for line in text.split("\n"):
        m = SHIFT.match(line)
        if not m:
            out.append(line)
            continue
        ind, res, op, flags, ty, bits, x, amt = m.groups()
        t = f"%zsh.{n}"
        out.append(f"{ind}{t} = {op}{flags} {ty} {x}, {amt}")
        out.append(f"{ind}{t}.ok = icmp ult {ty} {amt}, {bits}")
        if op == "ashr":
            out.append(f"{ind}{t}.big = ashr {ty} {x}, {int(bits) - 1}")
            out.append(f"{ind}{res} = select i1 {t}.ok, {ty} {t}, {ty} {t}.big")
        else:
            out.append(f"{ind}{res} = select i1 {t}.ok, {ty} {t}, {ty} 0")
        n += 1
    return "\n".join(out), n


PIECE = 300_000   # bytes of C per piece


def pieces(cfile):
    """Cut the fixed C at function boundaries into files of about PIECE bytes, each with
    the includes. clang -O2 on gemstone's whole 2.9 MB ran the PC (13.9 GB) out of memory;
    piece by piece only one piece is in memory at a time. Writes fixed/parts/; returns the
    piece paths."""
    with open(cfile, encoding="utf-8") as f:
        text = f.read()
    cut = re.search(r"^// [0-9a-f]{8} ", text, re.M).start()
    head, funcs = text[:cut], re.split(r"(?m)^(?=// [0-9a-f]{8} )", text[cut:])
    groups, cur, size = [], [], 0
    for fn in funcs:
        if cur and size + len(fn) > PIECE:
            groups.append(cur)
            cur, size = [], 0
        cur.append(fn)
        size += len(fn)
    if cur:
        groups.append(cur)
    parts = os.path.join(os.path.dirname(cfile), "parts")
    os.makedirs(parts, exist_ok=True)
    for old in glob.glob(os.path.join(parts, "*")):
        os.remove(old)
    base = os.path.basename(cfile)[:-2]
    out = []
    for i, g in enumerate(groups):
        p = os.path.join(parts, f"{base}.{i:02}.c")
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            f.write(head + "".join(g))
        out.append(p)
    return out


def join(cfile, parts):
    """Put the pieces (with the casts check added) back together as the one fixed C file
    the other tools read."""
    texts = []
    for p in parts:
        with open(p, encoding="utf-8") as f:
            texts.append(f.read())
    cut = [re.search(r"^// [0-9a-f]{8} ", t, re.M).start() for t in texts]
    with open(cfile, "w", encoding="utf-8", newline="\n") as f:
        f.write(texts[0][:cut[0]] + "".join(t[c:] for t, c in zip(texts, cut)))


def build(cfile):
    obj = cfile[:-2] + ".o"
    total = collections.Counter()
    objs = []
    for piece in pieces(cfile):
        counts = build_piece(piece, os.path.dirname(cfile))
        if counts is None:
            return
        total.update(counts)
        objs.append(piece[:-2] + ".o")
    # One relocatable object, as before: ztest renames its imports with objcopy.
    r = subprocess.run([tool("ld.lld"), "-r", "-o", obj] + objs, capture_output=True, text=True)
    if r.returncode:
        print("  link: failed\n" + r.stderr[-2000:])
        return
    print(f"  object: {os.path.relpath(obj, ROOT)} ({os.path.getsize(obj)} bytes, {total['fns']} functions, "
          f"{len(objs)} pieces); {total['n']} memory ops through 32-bit pointers recast, "
          f"{total['shifts']} variable shifts given ARM's range, "
          f"{total['wraps']} local array indexes wrapped at 32 bits, {total['fcvts']} float conversions made signed"
          + (f"; {total['left']} mem intrinsics NOT recast" if total['left'] else ""))


def build_piece(cfile, inc):
    ll = cfile[:-2] + ".ll"
    obj = cfile[:-2] + ".o"
    # Ghidra's C reads one memory as several types, relies on wrapping arithmetic, and
    # may touch address 0: no strict aliasing, -fwrapv, keep null checks. The Zune's VFP
    # rounded every multiply and add separately (VMLA isn't fused): no fused multiply-add.
    # The firmware's library calls are imports (coredll's sin, memcpy, malloc): with
    # -fno-builtin each stays the call the original made (no sin+cos into sincos).
    # Some functions read a local that a call was meant to fill but didn't (an import's
    # stand-in in the tests, a failed call on the device): locals start as zero, as the
    # original's untouched stack does in the emulator, instead of a previous call's leftovers.
    cc = [tool("clang"), TARGET, SIGNED_CHAR, "-O2", "-w", "-fms-extensions", "-fno-strict-aliasing", "-fwrapv",
          "-fno-delete-null-pointer-checks", "-ffp-contract=off", "-fno-builtin", "-ftrivial-auto-var-init=zero",
          "-fno-strict-float-cast-overflow",
          "-I" + HERE, "-I" + inc]
    # The IR comes out before any optimization (-disable-llvm-passes), so nothing has used
    # an out-of-range shift yet when irshifts defines it; -O2 then runs on the fixed IR.
    r = clang(cc + ["-Xclang", "-disable-llvm-passes", "-S", "-emit-llvm", "-o", ll, cfile])
    if r.returncode:
        print(f"  IR of {os.path.basename(cfile)}: failed\n" + r.stderr[-2000:])
        return
    with open(ll, encoding="utf-8") as f:
        text, n, left = irfix(f.read())
    text, shifts = irshifts(text)
    text, wraps = irwrap(text)
    text, fcvts = irfcvt(text)
    with open(ll, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    r = clang([tool("clang"), TARGET, "-O2", "-ffp-contract=off", "-c", "-o", obj, ll])
    if r.returncode:
        print(f"  object of {os.path.basename(cfile)}: failed\n" + r.stderr[-2000:])
        return
    return {"fns": len(re.findall(r"^define ", text, re.M)), "n": n, "left": left,
            "shifts": shifts, "wraps": wraps, "fcvts": fcvts}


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
