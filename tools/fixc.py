"""fixc: make Ghidra's exported C compile for arm64 Android (step 4b), and check it.

Reads decomp/<module>/<module>.{c,h} (ZuneExportC) and writes the fixed copies to
decomp/<module>/fixed/ (gitignored like the rest of decomp/). The export itself is never
edited, so every fix here is a script rule that reruns after each re-export.

Rules (each says why):
  wchar_t -> wchar16     WinCE's wchar_t is 16-bit; Android's is 32-bit and already
                         defined by the system headers
  long -> int32_t,       long was 32-bit on the original target; on arm64 Android it is
  unsigned long -> uint32_t  64-bit (long long stays as it is)
  size_t -> size32       size_t was 32-bit too, and the system headers define their own
  struct order           a struct that holds another struct by value must come after it;
                         Ghidra's DataTypeWriter doesn't always order them (header only)

--check compiles the fixed C with the Android NDK's clang (-fsyntax-only, target
aarch64-linux-android) and prints the errors grouped by kind, with the most common names
and one sample line per kind. Kinds:
  undeclared    a name with no declaration
  void-result   a caller uses the result of a function Ghidra decompiled as void
  int-pointer   a 32-bit value used as a pointer or the other way round (arena sites)
  fn-pointer    a function stored where a code pointer goes (step 4d sites)
  header        the error is in the generated header
  other         anything else

usage: python tools/fixc.py MODULE [MODULE ...] [--check] [--samples N]
"""
import argparse
import collections
import glob
import os
import re
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))

RULES = [
    (re.compile(r"\bwchar_t\b"), "wchar16"),
    (re.compile(r"\bunsigned long\b(?!\s+long\b)"), "uint32_t"),
    (re.compile(r"(?<!unsigned )(?<!long )\blong\b(?!\s+long\b)"), "int32_t"),
    (re.compile(r"\bsize_t\b"), "size32"),
]
STRUCT = re.compile(r"^struct (\w+) \{\n.*?^\};\n", re.M | re.S)
TYPEDEF_STRUCT = re.compile(r"^typedef struct (\w+) (\w+)[,;]", re.M)
FIELD = re.compile(r"^\s+(?:struct )?(\w+) \w+(?:\[\d+\])*;", re.M)

KINDS = [
    ("void-result", re.compile(r"from incompatible type 'void'|operand of type 'void'")),
    ("undeclared", re.compile(r"undeclared (?:identifier|function|library function)")),
    ("int-pointer", re.compile(r"\[-Wint-conversion\]")),
    ("fn-pointer", re.compile(r"\[-Wincompatible-function-pointer-types\]")),
]


def clang():
    nd = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "ndk")
    found = sorted(glob.glob(os.path.join(nd, "*", "toolchains", "llvm", "prebuilt", "*", "bin", "clang.exe")))
    if not found:
        raise SystemExit("fixc: no NDK clang under " + nd)
    return found[-1]


def fix_text(text):
    counts = []
    for rx, new in RULES:
        text, n = rx.subn(new, text)
        counts.append(n)
    return text, counts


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


def fix(module):
    src = os.path.join(ROOT, "decomp", module)
    out = os.path.join(src, "fixed")
    os.makedirs(out, exist_ok=True)
    total = [0] * len(RULES)
    moved = 0
    for ext in (".h", ".c"):
        with open(os.path.join(src, module + ext), encoding="utf-8") as f:
            text, counts = fix_text(f.read())
        if ext == ".h":
            text, moved = order_structs(text)
        with open(os.path.join(out, module + ext), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        total = [a + b for a, b in zip(total, counts)]
    print(f"{module}: fixed copy in decomp/{module}/fixed/ (wchar_t {total[0]}, "
          f"unsigned long {total[1]}, long {total[2]}, size_t {total[3]}, structs moved {moved})")
    return os.path.join(out, module + ".c")


def kind_of(path, msg):
    for k, rx in KINDS:
        if rx.search(msg):
            return k
    return "header" if path.endswith(".h") else "other"


def check(cfile, samples):
    cmd = [clang(), "--target=aarch64-linux-android29", "-fsyntax-only", "-ferror-limit=0", "-w",
           "-I" + HERE, cfile]
    err = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace").stderr
    rx = re.compile(r"^(.*?):(\d+):\d+: error: (.*)$")
    by_kind = collections.defaultdict(list)
    for line in err.splitlines():
        m = rx.match(line)
        if m:
            by_kind[kind_of(m.group(1), m.group(3))].append((m.group(1), int(m.group(2)), m.group(3)))
    n = sum(len(v) for v in by_kind.values())
    print(f"  {n} errors")
    lines = {}
    for k, errs in sorted(by_kind.items(), key=lambda kv: -len(kv[1])):
        names = collections.Counter(re.sub(r"_[0-9a-f]{6,8}$", "_*", nm)
                                    for _, _, msg in errs for nm in re.findall(r"'([^']*)'", msg)[:1])
        top = ", ".join(f"{nm} {c}" for nm, c in names.most_common(6))
        print(f"  {k:12} {len(errs):5}  {top}")
        for path, ln, msg in errs[:samples]:
            if path not in lines:
                with open(path, encoding="utf-8", errors="replace") as f:
                    lines[path] = f.read().splitlines()
            print(f"      {os.path.basename(path)}:{ln}: {msg[:110]}")
            print(f"        {lines[path][ln - 1].strip()[:110]}")
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("modules", nargs="+")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--samples", type=int, default=1)
    a = ap.parse_args()
    for m in a.modules:
        cfile = fix(m)
        if a.check:
            check(cfile, a.samples)


if __name__ == "__main__":
    main()
