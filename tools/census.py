"""census: every cut-line import, who calls it, and its shim state (step 5's to-do list).

Reads docs/cut-line.json (tools/inventory.py), decomp/<module>/graph.json
(ZuneExportGraph) and android/shim/ (when it exists). Writes docs/census.md and
prints a summary.

States:
  done  android/shim/ defines shim_<Name>
  host  Android has the same function with the same behavior (libc/libm, GLES2, EGL), or
        a C operator does the job; the shim is a generated wrapper that only translates
        arena pointers
  trap  must never be reached: the generated stub logs its name and stops
  stub  everything else: the generated stub logs its name once and returns 0

usage: python tools/census.py [--group TEXT] [--state S] [--slice]
  --group / --state / --slice (the build only) filter the printed list; the file
  always gets everything.
"""
import argparse
import collections
import glob
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, ".."))
OUT = os.path.join(ROOT, "docs", "census.md")
SHIM = os.path.join(ROOT, "android", "shim")

# The modules in the build (tools/zlink.py): the shell, the modules it loads, the services.
FIRST_SLICE = ("zd3d.dll", "xmllite.dll", "xuidll.dll", "gemstone.exe", "zconfig_serv.dll", "zam_serv.dll",
               "zmedia_serv.dll", "zhud_serv.dll")  # zlink.SLICE

# Same function on Android. Keyed by import name; the value is the family.
HOST = {}
for n in "__rt_sdiv __rt_udiv __rt_sdiv64by64 __rt_udiv64by64 __rt_srsh __i64tod __u64tod".split():
    HOST[n] = "C operator (ARM compiler helper)"
for n in "acos atan2 ceil cos fabs fabsf floor fmodf log modf pow sin sqrtf _finite".split():
    HOST[n] = "libm"
for n in "memcmp memcpy memmove memset".split():
    HOST[n] = "libc"
EGL_NATIVE = {"eglGetDisplay", "eglCreateWindowSurface"}
TRAP = {}

# Why something that looks standard is not `host`, or what a stub must know.
NOTES = {
    "glShaderBinary": "format 0x890B (GL_NVIDIA_PLATFORM_BINARY_NV): Tegra-only shader "
                      "binaries; see docs/findings.md",
    "eglGetDisplay": "takes a native display; the host app owns the display",
    "eglCreateWindowSurface": "takes an HWND; the host app supplies its ANativeWindow",
    "rand": "MSVC rand is 15-bit (RAND_MAX 0x7FFF); bionic's isn't",
    "srand": "pairs with rand's 15-bit generator",
    "qsort": "the compare callback is a firmware address (step 4d table)",
    "printf": "narrow varargs hold arena pointers",
    "malloc": "must allocate inside the arena",
    "free": "arena allocator", "realloc": "arena allocator", "_msize": "arena allocator",
}
WIDE = re.compile(r"^(?:_?w|_?vsnw|_?snw|_itow|_ltow|towl|towu|iswc|swscanf|vswprintf)")
for n in "wcscat_s wcschr wcscmp wcscpy_s wcslen wcsncmp wcsncpy_s wcsnlen wcspbrk wcsrchr wcsstr " \
         "wcstod wcstol wcstoul _wcsicmp _wcslwr_s _wcsnicmp _wtol _itow_s _ltow_s _snwprintf_s " \
         "_vsnwprintf_s towlower towupper iswctype swscanf swscanf_s vswprintf_s".split():
    NOTES[n] = "wchar_t is 16-bit here, 32-bit on Android"

ALIAS = {"_purecall": "purecall", "??2@YAPAXI@Z": "operator_new", "??3@YAXPAX@Z": "operator_delete",
         "??_U@YAPAXI@Z": "operator_new[]", "??_V@YAXPAX@Z": "operator_delete[]"}


def graph_name(name):
    """The name ZuneExportGraph prints for an import (Ghidra demangles C++ names)."""
    if name in ALIAS:
        return ALIAS[name]
    m = re.match(r"^\?(\w+)@@", name)
    return m.group(1) if m else name


# The C names tools/zlink.py gives the shims where the graph name isn't one.
SHIM_NAME = {"operator_new[]": "operator_new__", "operator_delete[]": "operator_delete__", "purecall": "_purecall"}


def state_of(name, group, done):
    base = graph_name(name)
    if base in done or SHIM_NAME.get(base) in done:
        return "done"
    if name in TRAP:
        return "trap"
    if name in HOST:
        return "host"
    if group == "graphics: OpenGL ES 2.0" and name != "glShaderBinary":
        return "host"
    if group == "graphics: EGL" and name not in EGL_NATIVE:
        return "host"
    return "stub"


def family(name, group):
    if name in HOST:
        return HOST[name]
    if group == "graphics: OpenGL ES 2.0":
        return "GLES2"
    if group == "graphics: EGL":
        return "EGL"
    return ""


def shims_done():
    done = set()
    for path in glob.glob(os.path.join(SHIM, "**", "*.c"), recursive=True):
        with open(path, encoding="utf-8", errors="replace") as f:
            done.update(re.findall(r"\bshim_(\w+)\s*\(", f.read()))
    return done


def callers():
    """(dll lower, graph name) -> {module: [function names]} for direct calls."""
    out = collections.defaultdict(lambda: collections.defaultdict(list))
    for path in sorted(glob.glob(os.path.join(ROOT, "decomp", "*", "graph.json"))):
        with open(path, encoding="utf-8") as f:
            g = json.load(f)
        mod = os.path.basename(os.path.dirname(path))
        fns = g["functions"]
        thunk_to = {a: c for a, fn in fns.items() if fn["thunk"]
                    for c in fn["calls"] if c.startswith("ext:")}
        for a, fn in fns.items():
            if fn["thunk"]:
                continue
            for c in fn["calls"]:
                c = thunk_to.get(c, c)
                if c.startswith("ext:"):
                    lib, _, n = c[4:].partition("::")
                    out[(lib.lower(), n)][mod].append(fn["n"])
    return out


def is_named(n):
    return not re.match(r"^(?:thunk_)?FUN_[0-9a-f]+$", n)


def build():
    with open(os.path.join(ROOT, "docs", "cut-line.json"), encoding="utf-8") as f:
        cut = json.load(f)
    done = shims_done()
    calls = callers()
    rows = []
    for group, entries in cut.items():
        if group.startswith("_"):
            continue
        for e in entries:
            by_mod = calls.get((e["dll"].lower(), graph_name(e["name"])), {})
            fns = {(m, n) for m, ns in by_mod.items() for n in ns}
            rows.append({
                "group": group, "dll": e["dll"], "name": e["name"], "users": e["users"],
                "state": state_of(e["name"], group, done), "family": family(e["name"], group),
                "by_mod": {m: len(set(ns)) for m, ns in sorted(by_mod.items())},
                "callers": len(fns), "named": sum(1 for _, n in fns if is_named(n)), "fns": fns,
                "slice": any(u in FIRST_SLICE for u in e["users"]),
                "note": NOTES.get(e["name"], ""),
            })
    keep = set(json.load(open(os.path.join(HERE, "classes.json"), encoding="utf-8"))["keep"])
    channels = []
    for ch, info in cut.get("_channels", {}).items():
        owner = info.get("owner")
        channels.append((ch, owner or "?", info.get("opened_by", []),
                         "in-process" if owner in keep else "stub"))
    return rows, channels


def pct(a, b):
    return f"{100.0 * a / b:.0f}%" if b else "-"


def write(rows, channels):
    states = ("stub", "trap", "host", "done")
    total = collections.Counter(r["state"] for r in rows)
    sl = [r for r in rows if r["slice"]]
    sl_total = collections.Counter(r["state"] for r in sl)
    L = ["# Census", "",
         "Generated by `tools/census.py` from `docs/cut-line.json` and `decomp/*/graph.json`;",
         "rerun it whenever shims change. Every import the keep-modules take from outside the",
         "keep set, with the functions that call it directly and its shim state:", "",
         "- **done**: `android/shim/` defines `shim_<Name>`.",
         "- **host**: Android has the same function with the same behavior (libc/libm, GLES2,",
         "  EGL), or a C operator does the job. The shim is a generated wrapper that only",
         "  translates arena pointers.",
         "- **trap**: must never be reached; the generated stub logs its name and stops.",
         "- **stub**: everything else; the generated stub logs its name once and returns 0.",
         "",
         "\"Callers\" counts functions with a direct call (thunks followed), each once per group;",
         "\"named\" is how many of them have names. The slice (the build) is " + ", ".join(f"`{m}`" for m in FIRST_SLICE) + ".",
         "", "## Summary", "",
         "| | Imports | " + " | ".join(states) + " |", "|---|---|" + "---|" * len(states),
         f"| All | {len(rows)} | " + " | ".join(str(total[s]) for s in states) + " |",
         f"| The slice | {len(sl)} | " + " | ".join(str(sl_total[s]) for s in states) + " |",
         "", "| Group | Imports | host | stub | Callers | Named callers |",
         "|---|---|---|---|---|---|"]
    groups = collections.OrderedDict()
    for r in rows:
        groups.setdefault(r["group"], []).append(r)
    for g, rs in groups.items():
        fns = set().union(*(r["fns"] for r in rs))
        c = len(fns)
        nm = sum(1 for _, n in fns if is_named(n))
        L.append(f"| {g} | {len(rs)} | {sum(r['state'] == 'host' for r in rs)} | "
                 f"{sum(r['state'] == 'stub' for r in rs)} | {c} | {nm} ({pct(nm, c)}) |")
    L += ["", "## Service channels", "",
          "Opened with `CreateFile` and driven with `DeviceIoControl`. A kept owner is routed",
          "in-process to its `XXX_IOControl`; any other channel gets a stub.", "",
          "| Channel | Owner | Opened by | Route |", "|---|---|---|---|"]
    for ch, owner, by, route in channels:
        L.append(f"| `{ch}` | {owner} | {', '.join(by)} | {route} |")
    for g, rs in groups.items():
        L += ["", f"## {g}", "", "| Import | From | State | Callers (named) | By module | Note |",
              "|---|---|---|---|---|---|"]
        for r in sorted(rs, key=lambda r: (-r["callers"], r["name"])):
            mods = ", ".join(f"{m.split('.')[0]} {n}" for m, n in r["by_mod"].items()) or "none direct"
            note = "; ".join(x for x in (r["family"], r["note"]) if x)
            name = graph_name(r["name"])
            if name != r["name"]:
                name += f" (`{r['name']}`)"
            L.append(f"| {name} | {r['dll']} | {r['state']} | {r['callers']} ({r['named']}) | "
                     f"{mods} | {note} |")
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(L) + "\n")
    return total, sl_total, len(sl)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--group")
    ap.add_argument("--state")
    ap.add_argument("--slice", action="store_true")
    a = ap.parse_args()
    rows, channels = build()
    total, sl_total, n_sl = write(rows, channels)
    print(f"{len(rows)} imports: " + ", ".join(f"{s} {total[s]}" for s in ("stub", "trap", "host", "done")))
    print(f"slice {n_sl}: " + ", ".join(f"{s} {sl_total[s]}" for s in ("stub", "trap", "host", "done")))
    print(f"channels: {sum(c[3] == 'in-process' for c in channels)} in-process, "
          f"{sum(c[3] == 'stub' for c in channels)} stub")
    print(f"wrote {os.path.relpath(OUT, ROOT)}")
    if a.group or a.state or a.slice:
        for r in rows:
            if a.group and a.group.lower() not in r["group"].lower():
                continue
            if a.state and r["state"] != a.state:
                continue
            if a.slice and not r["slice"]:
                continue
            print(f"  {r['state']:4} {r['callers']:4} {graph_name(r['name'])}  [{r['group']}]")


if __name__ == "__main__":
    main()
