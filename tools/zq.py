"""zq: query the decompiled Zune modules (naming-pass toolkit).

Reads decomp/<module>/graph.json (ZuneExportGraph), decomp/<module>/<module>.c
(ZuneExportC), names/*.csv (live name overlay, so lookups are current before a
re-export) and the rebuilt PEs.

Function references: "zmedia_serv!0x41a35d84", "zmedia_serv!FUN_41a35d84",
"CMediaQueueBase::Init", "CMediaQueueBase__Init", a bare unique name, or an address.

  zq calls    <fn> [-d N]            callees tree (follows imports and service channels)
  zq callers  <fn> [-d N]            callers tree (across modules)
  zq path     <from> <to> [-d N]     shortest call path
  zq xref     <text|0xADDR|CONST>    functions using a string, global or constant
  zq show     <fn> [--no-code] [--sites]   one function: callers, callees, tables and data
                                     that point at it, then C with live names; --sites
                                     prints each caller's line that calls it
  zq link     [module]               cross-module edges (imports, service channels)
  zq ioctl    [module|channel]       service control codes: call sites and handler cases
  zq com      [module] [--fn F]      COM objects created and interface methods called
  zq vtables  [module] [--suggest]   function-pointer tables and XUI classes
  zq twins    [--suggest]            identical functions across modules, name propagation
  zq name     <fn> <L1/../Name> [note]   add or replace a names/<module>.csv row (validated;
                                     --data names a global, --batch FILE|- reads
                                     "fn path note" lines)
  zq unname   <fn>                   remove a row (rename.ps1 resets it in Ghidra)
  zq rules    [--suggest]            certain rule-based names: API pass-through wrappers,
                                     callbacks of named code, scalar deleting destructors
  zq cases    <fn> [--any]           dispatcher switch: case -> adapter(ctx, handler) table;
                                     --any lists the calls in each case of any switch
  zq adopt    <module> [--tag T]     move suggested rows into names/<module>.csv
  zq status   [--frontier N] [--since REF]   naming coverage (module, level 1, cut-line
                                     category), names changed since a git ref, frontier
"""
import argparse
import csv
import json
import os
import re
import sys
from collections import defaultdict, deque

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pe import PE  # noqa: E402

REPO = os.path.normpath(os.path.join(HERE, ".."))
DECOMP = os.path.join(REPO, "decomp")
NAMES = os.path.join(REPO, "names")
EXTRACTED = os.path.join(REPO, "extracted")
CSV_COLS = ["module", "address", "level1", "level2", "level3", "level4", "name", "note"]
HEADER = re.compile(r"^// ([0-9a-f]{8}) (\S+)\s*$", re.M)
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
LEVEL1 = ("UI", "Library", "Media", "Services", "Platform", "Runtime")


def short(mod):
    return re.sub(r"\.(dll|exe)$", "", mod, flags=re.I)


class World:
    def __init__(self):
        self.keep = list(json.load(open(os.path.join(HERE, "classes.json")))["keep"])
        self.mods = {}          # module -> graph
        self.funcs = {}         # (module, addr) -> function record
        for m in self.keep:
            p = os.path.join(DECOMP, m, "graph.json")
            if os.path.exists(p):
                g = json.load(open(p, encoding="utf-8"))
                self.mods[m] = g
                for a, f in g["functions"].items():
                    self.funcs[(m, int(a, 16))] = f
        self._pe = {}
        self.overlay = self._load_names()
        # rows whose address isn't a function name a global (label)
        self.data_names = defaultdict(dict)
        for m, rows in self.overlay.items():
            for a in [a for a in rows if (m, a) not in self.funcs]:
                self.data_names[m][a] = rows.pop(a)
        for m in self.mods:     # older exports counted .pdata entries as data references
            pe = self.pe(m)
            pd = [(pe.image_base + s["rva"], pe.image_base + s["rva"] + s["vsize"])
                  for s in (pe.sections if pe else []) if s["name"].startswith(".pdata")]
            for (mm, _), f in self.funcs.items():
                if mm == m and f.get("drefs"):
                    f["drefs"] = [d for d in f["drefs"] if not any(lo <= int(d, 16) < hi for lo, hi in pd)]
        self.tables_of = defaultdict(list)     # key -> [(table addr, slot)]
        for m, g in self.mods.items():
            for t in g["tables"]:
                for i, e in enumerate(t["entries"]):
                    self.tables_of[(m, int(e, 16))].append((int(t["a"], 16), i))
        self._tok = {}
        self.by_lower = {m.lower(): m for m in self.mods}
        self.by_short = {short(m).lower(): m for m in self.mods}
        self._pe = {}
        self._c = {}
        self._exports = None
        self._callers = None

    # ---- names -------------------------------------------------------------
    def _load_names(self):
        out = defaultdict(dict)
        if not os.path.isdir(NAMES):
            return out
        for fn in os.listdir(NAMES):
            if not fn.endswith(".csv") or fn.endswith(".suggested.csv"):
                continue
            for row in csv.DictReader(open(os.path.join(NAMES, fn), encoding="utf-8")):
                try:
                    a = int(row["address"], 16)
                except (ValueError, TypeError):
                    continue
                levels = [row.get(f"level{i}", "") for i in range(1, 5)]
                path = "::".join([x for x in levels if x] + [row["name"]])
                out[row["module"]][a] = path
        return out

    def name(self, key):
        m, a = key
        if a in self.overlay.get(m, {}):
            return self.overlay[m][a]
        f = self.funcs.get(key)
        return f["n"] if f else f"0x{a:08x}"

    def is_named(self, key):
        m, a = key
        if a in self.overlay.get(m, {}):
            return True
        f = self.funcs.get(key)
        return bool(f) and not f["n"].startswith("FUN_") and f["src"] != "DEFAULT"

    def disp(self, key):
        return f"{short(key[0])}!{self.name(key)}"

    # ---- lookups -----------------------------------------------------------
    def module(self, s):
        s = s.lower()
        hit = self.by_lower.get(s) or self.by_short.get(s) or self.by_short.get(short(s))
        if hit:
            return hit
        pre = [m for k, m in self.by_short.items() if k.startswith(short(s))]
        return pre[0] if len(pre) == 1 else None

    def resolve(self, ref):
        mod, _, what = ref.rpartition("!")
        mods = [self.module(mod)] if mod else list(self.mods)
        if mod and not mods[0]:
            raise SystemExit(f"unknown module: {mod}")
        m = re.fullmatch(r"(?:FUN_|0x)?([0-9a-fA-F]{8})", what)
        hits = []
        for mo in mods:
            if m:
                k = (mo, int(m.group(1), 16))
                if k in self.funcs:
                    hits.append(k)
                continue
            want = what.replace("__", "::")
            for (mm, a), f in self.funcs.items():
                if mm != mo or f["ext"]:
                    continue
                n = self.name((mm, a))
                if n == want or n.split("::")[-1] == want:
                    hits.append((mm, a))
        if not hits:
            raise SystemExit(f"no function matches {ref!r}")
        if len(hits) > 1:
            exact = [k for k in hits if self.name(k) == what.replace("__", "::")]
            if len(exact) == 1:
                return exact[0]
            raise SystemExit(f"{ref!r} is ambiguous: " + ", ".join(self.disp(k) for k in hits[:12]))
        return hits[0]

    def pe(self, m):
        if m not in self._pe:
            for img in ("EXT", "NK"):
                p = os.path.join(EXTRACTED, img, "pe", m)
                if os.path.exists(p):
                    self._pe[m] = PE(p)
                    break
        return self._pe.get(m)

    def ctext(self, m):
        """{addr: C text} for a module."""
        if m not in self._c:
            p = os.path.join(DECOMP, m, m + ".c")
            text = open(p, encoding="utf-8").read() if os.path.exists(p) else ""
            parts = {}
            hs = list(HEADER.finditer(text))
            for i, h in enumerate(hs):
                end = hs[i + 1].start() if i + 1 < len(hs) else len(text)
                parts[int(h.group(1), 16)] = text[h.end():end]
            self._c[m] = parts
        return self._c[m]

    def live_c(self, m, text):
        ov = self.overlay.get(m, {})
        dv = self.data_names.get(m, {})

        def sub(mt):
            a = int(mt.group(1), 16)
            return ov[a].replace("::", "__") if a in ov else mt.group(0)

        def dsub(mt):
            a = int(mt.group(1), 16)
            return dv[a].replace("::", "__") if a in dv else mt.group(0)
        text = re.sub(r"\bFUN_([0-9a-f]{8})\b", sub, text)
        return re.sub(r"\b(?:DAT|PTR|PTR_[A-Za-z]\w*?)_([0-9a-f]{8})\b", dsub, text) if dv else text

    def token_key(self, m, tok):
        """Key for a function token in exported C: FUN_xxxxxxxx, thunk_..., or a flattened
        name (A__B__C), current or from the live overlay."""
        if not tok:
            return None
        tok = tok.removeprefix("thunk_")
        mt = re.fullmatch(r"FUN_([0-9a-f]{8})", tok)
        if mt:
            k = (m, int(mt.group(1), 16))
            return k if k in self.funcs else None
        if m not in self._tok:
            idx = {}
            for (mm, a), f in self.funcs.items():
                if mm == m and not f["ext"]:
                    idx[f["n"].replace("::", "__")] = a
            for a, path in self.overlay.get(m, {}).items():
                idx[path.replace("::", "__")] = a
            self._tok[m] = idx
        a = self._tok[m].get(tok)
        return (m, a) if a is not None else None

    def ctoken(self, key):
        """Tokens that name this function in exported C (before and after a re-export)."""
        f = self.funcs[key]
        toks = {f"FUN_{key[1]:08x}", f["n"].replace("::", "__")}
        if key[1] in self.overlay.get(key[0], {}):
            toks.add(self.overlay[key[0]][key[1]].replace("::", "__"))
        return toks

    # ---- edges -------------------------------------------------------------
    def exports(self):
        """lower module name -> {export name: addr}"""
        if self._exports is None:
            self._exports = {}
            for m in self.mods:
                p = self.pe(m)
                self._exports[m.lower()] = p.export_addrs() if p else {}
        return self._exports

    def channel_owner(self):
        """'ZME' -> (module, XXX_IOControl addr) for kept services."""
        out = {}
        for m in self.mods:
            for n, a in self.exports()[m.lower()].items():
                mt = re.fullmatch(r"([A-Z0-9]{3})_IOControl", n)
                if mt:
                    out[mt.group(1)] = (m, a)
        return out

    def callees(self, key):
        """[(target, kind)]; target is a key or an 'ext:LIB::Name' string."""
        f = self.funcs.get(key)
        if not f:
            return []
        out = []
        ex = self.exports()
        for c in f["calls"]:
            if c.startswith("ext:"):
                lib, _, nm = c[4:].partition("::")
                tm = self.module(lib)
                if tm and nm in ex.get(tm.lower(), {}):
                    out.append(((tm, ex[tm.lower()][nm]), "import"))
                else:
                    out.append((c, "ext"))
            else:
                out.append(((key[0], int(c, 16)), "call"))
        owners = self.channel_owner()
        chans = {mt.group(1) for s in f["strs"] for mt in [re.fullmatch(r"([A-Z0-9]{3})\d:", s)] if mt}
        desc = self.descriptors(key[0])
        for d in f["data"]:
            v = int(d.removeprefix("fn:"), 16)
            hit = desc.get(v & ~3) or desc.get(v)
            if hit:
                chans.add(hit[0][:3])
        for c in sorted(chans):
            if c in owners:
                out.append((owners[c], "channel"))
            else:
                out.append((f"ext:{c}0: (stub channel)", "channel"))
        return out

    def descriptors(self, m):
        """{addr inside a service-client descriptor: (channel name, descriptor addr, service id)}.
        A descriptor is 16-24 bytes in .data: name pointer ("ZME0:"), service id (0x200 media,
        0x202 config, 0x203 credentials, 0x204 audio manager, 0x205 network, 0x206 content,
        0x208 HUD), 0, then a callback and/or cached handle. Functions reference any field."""
        if not hasattr(self, "_desc"):
            self._desc = {}
        if m not in self._desc:
            out = {}
            pe = self.pe(m)
            for s in (pe.sections if pe else []):
                if s["name"] != ".data":
                    continue
                base = pe.image_base + s["rva"]
                blob = pe.read(s["rva"], s["vsize"])
                for off in range(0, len(blob) - 24, 4):
                    ptr = int.from_bytes(blob[off:off + 4], "little")
                    if not (pe.image_base <= ptr < pe.image_base + 0x1000000):
                        continue
                    name = wstr_at(pe, ptr, 8)
                    cid = int.from_bytes(blob[off + 4:off + 8], "little")
                    zero = int.from_bytes(blob[off + 8:off + 12], "little")
                    # name pointer, service id 0x200-0x2ff, 0, then 1-3 more words (16-24 bytes)
                    if re.fullmatch(r"[A-Z]{3}\d:", name) and cid & ~0xFF == 0x200 and zero == 0:
                        span = 12
                        # optional callback / cached handle words; stop at anything else
                        # (e.g. the security cookie that follows one descriptor in zmedia_serv)
                        while span < 24:
                            v = int.from_bytes(blob[off + span:off + span + 4], "little")
                            if v in (0, 0xFFFFFFFF) or pe.image_base <= v < pe.image_base + 0x1000000:
                                span += 4
                            else:
                                break
                        for i in range(0, span, 4):
                            out.setdefault(base + off + i, (name, base + off, cid))
            self._desc[m] = out
        return self._desc[m]

    def callers(self, key, refs=True):
        """[(caller key, kind)]: kind "call", "import", "channel", or "ref" (the caller's code
        takes this function's address: callbacks, constructors installing a vtable entry)."""
        if self._callers is None:
            self._callers = defaultdict(list)
            for k, f in self.funcs.items():
                if f["ext"]:
                    continue
                for t, kind in self.callees(k):
                    self._callers[t].append((k, kind))
                for d in f["data"]:
                    if d.startswith("fn:"):
                        t = (k[0], int(d[3:], 16))
                        if t != k:
                            self._callers[t].append((k, "ref"))
        out = self._callers.get(key, [])
        return out if refs else [c for c in out if c[1] != "ref"]


# ---- C text helpers ------------------------------------------------------------
def call_args(text, fname):
    """[(start offset, [arg, ...])] for each call fname(...) in text."""
    out = []
    for mt in re.finditer(r"\b" + re.escape(fname) + r"\s*\(", text):
        i = mt.end()
        depth, cur, args = 1, [], []
        while i < len(text) and depth:
            ch = text[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    break
            if ch == "," and depth == 1:
                args.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
            i += 1
        args.append("".join(cur).strip())
        out.append((mt.start(), [re.sub(r"\s+", " ", a) for a in args]))
    return out


def strip_casts(e):
    prev = None
    while prev != e:
        prev = e
        e = re.sub(r"^\((?:const )?[A-Za-z_][\w ]*\**\s*\)\s*", "", e.strip())
    return e


def const(e):
    e = strip_casts(e)
    mt = re.fullmatch(r"(0x[0-9a-fA-F]+|\d+)", e)
    return int(mt.group(1), 0) if mt else None


def guid_at(pe, va):
    b = pe.va_read(va, 16)
    if len(b) < 16 or not any(b):
        return None
    d1, d2, d3 = int.from_bytes(b[0:4], "little"), int.from_bytes(b[4:6], "little"), int.from_bytes(b[6:8], "little")
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{b[8]:02x}{b[9]:02x}-" + "".join(f"{x:02x}" for x in b[10:16])


def wstr_at(pe, va, limit=128):
    b = pe.va_read(va, limit * 2)
    out = []
    for i in range(0, len(b) - 1, 2):
        c = b[i] | (b[i + 1] << 8)
        if c == 0:
            break
        out.append(chr(c))
    return "".join(out)


# ---- commands ------------------------------------------------------------------
def cmd_tree(w, args, up):
    root = w.resolve(args.fn)
    seen = set()

    def walk(k, depth, prefix, kind):
        label = w.disp(k) if isinstance(k, tuple) else k[4:]
        tag = "" if kind in ("call", None) else f" [{kind}]"
        mark = "" if not isinstance(k, tuple) or w.is_named(k) else " *"
        print(f"{prefix}{label}{tag}{mark}")
        if not isinstance(k, tuple) or depth >= args.depth or k in seen:
            return
        seen.add(k)
        nxt = w.callers(k) if up else w.callees(k)
        if not up and not args.ext:
            nxt = [(t, kd) for t, kd in nxt if isinstance(t, tuple)] + \
                  ([("ext:(+%d system calls)" % sum(1 for t, _ in nxt if not isinstance(t, tuple)), "ext")]
                   if any(not isinstance(t, tuple) for t, _ in nxt) else [])
        for t, kd in sorted(set(nxt), key=lambda x: str(x[0])):
            walk(t, depth + 1, prefix + "  ", kd)
    walk(root, 0, "", None)
    print("\n(* = unnamed)")


def cmd_path(w, args):
    a, b = w.resolve(args.src), w.resolve(args.dst)
    prev = {a: None}
    q = deque([(a, 0)])
    while q:
        k, d = q.popleft()
        if k == b:
            chain = []
            while k:
                chain.append(k)
                k = prev[k]
            print(" -> ".join(w.disp(x) for x in reversed(chain)))
            return
        if d >= args.depth:
            continue
        for t, _ in w.callees(k):
            if isinstance(t, tuple) and t not in prev:
                prev[t] = k
                q.append((t, d + 1))
    print(f"no path within depth {args.depth}")


def cmd_xref(w, args):
    q = args.query
    hits = []
    addr = int(q, 16) if re.fullmatch(r"0x[0-9a-fA-F]+", q) else None
    for k, f in w.funcs.items():
        if f["ext"]:
            continue
        why = [s for s in f["strs"] if q.lower() in s.lower()]
        if addr is not None:
            why += [d for d in f["data"] if int(d.removeprefix("fn:"), 16) == addr]
        if why:
            hits.append((k, why))
    if addr is not None or re.fullmatch(r"\d+", q):
        lit = q.lower()
        for m in w.mods:
            for a, text in w.ctext(m).items():
                if re.search(r"\b" + re.escape(lit) + r"\b", text.lower()) and (m, a) not in dict(hits):
                    hits.append(((m, a), [f"constant {q} in C"]))
    for k, why in sorted(hits):
        print(f"{w.disp(k):60} {'; '.join(sorted(set(why)))[:110]}")
    print(f"{len(hits)} functions")


def cmd_show(w, args):
    k = w.resolve(args.fn)
    f = w.funcs[k]
    print(f"{w.disp(k)}  @0x{k[1]:08x}  size={f['size']}  source={f['src']}  hash={f['hash']}")
    cs = w.callers(k)
    print(f"callers ({len(cs)}): " + ", ".join(sorted({w.disp(c) + ('' if kd == 'call' else f'[{kd}]') for c, kd in cs}))[:600])
    ce = w.callees(k)
    print("callees: " + ", ".join(sorted({(w.disp(t) if isinstance(t, tuple) else t[4:]) for t, _ in ce}))[:900])
    if f["strs"]:
        print("strings: " + " | ".join(f["strs"])[:600])
    if f["icalls"]:
        print(f"indirect calls: {len(f['icalls'])}")
    tabs = w.tables_of.get(k, [])
    if tabs:
        print("in tables: " + ", ".join(f"0x{t:08x} slot {i}" for t, i in tabs[:8])
              + (f" (+{len(tabs) - 8})" if len(tabs) > 8 else ""))
    loose = [d for d in f.get("drefs", []) if not any(int(d, 16) == t + 4 * i for t, i in tabs)]
    if loose:
        print("pointed to by data: " + ", ".join(loose[:8]))
    if args.sites:
        toks = w.ctoken(k)
        pat = re.compile(r"\b(?:" + "|".join(re.escape(t) for t in toks) + r")\b")
        for c, kd in sorted(set(cs)):
            if c[0] != k[0]:
                continue
            for line in w.ctext(c[0]).get(c[1], "").splitlines():
                if pat.search(line):
                    print(f"  {w.disp(c):44} {w.live_c(c[0], line.strip())[:150]}")
    if not args.no_code:
        print(w.live_c(k[0], w.ctext(k[0]).get(k[1], "(no C: thunk or external)")))


def cmd_link(w, args):
    mods = [w.module(args.module)] if args.module else list(w.mods)
    edges = defaultdict(set)
    for k, f in w.funcs.items():
        if k[0] not in mods or f["ext"]:
            continue
        for t, kind in w.callees(k):
            if isinstance(t, tuple) and t[0] != k[0]:
                edges[(k[0], t[0], kind)].add(t)
    for (a, b, kind), ts in sorted(edges.items()):
        print(f"{short(a):14} -> {short(b):14} [{kind}] {len(ts)} targets: "
              + ", ".join(sorted(w.name(t) for t in ts))[:160])


def ioctl_table(w):
    """[(module, caller addr, code, how)], {channel prefix: {code: [(handler key, first callee)]}}"""
    sites = []
    wrappers = {}  # (module, fname) -> arg index holding the code
    for m in w.mods:
        for a, text in w.ctext(m).items():
            for _, args in call_args(text, "DeviceIoControl"):
                if len(args) < 2:
                    continue
                c = const(args[1])
                if c is not None:
                    sites.append((m, a, c, "direct"))
                else:
                    pm = re.fullmatch(r"param_(\d+)", strip_casts(args[1]))
                    if pm:
                        wrappers[(m, w.name((m, a)).replace("::", "__"))] = int(pm.group(1)) - 1
    for _ in range(3):      # wrappers of wrappers
        new = {}
        for (wm, wn), idx in list(wrappers.items()):
            for m in w.mods:
                for a, text in w.ctext(m).items():
                    for _, args in call_args(w.live_c(m, text), wn):
                        if idx < len(args):
                            c = const(args[idx])
                            if c is not None:
                                sites.append((m, a, c, f"via {short(wm)}!{wn}"))
                            else:
                                pm = re.fullmatch(r"param_(\d+)", strip_casts(args[idx]))
                                if pm:
                                    new[(m, w.name((m, a)).replace("::", "__"))] = int(pm.group(1)) - 1
        new = {k: v for k, v in new.items() if k not in wrappers}
        if not new:
            break
        wrappers.update(new)
    handlers = {}
    for pre, (m, a) in w.channel_owner().items():
        cases = {}
        frontier = [(m, a)]
        seen = set()
        for _ in range(3):
            nxt = []
            for k in frontier:
                if k in seen:
                    continue
                seen.add(k)
                text = w.ctext(k[0]).get(k[1], "")
                labels = list(re.finditer(r"case (0x[0-9a-f]+|\d+):|param_\d+ == (0x[0-9a-f]+)\b", text))
                for i, lm in enumerate(labels):
                    code = int(lm.group(1) or lm.group(2), 0)
                    end = labels[i + 1].start() if i + 1 < len(labels) else len(text)
                    body = text[lm.end():end]
                    callee = re.search(r"\b((?:FUN_[0-9a-f]{8})|[A-Z][A-Za-z0-9_]+)\s*\(", body)
                    cases.setdefault(code, []).append((k, callee.group(1) if callee else ""))
                nxt += [t for t, kd in w.callees(k) if isinstance(t, tuple) and t[0] == m]
            frontier = nxt
        handlers[pre] = cases
    return sites, handlers


def cmd_ioctl(w, args):
    sites, handlers = ioctl_table(w)
    filt = (args.target or "").upper().rstrip(":0")
    by_code = defaultdict(list)
    for m, a, c, how in sites:
        by_code[c].append((m, a, how))
    for pre, cases in sorted(handlers.items()):
        if filt and filt not in (pre, short(w.channel_owner()[pre][0]).upper()):
            continue
        print(f"== {pre}0: ({short(w.channel_owner()[pre][0])}) {len(cases)} handler cases")
        for code in sorted(cases):
            hs = ", ".join(sorted({f"{w.disp(k)}->{c}" for k, c in cases[code]}))
            callers = ", ".join(sorted({f"{short(m)}!{w.name((m, a))}" for m, a, _ in by_code.get(code, [])}))
            print(f"  0x{code:08x}  handler: {hs[:90]}")
            if callers:
                print(f"              called by: {callers[:150]}")
    if not filt:
        handled = {c for cs in handlers.values() for c in cs}
        orphan = sorted({c for _, _, c, _ in sites if c not in handled})
        print(f"\ncodes sent to channels without a kept handler (stub targets): "
              + ", ".join(f"0x{c:x}" for c in orphan))


def com_report(w, m, only=None):
    kb = json.load(open(os.path.join(EXTRACTED, "comkb.json")))
    guids, methods = kb["guids"], kb["methods"]
    pe = w.pe(m)
    res = []
    fields = {}     # "+N" -> interface, from objects stored in a this-field anywhere in the module
    for _pass in (0, 1):
        res = _com_pass(w, m, only, guids, methods, pe, fields, _pass)
    return res


def _com_pass(w, m, only, guids, methods, pe, fields, final):
    res = []
    for a, text in w.ctext(m).items():
        if only and a != only:
            continue
        objs = {}   # normalized expression -> interface
        created = []

        def gname(expr):
            mt = re.search(r"(?:DAT|PTR|IID|GUID|CLSID)_([0-9a-f]{8})", expr)
            if not mt:
                return None, None
            g = guid_at(pe, int(mt.group(1), 16))
            return g, guids.get(g, g)

        def norm(expr):
            e = strip_casts(expr).lstrip("&")
            e = re.sub(r"\(int\)", "", e)
            mt = re.fullmatch(r"\(?\s*(\w+)\s*\+\s*(0x[0-9a-f]+|\d+)\s*\)?", e)
            if mt:
                return f"{mt.group(1)}+{int(mt.group(2), 0)}"
            mt = re.fullmatch(r"(\w+)\[(0x[0-9a-f]+|\d+)\]", e)
            if mt:
                return f"{mt.group(1)}+{int(mt.group(2), 0) * 4}"
            return re.sub(r"\s+", "", e)

        for _, args in call_args(text, "CoCreateInstance"):
            if len(args) >= 5:
                _, clsid = gname(args[0])
                _, iid = gname(args[3])
                created.append((clsid, iid))
                if iid:
                    objs[norm(args[4])] = iid.removeprefix("IID_")
        # QueryInterface: (**(code **)*X)(X, &IID, &out)
        for mt in re.finditer(r"\(\*\*\(code \*\*\)\*([^)]+?)\)\(([^;]*?)\);", text):
            parts = [p.strip() for p in mt.group(2).split(",")]
            if len(parts) >= 3:
                _, iid = gname(parts[1])
                if iid:
                    objs[norm(parts[2])] = iid.removeprefix("IID_")
        for o, iface in objs.items():
            fm = re.fullmatch(r"param_1\+(\d+)", o)
            if fm and not final:
                fields.setdefault("+" + fm.group(1), iface)
        calls = []
        for mt in re.finditer(r"\(\*\*\(code \*\*\)\(\*(?:\(int \*\))?([^+]+?) \+ (0x[0-9a-f]+|\d+)\)\)", text):
            off = int(mt.group(2), 0)
            obj = norm(mt.group(1).strip("()* "))
            obj = re.sub(r"^\*?\(?int \*\*?\)?", "", obj)
            iface = objs.get(obj) or objs.get(norm(mt.group(1)))
            if not iface:
                fm = re.search(r"param_1\s*\+\s*(0x[0-9a-f]+|\d+)|param_1\[(0x[0-9a-f]+|\d+)\]", mt.group(1))
                if fm:
                    n = int(fm.group(1), 0) if fm.group(1) else int(fm.group(2), 0) * 4
                    if f"+{n}" in fields:
                        iface = "~" + fields[f"+{n}"]
            meth = None
            bare = (iface or "").lstrip("~")
            if bare in methods and off // 4 < len(methods[bare]):
                meth = f"{iface}::{methods[bare][off // 4]}"
            calls.append((off, obj, meth))
        if created or any(c[2] for c in calls):
            res.append(((m, a), created, calls))
    return res


def cmd_com(w, args):
    mods = [w.module(args.module)] if args.module else list(w.mods)
    only = w.resolve(args.fn) if args.fn else None
    total = resolved = 0
    for m in mods:
        if only and only[0] != m:
            continue
        for k, created, calls in com_report(w, m, only[1] if only else None):
            print(w.disp(k))
            for clsid, iid in created:
                print(f"    creates {clsid} as {iid}")
            for off, obj, meth in calls:
                total += 1
                resolved += bool(meth)
                if meth or only:
                    print(f"    {obj}->vtbl+0x{off:x}: {meth or '?'}")
    print(f"\nresolved {resolved} of {total} interface calls in functions that create or query COM objects")


def xui_classes(w, m):
    """[(class name, base, register key, {slot: addr}, unregister key)]"""
    pe = w.pe(m)
    out = []
    texts = w.ctext(m)
    unreg = {}
    for a, text in texts.items():
        for _, args in call_args(text, "XuiUnregisterClass"):
            mt = re.fullmatch(r'L"([^"]+)"', args[0]) if args else None
            if mt:
                unreg[mt.group(1)] = (m, a)
    def wide(expr):
        sm = re.fullmatch(r'L"([^"]+)"', expr)
        if sm:
            return sm.group(1)
        dm = re.search(r"DAT_([0-9a-f]{8})", expr)
        return wstr_at(pe, int.from_bytes(pe.va_read(int(dm.group(1), 16), 4), "little")) if dm else ""

    done = set()
    for a, text in texts.items():
        # A class record (XUIClass, 0x28 bytes) built on the stack and passed by address:
        # to XuiRegisterClass (the shell), or to xuidll's internal register helper, which
        # also takes the property table. Fields: name, base name, ..., ObjectProc at 0x10,
        # CreateInstance at 0x14, DestroyInstance at 0x18.
        for cm in re.finditer(r"\b([A-Za-z_]\w*)\s*\(\s*&local_([0-9a-f]+)\b", text):
            base = int(cm.group(2), 16)
            fields = {}
            for am in re.finditer(r"\blocal_([0-9a-f]+) = ([^;]+);", text):
                off = base - int(am.group(1), 16)
                if 0 <= off < 0x28:
                    fields[off] = am.group(2).strip()
            name = wide(fields.get(0, ""))
            basecls = wide(fields.get(4, ""))
            if not name or not (cm.group(1) == "XuiRegisterClass" or basecls):
                continue
            slots = {}
            for off, role in ((0x10, "ObjectProc"), (0x14, "CreateInstance"), (0x18, "DestroyInstance")):
                for tok in re.findall(r"\b(FUN_[0-9a-f]{8}|[A-Za-z_]\w*__\w+)\b", fields.get(off, "")):
                    k = w.token_key(m, tok)
                    if k:
                        slots[role] = k[1]
                        break
            if not slots or (name, a) in done:
                continue
            done.add((name, a))
            out.append((name, basecls, (m, a), slots, unreg.get(name)))
    return out


# XUI C++ element vtable slots whose role is known: ObjectProc forwards every message to
# slot 0, and DestroyInstance calls slot 3.
SLOT_ROLES = {0: "ProcessMessage", 3: "DeleteThis"}


def cmd_vtables(w, args):
    mods = [w.module(args.module)] if args.module else list(w.mods)
    sugg = defaultdict(list)
    for m in mods:
        g = w.mods[m]
        classes = xui_classes(w, m)
        if classes:
            print(f"== {short(m)}: {len(classes)} XUI classes")
        for name, base, reg, slots, ur in classes:
            print(f"  {name}  (base {base or '?'})  register={w.disp(reg)}"
                  + "".join(f"  {r}=0x{a:08x}" for r, a in slots.items())
                  + (f"  unregister={w.disp(ur)}" if ur else ""))
            note = f"XUI class {name}, base {base or '?'}"
            sugg[m].append((reg[1], ["UI", name], "Register", note))
            if ur:
                sugg[m].append((ur[1], ["UI", name], "Unregister", note))
            for role, a in slots.items():
                sugg[m].append((a, ["UI", name], role, note))
            ci = slots.get("CreateInstance")
            if ci:
                # the constructor is CreateInstance's own callee: not an export (XuiAlloc)
                # and not a utility called from all over
                ctor = [t for t, kd in w.callees((m, ci)) if isinstance(t, tuple) and t[0] == m
                        and not w.name(t).startswith("operator") and w.funcs[t]["src"] != "IMPORTED"
                        and len(w.callers(t, refs=False)) <= 5]
                if ctor:
                    sugg[m].append((ctor[0][1], ["UI", name], "Constructor", note + " (called from CreateInstance)"))
                    for t in g["tables"]:
                        if f"0x{ctor[0][1]:08x}" in t["refs"]:
                            print(f"      vtable 0x{t['a'][2:]} ({len(t['entries'])} slots) set by its constructor")
                            for i, e in enumerate(t["entries"]):
                                ek = (m, int(e, 16))
                                if not w.is_named(ek):
                                    role = SLOT_ROLES.get(i, f"Virtual{i:02d}")
                                    sugg[m].append((ek[1], ["UI", name], role,
                                                    note + f", vtable 0x{t['a'][2:]} slot {i}"))
        if not args.xui_only:
            print(f"== {short(m)}: {len(g['tables'])} function-pointer tables")
            for t in g["tables"][: args.limit]:
                refs = ", ".join(w.name((m, int(r, 16))) for r in t["refs"][:4])
                ents = ", ".join(w.name((m, int(e, 16))) for e in t["entries"][:6])
                print(f"  0x{t['a'][2:]}  {len(t['entries'])} slots  set by: {refs or '?'}  [{ents}{', ...' if len(t['entries']) > 6 else ''}]")
    if args.suggest:
        # A function assigned to several classes is shared code: name it once, under the
        # classes' common base when they all have one, otherwise under UI::Shared.
        bases = {}
        for m in mods:
            for name, base, *_ in xui_classes(w, m):
                bases[name] = base
        for m, rows in sugg.items():
            by_addr = defaultdict(list)
            for r in rows:
                by_addr[r[0]].append(r)
            merged = []
            for a, rs in by_addr.items():
                owners = {r[1][1] for r in rs}
                if len(owners) == 1:
                    merged.append(rs[0])
                    continue
                common = {bases.get(o, "") for o in owners}
                base = common.pop() if len(common) == 1 and "" not in common else ""
                roles = sorted({r[2] for r in rs})
                role = roles[0] if len(roles) == 1 else f"SharedSlot_{a:08x}"
                virtual = all(r[2] in SLOT_ROLES.values() or r[2].startswith("Virtual") for r in rs)
                if base and (virtual or base in owners):
                    # an inherited vtable slot, or the base class's own record function
                    path = ["UI", base]
                elif len(owners) <= 3:
                    path, role = ["UI", "Shared"], role + "_" + "_".join(sorted(owners))
                else:
                    path = ["UI", "Shared"]
                merged.append((a, path, role,
                               f"shared by {len(owners)} XUI classes ({', '.join(sorted(owners)[:6])}"
                               + (", ...)" if len(owners) > 6 else ")")))
            sugg[m] = merged
        write_suggestions(w, sugg, "vtables")


def cmd_twins(w, args):
    groups = defaultdict(list)
    for k, f in w.funcs.items():
        if f["hash"] and not f["ext"] and not f["thunk"] and int(f["hash"].split(":")[1]) >= args.min:
            groups[f["hash"]].append(k)
    multi = {h: ks for h, ks in groups.items() if len({k[0] for k in ks}) > 1}
    sugg = defaultdict(list)
    named_groups = 0
    for h, ks in sorted(multi.items(), key=lambda x: -len(x[1])):
        named = [k for k in ks if w.is_named(k)]
        # Only spread names where each module has one copy and the copies agree on system
        # calls and strings; templated code that differs only in data stays out.
        per_mod = defaultdict(int)
        for k in ks:
            per_mod[k[0]] += 1
        sig = {(tuple(sorted(c for c in w.funcs[k]["calls"] if c.startswith("ext:"))),
                tuple(sorted(w.funcs[k]["strs"]))) for k in ks}
        if named and max(per_mod.values()) == 1 and len(sig) == 1:
            named_groups += 1
            src = named[0]
            path = w.name(src).split("::")
            for k in ks:
                if not w.is_named(k):
                    sugg[k[0]].append((k[1], path[:-1][:4], path[-1], f"twin of {w.disp(src)}"))
        if args.verbose:
            print(f"{h}  " + ", ".join(w.disp(k) for k in ks))
    print(f"{len(multi)} groups of identical functions across modules; {named_groups} have a name to spread; "
          f"{sum(len(v) for v in sugg.values())} suggestions")
    if args.suggest:
        write_suggestions(w, sugg, "twins")


def write_suggestions(w, sugg, tag):
    for m, rows in sugg.items():
        p = os.path.join(NAMES, f"{m}.suggested.csv")
        existing = []
        if os.path.exists(p):
            existing = [r for r in csv.DictReader(open(p, encoding="utf-8")) if f"[{tag}]" not in r["note"]]
        seen = {int(r["address"], 16) for r in existing}
        for a, levels, name, note in rows:
            if a in seen:
                continue
            seen.add(a)
            lv = (levels + ["", "", "", ""])[:4]
            existing.append(dict(module=m, address=f"0x{a:08x}", level1=lv[0], level2=lv[1], level3=lv[2],
                                 level4=lv[3], name=name, note=f"[{tag}] {note}"))
        with open(p, "w", newline="", encoding="utf-8") as fh:
            wr = csv.DictWriter(fh, CSV_COLS)
            wr.writeheader()
            wr.writerows(sorted(existing, key=lambda r: int(r["address"], 16)))
        print(f"wrote {p} ({len(existing)} rows)")


def add_name(w, key, path, note):
    parts = [p for p in re.split(r"::|/", path) if p != ""]
    if len(parts) < 1 or len(parts) > 5:
        raise SystemExit("need 1 to 4 levels plus a name, e.g. Media/Playback/Queue/Shuffle")
    for p in parts:
        if not IDENT.match(p) or "__" in p:
            raise SystemExit(f"not a valid identifier (or contains __): {p!r}")
    if len(parts) > 1 and parts[0] not in LEVEL1:
        raise SystemExit(f"level 1 must be one of {', '.join(LEVEL1)} (got {parts[0]!r})")
    m, a = key
    p = os.path.join(NAMES, f"{m}.csv")
    rows = list(csv.DictReader(open(p, encoding="utf-8"))) if os.path.exists(p) else []
    full = "::".join(parts)
    for r in rows:
        lv = [r[f"level{i}"] for i in range(1, 5)]
        if "::".join([x for x in lv if x] + [r["name"]]) == full and int(r["address"], 16) != a:
            raise SystemExit(f"{full} is already used by {r['address']}")
    rows = [r for r in rows if int(r["address"], 16) != a]
    lv = (parts[:-1] + ["", "", "", ""])[:4]
    rows.append(dict(module=m, address=f"0x{a:08x}", level1=lv[0], level2=lv[1], level3=lv[2], level4=lv[3],
                     name=parts[-1], note=note or ""))
    with open(p, "w", newline="", encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, CSV_COLS)
        wr.writeheader()
        wr.writerows(sorted(rows, key=lambda r: int(r["address"], 16)))


def resolve_data(w, ref):
    """module!0xADDR for a global (not a function) inside the module's image."""
    mod, _, what = ref.rpartition("!")
    m = w.module(mod) if mod else None
    mt = re.fullmatch(r"(?:DAT_|PTR_\w*?_|0x)?([0-9a-fA-F]{8})", what)
    if not m or not mt:
        raise SystemExit("--data needs module!0xADDR (or module!DAT_xxxxxxxx)")
    a = int(mt.group(1), 16)
    pe = w.pe(m)
    if not pe or not any(pe.image_base + s["rva"] <= a < pe.image_base + s["rva"] + s["vsize"] for s in pe.sections):
        raise SystemExit(f"0x{a:08x} is not inside {m}")
    if (m, a) in w.funcs:
        raise SystemExit(f"0x{a:08x} is a function; drop --data")
    return (m, a)


def cmd_name(w, args):
    if args.batch:
        src = sys.stdin if args.batch == "-" else open(args.batch, encoding="utf-8")
        n = 0
        for line in src:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 2)
            if len(parts) < 2:
                raise SystemExit(f"bad batch line: {line!r}")
            data = parts[0].startswith("data:")
            ref = parts[0].removeprefix("data:")
            k = resolve_data(w, ref) if data else w.resolve(ref)
            add_name(w, k, parts[1], parts[2] if len(parts) > 2 else "")
            n += 1
        print(f"{n} names written (run tools/rename.ps1 to re-export)")
        return
    if not args.fn or not args.path:
        raise SystemExit("zq name <fn> <L1/../Name> [note]  (or --batch FILE)")
    k = resolve_data(w, args.fn) if args.data else w.resolve(args.fn)
    add_name(w, k, args.path, args.note)
    print(f"{short(k[0])}!0x{k[1]:08x} -> {args.path}  (names/{k[0]}.csv; run tools/rename.ps1 to re-export)")


def cmd_unname(w, args):
    k = resolve_data(w, args.fn) if args.data else w.resolve(args.fn)
    p = os.path.join(NAMES, f"{k[0]}.csv")
    rows = list(csv.DictReader(open(p, encoding="utf-8"))) if os.path.exists(p) else []
    keep = [r for r in rows if int(r["address"], 16) != k[1]]
    if len(keep) == len(rows):
        raise SystemExit(f"no row for {short(k[0])}!0x{k[1]:08x}")
    with open(p, "w", newline="", encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, CSV_COLS)
        wr.writeheader()
        wr.writerows(keep)
    print(f"removed {short(k[0])}!0x{k[1]:08x} (rename.ps1 resets the name in Ghidra)")


# ---- rules: names that follow from the code's shape alone ----------------------------
# Cut-line category -> (level 1, level 2) for API pass-through wrappers.
AREA = {
    "strings, locale and text": ("Platform", "Text"), "graphics: OpenGL ES 2.0": ("Platform", "Gles"),
    "windows and messages (GWES)": ("Platform", "Windows"), "math and C runtime": ("Runtime", "Crt"),
    "threads and sync": ("Platform", "Sync"), "files and storage": ("Platform", "Files"),
    "memory": ("Platform", "Memory"), "2D GDI": ("Platform", "Gdi"), "time": ("Platform", "Time"),
    "graphics: EGL": ("Platform", "Egl"), "modules and processes": ("Platform", "Modules"),
    "audio": ("Platform", "Audio"), "storage partitions": ("Platform", "Storage"),
    "caller buffers (IPC marshalling)": ("Platform", "CallerBuffers"), "crypto and hashing": ("Platform", "Crypto"),
    "registry": ("Platform", "Registry"), "DRM": ("Platform", "Drm"), "message queues (IPC)": ("Platform", "MsgQueue"),
    "COM": ("Platform", "Com"), "graphics: compositor windows": ("Platform", "Compositor"),
    "power and battery": ("Platform", "Power"), "device and service I/O": ("Platform", "Devices"),
    "accessories": ("Platform", "Accessories"), "debug and logging": ("Platform", "Debug"),
    "network and HTTP": ("Platform", "Network"), "DirectX Media Objects": ("Platform", "Dmo"),
}
# API -> (argument index holding a function pointer, role). The callback is named under the
# namespace of the (named) function that passes it.
CALLBACK_ARGS = {"CreateThread": (2, "ThreadProc"), "SetTimer": (3, "TimerProc"), "qsort": (3, "Compare"),
                 "bsearch": (4, "Compare"), "EnumWindows": (0, "EnumWindowsProc"), "atexit": (0, "AtExit")}
# API -> (struct argument index, field offset, role): WNDCLASSW.lpfnWndProc.
CALLBACK_FIELDS = {"RegisterClassW": (0, 4, "WindowProc")}
STUB_NAMES = {0: "ReturnZero", 1: "ReturnOne", 0xFFFFFFFF: "ReturnMinusOne", 0x80004001: "ReturnENotImpl",
              0x80004002: "ReturnENoInterface", 0x80004005: "ReturnEFail", 0x80070057: "ReturnEInvalidArg",
              0x8007000E: "ReturnEOutOfMemory"}
SEH_FILTERS = {1: "FilterExecuteHandler", 0: "FilterContinueSearch", 0xFFFFFFFF: "FilterContinueExecution"}


def seh_scopes(w, key):
    """[(guarded function key, begin, end)] when every data word pointing at this function
    is the HandlerAddress of a one-record C_SCOPE_TABLE: {Count=1, Begin, End, Handler,
    JumpTarget}, with Begin < End <= JumpTarget inside the module's code."""
    pe = w.pe(key[0])
    drefs = w.funcs[key].get("drefs", [])
    if not pe or not drefs or w.tables_of.get(key):
        return []
    out = []
    for d in drefs:
        a = int(d, 16)
        cnt, begin, end, jump = (int.from_bytes(pe.va_read(a + o, 4), "little") for o in (-12, -8, -4, 4))
        if not (cnt == 1 and pe.image_base <= begin < end <= jump < pe.image_base + 0x1000000):
            return []
        owner = max((fk for fk in w.funcs if fk[0] == key[0] and fk[1] <= begin), default=None, key=lambda x: x[1])
        out.append((owner, begin, end))
    return out


DECL = re.compile(r"^[A-Za-z_][\w ]*?\**\s*\**\w+(?:\s*\[\w+\])?;$")


def split_fn(text):
    """(return type + name line, [param names], [statements]) of one exported function."""
    i, j = text.find("{"), text.rfind("}")
    if i < 0 or j < 0:
        return "", [], []
    head = text[:i]
    pm = re.search(r"\(([^()]*)\)\s*$", head.strip())
    params = []
    if pm and pm.group(1).strip() not in ("", "void"):
        for p in pm.group(1).split(","):
            idm = re.search(r"(\w+)\s*(?:\[\w*\])?\s*$", p.strip())
            params.append(idm.group(1) if idm else p.strip())
    stmts = [ln.strip() for ln in text[i + 1:j].splitlines() if ln.strip()]
    stmts = [s for s in stmts if s.startswith("return") or not DECL.match(s)]
    return head, params, stmts


def no_casts(e):
    # a cast is a parenthesized type not preceded by a name (that would be a call)
    e = re.sub(r"(?<![\w\])])\((?:const )?(?:unsigned )?[A-Za-z_]\w*(?: \*+|\*+)?\)", "", e)
    return re.sub(r"\s+", " ", e).strip()


def cmd_rules(w, args):
    cut = json.load(open(os.path.join(REPO, "docs", "cut-line.json")))
    cat_of = {str(it["name"]): cat for cat, items in cut.items() if not cat.startswith("_") for it in items}
    sugg = defaultdict(list)
    seen = set()
    counts = defaultdict(lambda: [0, 0])     # rule -> [matches, suggested]

    def add(rule, k, levels, name, note, ok=True):
        counts[rule][0] += 1
        if args.verbose:
            print(f"  [{rule}] {w.disp(k):44} -> {'::'.join(levels + [name]) if ok else '(left unnamed) ' + note}")
        if ok and k not in seen and not w.is_named(k):
            seen.add(k)
            counts[rule][1] += 1
            sugg[k[0]].append((k[1], levels, name, f"{note}"))

    for k, f in w.funcs.items():
        if f["ext"] or f["thunk"] or w.is_named(k):
            continue
        text = w.ctext(k[0]).get(k[1], "")
        head, params, st = split_fn(text)
        # 1. Pass-through wrapper: the whole body is one system call taking exactly this
        #    function's parameters in order, returning its result or nothing.
        if len(f["calls"]) == 1 and f["calls"][0].startswith("ext:") and not f["icalls"] and not f["strs"]:
            lib, _, api = f["calls"][0][4:].partition("::")
            body = " ".join(no_casts(s) for s in st)
            mt = re.fullmatch(r"(?:return )?" + re.escape(api) + r"\((.*)\);(?: return;)?", body)
            if mt:
                got = [a.strip() for a in mt.group(1).split(",")] if mt.group(1).strip() else []
                if got == params:
                    area = AREA.get(cat_of.get(api)) or (("UI", "Xui") if lib.upper() == "XUIDLL.DLL" else None)
                    if area and IDENT.match(api):
                        add("wrapper", k, list(area), api, f"passes its arguments straight to {lib}::{api}")
                    else:
                        add("wrapper", k, [], api, f"wrapper of {lib}::{api}, no area for it", ok=False)
        # 2. Scalar deleting destructor: dtor(this); if (flags & 1) operator delete(this); return this;
        body = " ".join(no_casts(s) for s in st)
        mt = re.fullmatch(r"(\w+)\(param_1\); if \(\(param_2 & 1\) != 0\) \{ operator_delete\(param_1\); \} "
                          r"return param_1;", body)
        if mt:
            d = w.token_key(k[0], mt.group(1))
            if d and w.is_named(d) and "::" in w.name(d):
                ns = w.name(d).split("::")[:-1]
                add("deleting-dtor", k, ns, "ScalarDeletingDestructor",
                    f"calls {w.name(d)} then operator delete when flags & 1")
            else:
                add("deleting-dtor", k, [], "", f"destructor {mt.group(1)} is unnamed", ok=False)
        # 3. Stubs: the whole body returns a constant (or nothing). Identical-code folding
        #    makes one such function serve many unrelated methods, so the behavior is
        #    the only name it can carry.
        if not f["calls"] and not f["icalls"]:
            sm = re.fullmatch(r"return(?: (-?0x[0-9a-f]+|-?\d+|param_1))?;", body)
            if sm:
                v = sm.group(1)
                if v is None:
                    nm = "Nop"
                elif v == "param_1":
                    nm = "ReturnFirstArg"
                else:
                    n = int(v, 0) & 0xFFFFFFFF
                    nm = STUB_NAMES.get(n, f"Return_{n:x}")
                scopes = seh_scopes(w, k)
                if scopes and v is not None and v != "param_1" and (int(v, 0) & 0xFFFFFFFF) in SEH_FILTERS:
                    # an __except filter expression: HandlerAddress of C_SCOPE_TABLE records
                    owner = w.disp(scopes[0][0]) if scopes[0][0] else "?"
                    add("seh-filter", k, ["Runtime", "Seh"], SEH_FILTERS[int(v, 0) & 0xFFFFFFFF],
                        f"__except filter ({body}) for {len(scopes)} scope record(s); first guards "
                        f"0x{scopes[0][1]:08x}-0x{scopes[0][2]:08x} in {owner}")
                else:
                    add("stub", k, ["Runtime", "Stub"], nm,
                        f"whole body: {body}; in {len(w.tables_of.get(k, []))} tables")
        # 4. Callbacks this function passes to a system API, named under its namespace.
        for api, (idx, role) in CALLBACK_ARGS.items():
            for _, cargs in call_args(text, api):
                if idx < len(cargs):
                    toks = re.findall(r"\b(FUN_[0-9a-f]{8}|[A-Za-z_]\w*__\w+)\b", cargs[idx])
                    cb = w.token_key(k[0], toks[0]) if toks else None
                    if cb:
                        add("callback", cb, [], role, f"passed to {api} by unnamed {w.disp(k)}", ok=False)
        for api, (idx, off, role) in CALLBACK_FIELDS.items():
            for _, cargs in call_args(text, api):
                sm = re.fullmatch(r"&local_([0-9a-f]+)", cargs[idx]) if idx < len(cargs) else None
                if sm:
                    for am in re.finditer(r"\blocal_([0-9a-f]+) = ([^;]+);", text):
                        if int(sm.group(1), 16) - int(am.group(1), 16) == off:
                            toks = re.findall(r"\b(FUN_[0-9a-f]{8}|[A-Za-z_]\w*__\w+)\b", am.group(2))
                            cb = w.token_key(k[0], toks[0]) if toks else None
                            if cb:
                                add("callback", cb, [], role, f"{api} window procedure, set by unnamed {w.disp(k)}", ok=False)
    # Callbacks passed by named functions (the loop above only visits unnamed ones).
    for k, f in w.funcs.items():
        if f["ext"] or f["thunk"] or not w.is_named(k) or "::" not in w.name(k):
            continue
        text = w.ctext(k[0]).get(k[1], "")
        ns = w.name(k).split("::")[:-1]
        if ns[0] not in LEVEL1:
            continue
        # Destructor behind a named deleting destructor (XUI slot 3 or a rules name):
        # dtor(this); if (flags & 1) operator delete(this); return this;
        if w.name(k).split("::")[-1] in ("DeleteThis", "ScalarDeletingDestructor"):
            body = " ".join(no_casts(s) for s in split_fn(text)[2])
            mt = re.fullmatch(r"(\w+)\(param_1\); if \(\(param_2 & 1\) != 0\) \{ operator_delete\(param_1\); \} "
                              r"return param_1;", body)
            d = w.token_key(k[0], mt.group(1)) if mt else None
            if d and not w.is_named(d):
                users = {w.name(c).rsplit("::", 1)[0] for c, kd in w.callers(d, refs=False)}
                if users == {"::".join(ns)}:
                    add("dtor", d, ns, "Destructor", f"called by {w.name(k)} before operator delete")
                else:
                    add("dtor", d, [], "", f"shared by {len(users)} classes' deleting destructors", ok=False)
        for api, (idx, role) in CALLBACK_ARGS.items():
            for _, cargs in call_args(text, api):
                toks = re.findall(r"\b(FUN_[0-9a-f]{8}|[A-Za-z_]\w*__\w+)\b", cargs[idx]) if idx < len(cargs) else []
                cb = w.token_key(k[0], toks[0]) if toks else None
                if cb:
                    add("callback", cb, ns, role, f"passed to {api} by {w.name(k)}")
    for rule, (n, s) in sorted(counts.items()):
        print(f"{rule:14} {n:5} matches, {s:5} suggested")
    if args.suggest:
        write_suggestions(w, sugg, "rules")


def switch_cases(w, key):
    """[(case value, adapter key or None, handler key or None)] for a dispatcher whose switch
    cases call adapter(ctx, handler); follows "pcVar = handler; goto LAB_x" shortcuts.
    Function tokens may be FUN_xxxxxxxx or flattened names (A__B__C)."""
    m = key[0]
    text = w.ctext(m).get(key[1], "")

    def k(tok):
        return w.token_key(m, tok)
    labels = {mt.group(1): mt.end() for mt in re.finditer(r"^(LAB_[0-9a-f]{8}):", text, re.M)}
    cases = list(re.finditer(r"^\s*case (0x[0-9a-f]+|\d+):", text, re.M))
    fn = r"([A-Za-z_]\w*)"
    out = []
    for i, cm in enumerate(cases):
        end = cases[i + 1].start() if i + 1 < len(cases) else len(text)
        body = text[cm.end():end]
        adapter = handler = None
        call = re.search(fn + r"\(\(int \*\)&local_\w+,\s*" + fn + r"(?:\s*,[^()]*)?\)", body)
        if call and not call.group(2).startswith("pcVar"):
            adapter, handler = call.group(1), call.group(2)
        else:
            pm = re.search(r"pcVar\d+ = " + fn + ";", body)
            gm = re.search(r"goto (LAB_[0-9a-f]{8});", body)
            handler = pm.group(1) if pm else None
            seg = body if not gm else text[labels.get(gm.group(1), 0):]
            am = re.search(fn + r"\(\(int \*\)&local_\w+,\s*pcVar\d+(?:\s*,[^()]*)?\)", seg)
            if not am and pm and not gm:
                # "pcVar = handler; break;": the adapter call follows the switch
                tail_start = cases[-1].end() if cases else 0
                am = re.search(fn + r"\(\(int \*\)&local_\w+,\s*pcVar\d+(?:\s*,[^()]*)?\)", text[tail_start:])
            adapter = am.group(1) if am else None
        out.append((int(cm.group(1), 0), k(adapter), k(handler)))
    return out


C_WORDS = {"if", "while", "for", "switch", "return", "sizeof", "do", "case", "goto"}


def any_cases(w, key):
    """[(case labels, [callee tokens])] for every switch in a function: the calls made in
    each case body (up to the next case label), with fall-through labels grouped."""
    text = w.ctext(key[0]).get(key[1], "")
    cases = list(re.finditer(r"^\s*case (0x[0-9a-f]+|-?\d+):|^\s*default:", text, re.M))
    out = []
    pending = []
    for i, cm in enumerate(cases):
        label = cm.group(1) or "default"
        end = cases[i + 1].start() if i + 1 < len(cases) else len(text)
        body = text[cm.end():end]
        pending.append(label)
        if not body.strip():
            continue        # falls through to the next label
        calls = [t for t in re.findall(r"\b([A-Za-z_]\w*)\s*\(", body)
                 if t not in C_WORDS and not re.fullmatch(r"(?:u?int|char|short|long|bool|float|double|void|code|undefined\d*|[A-Z_]+)", t)]
        out.append((pending, list(dict.fromkeys(calls))))
        pending = []
    return out


def cmd_cases(w, args):
    key = w.resolve(args.fn)
    if args.any:
        rows = any_cases(w, key)
        for labels, calls in rows:
            names = [w.name(w.token_key(key[0], t)) if w.token_key(key[0], t) else t for t in calls]
            print(f"  {','.join(labels):24} {', '.join(names)[:130]}")
        print(f"{len(rows)} case bodies")
        return
    rows = switch_cases(w, key)
    for val, ad, hd in rows:
        callees = ""
        if hd:
            cs = [t for t, _ in w.callees(hd)]
            callees = ", ".join(sorted({(w.name(t) if isinstance(t, tuple) else t.split("::")[-1]) for t in cs}))
        print(f"  0x{val:02x}  adapter={w.name(ad) if ad else '?':28} handler={w.name(hd) if hd else '?':28} -> {callees[:110]}")
    print(f"{len(rows)} cases")


def cmd_adopt(w, args):
    """Move rows from names/<module>.suggested.csv into names/<module>.csv. Duplicate paths
    get _2, _3, ...; addresses that already have a name are left alone."""
    m = w.module(args.module)
    sp = os.path.join(NAMES, f"{m}.suggested.csv")
    rows = [r for r in csv.DictReader(open(sp, encoding="utf-8"))
            if not args.tag or f"[{args.tag}]" in r["note"]]
    p = os.path.join(NAMES, f"{m}.csv")
    cur = list(csv.DictReader(open(p, encoding="utf-8"))) if os.path.exists(p) else []
    have_addr = {int(r["address"], 16) for r in cur}

    def full(r):
        return "::".join([r[f"level{i}"] for i in range(1, 5) if r[f"level{i}"]] + [r["name"]])
    have_path = {full(r) for r in cur}
    added = 0
    skipped = 0
    for r in rows:
        if int(r["address"], 16) in have_addr:
            continue
        if not args.force and w.is_named((m, int(r["address"], 16))):
            skipped += 1        # already has a name (an export, or the CRT's): keep it
            continue
        base, n = r["name"], 2
        while full(r) in have_path:
            r["name"] = f"{base}_{n}"
            n += 1
        have_path.add(full(r))
        have_addr.add(int(r["address"], 16))
        cur.append(r)
        added += 1
    with open(p, "w", newline="", encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, CSV_COLS)
        wr.writeheader()
        wr.writerows(sorted(cur, key=lambda r: int(r["address"], 16)))
    print(f"adopted {added} rows into names/{m}.csv ({len(cur)} total)"
          + (f"; skipped {skipped} already-named functions (--force renames them)" if skipped else ""))


def cmd_status(w, args):
    cut = json.load(open(os.path.join(REPO, "docs", "cut-line.json")))
    cat_of = {}
    for cat, items in cut.items():
        if cat.startswith("_"):
            continue
        for it in items:
            cat_of[str(it["name"])] = cat
    print(f"{'module':16} {'functions':>9} {'named':>6} {'%':>5}")
    tot = tn = 0
    for m in w.mods:
        ks = [k for k, f in w.funcs.items() if k[0] == m and not f["ext"] and not f["thunk"]]
        n = sum(w.is_named(k) for k in ks)
        tot += len(ks)
        tn += n
        print(f"{short(m):16} {len(ks):9} {n:6} {100 * n / max(1, len(ks)):5.1f}")
    print(f"{'total':16} {tot:9} {tn:6} {100 * tn / max(1, tot):5.1f}")
    # Names per taxonomy level 1 (functions only; exports and imports count as "other")
    lv1 = defaultdict(int)
    for k, f in w.funcs.items():
        if not f["ext"] and not f["thunk"] and w.is_named(k):
            top = w.name(k).split("::")[0] if "::" in w.name(k) else ""
            lv1[top if top in LEVEL1 else "other (exports, CRT symbols)"] += 1
    print("\n" + "  ".join(f"{k}: {v}" for k, v in sorted(lv1.items(), key=lambda x: -x[1])))
    if args.since:
        import subprocess
        added = changed = removed = 0
        for m in w.mods:
            try:
                old = subprocess.run(["git", "-C", REPO, "show", f"{args.since}:names/{m}.csv"],
                                     capture_output=True, text=True, encoding="utf-8", check=True).stdout
            except subprocess.CalledProcessError:
                old = ""
            before = {int(r["address"], 16): r for r in csv.DictReader(old.splitlines())} if old else {}
            p = os.path.join(NAMES, f"{m}.csv")
            now = {int(r["address"], 16): r for r in csv.DictReader(open(p, encoding="utf-8"))} if os.path.exists(p) else {}
            a = len(now.keys() - before.keys())
            r = len(before.keys() - now.keys())
            c = sum(1 for x in now.keys() & before.keys()
                    if [now[x][f] for f in CSV_COLS[2:7]] != [before[x][f] for f in CSV_COLS[2:7]])
            added, changed, removed = added + a, changed + c, removed + r
            if a or c or r:
                print(f"  since {args.since}: {short(m):14} +{a} new, {c} renamed, -{r} removed")
        print(f"since {args.since}: +{added} new, {changed} renamed, -{removed} removed")
    # Per integration category: functions that call that category's system functions
    # directly, and how many of them are named.
    per = defaultdict(lambda: [0, 0])
    for k, f in w.funcs.items():
        if f["ext"] or f["thunk"]:
            continue
        cats = {cat_of[c.split("::")[-1]] for c in f["calls"]
                if c.startswith("ext:") and c.split("::")[-1] in cat_of}
        for cat in cats:
            per[cat][0] += 1
            per[cat][1] += w.is_named(k)
    print(f"\n{'category (functions calling it directly)':44} {'functions':>9} {'named':>6} {'%':>5}")
    for cat, (n, named) in sorted(per.items(), key=lambda x: -x[1][0]):
        print(f"{cat:44} {n:9} {named:6} {100 * named / max(1, n):5.1f}")
    if args.frontier:
        front = defaultdict(list)
        for k, f in w.funcs.items():
            if f["ext"] or f["thunk"] or w.is_named(k):
                continue
            cats = defaultdict(set)
            for c in f["calls"]:
                if c.startswith("ext:"):
                    nm = c.split("::")[-1]
                    if nm in cat_of:
                        cats[cat_of[nm]].add(nm)
            for cat, names in cats.items():
                front[cat].append((len(names), k, names))
        print("\nUnnamed functions calling across the cut line (frontier), most calls first:")
        for cat in sorted(front, key=lambda c: -len(front[c])):
            items = sorted(front[cat], key=lambda x: -x[0])
            print(f"  {cat}: {len(items)} unnamed")
            for n, k, names in items[: args.frontier]:
                print(f"      {w.disp(k):42} {', '.join(sorted(names))[:90]}")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="zq", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    for nm in ("calls", "callers"):
        p = sp.add_parser(nm)
        p.add_argument("fn")
        p.add_argument("-d", "--depth", type=int, default=2)
        p.add_argument("--ext", action="store_true", help="list each system call instead of a count")
    p = sp.add_parser("path")
    p.add_argument("src")
    p.add_argument("dst")
    p.add_argument("-d", "--depth", type=int, default=8)
    p = sp.add_parser("xref")
    p.add_argument("query")
    p = sp.add_parser("show")
    p.add_argument("fn")
    p.add_argument("--no-code", action="store_true")
    p.add_argument("--sites", action="store_true", help="each caller's line that calls or references it")
    p = sp.add_parser("link")
    p.add_argument("module", nargs="?")
    p = sp.add_parser("ioctl")
    p.add_argument("target", nargs="?")
    p = sp.add_parser("com")
    p.add_argument("module", nargs="?")
    p.add_argument("--fn")
    p = sp.add_parser("vtables")
    p.add_argument("module", nargs="?")
    p.add_argument("--suggest", action="store_true")
    p.add_argument("--xui-only", action="store_true")
    p.add_argument("--limit", type=int, default=15)
    p = sp.add_parser("twins")
    p.add_argument("--suggest", action="store_true")
    p.add_argument("--min", type=int, default=8, help="minimum instructions")
    p.add_argument("-v", "--verbose", action="store_true")
    p = sp.add_parser("name")
    p.add_argument("fn", nargs="?")
    p.add_argument("path", nargs="?")
    p.add_argument("note", nargs="?")
    p.add_argument("--data", action="store_true", help="fn is module!0xADDR of a global")
    p.add_argument("--batch", help='file (or - for stdin) of "fn path note" lines; data:module!0xADDR for globals')
    p = sp.add_parser("unname")
    p.add_argument("fn")
    p.add_argument("--data", action="store_true")
    p = sp.add_parser("rules")
    p.add_argument("--suggest", action="store_true")
    p.add_argument("-v", "--verbose", action="store_true", help="list every match, also those left unnamed")
    p = sp.add_parser("cases")
    p.add_argument("fn")
    p.add_argument("--any", action="store_true", help="any switch: the calls in each case")
    p = sp.add_parser("adopt")
    p.add_argument("module")
    p.add_argument("--tag", help="only rows whose note has [tag]")
    p.add_argument("--force", action="store_true", help="also rename functions that already have a name")
    p = sp.add_parser("status")
    p.add_argument("--frontier", type=int, default=0)
    p.add_argument("--since", help="git ref: list names added, renamed or removed since then (e.g. HEAD)")
    args = ap.parse_args()
    w = World()
    {"calls": lambda: cmd_tree(w, args, False), "callers": lambda: cmd_tree(w, args, True),
     "path": lambda: cmd_path(w, args), "xref": lambda: cmd_xref(w, args), "show": lambda: cmd_show(w, args),
     "link": lambda: cmd_link(w, args), "ioctl": lambda: cmd_ioctl(w, args), "com": lambda: cmd_com(w, args),
     "vtables": lambda: cmd_vtables(w, args), "twins": lambda: cmd_twins(w, args),
     "name": lambda: cmd_name(w, args), "status": lambda: cmd_status(w, args),
     "adopt": lambda: cmd_adopt(w, args), "cases": lambda: cmd_cases(w, args),
     "unname": lambda: cmd_unname(w, args), "rules": lambda: cmd_rules(w, args)}[args.cmd]()


if __name__ == "__main__":
    try:
        main()
    except (BrokenPipeError, OSError) as e:
        if isinstance(e, BrokenPipeError) or getattr(e, "errno", None) == 22:
            # output pipe closed (e.g. | head): silence the flush at exit too
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        else:
            raise
