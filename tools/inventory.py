"""Step 2: inventory every module and compute the cut line.

Reads the rebuilt PEs (tools/mkpe.py) and the keep/replace/omit decisions in
tools/classes.json, then writes:
  docs/inventory.md    every module with its class, size, imports and exports
  docs/cut-line.md     every function the keep-modules call outside the keep set,
                       grouped by integration, plus the service channels they open
  docs/cut-line.json   the same data for scripts

usage: python tools/inventory.py
"""
import json
import os
import re
from collections import defaultdict

from pe import PE

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.join(HERE, "..")
EXTRACTED = os.path.join(REPO, "extracted")
DOCS = os.path.join(REPO, "docs")

# (integration, regex on the function name); first match wins.
CATEGORIES = [
    ("audio", r"^wave(Out|In)|^mixer|^sndPlaySound|^PlaySound|^Acsapi_.*Volume"),
    ("accessories", r"^Acsapi_"),
    ("message queues (IPC)", r"MsgQueue"),
    ("caller buffers (IPC marshalling)", r"CallerBuffer|AsynchronousBuffer|^DuplicateHandle|^CloseHandle$|"
                                         r"^__GetUserKData|^KernelIoControl|^SignalStarted"),
    ("crypto and hashing", r"^A_SHA|^MD5|^Crypt"),
    ("storage partitions", r"Store$|Partition$|^(Open|Find(First|Next|Close)|Dismount|Mount)(Store|Partition)"),
    ("modules and processes", r"Library|^GetProcAddress|^GetModule|Process|^FreeLibrary|^CeGetCallerTrust|"
                              r"^GetCommandLine|^ExitProcess|^TerminateProcess"),
    ("graphics: OpenGL ES 2.0", r"^gl[A-Z]"),
    ("graphics: EGL", r"^egl[A-Z]"),
    ("graphics: compositor windows", r"^\?Comp"),
    ("threads and sync", r"Thread|CriticalSection|Event$|^(Create|Open|Release)?(Mutex|Semaphore)|"
                         r"WaitFor|^Sleep|^Tls|^Interlocked|^(Get|Set)LastError|^SetEvent|"
                         r"^EventModify|^(Create|Open)Event|^CeSetThread|^CeGetThread|^GetCurrentProcess"),
    ("time", r"Time|^GetTickCount|^QueryPerformance|^timeSetEvent|^timeKillEvent"),
    ("memory", r"Heap|^Virtual|^Local(Alloc|Free|ReAlloc|Size)|^malloc$|^free$|^realloc$|^calloc$|"
               r"^operator|^\?\?[23]@|^_?mem|^CeHeap|MapViewOfFile|FileMapping"),
    ("files and storage", r"File|Director|^FindFirst|^FindNext|^FindClose|^GetDiskFree|Volume|"
                          r"^CeOidGetInfo|^GetStoreInfo|^SetFilePointer|^FlushFileBuffers"),
    ("registry", r"^Reg[A-Z]"),
    ("device and service I/O", r"DeviceIoControl|^ActivateDevice|^DeactivateDevice|^CreateFile|"
                               r"^Register(Device|Service)|^Get(Device|Service)|^Services?|^OpenService"),
    ("windows and messages (GWES)", r"Window|Message|^DefWindowProc|^DispatchMessage|^Translate|"
                                    r"Wnd|^SetTimer|^SendInput|^SystemParametersInfo|^ChangeDisplaySettings|Rect(Empty)?$|^GetClientRect|"
                                    r"^KillTimer|^(Get|Set)Focus|^(Set|Release)Capture|"
                                    r"Class|^GetDC|^ReleaseDC|^BeginPaint|^EndPaint|^Invalidate|"
                                    r"^ValidateRect|^GetSystemMetrics|Cursor|^Keybd|^MapVirtualKey|"
                                    r"^GetAsyncKeyState|^GetKeyState|Dialog|^GetMessageQueue|"
                                    r"^MsgWait|^RegisterWindowMessage|^PostQuitMessage|Notification"),
    ("2D GDI", r"^(Create|Delete|Select|Get|Set)(Object|Bitmap|DIB|Brush|Pen|Font|Pixel|TextColor|"
               r"BkColor|BkMode|Region|Rgn|Palette|StretchBltMode)|Blt$|^Ext?TextOut|^DrawText|"
               r"^GetTextExtent|^GetTextMetrics|^FillRect|^Rectangle|^Polygon|^AddFontResource|"
               r"^RemoveFontResource|^EnumFont|^CreateCompatible|^GetDeviceCaps|DC$|^GetCharABCWidths|^GetStockObject|"
               r"^LoadBitmap"),
    ("power and battery", r"Power|Battery|^SystemIdleTimerReset|^SetSystemPowerState|^GetSystemPowerStatus"),
    ("strings, locale and text", r"^MultiByteToWideChar|^WideCharToMultiByte|^(Compare|LCMap|Fold)String|^Get(Locale|User|System)"
                                 r"(Default)?(Locale|LangID|UILanguage)|^GetLocaleInfo|^CharUpper|^CharLower|"
                                 r"^CharNext|^CharPrev|^IsCharAlpha|^GetStringType|^lstrcmp|^_?w?cs|^str|"
                                 r"^_?[sv]?w?n?printf|^_?swprintf|^_?wto|^_?ato|^_?ito|^_?itow|^_?ltow|"
                                 r"^_?ultow|^_?wcs|^tow?(upper|lower)|^is(w)?(alpha|digit|space|upper|lower|xdigit|alnum|print|punct)|"
                                 r"^GetDateFormat|^GetTimeFormat|^GetNumberFormat|^FormatMessage|^LoadString|^wsprintf|"
                                 r"^StringCch|^_?v?sn?w?printf_s|^iswctype|^GetKeyboardLayout|^(Get|Set)UserDefaultLCID|"
                                 r"^_?wtol|^_?wtoi|^wcstol|^wcstoul|^swscanf|^sscanf|^qsort|^bsearch|^Get(ACP|OEMCP|CPInfo)"),
    ("math and C runtime", r"^_?(floor|ceil|sqrt|pow|sin|cos|tan|atan2?|asin|acos|exp|log|log10|fabs|fmod|"
                           r"modf|ldexp|frexp|_?finite|_isnan|abs|labs|div|rand|srand|setjmp|longjmp|"
                           r"_purecall|_except_handler|__C_specific_handler|_XcptFilter|_rt_|__rt_|_?ftol|"
                           r"_?dtoi|_?itod|__security|_onexit|atexit|_cinit|_exit|exit|_initterm|__chkstk|"
                           r"_controlfp|_clearfp|_statusfp|_fpreset|_msize|__report_gsfailure|__[iu]64tod)$"
                           r"|^\?\?_[UV]@|^__rt_|^__security_|^(fabs|fmod|sqrt|sin|cos|floor|ceil|pow|atan2?)f$"),
    ("COM", r"^Co[A-Z]|^CLSIDFrom|^StringFromCLSID|^StringFromGUID|^IIDFrom|^Ole|^Sys(Alloc|Free|"
            r"ReAlloc|String)|^Variant|^SafeArray"),
    ("debug and logging", r"^Debug|^OutputDebug|^NKDbgPrintf|^RETAILMSG|^CeLog|^IsDebuggerPresent|"
                          r"^DbgPrint|^RaiseException|^SetUnhandledExceptionFilter|^Throw"),
    ("XmlLite", r"^CreateXml"),
    ("DRM", r"^CeDRM"),
    ("network and HTTP", r"Url|^Internet|^Http|^WSA|^socket|^send|^recv|^connect|^select|^XHttp"),
    ("DirectX Media Objects", r"^DMO"),
]


# Android side of each device-style channel the keep-modules open.
CHANNEL_ANDROID = {
    "ACL1:": "accelerometer: SensorManager",
    "BAT1:": "battery: BatteryManager",
    "CPU1:": "CPU clock control: stub",
    "DSP1:": "display and backlight: window brightness, screen on/off",
    "DWX1:": "DwXfer secrets store: stub",
    "HDR1:": "HD Radio (omitted): stub",
    "KEY1:": "keyvault device keys: stub",
    "MTP0:": "PC sync (dropped): stub",
    "ZAF1:": "persistent boot args flash: small file in app storage",
    "ZCR0:": "Zune account credentials (omitted): stub",
    "ZNE0:": "network/Marketplace service (omitted): stub",
    "ZTP1:": "touch panel: MotionEvent",
}


def categorize(name):
    if isinstance(name, int):
        return "unresolved ordinal"
    for cat, rx in CATEGORIES:
        if re.search(rx, name):
            return cat
    return "other"


def load_modules():
    mods = {}
    for image in ("NK", "EXT"):
        for sub in ("pe", "files"):
            d = os.path.join(EXTRACTED, image, sub)
            for n in sorted(os.listdir(d)):
                path = os.path.join(d, n)
                if open(path, "rb").read(2) != b"MZ":
                    continue
                try:
                    pe = PE(path)
                except ValueError:
                    continue
                key = n.lower()
                # Kernel-mode copies ("k.coredll.dll") are separate modules; keep the name.
                mods[key] = dict(name=n, image=image, pe=pe, size=os.path.getsize(path),
                                 file=sub == "files")
    return mods


def main():
    classes = json.load(open(os.path.join(HERE, "classes.json")))
    cls = {}
    purpose = {}
    for c in ("keep", "replace", "omit"):
        for n, why in classes[c].items():
            cls[n.lower()] = c
            purpose[n.lower()] = why

    mods = load_modules()
    exports = {k: m["pe"].exports() for k, m in mods.items()}
    imports = {k: m["pe"].imports() for k, m in mods.items()}
    for k, m in mods.items():
        m["class"] = cls.get(k, "replace" if m["image"] == "NK" else "omit")
        m["purpose"] = purpose.get(k, "")

    # Service channel owners: "ZME_Init" in zmedia_serv.dll -> "ZME".
    prefix_owner = {}
    for k, ex in exports.items():
        for name in ex.values():
            if name and re.fullmatch(r"[A-Z0-9]{3}_Init", name):
                prefix_owner.setdefault(name[:3], k)

    cut = defaultdict(lambda: defaultdict(set))       # category -> (dll, func) -> users
    internal = defaultdict(set)
    unresolved = 0
    for k, m in mods.items():
        if m["class"] != "keep":
            continue
        for dll, syms in imports[k]:
            d = dll.lower()
            target = mods.get(d)
            for s in syms:
                name = s
                if isinstance(s, int) and d in exports:
                    name = exports[d].get(s) or s
                if isinstance(name, int):
                    unresolved += 1
                if target and target["class"] == "keep":
                    internal[(d, name)].add(m["name"])
                    continue
                cut[categorize(name)][(d, name)].add(m["name"])

    channels = defaultdict(set)
    for k, m in mods.items():
        if m["class"] != "keep":
            continue
        raw = m["pe"].raw
        for s in re.findall(rb"(?:[A-Z]\x00){3}[0-9]\x00:\x00", raw):
            channels[s.decode("utf-16le")].add(m["name"])

    os.makedirs(DOCS, exist_ok=True)
    write_inventory(mods, exports, imports)
    write_cut_line(mods, cut, channels, prefix_owner, unresolved, internal)
    total = sum(len(v) for v in cut.values())
    print(f"modules={len(mods)} keep={sum(m['class'] == 'keep' for m in mods.values())} "
          f"cut-line functions={total} channels={len(channels)} unresolved ordinals={unresolved}")


def write_inventory(mods, exports, imports):
    lines = ["# Module inventory (Zune HD 4.5, build 109)", "",
             "Generated by `tools/inventory.py` from the rebuilt PE files. The classes come from",
             "`tools/classes.json`: **keep** gets decompiled, **replace** is provided by the",
             "Android shim, and **omit** is a dropped feature (stubbed if something kept calls it).",
             ""]
    for c in ("keep", "replace", "omit"):
        group = sorted((m for m in mods.values() if m["class"] == c), key=lambda m: m["name"].lower())
        lines += [f"## {c} ({len(group)})", "",
                  "| Module | Image | Size | Exports | Imports from | Purpose |",
                  "|---|---|---|---|---|---|"]
        for m in group:
            k = m["name"].lower()
            imp = ", ".join(f"{d.lower().removesuffix('.dll')} {len(s)}" for d, s in imports[k])
            where = m["image"] + (" (file)" if m["file"] else "")
            lines.append(f"| `{m['name']}` | {where} | {m['size'] // 1024}K | {len(exports[k])} | "
                         f"{imp} | {m['purpose']} |")
        lines.append("")
    open(os.path.join(DOCS, "inventory.md"), "w", encoding="utf-8").write("\n".join(lines))


def write_cut_line(mods, cut, channels, prefix_owner, unresolved, internal):
    total = sum(len(v) for v in cut.values())
    keep = sorted(m["name"] for m in mods.values() if m["class"] == "keep")
    lines = ["# Cut line", "",
             "Generated by `tools/inventory.py`. Every function the keep-modules",
             f"({', '.join(f'`{k}`' for k in keep)}) import from outside the keep set, grouped by",
             "integration. Each one needs an Android implementation or a stub in the shim.", "",
             f"**{total} functions** in {len(cut)} groups; {len(internal)} more are calls between",
             f"keep-modules and need nothing. Unresolved ordinals: {unresolved}.", "",
             "## Summary", "", "| Integration | Functions | From | Used by |", "|---|---|---|---|"]
    order = sorted(cut, key=lambda c: -len(cut[c]))
    for c in order:
        dlls = sorted({d.removesuffix(".dll") for d, _ in cut[c]})
        users = sorted({u for us in cut[c].values() for u in us})
        lines.append(f"| {c} | {len(cut[c])} | {', '.join(dlls)} | {', '.join(users)} |")
    lines += ["", "## Service channels", "",
              "Device-style names the keep-modules open with `CreateFile` and drive with",
              "`DeviceIoControl`. A channel whose owner is a keep-module stays an in-process call;",
              "the rest need stubs.", "",
              "| Channel | Owner | Owner class | Android side | Opened by |", "|---|---|---|---|---|"]
    for ch in sorted(channels):
        owner = prefix_owner.get(ch[:3])
        oc = mods[owner]["class"] if owner else "unknown"
        android = CHANNEL_ANDROID.get(ch, "in-process call (kept service)" if oc == "keep" else "?")
        lines.append(f"| `{ch}` | {mods[owner]['name'] if owner else '?'} | {oc} | {android} | "
                     f"{', '.join(sorted(channels[ch]))} |")
    for c in order:
        lines += ["", f"## {c} ({len(cut[c])})", "", "| Function | From | Used by |", "|---|---|---|"]
        for (d, name), users in sorted(cut[c].items(), key=lambda t: (t[0][0], str(t[0][1]))):
            lines.append(f"| `{name}` | {d.removesuffix('.dll')} | {', '.join(sorted(users))} |")
    open(os.path.join(DOCS, "cut-line.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")

    data = {c: [dict(dll=d, name=n, users=sorted(u)) for (d, n), u in sorted(
        cut[c].items(), key=lambda t: (t[0][0], str(t[0][1])))] for c in order}
    data["_channels"] = {ch: dict(owner=prefix_owner.get(ch[:3]), opened_by=sorted(v))
                         for ch, v in sorted(channels.items())}
    json.dump(data, open(os.path.join(DOCS, "cut-line.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
