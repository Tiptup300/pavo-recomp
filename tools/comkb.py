"""Build a COM knowledge base from the installed Windows SDK headers.

Writes extracted/comkb.json:
  guids:   {"56a868b1-0ad4-11ce-b03a-0020af0ba770": "IID_IMediaControl", ...}
  methods: {"IMediaControl": ["QueryInterface", "AddRef", "Release", ...], ...}
           (full vtable order, inherited methods included, from the C "...Vtbl" structs)

usage: python tools/comkb.py
"""
import glob
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "extracted", "comkb.json")
SDK = r"C:\Program Files (x86)\Windows Kits\10\Include"

MIDL = re.compile(r'MIDL_INTERFACE\("([0-9a-fA-F-]{36})"\)\s*(\w+)')
UUIDCLS = re.compile(r'class\s+DECLSPEC_UUID\("([0-9a-fA-F-]{36})"\)\s*(\w+)')
DEFGUID = re.compile(r'(?:DEFINE_GUID|OUR_GUID_ENTRY|EXTERN_GUID|DEFINE_OLEGUID)\s*\(\s*(\w+)\s*,'
                     r'\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*,\s*(0x[0-9a-fA-F]+|\d+)'
                     r'((?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){0,8})\s*\)')
VTBL = re.compile(r'typedef\s+struct\s+(\w+)Vtbl\s*\{(.*?)END_INTERFACE', re.S)
METHOD = re.compile(r'\(\s*(?:STDMETHODCALLTYPE|__stdcall|WINAPI)\s*\*\s*(\w+)\s*\)\s*\(')


def guid_str(d1, d2, d3, rest):
    b = [int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", rest)]
    if len(b) == 3:     # DEFINE_OLEGUID(name, l, w1, w2): 0xC0,0,0,0,0,0,0,0x46 tail
        b = []
    if not b:
        b = [0xC0, 0, 0, 0, 0, 0, 0, 0x46]
    if len(b) != 8:
        return None
    return (f"{int(d1, 0):08x}-{int(d2, 0):04x}-{int(d3, 0):04x}-"
            f"{b[0]:02x}{b[1]:02x}-" + "".join(f"{x:02x}" for x in b[2:]))


def main():
    vers = sorted(glob.glob(os.path.join(SDK, "10.*")))
    if not vers:
        raise SystemExit(f"no Windows SDK headers under {SDK}")
    root = vers[-1]
    guids, methods = {}, {}
    files = glob.glob(os.path.join(root, "um", "*.h")) + glob.glob(os.path.join(root, "shared", "*.h"))
    for path in files:
        try:
            text = open(path, encoding="latin-1").read()
        except OSError:
            continue
        for g, name in MIDL.findall(text):
            guids.setdefault(g.lower(), "IID_" + name)
        for g, name in UUIDCLS.findall(text):
            guids.setdefault(g.lower(), "CLSID_" + name)
        for name, d1, d2, d3, rest in DEFGUID.findall(text):
            g = guid_str(d1, d2, d3, rest)
            if g:
                guids.setdefault(g, name)
        for iface, body in VTBL.findall(text):
            ms = METHOD.findall(body)
            if ms and iface not in methods:
                methods[iface] = ms
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    json.dump(dict(sdk=root, guids=guids, methods=methods), open(OUT, "w"), indent=0)
    print(f"{len(guids)} GUIDs, {len(methods)} interfaces from {root} -> {OUT}")


if __name__ == "__main__":
    main()
