"""Rebuild standard PE files from extracted ROM modules.

Reads extracted/<image>/manifest.json and the section dumps from extract.py and writes
extracted/<image>/pe/<module>. ImageBase is the module's ROM vbase and sections keep
their ROM RVAs, so addresses in the PE match the addresses the code was fixed up for.
(The few kernel sections whose realaddr differs from vbase + rva, which are nk.exe and
kernel.dll data, are reported and placed at their RVA.)

usage: python tools/mkpe.py [NK EXT ...]
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "extracted")

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000
HEADERS_SIZE = 0x400
IMAGE_SCN_COMPRESSED = 0x2000
IMAGE_SCN_CNT_CODE = 0x20
IMAGE_SCN_CNT_UNINIT = 0x80
IMAGE_SCN_MEM_WRITE = 0x80000000

# e32 unit name -> PE data directory index
DATA_DIRS = {"export": 0, "import": 1, "resource": 2, "exception": 3, "security": 4,
             "fixup": 5, "debug": 6, "imagecopyright": 7, "tls": 9}


def align(n, a):
    return (n + a - 1) // a * a


def section_name(sec, units):
    rva = sec["rva"]
    for unit, name in (("resource", ".rsrc"), ("exception", ".pdata"), ("fixup", ".reloc")):
        if units.get(unit, (0, 0))[0] == rva and units[unit][1]:
            return name
    f = sec["flags"]
    if f & IMAGE_SCN_CNT_CODE:
        return ".text"
    if f & IMAGE_SCN_CNT_UNINIT:
        return ".bss"
    return ".data" if f & IMAGE_SCN_MEM_WRITE else ".rdata"


def build(image_dir, mod):
    e32 = mod["e32"]
    units = {k: tuple(v) for k, v in e32["units"].items()}
    secs = sorted(enumerate(mod["sections"]), key=lambda t: t[1]["rva"])
    nsec = len(secs)

    out = bytearray(HEADERS_SIZE)
    # DOS header: just the signature and e_lfanew.
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x80)
    pe = 0x80
    out[pe:pe + 4] = b"PE\0\0"
    machine = 0x1C2  # IMAGE_FILE_MACHINE_THUMB (ARM with Thumb interworking), as in the ROM
    struct.pack_into("<HHIIIHH", out, pe + 4, machine, nsec, e32["timestamp"], 0, 0,
                     224, e32["imageflags"])

    # Section raw data, laid out after the headers.
    raw_ptr = HEADERS_SIZE
    sec_headers = []
    blobs = []
    code_size = idata_size = udata_size = 0
    base_code = base_data = 0
    for idx, sec in secs:
        path = os.path.join(image_dir, "modules", mod["name"], f"sec{idx}.bin")
        data = open(path, "rb").read() if os.path.exists(path) else b""
        flags = sec["flags"] & ~IMAGE_SCN_COMPRESSED
        # Drop trailing zeros from the file copy; the loader zero-fills up to VirtualSize.
        body = data.rstrip(b"\0")
        rawsize = align(len(body), FILE_ALIGN) if body else 0
        ptr = raw_ptr if rawsize else 0
        blobs.append(body.ljust(rawsize, b"\0"))
        raw_ptr += rawsize
        sec_headers.append(struct.pack("<8sIIIIIIHHI", section_name(sec, units).encode(),
                                       sec["vsize"], sec["rva"], rawsize, ptr, 0, 0, 0, 0,
                                       flags))
        if flags & IMAGE_SCN_CNT_CODE:
            code_size += align(sec["vsize"], FILE_ALIGN)
            base_code = base_code or sec["rva"]
        elif flags & IMAGE_SCN_CNT_UNINIT:
            udata_size += align(sec["vsize"], FILE_ALIGN)
        else:
            idata_size += align(sec["vsize"], FILE_ALIGN)
            base_data = base_data or sec["rva"]

    size_of_image = align(max([e32["vsize"]] + [s["rva"] + s["vsize"] for _, s in secs]),
                          SECT_ALIGN)
    opt = pe + 24
    struct.pack_into("<HBBIIIIIII", out, opt, 0x10B, 6, 0, code_size, idata_size,
                     udata_size, e32["entryrva"], base_code, base_data, e32["vbase"])
    struct.pack_into("<IIHHHHHHIIIIHHIIIIII", out, opt + 32,
                     SECT_ALIGN, FILE_ALIGN,
                     e32["subsysmajor"], e32["subsysminor"],  # OS version
                     0, 0,                                    # image version
                     e32["subsysmajor"], e32["subsysminor"],  # subsystem version
                     0, size_of_image, HEADERS_SIZE, 0,
                     e32["subsys"], 0,                        # subsystem, DLL characteristics
                     e32["stackmax"], 0x1000, 0x100000, 0x1000, 0, 16)
    for unit, (rva, size) in units.items():
        if size and unit in DATA_DIRS:
            struct.pack_into("<II", out, opt + 96 + 8 * DATA_DIRS[unit], rva, size)
    sh = opt + 224
    for i, h in enumerate(sec_headers):
        out[sh + 40 * i:sh + 40 * (i + 1)] = h
    return bytes(out) + b"".join(blobs)


def main(images):
    for image in images:
        image_dir = os.path.join(ROOT, image)
        manifest = json.load(open(os.path.join(image_dir, "manifest.json")))
        os.makedirs(os.path.join(image_dir, "pe"), exist_ok=True)
        moved = []
        for mod in manifest["modules"]:
            vb = mod["e32"]["vbase"]
            moved += [mod["name"] for s in mod["sections"] if s["realaddr"] != vb + s["rva"]]
            with open(os.path.join(image_dir, "pe", mod["name"]), "wb") as fh:
                fh.write(build(image_dir, mod))
        note = f"; realaddr differs in {sorted(set(moved))}" if moved else ""
        print(f"{image}: {len(manifest['modules'])} PE files{note}")


if __name__ == "__main__":
    main(sys.argv[1:] or ["NK", "EXT"])
