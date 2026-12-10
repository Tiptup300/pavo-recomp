"""Step 1: dump files and a module manifest from WinCE ROM images.

Writes:
  extracted/<image>/files/<name>                    every file, decompressed
  extracted/<image>/modules/<module>/sec<N>.bin     every module section, decompressed
  extracted/<image>/manifest.json                   e32/o32 headers, sections, files

Compressed data goes through CEDecompressROM from third_party/wince-decompr (MIT,
reviewed: pure Python, no network or process calls).

usage: python -I tools/extract.py <image.bin> [<image.bin> ...]
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path += [HERE, os.path.join(HERE, "..", "third_party", "wince-decompr")]   # after the standard library: tools/dis.py is not its dis

from romfs import Rom  # noqa: E402
from wincedecompr import CEDecompressROM  # noqa: E402

ROOT = os.path.join(HERE, "..", "extracted")


def decompress(data, size):
    out = bytearray(size + 4096)
    n = CEDecompressROM(data, len(data), out, size, 0, 1, 4096)
    if n is None or n < 0:
        raise ValueError("decompression failed")
    return bytes(out[:n])


def extract(path):
    name = os.path.splitext(os.path.basename(path))[0]
    rom = Rom(path)
    out = os.path.join(ROOT, name)
    os.makedirs(os.path.join(out, "files"), exist_ok=True)

    files = []
    for f in rom.files:
        entry = dict(name=f.name, attrs=f.attrs, realsize=f.realsize, compsize=f.compsize,
                     load=f.load, compressed=f.compressed, extracted=False)
        try:
            data = (decompress(rom.read(f.load, f.compsize), f.realsize) if f.compressed
                    else rom.read(f.load, f.realsize))
            with open(os.path.join(out, "files", f.name), "wb") as fh:
                fh.write(data)
            entry["extracted"] = len(data) == f.realsize
        except Exception as e:  # keep going; the manifest records the failure
            entry["error"] = str(e)
        files.append(entry)

    modules = []
    bad = 0
    for m in rom.modules:
        mdir = os.path.join(out, "modules", m.name)
        os.makedirs(mdir, exist_ok=True)
        secs = []
        for i, s in enumerate(m.sections):
            sec = dict(rva=s.rva, vsize=s.vsize, psize=s.psize, dataptr=s.dataptr,
                       realaddr=s.realaddr, flags=s.flags, compressed=s.compressed)
            try:
                raw = rom.read(s.dataptr, s.psize) if s.psize else b""
                # Decompressed or not, a section is padded with zeros to its virtual size.
                data = decompress(raw, s.vsize) if (s.compressed and s.psize) else raw
                sec["datasize"] = len(data)
                data = data[:s.vsize].ljust(s.vsize, bytes(1))
                with open(os.path.join(mdir, f"sec{i}.bin"), "wb") as fh:
                    fh.write(data)
            except Exception as e:
                sec["error"] = str(e)
                bad += 1
            secs.append(sec)
        modules.append(dict(name=m.name, attrs=m.attrs, size=m.size, e32=m.e32, sections=secs))

    manifest = dict(image=os.path.basename(path), delta=rom.delta, romhdr=rom.hdr,
                    modules=modules, files=files)
    with open(os.path.join(out, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=1)

    done = sum(f["extracted"] for f in files)
    print(f"{name}: {len(modules)} modules ({bad} section errors), "
          f"{done}/{len(files)} files extracted")


if __name__ == "__main__":
    for p in sys.argv[1:]:
        extract(p)
