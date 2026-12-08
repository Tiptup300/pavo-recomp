"""The firmware's start-up bar for the host app's loading screen (QUEUE.md 1029).

    python tools/splash.py OUT.png

zsplash.exe draws the Zune's start: its one bitmap resource (1 by 380, 32-bit, the colour
ramp from blue through magenta to orange) stretched 48 wide, rising from the bottom
(FUN_00011e48, FUN_00011c84). This writes that bitmap as a PNG, for apk.sh to stage with
the firmware (outside git); Screen.kt draws it while no frame has come.
"""
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pe  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RT_BITMAP = 2


def resource(p, kind, ident):
    """The data of resource (kind, ident), any language, or None."""
    base, _ = p.dirs[2]

    def entries(off):
        nnamed, nid = struct.unpack_from("<HH", p.read(base + off, 16), 12)
        for i in range(nnamed + nid):
            yield struct.unpack("<II", p.read(base + off + 16 + 8 * i, 8))

    for name, sub in entries(0):
        if name != kind or not sub & 0x80000000:
            continue
        for name2, sub2 in entries(sub & 0x7FFFFFFF):
            if name2 != ident or not sub2 & 0x80000000:
                continue
            for _, leaf in entries(sub2 & 0x7FFFFFFF):
                rva, size = struct.unpack("<II", p.read(base + leaf, 8))
                return p.read(rva, size)
    return None


def png(width, height, rgba_rows):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    raw = b"".join(b"\0" + row for row in rgba_rows)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    exe = os.path.join(ROOT, "extracted", "EXT", "pe", "zsplash.exe")
    data = resource(pe.PE(exe), RT_BITMAP, 1)
    if not data:
        sys.exit(f"splash.py: no bitmap 1 in {exe}")
    size, w, h, _, bpp, compression = struct.unpack_from("<IiiHHI", data, 0)
    if bpp != 32 or compression != 0:
        sys.exit(f"splash.py: bitmap 1 is {bpp}-bit, compression {compression}; expected 32-bit, none")
    px = data[size:size + 4 * w * abs(h)]
    rows = [px[4 * w * y:4 * w * (y + 1)] for y in range(abs(h))]
    if h > 0:                                # bottom-up
        rows.reverse()
    rgba = [b"".join(bytes((r[i + 2], r[i + 1], r[i], 255)) for i in range(0, len(r), 4)) for r in rows]
    with open(sys.argv[1], "wb") as f:
        f.write(png(w, abs(h), rgba))
    print(f"splash.py: {w}x{abs(h)} to {sys.argv[1]}")


if __name__ == "__main__":
    main()
