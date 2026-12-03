"""Read the slice's memory image (decomp/link/image.bin, tools/zlink.py) at a firmware
address: a wide string, a narrow string, or words.

    python tools/peek.py ADDR [--w | --a | --words N]   (ADDR in hex; --w is the default)
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINK = os.path.join(ROOT, "decomp", "link")


def read(addr, n):
    with open(os.path.join(LINK, "image.txt"), encoding="utf-8") as f:
        for line in f:
            start, size, off, _ = line.split()
            start, size, off = int(start, 16), int(size, 16), int(off, 16)
            if start <= addr < start + size:
                with open(os.path.join(LINK, "image.bin"), "rb") as b:
                    b.seek(off + addr - start)
                    return b.read(min(n, start + size - addr))
    sys.exit(f"0x{addr:08x} is in no block of the image")


def main():
    addr = int(sys.argv[1], 16)
    mode = sys.argv[2] if len(sys.argv) > 2 else "--w"
    if mode == "--words":
        n = int(sys.argv[3]) if len(sys.argv) > 3 else 8
        data = read(addr, 4 * n)
        print(" ".join(f"{w:08x}" for w in struct.unpack(f"<{len(data) // 4}I", data[:len(data) // 4 * 4])))
    elif mode == "--a":
        print(repr(read(addr, 1024).split(b"\0")[0].decode("latin-1")))
    else:
        data = read(addr, 2048)
        units = struct.unpack(f"<{len(data) // 2}H", data[:len(data) // 2 * 2])
        end = units.index(0) if 0 in units else len(units)
        print(repr("".join(map(chr, units[:end]))))


if __name__ == "__main__":
    main()
