"""Parse Windows CE B000FF (.bin) images into a sparse memory map.

Format: "B000FF\n", u32 image_start, u32 image_len, then records of
(u32 addr, u32 len, u32 checksum, data[len]). A record with addr == 0 ends the
image; its len field is the entry point and its checksum is 0. (A real record can
also start at address 0, as in ZBoot.bin, so the checksum has to be checked too.)
"""
import struct
import sys
from bisect import bisect_right

SIGNATURE = b"B000FF\n"


class Image:
    def __init__(self, path):
        self.path = path
        self.records = []  # (addr, bytes), sorted by addr
        with open(path, "rb") as f:
            raw = f.read()
        if raw[:7] != SIGNATURE:
            raise ValueError(f"{path}: not a B000FF image")
        self.start, self.length = struct.unpack_from("<II", raw, 7)
        pos = 15
        self.entry = None
        while pos + 12 <= len(raw):
            addr, ln, csum = struct.unpack_from("<III", raw, pos)
            pos += 12
            if addr == 0 and csum == 0:
                self.entry = ln
                break
            data = raw[pos:pos + ln]
            if len(data) != ln:
                raise ValueError(f"{path}: truncated record at 0x{addr:08x}")
            if (sum(data) & 0xFFFFFFFF) != csum:
                raise ValueError(f"{path}: bad checksum at 0x{addr:08x}")
            self.records.append((addr, data))
            pos += ln
        self.records.sort(key=lambda r: r[0])
        self._addrs = [r[0] for r in self.records]

    def read(self, addr, size):
        """Read bytes at a virtual address; gaps between records read as zero."""
        out = bytearray(size)
        i = max(bisect_right(self._addrs, addr) - 1, 0)
        end = addr + size
        while i < len(self.records):
            raddr, data = self.records[i]
            if raddr >= end:
                break
            lo, hi = max(addr, raddr), min(end, raddr + len(data))
            if lo < hi:
                out[lo - addr:hi - addr] = data[lo - raddr:hi - raddr]
            i += 1
        return bytes(out)

    def contains(self, addr):
        i = bisect_right(self._addrs, addr) - 1
        return i >= 0 and addr < self.records[i][0] + len(self.records[i][1])

    def u32(self, addr):
        return struct.unpack("<I", self.read(addr, 4))[0]

    def cstr(self, addr, limit=512):
        s = self.read(addr, limit)
        return s.split(b"\0", 1)[0].decode("latin-1")

    def flat(self):
        """The whole image as one bytes object starting at self.start."""
        return self.read(self.start, self.length)


if __name__ == "__main__":
    for p in sys.argv[1:]:
        img = Image(p)
        print(f"{p}: start=0x{img.start:08x} len=0x{img.length:08x} "
              f"entry=0x{img.entry or 0:08x} records={len(img.records)}")
