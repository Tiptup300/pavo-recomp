"""Read the WinCE 6 ROM table of contents (ROMHDR, modules, files) from a B000FF image.

Addresses inside the ROM are virtual. The "ECEC" marker at image_start + 0x40 is
followed by the ROMHDR's virtual address and its offset from image_start, which
gives the virtual-to-image delta.
"""
import struct
import sys
from dataclasses import dataclass, field

from b000ff import Image

FILE_ATTRIBUTE_COMPRESSED = 0x800

ROMHDR_FMT = "<17I2H3I"
ROMHDR_FIELDS = (
    "dllfirst dlllast physfirst physlast nummods ulRAMStart ulRAMFree ulRAMEnd "
    "ulCopyEntries ulCopyOffset ulProfileLen ulProfileOffset numfiles ulKernelFlags "
    "ulFSRamPercent ulDrivglobStart ulDrivglobLen usCPUType usMiscFlags pExtensions "
    "ulTrackingStart ulTrackingLen"
).split()

TOC_FMT = "<IQIIIII"     # attrs, filetime, size, name, e32, o32, load
FILES_FMT = "<IQIIII"    # attrs, filetime, realsize, compsize, name, load

# e32_rom (WinCE 6): objcnt, imageflags, entryrva, vbase, subsysmajor, subsysminor,
# stackmax, vsize, sect14rva, sect14size, timestamp, 9 x (rva, size), subsys
E32_FMT = "<HHIIHHIIIII18IH"
O32_FMT = "<6I"           # vsize, rva, psize, dataptr, realaddr, flags
IMAGE_SCN_COMPRESSED = 0x2000

E32_UNITS = ("export", "import", "resource", "exception", "security", "fixup",
             "debug", "imagecopyright", "tls")


@dataclass
class Section:
    vsize: int
    rva: int
    psize: int
    dataptr: int
    realaddr: int
    flags: int

    @property
    def compressed(self):
        return bool(self.flags & IMAGE_SCN_COMPRESSED)


@dataclass
class Module:
    name: str
    attrs: int
    size: int
    filetime: int
    e32: dict
    sections: list = field(default_factory=list)


@dataclass
class File:
    name: str
    attrs: int
    realsize: int
    compsize: int
    load: int
    filetime: int

    @property
    def compressed(self):
        return bool(self.attrs & FILE_ATTRIBUTE_COMPRESSED)


class Rom:
    def __init__(self, path):
        self.img = Image(path)
        marker = self.img.start + 0x40
        if self.img.read(marker, 4) != b"ECEC":
            raise ValueError(f"{path}: no ECEC marker")
        hdr_va, hdr_off = struct.unpack("<II", self.img.read(marker + 4, 8))
        self.delta = hdr_va - (self.img.start + hdr_off)   # va - image address
        self.hdr_va = hdr_va
        vals = struct.unpack(ROMHDR_FMT, self.read(hdr_va, struct.calcsize(ROMHDR_FMT)))
        self.hdr = dict(zip(ROMHDR_FIELDS, vals))
        self.modules = []
        self.files = []
        pos = hdr_va + struct.calcsize(ROMHDR_FMT)
        tsz = struct.calcsize(TOC_FMT)
        for _ in range(self.hdr["nummods"]):
            attrs, ft, size, name, e32, o32, load = struct.unpack(TOC_FMT, self.read(pos, tsz))
            self.modules.append(self._module(attrs, ft, size, self.cstr(name), e32, o32))
            pos += tsz
        fsz = struct.calcsize(FILES_FMT)
        for _ in range(self.hdr["numfiles"]):
            attrs, ft, real, comp, name, load = struct.unpack(FILES_FMT, self.read(pos, fsz))
            self.files.append(File(self.cstr(name), attrs, real, comp, load, ft))
            pos += fsz

    def read(self, va, size):
        return self.img.read(va - self.delta, size)

    def cstr(self, va):
        return self.img.cstr(va - self.delta)

    def _module(self, attrs, ft, size, name, e32_va, o32_va):
        v = struct.unpack(E32_FMT, self.read(e32_va, struct.calcsize(E32_FMT)))
        e32 = dict(objcnt=v[0], imageflags=v[1], entryrva=v[2], vbase=v[3],
                   subsysmajor=v[4], subsysminor=v[5], stackmax=v[6], vsize=v[7],
                   sect14rva=v[8], sect14size=v[9], timestamp=v[10], subsys=v[29])
        e32["units"] = {n: (v[11 + 2 * i], v[12 + 2 * i]) for i, n in enumerate(E32_UNITS)}
        m = Module(name, attrs, size, ft, e32)
        osz = struct.calcsize(O32_FMT)
        for i in range(e32["objcnt"]):
            m.sections.append(Section(*struct.unpack(O32_FMT, self.read(o32_va + i * osz, osz))))
        return m


if __name__ == "__main__":
    rom = Rom(sys.argv[1])
    print(f"delta=0x{rom.delta:08x} romhdr=0x{rom.hdr_va:08x}")
    for k, v in rom.hdr.items():
        print(f"  {k:16} 0x{v:08x}")
    ncomp = sum(s.compressed for m in rom.modules for s in m.sections)
    print(f"modules={len(rom.modules)} files={len(rom.files)} "
          f"compressed sections={ncomp} compressed files={sum(f.compressed for f in rom.files)}")
