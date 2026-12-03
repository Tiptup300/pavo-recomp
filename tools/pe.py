"""Minimal PE32 reader: headers, sections, imports and exports."""
import struct


class PE:
    def __init__(self, path):
        self.path = path
        self.raw = open(path, "rb").read()
        if self.raw[:2] != b"MZ":
            raise ValueError(f"{path}: no MZ header")
        pe = struct.unpack_from("<I", self.raw, 0x3C)[0]
        if self.raw[pe:pe + 4] != b"PE\0\0":
            raise ValueError(f"{path}: no PE header")
        (self.machine, nsec, self.timestamp, _, _, optsize,
         self.characteristics) = struct.unpack_from("<HHIIIHH", self.raw, pe + 4)
        opt = pe + 24
        self.magic = struct.unpack_from("<H", self.raw, opt)[0]
        if self.magic != 0x10B:
            raise ValueError(f"{path}: not PE32")
        self.entry, = struct.unpack_from("<I", self.raw, opt + 16)
        self.image_base, = struct.unpack_from("<I", self.raw, opt + 28)
        self.image_size, = struct.unpack_from("<I", self.raw, opt + 56)
        self.subsystem, = struct.unpack_from("<H", self.raw, opt + 68)
        ndirs, = struct.unpack_from("<I", self.raw, opt + 92)
        self.dirs = [struct.unpack_from("<II", self.raw, opt + 96 + 8 * i) for i in range(ndirs)]
        self.sections = []
        sh = opt + optsize
        for i in range(nsec):
            name, vsize, rva, rawsize, rawptr, _, _, _, _, flags = struct.unpack_from(
                "<8sIIIIIIHHI", self.raw, sh + 40 * i)
            self.sections.append(dict(name=name.rstrip(b"\0").decode("latin-1"), vsize=vsize,
                                      rva=rva, rawsize=rawsize, rawptr=rawptr, flags=flags))

    @property
    def is_dll(self):
        return bool(self.characteristics & 0x2000)

    def read(self, rva, size):
        """Read bytes at an RVA, zero-filling the part of a section past its raw data."""
        for s in self.sections:
            if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["rawsize"]):
                off = rva - s["rva"]
                avail = self.raw[s["rawptr"] + off:s["rawptr"] + min(s["rawsize"], off + size)] \
                    if off < s["rawsize"] else b""
                return avail.ljust(size, b"\0")
        return b"\0" * size

    def u32(self, rva):
        return struct.unpack("<I", self.read(rva, 4))[0]

    def cstr(self, rva, limit=256):
        return self.read(rva, limit).split(b"\0", 1)[0].decode("latin-1")

    def exports(self):
        """{ordinal: name or None}"""
        rva, size = self.dirs[0] if self.dirs else (0, 0)
        if not size:
            return {}
        (_, _, _, _, _, base, nfuncs, nnames, funcs, names, ords) = struct.unpack(
            "<IIHHIIIIIII", self.read(rva, 40))
        out = {base + i: None for i in range(nfuncs) if self.u32(funcs + 4 * i)}
        for i in range(nnames):
            o = struct.unpack("<H", self.read(ords + 2 * i, 2))[0]
            out[base + o] = self.cstr(self.u32(names + 4 * i))
        return out

    def export_addrs(self):
        """{name: virtual address} for named exports."""
        rva, size = self.dirs[0] if self.dirs else (0, 0)
        if not size:
            return {}
        (_, _, _, _, _, base, nfuncs, nnames, funcs, names, ords) = struct.unpack(
            "<IIHHIIIIIII", self.read(rva, 40))
        out = {}
        for i in range(nnames):
            o = struct.unpack("<H", self.read(ords + 2 * i, 2))[0]
            out[self.cstr(self.u32(names + 4 * i))] = self.image_base + self.u32(funcs + 4 * o)
        return out

    def va_read(self, va, size):
        return self.read(va - self.image_base, size)

    def imports(self):
        """[(dll, [ordinal int or name str, ...])]"""
        rva, size = self.dirs[1] if len(self.dirs) > 1 else (0, 0)
        out = []
        while size:
            ilt, _, _, name, iat = struct.unpack("<5I", self.read(rva, 20))
            if not name:
                break
            thunks = ilt or iat
            syms = []
            while True:
                t = self.u32(thunks)
                if not t:
                    break
                syms.append(t & 0xFFFF if t & 0x80000000 else self.cstr(t + 2))
                thunks += 4
            out.append((self.cstr(name), syms))
            rva += 20
        return out
