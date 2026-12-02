"""Disassemble original ARM code from a module image, for checking what Ghidra decompiled.

    python tools/dis.py MODULE ADDRESS [BYTES]      e.g. python tools/dis.py zd3d.dll 41938638 0x80
    python tools/dis.py MODULE NAME [BYTES]         e.g. python tools/dis.py xmllite.dll WriteCharEntity

A NAME is looked up in the fixed header (decomp/<module>/fixed/<module>.h); without BYTES
it disassembles up to the next function there (at most 0x800 bytes).

Copies the bytes out of extracted/*/pe/<module> (fixc.image) into an ELF with the NDK's
llvm-objcopy and disassembles that with llvm-objdump, since llvm-objdump can't read the
WinCE PE files directly. Prints to the terminal; writes only temporary files.
"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fixc  # noqa: E402


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    module, start, size = sys.argv[1], None, int(sys.argv[3], 0) if len(sys.argv) > 3 else None
    if re.fullmatch(r"(0x)?[0-9a-fA-F]+", sys.argv[2]):
        start = int(sys.argv[2], 16)
    header = os.path.join(fixc.ROOT, "decomp", module, "fixed", module + ".h")
    fns = {}
    if os.path.exists(header):
        text = open(header, encoding="utf-8").read()
        fns = {n: int(a, 16) for n, a in re.findall(r"\b(\w+)\(.*\); // @([0-9a-f]+)$", text, re.M)}
    if start is None:
        hits = [n for n in fns if n == sys.argv[2] or n.endswith("__" + sys.argv[2])]
        if len(hits) != 1:
            sys.exit(f"{len(hits)} functions named {sys.argv[2]} in {header}: {' '.join(hits[:8])}")
        start = fns[hits[0]]
    if size is None:
        later = [a for a in fns.values() if a > start]
        size = min(min(later) - start, 0x800) if later and not sys.argv[2][0].isdigit() else 0x40
    for va, data in fixc.image(module).items():
        if va <= start < va + len(data):
            chunk = data[start - va:start - va + size]
            break
    else:
        sys.exit(f"{start:#x} is not in {module}")
    with tempfile.TemporaryDirectory() as tmp:
        raw, elf = os.path.join(tmp, "code.bin"), os.path.join(tmp, "code.o")
        open(raw, "wb").write(chunk)
        subprocess.run([fixc.tool("llvm-objcopy"), "-I", "binary", "-O", "elf32-littlearm",
                        "--rename-section=.data=.text,code", raw, elf], check=True)
        out = subprocess.run([fixc.tool("llvm-objdump"), "-D", "-j", ".text", "--triple=armv7",
                              "--no-show-raw-insn", elf],
                             capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s*(.*)$", line)
        if m:   # offsets in the ELF start at 0: print original addresses
            text = re.sub(r"0x([0-9a-f]+) <[^>]*>",
                          lambda b: f"{(int(b.group(1), 16) + start) & 0xffffffff:#x}", m.group(2))
            print(f"{int(m.group(1), 16) + start:08x}  {text}")


if __name__ == "__main__":
    main()
