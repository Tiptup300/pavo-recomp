"""Disassemble original ARM code from a module image, for checking what Ghidra decompiled.

    python tools/dis.py MODULE ADDRESS [BYTES]      e.g. python tools/dis.py zd3d.dll 41938638 0x80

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
    module, start = sys.argv[1], int(sys.argv[2], 16)
    size = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x40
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
