"""recipe: what the phone makes from the owner's firmware, and how each piece must check out (1072).

The APK carries no part of the firmware: android/host/src/main/c/zfirm.c makes image.bin and
the Windows files on the phone from PavoBaseline.cab, by this recipe:
    cab SHA1                 the cabinet the owner picks
    module NAME              image.bin's modules, in image.txt's order (zlink's fills.txt)
    fill VA VALUE            an import slot and its value (zlink's fills.txt)
    image SHA1 SIZE          decomp/link/image.bin as zlink made it
    file NAME SHA1 SIZE      each Windows file (extracted/NK/files, then EXT's over them)
    bytes OUT MODULE RVA SIZE SHA1
                             bytes of a module as loaded: the start-up bar's bitmap, zsplash.exe's
                             bitmap resource 1 (tools/splash.py), for Screen.kt

usage: python tools/recipe.py OUT          (apk.sh)
       python tools/recipe.py --check DIR  (apk.sh: no file under DIR, the APK's staged
                                            files, is one of the firmware's: the cabinet, its
                                            images, their files, sections and rebuilt PEs, or
                                            image.bin)
"""
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pe  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CAB = os.path.join(ROOT, "firmware", "hd-pavo-4.5-109", "PavoBaseline.cab")
LINK = os.path.join(ROOT, "decomp", "link")


def sha1(path):
    with open(path, "rb") as f:
        return hashlib.sha1(f.read()).hexdigest()


def bitmap(path, ident=1):
    """(rva, size) of a PE's bitmap resource (RT_BITMAP) ident, any language (as splash.py)."""
    p = pe.PE(path)
    base, _ = p.dirs[2]

    def entries(off):
        nnamed, nid = struct.unpack_from("<HH", p.read(base + off, 16), 12)
        for i in range(nnamed + nid):
            yield struct.unpack("<II", p.read(base + off + 16 + 8 * i, 8))

    for name, sub in entries(0):
        if name == 2 and sub & 0x80000000:
            for name2, sub2 in entries(sub & 0x7FFFFFFF):
                if name2 == ident and sub2 & 0x80000000:
                    for _, leaf in entries(sub2 & 0x7FFFFFFF):
                        rva, size = struct.unpack("<II", p.read(base + leaf, 8))
                        return rva, size, hashlib.sha1(p.read(rva, size)).hexdigest()
    sys.exit(f"recipe: no bitmap {ident} in {path}")


def windows_files():
    """{name: path}: NK's files, then EXT's over them, as the Windows folder gets them."""
    out = {}
    for image in ("NK", "EXT"):
        d = os.path.join(ROOT, "extracted", image, "files")
        for name in sorted(os.listdir(d)):
            out[name] = os.path.join(d, name)
    return out


def main(out):
    image = os.path.join(LINK, "image.bin")
    lines = [f"cab {sha1(CAB)}"]
    with open(os.path.join(LINK, "fills.txt"), encoding="utf-8") as f:
        lines += f.read().splitlines()
    lines.append(f"image {sha1(image)} {os.path.getsize(image)}")
    files = windows_files()
    lines += [f"file {name} {sha1(path)} {os.path.getsize(path)}" for name, path in sorted(files.items())]
    rva, size, digest = bitmap(os.path.join(ROOT, "extracted", "EXT", "pe", "zsplash.exe"))
    lines.append(f"bytes splash.dib zsplash.exe {rva:x} {size} {digest}")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"recipe: {len(files)} files, image.bin {os.path.getsize(image)} bytes, to {os.path.relpath(out, ROOT)}")


def check(stage):
    firmware = {}
    for d, _, names in os.walk(os.path.join(ROOT, "extracted")):
        for name in names:
            firmware.setdefault(sha1(os.path.join(d, name)), os.path.join(d, name))
    for path in (CAB, os.path.join(LINK, "image.bin")) + tuple(
            os.path.join(os.path.dirname(CAB), "raw", n) for n in ("NK.bin", "EXT.bin", "Recovery.bin", "ZBoot.bin")):
        if os.path.exists(path):
            firmware[sha1(path)] = path
    n, bad = 0, []
    for d, _, names in os.walk(stage):
        for name in names:
            path = os.path.join(d, name)
            n += 1
            if os.path.getsize(path) >= 64 and sha1(path) in firmware:
                bad.append(f"{os.path.relpath(path, ROOT)} is {os.path.relpath(firmware[sha1(path)], ROOT)}")
    if bad:
        sys.exit("recipe: firmware in the APK's files:\n  " + "\n  ".join(bad))
    print(f"recipe: {n} staged files, none of them the firmware's ({len(firmware)} checked)")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--check"]:
        check(sys.argv[2])
    else:
        main(sys.argv[1])
