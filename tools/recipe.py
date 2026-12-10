"""recipe: what the phone makes from the owner's firmware, and how each piece must check out (1072).

The APK carries no part of the firmware: android/host/src/main/c/zfirm.c makes image.bin and
the Windows files on the phone from PavoBaseline.cab, by this recipe:
    cab SHA1                 the cabinet the owner picks
    module NAME              image.bin's modules, in image.txt's order (zlink's fills.txt)
    fill VA VALUE            an import slot and its value (zlink's fills.txt)
    image SHA1 SIZE          decomp/link/image.bin as zlink made it
    file NAME SHA1 SIZE      each Windows file (extracted/NK/files, then EXT's over them)

usage: python tools/recipe.py OUT    (apk.sh)
"""
import hashlib
import os
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
CAB = os.path.join(ROOT, "firmware", "hd-pavo-4.5-109", "PavoBaseline.cab")
LINK = os.path.join(ROOT, "decomp", "link")


def sha1(path):
    with open(path, "rb") as f:
        return hashlib.sha1(f.read()).hexdigest()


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
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"recipe: {len(files)} files, image.bin {os.path.getsize(image)} bytes, to {os.path.relpath(out, ROOT)}")


if __name__ == "__main__":
    main(sys.argv[1])
