"""Keep firmware bytes out of git: check staged (or all tracked) files.

Refuses a file that
  - sits under a firmware-derived tree (firmware/, extracted/, decomp/, third_party/,
    ghidra/project/, ghidra/logs/), even when force-added;
  - has a binary extension (.bin, .exe, .dll, .gem, .xur, .png, ...) or a NUL byte;
  - is over 512 KiB;
  - holds a long hex run (64+ hex digits), a long base64 run (120+ characters) or a long
    byte-literal list (64+ "0x.." items in a row): the shapes a pasted dump takes.

Contents are read from the index (what will be committed), not the working tree.

usage: python tools/policy.py [--staged]      (default: every tracked file)
Run by .githooks/pre-commit; enable with `git config core.hooksPath .githooks`.
"""
import re
import subprocess
import sys

TREES = ("firmware/", "extracted/", "decomp/", "third_party/", "ghidra/project/", "ghidra/logs/")
BINARY_EXT = {
    ".bin", ".nb0", ".exe", ".dll", ".sys", ".lib", ".obj", ".o", ".so", ".a", ".dat",
    ".gem", ".xur", ".xzp", ".png", ".jpg", ".jpeg", ".bmp", ".dds", ".gif", ".ico",
    ".ttf", ".otf", ".wav", ".wma", ".mp3", ".wmv", ".mp4", ".zip", ".7z", ".cab", ".gzf",
    ".rep", ".class", ".jar",
}
MAX_BYTES = 512 * 1024
HEX_RUN = re.compile(rb"[0-9A-Fa-f]{64,}")
B64_RUN = re.compile(rb"[A-Za-z0-9+/]{120,}={0,2}")
BYTE_LIST = re.compile(rb"(?:0x[0-9A-Fa-f]{1,8}\s*,\s*){64,}")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def problems(path, data):
    low = path.lower()
    if low.startswith(TREES):
        return "inside a firmware-derived tree"
    ext = low[low.rfind("."):] if "." in low.rsplit("/", 1)[-1] else ""
    if ext in BINARY_EXT:
        return f"binary file type {ext}"
    if len(data) > MAX_BYTES:
        return f"{len(data) // 1024} KiB (limit {MAX_BYTES // 1024})"
    if b"\0" in data:
        return "binary content (NUL byte)"
    for rx, what in ((HEX_RUN, "hex run"), (B64_RUN, "base64 run"), (BYTE_LIST, "byte list")):
        m = rx.search(data)
        if m:
            line = data.count(b"\n", 0, m.start()) + 1
            return f"long {what} at line {line}"
    return None


def main():
    staged = "--staged" in sys.argv[1:]
    if staged:
        names = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    else:
        names = git("ls-files", "-z")
    paths = [p for p in names.decode("utf-8").split("\0") if p]
    bad = []
    for p in paths:
        why = problems(p, git("show", f":{p}"))
        if why:
            bad.append((p, why))
    for p, why in bad:
        print(f"policy: {p}: {why}", file=sys.stderr)
    if bad:
        print(f"policy: {len(bad)} file(s) refused; firmware bytes stay out of git "
              "(see .gitignore). Unstage them or fix the content.", file=sys.stderr)
        return 1
    print(f"policy: {len(paths)} file(s) checked, all clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
