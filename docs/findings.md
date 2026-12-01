# Findings

Measured or read facts that later steps depend on, newest first. Each says how it was
found. "Not checked" means just that.

## 2026-11-30: census of the cut line (`tools/census.py`, `docs/census.md`)

- **Every shader is a Tegra binary.** All four `glShaderBinary` call sites (two in
  `zd3d.dll`, two in `zsplash.exe`) pass format `0x890B`, `GL_NVIDIA_PLATFORM_BINARY_NV`,
  and no keep-module imports `glShaderSource` or `glCompileShader`. A Pixel's GPU can't
  load these, so step 5's graphics shim needs a replacement shader (GLSL ES source) for
  each binary, or a way to read the binaries. The other 50 GLES2 imports map 1:1 onto
  Android's GLES2 (pointer arguments translated from the arena). Found by grepping the
  calls in `decomp/zd3d.dll/zd3d.dll.c` and `decomp/zsplash.exe/zsplash.exe.c`. How many
  distinct shaders there are, and whether any existing Tegra shader tool reads this
  format: not checked.
- **The first slice uses 308 of the 388 cut-line imports**: 83 have a same-behavior
  Android function (GLES2, EGL, libm, `memcpy` family, ARM division helpers), 225 need a
  shim or a stub. All 12 service channels outside the kept services become stubs; the 5
  kept ones (`ZME0:`, `ZCN0:`, `ZCO0:`, `ZAM0:`, `ZHD0:`) route in-process.
- **No wide-string function is `host`.** WinCE's `wchar_t` is 16-bit and Android's is
  32-bit, so all of `wcslen`, `wcscmp`, `_snwprintf_s`, `towlower` and the rest need
  16-bit implementations in the shim.
- **`rand` is not `host`.** The MSVC CRT's `rand` returns 15 bits (`RAND_MAX` 0x7FFF);
  bionic's returns 31. The queue shuffle (`Runtime::Std::RandomShuffle`) uses it.
- **Three imports have no direct caller**: `LoadStringW`, `HeapReAlloc`, `HeapSize`.
  They may be reached through pointers; not checked.
- **Toolchain on this PC**: the Android NDK 30 (`%LOCALAPPDATA%\Android\Sdk\ndk`) brings
  clang 21, which can check and compile C for any target. Linking a program that runs on
  the PC needs a Windows C runtime (llvm-mingw or the MSVC build tools), which isn't
  installed.
