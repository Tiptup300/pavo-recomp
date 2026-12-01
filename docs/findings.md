# Findings

Measured or read facts that later steps depend on, newest first. Each says how it was
found. "Not checked" means just that.

## 2026-12-01: xmllite builds (`tools/fixc.py xmllite.dll --obj`)

- **xmllite.dll compiles to an arm64 object with all 591 functions** (317 KB), under the
  arena model, with no hand edits. The machine code was spot-checked: firmware globals
  are 32-bit stores at their own addresses (`str w0` to `0x417f8608`), and a vtable
  pointer store writes `0x417d103c`.
- **The AArch64 backend miscompiles narrow stores through `__ptr32` pointers.** A 2-byte
  or 1-byte store through an `addrspace(271)` pointer is emitted as a 4-byte `str w`, and
  a 64-bit value truncated to 32 bits is stored with `str x`. This happens at `-O0` and
  `-O2`, with the NDK's clang 21. Loads are correct at every width, and the IR is correct.
  The workaround, applied in `fixc --obj`, is an `addrspacecast` to a normal pointer
  before every load, store, atomic and `memset`/`memcpy` in the IR. Found by reading the
  assembly of small tests.
- **Calls whose arguments start on the next line** were missed by the first version
  of the `Z_CALL` rule. One of them made the backend crash ("Cannot select
  AArch64ISD::CALL"), because the callee was a 32-bit pointer. A call through a raw
  32-bit pointer is now impossible to miss, because the build fails on it.

## 2026-12-01: first compile check (`xmllite.dll`, `tools/fixc.py --check`)

- **clang supports 32-bit pointers on arm64.** `T * __ptr32 __uptr` with
  `-fms-extensions` gives a 4-byte slot: loads zero-extend (`ldr w0`), stores truncate
  (`str w1`), indexing steps by 4. Checked by compiling a test file with the NDK's clang
  21 at `-O2` and reading the assembly. This makes the low-4 GB arena model cheap; see
  `docs/arena.md`.
- **Most compile errors were missing declarations.** The first check gave 3,428 errors.
  `ZuneExportC` now also writes `<module>.h` (Ghidra's data types, every function's
  prototype with its address, and the globals). With that header and four `fixc` rules
  the count is 476, with no undeclared names. All 476 are sites the arena model has to
  handle (int-pointer 300, function stored as a value 124), plus two Ghidra problems
  (results dropped 48, conflicting global types 4).
- **Ghidra drops some return values.** Eleven xmllite functions decompile as `void`
  while their callers use the result. One is `FUN_417da544`, a bump allocator whose
  callers use the returned pointer. Found from clang's "assigning from incompatible
  type 'void'" errors. The fix (giving those functions a return value in Ghidra) is
  not done yet.
- **Pointers loaded from memory are the main silent hazard**: 1,222 `*(T **)` sites in
  xmllite alone, which would read 8 bytes on arm64 with no compiler error. Counted by
  regex over the fixed C.
- **The Ghidra export's `data/` folder holds only the PE headers** for every module.
  Not checked why. The section bytes are in `extracted/*/pe/<module>` anyway, and step
  4c can load them from there.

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
