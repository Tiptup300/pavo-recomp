# Findings

Measured or read facts that later steps depend on, newest first. Each says how it was
found. "Not checked" means just that.

## 2026-12-02: gemstone's last differences (signedness, NaN, load order)

Read from `decomp/gemstone.exe/test/diff.txt` after the piece build.

- **Ghidra never casts an "undefined" operand of a signed op.** In FUN_00024688 the loop
  count is `(param_1[1] - (int)piVar8) / 0x21c` with `param_1` an `undefined4 *`.
  Ghidra's p-code divides signed (INT_SDIV), but in C the difference is `uint32_t`
  (ghidra.h's `undefined4`), so a negative difference became a huge unsigned count and
  the C looped where the original returned. Ghidra decides casts by its own type of each
  operand and treats undefined as fitting either signedness. `ZuneExportC` now prints
  each operand of a signed or unsigned division, remainder, right shift or comparison
  that isn't plainly of the op's signedness with a cast to it, such as `(int32_t)(...)`.
  It finds the operand's tokens by their p-code ops. Plain operands get no cast: one
  variable of the right type, a constant, `(int)x`, `*(int *)(...)`, and for a signed op
  arithmetic on signed variables. Casts: zd3d 18, xmllite 385, xuidll 371, gemstone
  529. An operand whose boundary isn't clear gets no cast and a `ZuneSign: unsure` line
  in the Ghidra log (none are left: brackets and a variable's own field tokens were
  the two causes).
- **Ghidra drops the NaN case of a float comparison by default.** ARM's LT after VCMP is
  true for an unordered pair, but Ghidra printed `fVar1 < 30.0f` (false for a NaN). In the
  trial, FUN_0001e290 clamped a NaN frame time to 30 where the original kept the NaN.
  FUN_00087cb0 is the same case. `ZuneExportC` sets the decompiler's NaN option to
  "ignore none", so the NaN tests are printed (`NAN(x)` in ghidra.h).
- **Ghidra passes a float into an "undefined4" with no cast, too.** FUN_00087cb0 calls
  `FUN_000879cc(param_1, param_2, fVar2)`, whose third parameter `ZuneFixProtos` locked as
  a raw `undefined4`. C converted -1.8e-9 by value to 0, where the Zune passed the bits.
  Clang finds every such spot (`-Wfloat-conversion`): 55 in xuidll (stores of a float
  into an `undefined4` slot, float arguments to zd3d's `D3DXMatrixTranslation`), 15 in
  gemstone, none in zd3d or xmllite. fixc's `float_bits` turns each into
  `(T)__builtin_bit_cast(uint32_t, (x))`. It does the same for a float passed through
  `Z_CALL` (an unprototyped call, where C would pass a double): 2 in xuidll. An implicit
  float-to-integer conversion can only come from such a type mismatch, because Ghidra
  prints a real conversion (FLOAT2INT, TRUNC) as an explicit cast.
- **The rest is load order, or loads clang leaves out.** Eight functions read through
  two bad pointers in a different order: with inlining, an inlined callee's reads can
  come first. Five list-provider callbacks (FUN_0003d54c and others) load `*param_3`
  before comparing `param_2` with the object's id; the C loads it only after a match. Two
  (FUN_000747b4, FUN_0007a590) load `param_1[4]` for an argument the inlined callee
  ignores. All are in `tests/explained.txt`.
- **A written stack address isn't a difference.** Main stores a local's address in the
  object it allocates. ztest now compares such words as `<stack>`
  (`docs/testing.md`).
- Three functions still differ because they pass a 0x27c-byte struct by value
  (FUN_00041d58, FUN_00041ea4 and FUN_000473c4, a sort's median-of-three): the by-value
  struct work.

## 2026-12-01: void results read by callers, and structs passed by value

- **A result read through `extraout_r0` didn't count as used.** Rule 2 of
  `ZuneFixProtos` gives a void function a return value when callers use its result, but
  it only looked at a call's output. With the callee typed void, the decompiler models
  r0 after the call as an `INDIRECT` at the call, not as its output, and prints
  `extraout_r0`, which the C sets to 0. Such reads now count, and so do reads in other
  modules: each module writes the imports it reads that way to
  `decomp/LIB/results_used.IMPORTER.txt`, and the exporter's next `-Fix` run reads them.
  Found: xuidll's `XuiElementLayoutTree` (returns `0x80300016` or 0; gemstone tests it
  9 times) and `XuiDestroyBrush` (`mov r0, #0` before its return); zd3d's
  `D3DXMatrixMultiply`, `D3DXMatrixTranslation` and `D3DXVec2TransformCoord` (they return
  their output pointer, as D3DX does); and 5 functions inside modules. It takes up to
  four `-Fix` runs to settle, because a function that now returns a value lets its
  callers pass that value on. [read the instructions before each return; the test
  results are in the round's summary]
- **A struct passed by value across r1-r3 and the stack can't be written in C from
  Ghidra's output.** gemstone's `FUN_00045d70` is a sort's median-of-three over
  2,572-byte elements: `ret = median(ret, a, b, c, less)`, with `a` in r1-r3 plus 2,560
  stack bytes, `b` and `c` on the stack, and `less` after them (`bx r5` from
  `[sp, #0x1e3c]`). The callee spills r1-r3 next to the stack part so the element is
  contiguous. Ghidra gave it 1,931 word parameters. A probe (2026-12-01) set a struct
  type with custom storage (a join of the stack part and r1-r3): the decompiler then
  printed `b`, `c` and `less` right, but lost `a` (it read the spilled registers as a
  local), and the callers still built the copies in the wrong place. So there's no rule
  yet. The four such functions in the slice (`FUN_00041198`, `FUN_00045cd8`,
  `FUN_00045d70`, `FUN_00046fd8`, elements of 636 and 2,572 bytes) and their callers
  stay listed as differences.

## 2026-12-01: the differences left after the first full cycle

- **Ghidra's "simplify predication" can print a run of conditional moves in the wrong
  order.** `movne r7, r4; movne r8, r5; movne r5, #0; movne r4, #0` (a loop retrying with
  its fallback pair, `XuiControlPlayOptionalVisual`) came out as `r5 = 0; r4 = 0; r7 =
  r5; r8 = r4`. Decompiled with `DecompileOptions.setPredicate(false)`, the order is
  right. `ZuneExportC` turns predication off for a function with a run of moves on one
  condition in which a later move overwrites a register an earlier move copied. Ghidra
  names a register-to-register `mov` `cpy`. Turning predication off for every function
  where any conditional instruction overwrites a register read earlier in its run (664
  functions) prints worse C: a value set under a condition becomes Ghidra's `in_r3`, and
  fixc's hazard counts went up several times over. [the function now agrees; the
  printed C is checked by eye]
- **Ghidra's 3-byte integers** (`uint3`, a value it knows has 24 bits, in a 4-byte slot)
  were a plain `unsigned int` in the header, so the fourth byte stayed in. `fixc` makes
  them `unsigned _BitInt(24)` (4 bytes, 24-bit value). [`FUN_41855a90`, a hash of a
  byte-swapped GUID, now agrees]
- **A function that passes registers straight through to a virtual call**
  (`XuiBrushGetDims(brush, &w, &h)`: checks `brush`, then calls its `GetDims` with r1
  and r2 untouched) got one parameter from the decompiler, so its callers dropped the two
  pointers, and then read locals the call should have filled. `ZuneFixProtos` rule P adds
  the parameters if every call in the module sets those registers just before the call,
  and the function writes none of them up to its indirect call. Found 5 in xuidll and
  2 in gemstone. [`FUN_4183ddc0` now passes `&local_2c, &local_30`; what still differs
  there is the original reading those locals uninitialized when the brush is null]
- **Allowed, no fix**: clang skips a load whose value doesn't matter on that path, where
  the original faulted on it (gemstone `FUN_0001eb1c` reads `this->field_10` before
  testing a failed result). The Android translator sometimes hangs on a fault instead of
  passing it on (`UI__XuiPivot__Virtual09` ends `crash:9`; its C is right). Both stay
  listed as differences, so a real hang or a dropped store isn't hidden.

## 2026-12-01: testing the whole first slice (zd3d, xuidll, gemstone; `docs/testing.md`)

Each bug below was found by a function whose result differed from the original's, and
fixed by a rule (no hand edits). How each was confirmed is in brackets.

- **Fixes in how C is compiled** (`docs/arena.md`):
  - `char` is signed on the Zune and unsigned on arm64 Linux: `-fsigned-char`. [zd3d's
    string hash `FUN_41939b14` differed by exactly 0x10100, two sign-extended bytes.]
  - An ARM shift by a register of 32 or more gives 0; arm64 takes the amount modulo 32.
    `fixc --obj` now emits the IR unoptimized, rewrites each shift by a variable amount to
    give ARM's result, then optimizes (1 to 7 per module). [zd3d's `FUN_41938404`,
    `1 << (n & 0xff)`.]
  - The Zune's VFP rounds a multiply and an add separately; clang fused them:
    `-ffp-contract=off`. [`D3DXMatrixMultiply`: +0 against the smallest negative
    subnormal, which IEEE float32 confirms is the fused result.]
  - clang merged `sin(x)` and `cos(x)` into one `sincos` call that skips the import:
    `-fno-builtin`.
- **`fixc` bugs**:
  - The frame rule took `return uStack_8;` for a declaration and deleted it. This was
    the "return value lost" hazard (xmllite 6, zd3d 2, gemstone 18), which the last round
    blamed on conditional instructions. It only matches declarations now.
  - A global was `*(T *)0x41801958UL`, a native 64-bit pointer, so `&DAT_41801958 + i`
    with a negative `i` went above 4 GB instead of wrapping. Globals are `* P32` now.
    [xuidll's `FUN_4180f13c` crashed at `0xffffffffe75cad18`.]
  - `wchar_t * * _EndPtr` (Ghidra's library prototypes space the stars) became
    `wchar16 * P32 *`, a native outer pointer. Spaced stars are handled now (`wcstol`,
    `wcstod`, `wcstoul`).
- **Ghidra's output, fixed before export**:
  - `ldr pc, [sp], #4` (a return) was decoded as an indirect jump when it came after a
    call: the C called an unknown pointer instead of returning. `ZuneFixProtos` marks all
    52 in the slice as returns (xmllite 1, zd3d 6, xuidll 34, gemstone 11).
  - An indirect call can come out with no arguments when `this` is still in r0 from the
    function's entry: 205 in the slice, mostly C++ virtual calls, whose callee then read
    a garbage `this`. `ZuneFixProtos` gives each a call-site override that passes as many
    registers as the function itself takes. [xuidll's texture brushes faulted at
    `0x12c1e624`, the low half of a host pointer left in x0.]
  - A function that tail-calls a function returning a value (`b FUN_418606dc`) came out
    `void`, so its callers in other modules read `extraout_r0`, which is 0 in the C.
    `ZuneFixProtos` gives such functions a return value. [xuidll's
    `XuiLookupStringTableByIndex`, which returns a UI string to gemstone.]
  - The converse: a function some of whose returns pass on what a **void** call left in
    r0 is void (the CRT's `DoExit` returns `TerminateProcess`'s result on one path and
    `InitTerm`'s leftover on the other; the original returned `0x41911018`, the C 0).
    Three refinements, each from a wrong first version:
    - The walk back from a return goes past a conditional call or r0 write (`bleq
      TerminateProcess`, `moveq r0, #66`): on the other path r0 still holds what came
      before.
    - Only calls known to be void count. An indirect call may return a value: the first
      version voided `XuiAlloc` (its allocator hook, `bx r3`, or `malloc`), and its callers
      then dropped the allocation. An import's void is the exporter's guess and doesn't
      count either: gemstone's touch handlers return what xuidll's "void"
      `XuiElementLayoutTree` and `XuiTouchSetPositionOffset` return, and compare it.
    - A function whose every return passes on a call this rule made void is void too
      (`CExit` tail-calls `DoExit`), but not one passing on any void callee: Ghidra's void
      is often a guess (`_msize`).
    - The walk back from a return follows every path into it (jumps too, not only
      fall-through: `FUN_4184ae3c` jumps past its last call to the shared return), and
      each path carries the condition known to hold on it: before `popeq {..., pc}`, a
      `moveq r0, r5` did run (XuiImagePresenter's `CreateInstance` returns
      `E_OUTOFMEMORY` there; without this it was taken for void).
    Result: `DoExit` and `CExit` (gemstone: `Exit`) in each module and a few cleanup
    procedures are void again. The wrongly voided ones (17 in xuidll and
    xmllite, 5 in gemstone) were restored from the return types in the test thunks built
    before (`zt_<module>.c`) with a one-off script, then the rule rerun.
- **Two ways the decompiler lost sp** (`register0x00000054`, which the C sets to 0, so a
  push wrote below address 0: gemstone's `Main` and the CRT start faulted at `0xfffffffc`
  through their callees). `ZuneFixProtos` fixes both:
  - A conditional branch to another function's entry is a conditional tail call
    (`pophi {r4, r5, lr}; bhi FUN_0006e690` in `FUN_00033930`). Ghidra followed it into
    the other function's prologue. Now a CALL_RETURN override (xmllite 5, xuidll 18,
    gemstone 7).
  - A large frame, `ldr r12, [pc, #x]; add sp, sp, r12` (`FUN_00041d58`): the literal is
    in memory Ghidra takes as writable, so sp after it was unknown. Such literals are
    marked constant, which the decompiler folds (gemstone 52, xuidll 1).
- **A local array's address wraps at 32 bits** (`fixc --obj`, `irwrap`): `buf[len - 2]`
  with an unsigned `len` of 0 is 4 bytes below `buf` on the Zune and about 8 GB above it
  on arm64 (gemstone's `FUN_0006abf8` crashed at `0x21eff9096`). A GEP on a local with a
  zero-extended index keeps the low 32 bits of its address (13 in gemstone).
- **Ghidra prints a parallel swap in the wrong order** (open, one instance):
  `XuiControlPlayOptionalVisual` retries with its fallback pair, `movne r7, r4; movne r8,
  r5; movne r5, #0; movne r4, #0`, and Ghidra wrote `param_5 = 0; param_4 = 0; param_3 =
  param_5; param_2 = param_4;`, so the C gives up with `E_INVALIDARG` where the original
  looks the pair up and returns `0x80300026`. No rule yet.
- **Allowed differences seen this round**: a function returning a stack address (the
  address of a local array its last callee was passed: `XuiFreeUnusedSounds`), which
  can't match since the C's frames differ; and the original reading an uninitialized
  local (`FUN_4186104c`: `XuiGetClass` copies nothing when `XuiGetObjectClass` fails, and
  `wcscmp` reads the stale slot, 0 in the emulator and a leftover in the C).
- **A float operation reading a union's integer field** (`ZuneExportC`): Ghidra adds a
  CAST when types disagree, except where it picks a union field. gemstone's
  `PerfTimer::LapMilliseconds` keeps a double in a `LARGE_INTEGER`'s slot and divides
  `local_18.QuadPart`, which C converted by value. Such reads print as
  `(__bits double)` now (1 in the slice). It times UI animations.
- **Bit casts** (`ZuneExportC`, `fixc`, `ghidra.h`):
  - A cast printed at each use of one expression was marked only once
    (`sin((double)(float)x)` then `cos((double)(float)x)` in `D3DX::SinCos`).
  - Bytes cut out of a wider value (SUBPIECE) print as casts too:
    `(float)((ulonglong)uVar1 >> 0x20)` is one float of a 64-bit load holding two
    (xuidll's `FUN_4184aadc`, scrolling). They become `ZLOWBITS(float, ...)` (7 in the slice).
  - Ghidra's `CONCAT44` and `SUB84` helpers converted float operands by value
    (`CONCAT44(high, fVar4)` in `XuiGetCharMetrics`, `SUB84(dVar4, 0)` as a `%lf` argument
    in gemstone). `ghidra.h` now takes every operand's raw bytes.
- **WinCE's debug break** (`0xe6000010`, an undefined instruction) appears 85 times in the
  firmware and once in the slice (zd3d, after a failed `eglGetError`). Ghidra writes
  `halt_baddata()` there, which aborts as an unhandled break did on the Zune; both test
  sides now report it the same way.
- **Allowed differences seen**: the C drops loads whose value nothing uses, and with
  them the original's fault (xuidll's `XUIKeyFrame_DeleteArray` with a negative count; a
  call into a zd3d stub whose argument load Ghidra dropped).
- **Ghidra's emulator gets float edge cases wrong**: subnormal results and
  out-of-range float-to-integer conversions (`docs/testing.md`).

## 2026-12-01: testing against the original (xmllite, `tools/ztest.py`, `docs/testing.md`)

- **All of xmllite was run both ways**: every function, 3 inputs each, the original ARM
  code in Ghidra's emulator and the recompiled C on the Android emulator. Of 1,763
  conclusive trials, 1,718 agree exactly: return value, logged import calls, every
  changed byte. 39 more differ only in ways the compiler is allowed to cause (which
  access faults first through a bad pointer, stores moved before a fault). 585 of 591
  functions agree on every trial. Before the fixes below, 518 did.
- **Locals used as one buffer were a real bug.** `Reader::GetValue` passes `&local_2c` to
  a callee that fills `local_2c`, `local_28` and `local_24`; as separate C locals,
  `local_24` stayed 0 and the compiler folded the test on it away. `fixc` now puts the
  stack locals of every function that takes a local's address into one frame buffer at
  their original offsets (Ghidra's names give them: `local_2c` is entry sp − 0x2c).
  xmllite has 129 such functions (322 locals).
- **Ghidra can print a switch's default case as a bare label**
  (`switchD_417d2b04::default:`) without a C `default:`. Out-of-range values then left
  the switch in C. Two cases, both in xmllite; `fixc` adds the `default:`.
- **The same string can sit at two addresses.** `fixc` found string literals by
  searching the image and took the first copy, so `FUN_417e47a0` returned the address of
  the other copy of `L"<?xml version=\"1.0\"?>"`. `ZuneExportC` now writes the address the
  code uses after each literal (`/*@417d15d4*/`).
- **Six xmllite functions, such as `FUN_417e1d4c`, fell off the end of a non-void
  function** ("return value lost" in `fixc --check`). First blamed on conditional
  instructions (`moveq r0, #0; ldrne r0, [sp]`); the cause was `fixc`'s frame rule
  deleting `return uStack_8;` (fixed, see the section above).
- **Allowed differences**, seen in the remaining trials: clang drops a load whose value
  is unused (the original faulted on it, the C didn't), orders independent loads either
  way, and sinks a load into a loop (a store then comes before the fault).
- **Ghidra 12.2's legacy emulator can't run ARM `BX`**: its ARM state modifier
  (deprecated since 12.1) changes the context while executing, which `Emulate` forbids
  ("emulator is not STOPPED"). `ZuneEmuTrials` replaces that behaviour. The firmware has no
  Thumb functions (counted in all of xmllite).
- **The Android emulator's ARM translator (Berberis) lives in the low 4 GB**, in a new
  place each launch (`libberberis_exec_region.so` and its code cache between `0x40ace000`
  and `0x4233f000` in the runs seen), sometimes over xmllite's image at `0x417d0000`. Under
  translation, a fault in a floating-point load or inside libc's `memcpy` can't reach the
  program's signal handler, and Android's crash report then takes minutes per crash.
  None of this applies on the phone, which runs arm64 natively. Workarounds:
  `docs/testing.md`.

## 2026-12-01: floats and imports (zd3d, xuidll, gemstone)

- **The Zune passes floats and doubles in integer registers** ("softfp"): a float
  argument goes in `r0`, a double in `r0:r1`, and results come back the same way. Seen in
  the ARM code with `tools/dis.py`: `glClearColor`'s caller moves its four floats to
  `r0`–`r3` (`vmov r1, s2`). Ghidra's ARM calling conventions put them in VFP registers,
  so every import prototype with a float was read wrong. For example, `sin`'s result was
  read from the wrong registers, and `cos` got a garbage argument. `ZuneFixProtos` now
  gives every import integer-register storage.
- **The EGL and GLES imports had no prototypes, so arguments were dropped**:
  `glGenTextures(100)` lost its pointer, and `eglDestroySurface` lost its surface.
  Prototypes now come from the exporting module when it's in the project (48 imports in
  xuidll, 189 in gemstone), from Ghidra's Windows library, or from `tools/imports.h`
  (written from the public API headers).
- **The ARM runtime division helpers return two values.** Read from their code in
  `coredll.dll`: `__rt_udiv`/`__rt_sdiv` take the divisor first and return the quotient
  in `r0` and the remainder in `r1`; `__rt_sdiv64by64` takes the dividend first. xmllite's
  hash table used the remainder (`hash % size`) through an uninitialized `extraout_r1`.
  It now gets it from the 64-bit result.
- **Ghidra prints a bit reinterpretation exactly like a value conversion.** For example,
  `(float)piVar1[4]` where the ARM code loads float bits (`vldr s0, [r2, #16]`); C would
  convert the integer. xuidll has 847 of these and gemstone 60.
  - The token output doesn't say which kind a cast is. But the first token of each cast's
    operand carries the p-code op that reads it, which links the printed cast to its
    CAST op.
  - `ZuneExportC` marks every CAST between a float and a non-float type, and `fixc`
    writes `__builtin_bit_cast`. All were matched, none missed.
- **Float constants lose their size**: `fVar14 * 16.666666` is double arithmetic in C,
  where the ARM code multiplied floats. The exporter now adds `f` to 4-byte constants,
  prints a hex float when the decimal doesn't round-trip, and prints NaN and infinity
  constants as their bits (Ghidra printed `-NAN`).
- **Pieces of variables** (`dStack_2c._0_4_`, 21 in the slice) and one 8-byte store over
  two locals (`_iStack_34`) assume the original stack layout. Pieces become
  `ZPIECE(type, x, offset)` with the type the decompiler gave the piece. The 8-byte store
  is split byte for byte into the two locals.
- **Locking a prototype with `undefined4` doesn't hold.** The decompiler treats
  `undefinedN` as a weak type and infers `float` again. The integer lock uses `uint` and
  `ulonglong`. After it, `FUN_41937510` (a square root) reads
  `uint FUN_41937510(uint param_1) { return (__bits uint)SQRT((__bits float)param_1); }`.
- **Most "extra register" results are dead values.** These are Ghidra's `extraout_r3`,
  `extraout_s0` and similar (about 150 uses in xuidll, 180 in gemstone). The three
  checked against the ARM code come from predicated instructions (`moveq r3, ...;
  orreq r0, r3, ...`, `vldrne s0; vstrne s0`). The value is set and used under the same
  condition, which the decompiler can't pair up. `fixc` starts every such variable at
  0, so no uninitialized read reaches the optimizer. The rest aren't checked one by one.
- **Locals the code uses as one buffer are separate C variables.** In gemstone's
  `FUN_00025d18`, the 16-byte string `L"file:///"` sits in four locals (`local_224`,
  `local_220`, `local_21c`, `local_218`), and its terminator went to a register piece
  Ghidra couldn't name (`register0x00000032`). In C those locals needn't be contiguous.
  How common this is: not checked. Catching it needs either a frame-layout rule (locals
  at their original stack offsets) or testing functions against the original ARM code.
- **A struct passed by value on the stack defeats the decompiler.** Two `std::sort`-style
  helpers in gemstone pass 2,572-byte and 636-byte elements by value. Ghidra shows the
  callee with hundreds of separate stack parameters (`in_stack_ffffd7ac`...). The caller
  fills them with `memcpy` at raw `sp` offsets (`register0x00000054` is `sp`). Six
  functions are affected. They compile, but are wrong until the callees get a struct
  parameter in Ghidra.
- **Some functions read arguments Ghidra didn't make parameters** (`in_stack_00000000`
  in `D3DDevice_Clear`, which takes its color on the stack; `Direct3D_CreateDevice`
  decompiled as `(void)` but takes six). `ZuneFixProtos` now adds the missing
  parameters, so callers pass them. `fixc` reports what's left of this kind as
  "silent hazards".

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
