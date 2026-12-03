# Testing the recompiled C against the original ARM code

Written 2026-12-01. Each function runs twice on the same inputs: the original ARM code in
Ghidra's emulator, and the recompiled C on the Android emulator. Then the two results
are compared. A difference points at a decompiling or fixing bug, function by function,
before anything runs as a whole.

## How to run it

```
python tools/round.py [MODULE ...] [--no-rename] [--no-orig]   # the whole cycle, below
sh tools/emu_orig.sh MODULE [SEEDS] [ADDRESS ...]   # the original side, in Ghidra (read-only)
python tools/ztest.py MODULE [build] [run] [compare]
```

- `round.py` runs a whole round for the first slice (or the modules named): `rename.ps1
  -Fix` until ZuneFixProtos changes nothing in any module, then per module `fixc.py
  --obj`, `emu_orig.sh` and `ztest.py`, with a line or two per step. The full output goes
  to `decomp/round.log`.

- `emu_orig.sh` runs `ghidra/scripts/ZuneEmuTrials.java` headless on the module's
  program, read-only. It writes `decomp/MODULE/test/`: `image.txt` and `image.bin` (the
  memory the C sees), `imports.txt`, `trials.txt` (inputs, plus the pages the original
  touched) and `orig.txt` (results). The default is 3 seeds per function; xmllite takes
  about 25 seconds.
- `ztest.py build` generates `zt_MODULE.c` from the fixed header: a call thunk per
  function, `z_call` over every function address (step 4d's table, in test form), and a
  stand-in per import. It renames the object's imports to `zimp_*` and links
  `tools/zt_harness.c` into an arm64 program.
- `ztest.py run` pushes it to the device and runs it. `compare` writes a summary and
  `decomp/MODULE/test/diff.txt`. It also writes `status.txt` (each function with a
  conclusive trial: same, differ or flaky), keeps the last one as `status.prev.txt`, and
  prints the functions whose status changed, such as `same -> differ (2): ...`.
- `tests/flaky.txt` lists functions whose result varies between launches of one build
  (for example by where the ARM translator puts its own memory). They're counted as
  "flaky" and left out of the changes.
- `tests/explained.txt` lists differences that were read and found not to be a fault in
  the C (an unused load only the original makes, two bad pointers read in another
  order), each with its reason. While such a function differs it's counted as
  "explained"; once it agrees, as "same".
- `tools/show.py MODULE NAME --asm` is the way to read a difference: status, diff.txt
  entries, each differing word as orig / rebuilt (hex and float), the fixed C and the ARM.
- The device is the Android emulator, started headless (no window):
  `emulator -avd headless36 -no-window -no-audio -no-boot-anim -read-only -no-snapshot-save -port 5584`.
  Its x86-64 system image runs arm64 programs through Google's ARM translator (Berberis).
  The image has no 32-bit ARM support, so the original side can't run there, which is
  why it runs in Ghidra.

Everything under `decomp/` stays out of git (it holds firmware bytes).

## The world both sides see

Defined twice, in `ZuneEmuTrials.java` and `zt_harness.c`. Keep the two in step.

- **Memory exists in four places**: the module image at its own addresses, the stack
  region `0x1e000000`–`0x1f000000`, a window `0x20000000`–`0x38000000` (the top 128 MB is
  the heap), and WinCE's KData page at `0xffffc000`. Any other address faults, and the
  fault's address is the result.
- **Hash memory.** Outside the image, a byte's value comes from its address and the
  trial's seed, made up when first touched. Its words are zero, small numbers, pointers
  into the window, or noise with the top bit set (which faults if used as a pointer). So a
  function can follow pointers a few levels deep before something ends it.
- **The stack reads as zero and isn't compared**, because the C lays out its frames
  differently. Import arguments that point into the stack are compared as `<stack>`, and
  so is a written word that holds a stack address on both sides (gemstone's Main stores
  a local's address in the object it allocates; a byte a side didn't record keeps the
  window's initial value).
- **Imports trap to stand-ins.** The memory and string functions, the division helpers,
  `Interlocked*` and the allocators really work, the same way on both sides. Every other
  import is logged with its arguments and returns 0. The log is part of the result, so a
  dropped or wrong import argument shows up.
- **Arguments** come from the seed: seed 0 makes every 4-byte argument a pointer into
  the window, seed 1 does that only for pointer-typed parameters (small numbers
  otherwise), and seed 2 mixes them.
- **A trial ends** with a return (the value is compared), a fault, a jump to an address
  that isn't a function, a division by zero, `baddata`, or a timeout (2 seconds of
  emulation; those trials aren't run on the C side). `baddata` is code running on into a
  word that doesn't decode, such as WinCE's debug break `0xe6000010`: Ghidra's decompiler
  writes `halt_baddata()` there, and the harness reports that the same way. On the C
  side, a trial that makes no progress for 60 seconds is killed (`crash:9`).

## Reading the comparison

- **same**: the end, the return value, the logged imports and every changed byte agree.
- **expected: both fault on a null pointer**: both sides fault in the first 64 KB, at a
  different first address or after different writes. The compiler orders loads and
  stores differently, so with a null `this` either field access can come first.
- **differ**: anything else. Those trials are listed in `diff.txt`, the first thing to
  read for that function. When the original stopped on a fault, `diff.txt` gives the
  instruction and `lr` there ("orig stopped at pc ..., lr ..."; `tools/dis.py` shows the
  code).
- **expected: both return a stack address**: only the return values differ, and both are
  addresses in the stack (a function passing on the address of a local array that its
  last callee returned). The C's frames are laid out unlike the original's.
- **expected: both call the same unmapped address**: the original stopped on a fault
  whose address is its pc (a call through a pointer into unmapped memory, so fetching
  the instruction faulted), and the C's call table reported a jump to that same address.
  Nothing else differs.
- **expected: floats below the normal range**: every word the two sides wrote
  differently holds a zero or subnormal float on both sides. Ghidra's emulator rounds
  there unlike IEEE: its float multiply gives −0 for a product IEEE rounds to the
  smallest subnormal (checked with `FloatFormat.opMult` against Java's float multiply,
  2026-12-01). Its float-to-integer conversion also wraps out-of-range values
  (4294967296.0 becomes 0), where ARM's `VCVT` and arm64's `FCVTZS` saturate. So for float
  edge cases the C on arm64 is closer to the Zune than the emulator is. Ghidra's float
  behaviours are fixed enums in 12.2, so the script can't replace them.
- **inconclusive**: the original side timed out or hit something the emulator can't run;
  or the original faulted and the C died of a SIGSEGV the translator didn't pass to the
  harness (a fault in a floating-point load, see below), so the C's fault address is
  unknown.

## Two traps of the Android emulator

- **The translator's own memory is in the low 4 GB**, in a new place each launch
  (`libberberis_exec_region.so` near `0x40ace000`, seen 2026-12-01). Sometimes it covers a
  module's image. The program then exits with "address range taken", and `ztest.py run`
  launches it again. The phone runs arm64 code natively and has no translator.
- **Some faults can't reach the program's handler under translation.** A fault in a
  floating-point load (`ldr d0`), or inside libc's `memcpy` (which runs as native host
  code), kills the process. So each trial runs in a child process of its own, the pages
  the original touched are mapped before the call, and the stand-ins touch a page from
  translated code before handing it to libc. Crash reports are switched off
  (`PR_SET_DUMPABLE`), because Android's `crash_dump` takes minutes per crash under
  translation. A trial that still dies this way ends as `crash:<signal>`.
