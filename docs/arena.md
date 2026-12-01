# The arena: how 32-bit firmware C runs on arm64

Step 4's memory model, written 2026-12-01 from the first compile check of `xmllite.dll`
(`python tools/fixc.py xmllite.dll --check`). The Pixel 7 runs only 64-bit code, while
the firmware's C assumes 4-byte pointers everywhere.

## What the C actually does (xmllite, 591 functions)

| Pattern | Count | Example |
|---|---|---|
| a pointer loaded from or stored to memory through a `T **` cast | 1,222 | `(**(code **)(*piVar2 + 8))(piVar2)` |
| a call through a pointer read from memory (vtables, callbacks) | 219 | same line |
| a pointer stored into a 4-byte slot (`undefined4`) | 257 | `*param_1 = &DAT_417d103c;` (a vtable) |
| a 4-byte value used as a pointer | 18 | `piVar1 = (int *)param_1[1];` (mostly silent casts) |
| a function stored as a value | 124 | `*(code **)(param_1 + 0x370) = FUN_417d701c;` |
| the address of a local taken | 305 | `FUN_417d2ea8(auStack_24, ...)` |
| an absolute address written as a constant pointer | 102 | `(undefined4 *)0x417f6520` |

The first row is the dangerous one, because the compiler accepts it silently. On arm64,
`*(int **)p` reads 8 bytes where the firmware stored 4. The rows with counts from compiler
errors are the easy ones, because the compiler finds every site.

## The model: the firmware's own addresses, in the low 4 GB

- **Memory.** One region in the low 4 GB of the process holds everything the firmware
  can see, at the firmware's own addresses: each module's sections at its image address
  (the `extracted/*/pe/` files, section by section), and the heap and the thread stacks
  wherever the host chooses inside the low 4 GB. A firmware address and a host pointer
  are then the same number, so `DAT_417f8608` is simply the memory at `0x417f8608`.
- **Pointers in memory are 32-bit.** clang supports Microsoft's `__ptr32 __uptr`
  qualifier on arm64 with `-fms-extensions`, as tested with the NDK's clang 21 on
  2026-12-01. A `T * __ptr32 __uptr` slot is 4 bytes. A load zero-extends (`ldr w0`), a
  store truncates (`str w1`), and indexing steps by 4. So `fixc` rewrites every
  `T **` cast to `T * __ptr32 __uptr *`, and the 1,222 silent sites read and write 4 bytes,
  as on the Zune. Pointer variables and parameters stay native 64-bit; they only live in
  registers.
- **Pointer to 4-byte value and back** is a plain cast (`(uint32_t)(uintptr_t)p` and
  `(T *)(uintptr_t)v`). It's exact because everything the firmware sees is below 4 GB.
  `fixc` adds the casts where clang reports `-Wint-conversion`; the
  `-fdiagnostics-print-source-range-info` flag gives the exact expression to wrap.
- **Code addresses stay ARM addresses.** A function stored as a value becomes its
  original address (`FUN_417d701c` becomes `0x417d701c`; the header's prototypes carry
  `// @address`). A call through a pointer goes through `Z_CALL(address)`, a generated
  table from each original address to its recompiled function (step 4d). The ARM bytes
  sit in memory as data and never execute. Calls into the shim (imports) go straight to
  the shim functions.
- **Threads run on stacks inside the region** (`pthread_attr_setstack`), so `&local_20`
  is a low address that can be stored in a 4-byte slot. The firmware's main entry also
  starts on such a thread.
- **The shim allocates from the region** whatever the firmware will see (strings,
  handles, buffers). A host pointer above 4 GB must never reach firmware code.

## Why not the other ways

- **Offsets from a base pointer** (a 4 GB region anywhere, each slot holding an offset)
  turns every dereference into `base + offset`, which needs a real C rewrite of all
  1,222 sites plus every pointer variable. The low-4 GB model needs only the `**` cast
  rewrite, and its cost at run time is zero.
- **32-bit ARM code (`armeabi-v7a`)**: the Pixel 7 can't run it.

## What has to be true, and how to check it

1. **The low 4 GB must have room at the image addresses.** The DLLs sit at
   `0x417d0000`–`0x41a2xxxx` and the EXEs at `0x00010000`. On Android, ART keeps its Java
   heap in the low 4 GB (it uses 32-bit references), so an app process may already use
   some of that range. To check: read `/proc/self/maps` from the app on the phone.
   - If the range is taken, run the firmware in a separate native process started by
     the app, where the low 4 GB is empty. Frames then cross over in an
     `AHardwareBuffer`.
   - Alternatively, move a module by a fixed amount. `fixc` can rewrite its own
     addresses, but pointers inside its data would need relocating.

   On the PC (x86-64 Windows), the low 4 GB from `0x10000` up is usually free, and
   `__ptr32` is native there.
2. **Two EXEs share `0x00010000`.** In WinCE, `gemstone.exe` and `zsplash.exe` ran as
   separate processes. Here only one can sit at its own address, and the splash moves or
   is left out.
3. **Globals in the generated header** become `#define DAT_x (*(T *)0xADDR)`. That isn't
   done yet: the header still has `extern` lines, which is enough for compile checks.

## Open problems found by the check

- **Results Ghidra dropped** (48 sites, 11 functions in xmllite). A function decompiled
  as `void` whose callers use its result. Example: `FUN_417da544`, a bump allocator whose
  callers use the returned pointer; its decompiled body never returns one. The fix
  belongs in Ghidra: give those functions a return value, then re-export, so the callee
  returns what `r0` held.
- **Untyped globals get a different type in each function.** `DAT_417f63d8` appears as
  seven different types. The header keeps the first and lists the others (`also seen
  as:`); 18 globals in xmllite. The fix is to set the data type at those addresses in
  Ghidra.
- **Constants that Ghidra read as addresses**, such as `DAT_0000dbff` (a UTF-16 surrogate
  limit), work as they are under this model, because the number is the address.
