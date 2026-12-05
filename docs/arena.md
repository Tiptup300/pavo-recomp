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
- **Every pointer is 32-bit.** clang supports Microsoft's `__ptr32 __uptr` qualifier on
  arm64 with `-fms-extensions` (tested with the NDK's clang 21 on 2026-12-01).
  `ghidra.h` calls it `P32`, and `fixc` turns every pointer type in the C and the header
  into `T * P32`: variables, parameters, casts, struct fields and typedefs.
  - A `T * P32` is 4 bytes, so pointer slots in memory and struct layouts match the
    Zune. The 1,222 silent `*(T **)` sites read 4 bytes, and indexing steps by 4.
  - A cast from an `int` never sign-extends, and address arithmetic wraps at 4 GB as it
    did on the Zune.
  - When the code dereferences one, the value is zero-extended to a real address.
- **The AArch64 backend miscompiles stores through these pointers, so the build works
  around it.** A 1- or 2-byte store through an `addrspace(271)` pointer comes out as a
  4-byte `str`, and a truncated 8-byte value is stored as 8 bytes. Loads are right at every
  width, and the LLVM IR itself is right. So `fixc --obj` compiles C to IR, gives each
  load, store, atomic and `memset`/`memcpy` an `addrspacecast` to a normal pointer, then
  compiles the IR. With that, stores come out as `strh`/`strb`/`str w`, checked in the
  assembly. xmllite has 11,256 such memory operations.
- **The build goes piece by piece.** `fixc` checks and compiles the fixed C in pieces of
  about 300 KB (`fixed/parts/`), joins the objects with `ld.lld -r` into one `M.o`, and
  runs every clang under `tools/memcap.py`'s 3 GB cap, so one runaway compile fails alone
  instead of taking the PC's memory (gemstone did, 2026-12-01). Clang can't inline across
  pieces, which only changes the order of some loads.
- **Pointer to 4-byte value and back** is a plain cast (`(T)(uintptr_t)(...)`). It's exact
  because everything the firmware sees is below 4 GB. `fixc` adds these casts where clang
  reports `-Wint-conversion`, using `-fdiagnostics-print-source-range-info` for the exact
  expression to wrap (283 in xmllite).
- **String literals become addresses.** Ghidra prints the text of a string the code
  points at, but the code needs the address. `fixc` finds each one in the module image
  (31 in xmllite, all found).
- **Code addresses stay ARM addresses.** A function stored as a value becomes its
  original address (`FUN_417d701c` becomes `0x417d701c`; the header's prototypes carry
  `// @address`). A call through a pointer goes through `Z_CALL(address)`, a generated
  table from each original address to its recompiled function (step 4d). The ARM bytes
  sit in memory as data and never execute. Calls into the shim (imports) go straight to
  the shim functions.
- **Floats cross calls as raw integers, as they did on the Zune.** The Zune's compiler
  passed floats and doubles in `r0`–`r3` ("softfp"). On arm64 a float goes in a SIMD
  register and an integer in a general one, so a caller and callee that disagree about
  float-ness would lose the value. `ZuneFixProtos` therefore locks every firmware
  function's prototype with float parameters and returns as raw 4- or 8-byte integers.
  The decompiler then writes a CAST wherever a float is used, and `fixc` turns those
  into `__builtin_bit_cast` (`ZuneExportC` marks them; `docs/findings.md`). Imports keep
  their float types, because they call the shim's native functions directly.
  Where Ghidra still hands a float to an `undefined4` (a locked parameter, a slot) it
  prints no cast, so `fixc` turns each implicit float-to-integer conversion clang
  reports into a bit cast (`float_bits`, 2026-12-02).
- **The C is compiled with the Zune compiler's rules where C leaves a choice**, each found
  by testing against the original (`docs/testing.md`, 2026-12-01):
  - `char` is signed (`-fsigned-char`). MSVC made it signed and the ARM code loads it
    with `LDRSB`; clang makes it unsigned on arm64 Linux. A string hash in zd3d came out
    different.
  - A shift by a variable amount of the width or more gives 0 (or the sign, for `>>` of
    a signed value). An ARM shift by a register uses the amount's low byte, and Ghidra's
    p-code is defined the same way, while arm64 takes the amount modulo the width.
    `fixc --obj` rewrites each such shift in the IR before any optimization runs.
  - Floats are rounded after every operation (`-ffp-contract=off`). The Zune's VFP
    multiply-accumulate isn't fused, and clang would fuse `a * b + c` on arm64.
  - Library calls stay the calls the firmware made (`-fno-builtin`): they are imports, so
    clang mustn't merge `sin` and `cos` into `sincos` or drop a `malloc`.
  - An address in a local array wraps at 32 bits, as every ARM address does: `buf[n - 2]`
    with an unsigned `n` of 0 is just below `buf`. P32 pointers do this already (their
    arithmetic is 32-bit); for locals, `fixc --obj` keeps the low 32 bits of each address
    computed with a zero-extended index. That's right only because stacks are in the
    region (below).
- **Threads run on stacks inside the region** (`pthread_attr_setstack`), so `&local_20`
  is a low address that can be stored in a 4-byte slot. The firmware's main entry also
  starts on such a thread.
- **The shim allocates from the region** whatever the firmware will see (strings,
  handles, buffers). A host pointer above 4 GB must never reach firmware code.

## Linking the modules together (step 4d, `tools/zlink.py`)

Written 2026-12-02, when the first slice first linked as one program.

- **One call table per module, one `z_call` for all.** A function pointer made in one
  module is often called in another (a callback gemstone hands to xuidll, a COM object
  from xmllite), so `z_call` (`android/runtime/zrt.c`) first finds the module whose image
  holds the address, then searches that module's table. Each table
  (`decomp/<module>/link/ztab.c`) lists every function's original address and every
  thunk's, mapped to the function the thunk stands for, with the image range and the
  entry point. It is linked into the module's object; ztest's test programs use the same
  entries.
- **Only exports stay global.** Function names repeat across modules, so `zlink` makes
  every symbol local except the module's exports and its table. 31 exports (8 in zd3d,
  23 in xuidll) sit at an address Ghidra named differently: identical functions folded
  into one (`XuiInitThreadGlobals`, `XuiSetThreadGlobals`, `XuiUninitThreadGlobals` and
  `XuiSetMessageFilter` all start at the function named `XuiGetMouseHover`), or a thunk.
  Each becomes an alias of the function there (`ld.lld -r --defsym`).
- **Imports between the four modules link directly.** 235 such imports (xuidll from
  zd3d; gemstone from xuidll, zd3d and xmllite), all by name. On arm64 a float and an
  integer travel in different registers, so `zlink` checks each import's prototype
  against the export's, parameter by parameter, and stops on a mismatch. All 235 agree.
- **Every other import goes to the shim as `shim_<Name>`.** That's 308 imports for the
  first slice, the same set as `docs/census.md`. `decomp/link/imports.txt` lists them
  with their return class and importers. A generated stub logs the name once and returns
  0 (a float or double return comes back as 0.0 in the float register) until
  `android/shim/` defines `shim_<Name>`. The generated `z_mod_shim` gives each import a
  made-up address (`0xf0000000 + 16 * i`, as in the tests), so the loader can fill the
  import slots with addresses `z_call` knows. One import (`_purecall`) is used only
  through its import slot, never called by name.
- **The proof:** the four objects, the stubs and the runtime link into
  `decomp/link/libzslice.so` with `--no-undefined`.

## Loading and running (step 4c, `android/runtime/zload.c`, `tools/zrun.py`)

Written 2026-12-02, after the first run of the whole slice on the Android emulator.

- **The images are prepared on the PC.** `zlink` writes `decomp/link/image.txt` and
  `image.bin`: each module's PE headers and sections at their image addresses, with all
  657 import slots filled as WinCE's loader would have filled them. An import from
  another slice module gets the export's address (which is in that module's call table).
  Any other import gets its `z_mod_shim` address. COREDLL's imports by ordinal are named
  through `extracted/ordinals.tsv`, and each name is checked against the header's
  imports. The loader only maps and copies, so it needs no PE parsing.
- **Import thunks are in the call tables.** Each module has 12-byte thunks that jump
  through an import slot (72 in zd3d, 24 in xmllite, 164 in xuidll, 372 in gemstone).
  Code can take their address like any function's, so each module's table maps them to
  the import (`graph.json` gives each thunk's slot).
- **The region.** Images at their own addresses (gemstone `0x00010000`, the DLLs
  `0x417d0000`–`0x41941000`), thread stacks at `0x1e000000`–`0x20000000` (1 MB each, a
  guard page at the bottom), the heap at `0x20000000`–`0x38000000` (`z_alloc`, 16-byte
  aligned with a header that catches bad and double frees). The made-up import addresses
  at `0xf0000000` are never memory. Read-only sections (code, constants, headers) are
  protected, so a stray write faults instead of passing silently.
- **Start-up order.** On a thread with a region stack, each DLL's entry is called as
  `DllMain(module, DLL_PROCESS_ATTACH, 0)` in link order (zd3d, xmllite, xuidll). Then
  gemstone's entry is called with (hInstance, 0, an empty command line in the heap,
  `SW_SHOW`). (Since 2026-12-03: services first, then the processes, below.)
- **Processes (2026-12-03).** On the device, services.exe (zconfig, zam, zmedia, zhud)
  and gemstone.exe are separate processes, each with its own copy of every DLL's data:
  zhud_serv and gemstone both run XUI, and in one process their `XuiInit` calls raced.
  zrun now forks one OS process per exe in the build before any thread starts and is
  services.exe itself. DLL images are mapped private (copy-on-write after the fork, so
  each process has its own xuidll and zd3d data); the exes' images, the stacks and the
  heap are mapped shared, as is the shim's own state (`z_shalloc` in a shared region with
  process-shared locks: kernel objects, windows, queues, timers, the registry, the
  services table, the launch list). So a handle, a name, or a pointer into the heap or a
  stack means the same in every process, and a service reads its caller's buffers as
  they are. `z_call_in(process, fn, arg)` runs fn in another process (a mailbox and a
  pool of workers with region stacks): opening, using and closing a service channel run
  in services.exe; `CreateProcessW` attaches the exe's DLLs in its own process (the DLLs
  it imports, through other DLLs: `z_deps`, generated by zlink) and starts its entry
  there; a message sent to another process's window runs in that process. Window classes
  are per process. A process that ends ends the run; a timeout makes every process print
  its threads.
- **Reports.** A stub logs its name the first time it's hit. A fault or stop prints the
  address (with module and offset when it's in an image, or a note for a guard page or a
  pointer above 4 GB) and the chain of return addresses. The chain comes from the frame
  records on the region stack. `tools/zrun.py` symbolizes them with `llvm-symbolizer` and
  the headers, as a function name, a module and an original address. Under the
  emulator's ARM translation the translator sometimes sits where an image goes; zrun.py
  then launches again, as ztest does.

## The shims (step 5, `android/shim/`)

Written 2026-12-02, updated 2026-12-03. 195 of the slice's 323 imports have shims. 58 more map directly onto
an Android API (all of them EGL and GLES) but aren't wired up yet.

- **Prototypes.** `shim_<Name>` keeps the fixed header's prototype in register classes:
  pointers and 32-bit values as `uint32_t` (firmware addresses; `Z_MEM` gives the host
  pointer), floats and doubles as themselves, 64-bit values at their width. Narrow
  arguments (`wchar16`, `wint_t`) are cast down, because AAPCS64 leaves the upper bits
  of a register undefined. Hand-written code compiles with `-Wall -Werror`.
- **Wide strings are 16-bit.** Android's `wchar_t` is 32 bits, so no libc `wcs*`
  function can be used; `wstr.c` writes them over 16-bit units.
- **Handles are made up, and never memory.** Heaps start at `0xf1000000`. Kernel objects
  start at `0xf2000000`, 4 apart: mutexes, events, semaphores, threads and message
  queues. One lock and one condition variable cover all of them, and every change wakes
  every waiter. Named objects are shared by name. Module handles are image addresses,
  as on WinCE.
- **WinCE's own conventions.** A critical section lives in the firmware's 20-byte struct.
  The nesting count and the owner keep their WinCE fields, and the third word is a futex.
  `__GetUserKData(8)` and `(0xc)` give the thread and process ids. `GetCurrentProcess()`
  is the constant `0x42`. `EventModify` does `SetEvent`, `ResetEvent` and `PulseEvent`.
  `TlsCall` hands out TLS slots from 4.
- **Threads.** `CreateThread` runs the firmware function on a region stack. There are 32
  stacks and they aren't reused yet.
- **Stubs log their first four arguments**, which is usually enough to see what an
  unshimmed call wanted (`CreateFileW(L"ZME0:", ...)` shows up as `0x1a410`; read it with
  `python tools/peek.py 1a410`).
- **Files** (`files.c`, 2026-12-02). Firmware paths live under `$ZFS`, which is
  `/data/local/tmp/zfs` on the emulator. Each part of a path is matched without case
  against what the folder holds. The Windows folder there holds the firmware's own files,
  and `zrun.py` empties everything else before each run. File handles, finds and
  mappings share the kernel object table through `z_handle`, `z_hold` and `z_drop`. A
  mapping's view is the file `mmap`ed over a page-aligned block of the region heap, so a
  write view writes through to the file. On unmap, anonymous memory goes back under the
  block before it is freed. `CreateFileW` on a channel name (`ZME0:`) fails with
  `INVALID_HANDLE_VALUE` until its owner is in the build. The storage manager has no
  stores.
- **Windows and messages** (`gwes.c`). A window is a record: its class, its window proc
  (called through `z_call`) and its place. Windows start at `0xf3000000` and GDI stock
  objects at `0xf4000000`. Each thread has a queue of posted messages, and
  `MsgWaitForMultipleObjectsEx` waits through `z_wait`'s `more()`. The screen is 272 by
  480.
- **The registry** (`reg.c`) is loaded at first use from the firmware's ROM hive,
  `\Windows\default.fdf`, whose record format is described at the top of `reg.c`.
  Changes stay in memory for the run.
- **Services in-process** (`devices.c`, 2026-12-03). On the Zune, services.exe hosts the
  `Z*_serv.dll` services in another process, and the shell reaches them through
  `CreateFileW("ZCO0:")` and `DeviceIoControl`. Here they are modules of the same program:
  before the shell's entry, `z_start_services` reads `HKLM\Services` from the ROM hive
  and calls each built service's `XXX_Init` in `Order`. A channel name then opens through
  `XXX_Open`; `DeviceIoControl` and `CloseHandle` call `XXX_IOControl` and `XXX_Close`
  (found through zlink's `z_exports`). The kernel's caller-buffer marshalling passes
  pointers through, and `DuplicateHandle` into the "caller's process" is another handle
  to the same object. Device notifications announce each folder at the root but Windows
  as a mounted volume (`Flash` and `Flash2`, which zrun.py creates empty for each run).
  A handle's close callback runs outside the kernel-object lock, since `XXX_Close` is
  firmware code.

## Why not the other ways

- **Offsets from a base pointer** (a 4 GB region anywhere, each slot holding an offset)
  turns every dereference into `base + offset`, which needs a real C rewrite of every
  pointer expression. The low-4 GB model needs only text rules on types, and its cost at
  run time is close to zero (a zero-extend before each access).
- **Only `T **` as 32-bit, other pointers native** (the first plan): struct fields
  holding pointers would be 8 bytes, and a native `T *` cast from a signed `int`
  sign-extends. Making every pointer `P32` avoids both.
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
3. **The prototypes must agree.** `ZuneFixProtos` (run by `rename.ps1 -Fix`) makes Ghidra's
   view consistent before the export:
   - A function decompiled as `void` whose callers use its result gets a return value.
     In xmllite there were 11, and one was `FUN_417da544`, a bump allocator: its body now
     returns the pointer it hands out.
   - A global that different functions read with different types of one size gets a
     single type: a pointer if any function reads it as one, otherwise the most common
     type. In xmllite there were 18.

## Still open

- **Calls through a pointer are unprototyped** (`z_fn` returns `uint32_t` and takes
  any arguments). With firmware prototypes locked to integers this matches, except a
  64-bit result, which `z_fn` cuts to 32 bits. Not checked yet whether any call through
  a pointer expects one.
- **Locals that Ghidra reads in pieces** (`ZPIECE`) work within one variable. In every
  function that takes a stack local's address, the stack locals sit at their original
  offsets in one frame buffer (`fixc`'s frame rule, 2026-12-01), so a callee filling
  neighbouring locals through one pointer, or a read spanning two locals, sees the
  Zune's layout. Functions that never take a local's address keep ordinary C locals.
- **Functions are inlined into each other** at `-O2`. That's fine for the logic, but a
  crash address then names the outer function. The PC build can use `-O0`.
- **Constants that Ghidra read as addresses**, such as `DAT_0000dbff` (a UTF-16 surrogate
  limit), work as they are, because the number is the address.
