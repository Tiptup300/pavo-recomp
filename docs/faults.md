# Faults and stops in bring-up

Each run of `python tools/zrun.py` (the first slice on the Android emulator, PLAN.md step
7) writes its whole output to `decomp/link/run.log`. This file keeps what each run
showed: where it stopped or faulted, by function, module and original address, and the
fix. Newest first.

## 2026-12-03 to 05, runs 8 to 12: graphics, zhud_serv, two processes, the first frames

- **Run 8** (EGL, GLES and the GLSL shaders in): EGL 1.4 comes up and the 272x480
  pbuffer is made; gemstone then waits forever for the event `ZHud/Ready`
  (FUN_0007286c), which zhud_serv sets after its first frame. zhud_serv converted
  (1,069 of 1,075 same).
- **Run 9**: both surfaces made, then zhud_serv faulted in xuidll (FUN_4185ef20, a null
  resource cache at +0x6c): gemstone and zhud_serv shared one copy of xuidll's data, and
  the second `XuiInit` returned while the first was still setting up. Fix: one OS process
  per WinCE process (arena.md, "Processes").
- **Run 10**: two processes; zhud_serv faulted in `UI__Shared__SharedSlot_419b9dd0`
  reading through r1, which held a host address: `UI__Shared__ObjectProc(a, msg, obj)`
  calls `obj->vtbl[0]` leaving r1 = msg, and rule V counted only registers written just
  before an indirect call. Fix: ZuneFixProtos counts parameter registers passing
  straight through from the entry. Full round: no test changed.
- **Run 11**: no fault; zhud_serv's message loop never drew: one of the six handles it
  waits on was 0, the network service's notification event (request 82 on `ZNE0:`,
  which the stub answered E_NOTIMPL), so every wait failed. Fix: the ZNE0 stub answers
  request 82 with an event that is never set (devices.c).
- **Run 12**: zhud_serv draws: the first frames (its HUD layer, empty while hidden; sent
  to the user). gemstone faulted in xuidll `FUN_4181a338` storing through its fifth
  argument (1): `FUN_41812984` calls a cache's insert method (vtable slot 5) with the
  fifth argument at `[sp]`, and rule V counted registers only. Fix: outgoing stack
  arguments stored just before an indirect call count. Faults now print the registers.

## 2026-12-03, seventh run: all three services; gemstone reaches graphics

zam_serv (518 of 520 same) and zmedia_serv (1,392 of 1,411 same, 19 to read) joined the
build. Run by run: zmedia's `ZME_Init` waited forever for its power thread, which ended
at once because `RequestPowerNotifications` was a stub (power.c now); then the thread
needed `GetMessageW` (gwes.c: GetMessageW, PostMessageW, SendMessageW, timers as
`WM_TIMER`); then `CreateWindowExW` called a garbage window proc: the C stored the import
`DefWindowProcW` itself, a host address cut to 32 bits, where the original loads its
import thunk's address (fixc: an import used as a value becomes its thunk's address,
from graph.json; 2 in zmedia). All three services then start. zam_serv, the application
manager, starts the shell itself with `CreateProcessW` (DefaultApp gemstone.exe):
process.c now runs a built exe's entry on its own thread, and zrun.c waits for it
instead of starting gemstone. gemstone's first request (ZME 0x200, request 32: the media
library's root) failed with E_INVALIDARG until `WideCharToMultiByte` (locale.c: UTF-8
and Windows-1252) let zmedia create the library's first entry on the empty Flash2. Its
start-up then failed opening `ZNE0:` (znet_serv, omitted by design): services listed in
the registry but not built now get stand-in channels that answer E_NOTIMPL. gemstone
then goes through its service requests (ZME, ZCO, ZAM, ZNE) to `XuiRenderInitExclusive`,
where zd3d calls `eglGetDisplay` (a stub returning 0) and stops at a debug break
(`halt_baddata`). Tools: zrun prints every thread's frames on a timeout, z_stop prints
its caller's frames, and devices.c traces requests (with frames for a failing one).
Next: EGL and GLES.

## 2026-12-03, sixth run: zconfig_serv in-process

zconfig_serv joined the build (171 of 174 functions same, 3 explained) and `devices.c`
started it as services.exe would: `HKLM\Services` from the ROM hive in `Order`, so
`ZCO_Init(0)` runs after the DllMains and before the shell. Its Init waits up to 30 s for
the volumes named under `Software\Microsoft\Zune\Directories` (`\Flash`, `\Flash2`) to
be announced through device notifications (the "file system mounted" class): the shim
announces each root folder but Windows, zrun.py creates both empty, and Init returns 1.
gemstone's `CreateFileW("ZCO0:")` now opens through `ZCO_Open`; zmedia_serv (`ZME0:`) and
zam_serv (`ZAM0:`) still have no driver, so the UI start fails as before and main ends
through `TerminateProcess(0x42, 0)`. No fault. Stubs hit: `StringCchPrintfW` and
`LoadLibraryW` (the optional automation hook). Next: zam_serv and zmedia_serv.

## 2026-12-02, fifth run: windows, messages and the registry; main needs its services

With `gwes.c` (window classes, windows, per-thread message queues, the 272 by 480 screen,
stock objects) and `reg.c` (the ROM hive, `\Windows\default.fdf`), main's window class
first came through with every field after `lpfnWndProc` four bytes late: the fixed
header declared `typedef LRESULT (*WNDPROC)(...)` with a 64-bit pointer, so
`RegisterClassW` read the brush as the class name and faulted (`z_wlen` at `0xf4000010`).
fixc's pointer rule now covers function-pointer typedefs (`WNDPROC` and
`PTHREAD_START_ROUTINE` in gemstone). With that, the class and the window
(`L"Gemstone"`, `WS_POPUP`, 272 by 480, window proc `0x20400`) are created, and
`FUN_000205dc` goes on: the automation hook `zuxhook.dll` isn't there (optional: two
`LoadLibraryW` tries, `StringCchPrintfW` still a stub), then `FUN_00075204` and
`FUN_000703cc` subscribe to zmedia_serv (`ZME0:`) and zconfig_serv (`ZCO0:`) through the
shared IPC client (`FUN_0006fe2c`: request 0 in a 20-byte buffer, the service's HRESULT at
offset 4, a message queue handle back). The channels have no driver, so the UI start
fails and main cleans up (opening `ZCO0:` and `ZAM0:` again on the way out) and ends
through `TerminateProcess(0x42, 0)`. No fault. Next: the services in-process.

## 2026-12-02, fourth run: files; the service channels fail cleanly

With the file shims (`android/shim/files.c`: paths under `$ZFS`, matched without case;
file handles, finds and mappings in the kernel object table; the storage manager failing
cleanly) and the date conversions (`time.c`), `CreateFileW` on a channel name fails with
`INVALID_HANDLE_VALUE` and `ERROR_FILE_NOT_FOUND`. Main then opens `ZME0:`, `ZCO0:` and
`ZAM0:` (zmedia_serv, zconfig_serv, zam_serv: none in the slice), takes the failures,
and stops as before at `GetStockObject(4)` and `RegisterClassW` (stubs); it cleans up and
ends through `TerminateProcess(0x42, 0)`. No fault. The Windows folder of the file system
holds the firmware's 89 files (pushed once per emulator boot). Next: windows and
messages.

## 2026-12-02, third run: kernel objects; gemstone stops at its window class

With mutexes, events, semaphores, threads, message queues, the waits and the COM
apartment calls shimmed (`android/shim/kobj.c`, `com.c`), `Runtime__Entry__Main` gets its
single-instance mutex, starts the message-queue thread (`FUN_00070624`: an unnamed queue
of 8-byte messages with `MSGQUEUE_ALLOW_BROKEN`, an event and a thread at 0x7051c), and
goes on into the UI start-up. Stubs hit: `CreateFileW(L"ZME0:", GENERIC_READ|WRITE, 3)`
(zmedia_serv's channel, not in the slice; the stub returns 0 where a failed CreateFile
returns -1), `DeviceIoControl(0, 0x200, ...)`, `GetStockObject(4)` and `RegisterClassW`.
The window class fails, so main cleans up and returns 0; the runtime's exit path calls
`TerminateProcess(0x42, 0)`, which ends the run. No fault. Next: files and service
channels (CreateFile on a device name fails cleanly), then windows and messages.

## 2026-12-02, second run: the first shims; every DllMain succeeds

Memory, the C runtime, wide strings, critical sections, TLS, time and the process calls
shimmed (`android/shim/`). All three DllMains return 1 (xmllite's gets its process heap),
and gemstone's runtime finds its module name and calls main. Main stops at its
single-instance mutex: `CreateMutexW` was still a stub, so the mutex "fails" and main
cleans up (`CloseMsgQueue`, `CreateFileW`, `DeviceIoControl`, `CoUninitialize`,
`CloseHandle` stubs) and returns; the exit path's `TerminateProcess` ends the run.

## 2026-12-02, first run: no fault, every import a stub

The loader mapped all four images, filled the 657 import slots, and called every entry
point. The run ended normally (exit 0) after 22 stubs, in this order:
`__security_gen_cookie2 DisableThreadLibraryCalls` (zd3d's DllMain, returned 1);
`GetProcessHeap` (xmllite's DllMain, returned 0: with no heap it fails, and WinCE would
have refused to load it); `InitializeCriticalSection memset malloc` (xuidll's DllMain,
returned 1). Then gemstone's entry ran: `GetModuleFileNameW` (stubbed to 0, so the CRT
calls its exit path), `TerminateProcess` (stubbed, so it carries on), `log wcslen
QueryPerformanceFrequency QueryPerformanceCounter operator_new CreateMutexW GetLastError
CloseMsgQueue CreateFileW InterlockedCompareExchange CloseHandle DeleteCriticalSection
CoUninitialize operator_delete`, and the entry returned. With stubs returning 0,
everything after the first failed call is meaningless; the run proves the loader, the
call tables and the import slots, nothing more. Next: the shims for these calls.
