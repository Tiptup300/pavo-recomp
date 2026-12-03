# Faults and stops in bring-up

Each run of `python tools/zrun.py` (the first slice on the Android emulator, PLAN.md step
7) writes its whole output to `decomp/link/run.log`. This file keeps what each run
showed: where it stopped or faulted, by function, module and original address, and the
fix. Newest first.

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
