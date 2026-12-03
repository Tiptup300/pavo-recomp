# Faults and stops in bring-up

Each run of `python tools/zrun.py` (the first slice on the Android emulator, PLAN.md step
7) writes its whole output to `decomp/link/run.log`. This file keeps what each run
showed: where it stopped or faulted, by function, module and original address, and the
fix. Newest first.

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
