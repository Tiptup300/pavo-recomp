/* The shims: the WinCE imports the first slice calls, over Android (step 5, docs/arena.md).
 *
 * tools/zlink.py renames each import to shim_<Name> in the module objects and generates a
 * stub (log the name once, return 0) for every shim this folder doesn't define. Each
 * shim_<Name> keeps its import's prototype from the fixed headers, in register classes:
 * pointers and 32-bit values as uint32_t (firmware addresses: Z_MEM gives the host
 * pointer), floats and doubles as themselves, 64-bit values at their width. */
#ifndef SHIM_H
#define SHIM_H
#include <stdint.h>
#include "zrt.h"

#define W16(a) ((uint16_t *)Z_MEM(a))        /* a firmware wide string: 16-bit units */
#define U32(a) ((uint32_t *)Z_MEM(a))

/* WinCE's pseudo-handle for the current process (GetCurrentProcess(): SH_CURPROC 2 plus
 * SYS_HANDLE_BASE 64); gemstone calls TerminateProcess((HANDLE)0x42, code). */
#define CURRENT_PROCESS 0x42u

/* Made-up handles: never memory, above the made-up import addresses (Z_SHIM_LO): heaps
 * from Z_HANDLE_LO (memory.c), kernel objects from Z_OBJ_LO (kobj.c). */
#define Z_HANDLE_LO 0xf1000000u
#define Z_OBJ_LO    0xf2000000u

/* GetLastError codes */
#define ERROR_SUCCESS             0u
#define ERROR_FILE_NOT_FOUND      2u
#define ERROR_INVALID_HANDLE      6u
#define ERROR_NOT_ENOUGH_MEMORY   8u
#define ERROR_OUTOFMEMORY         14u
#define ERROR_INVALID_PARAMETER   87u
#define ERROR_INSUFFICIENT_BUFFER 122u
#define ERROR_MOD_NOT_FOUND       126u
#define ERROR_ALREADY_EXISTS      183u
#define ERROR_PIPE_NOT_CONNECTED  233u
#define ERROR_NOT_OWNER           288u
#define ERROR_TIMEOUT             1460u

#define WAIT_TIMEOUT 0x102u
#define WAIT_FAILED  0xffffffffu
#define INFINITE     0xffffffffu

/* kobj.c: wait for any of n kernel-object handles (WAIT_OBJECT_0 + i), or for more()
 * to return nonzero (n), up to ms milliseconds (WAIT_TIMEOUT). more() runs with the
 * objects' lock held; whatever it watches calls z_wake() when it changes. */
uint32_t z_wait(uint32_t n, const uint32_t *handles, uint32_t ms, int (*more)(void));
void z_wake(void);

/* sync.c */
void z_set_error(uint32_t e);                /* SetLastError, for a shim that fails */
uint32_t z_thread_id(void);                  /* GetCurrentThreadId */
uint32_t z_process_id(void);                 /* GetCurrentProcessId */

/* wstr.c */
uint32_t z_wlen(uint32_t s);                 /* wcslen of a firmware wide string */
#endif
