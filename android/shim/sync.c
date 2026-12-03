/* Threads and sync: the Interlocked functions, critical sections, the last error, thread
 * local storage, thread and process ids, and Sleep. */
#include <errno.h>
#include <linux/futex.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "shim.h"

/* ---- ids and the last error ---- */

static _Thread_local uint32_t last_error, tid;

void z_set_error(uint32_t e) { last_error = e; }
uint32_t shim_GetLastError(void) { return last_error; }
void shim_SetLastError(uint32_t e) { last_error = e; }

uint32_t z_thread_id(void) {
    if (!tid)
        tid = (uint32_t)gettid();
    return tid;
}

uint32_t z_process_id(void) { return (uint32_t)getpid(); }

/* WinCE 6's coredll reads kernel data for the caller: the firmware asks for offset 8
 * (SYSHANDLE_OFFSET 4 + 4 * SH_CURTHREAD: GetCurrentThreadId) and 0xc (SH_CURPROC:
 * GetCurrentProcessId). */
uint32_t shim___GetUserKData(uint32_t offset) {
    switch (offset) {
    case 8: return z_thread_id();
    case 0xc: return z_process_id();
    }
    z_stop("__GetUserKData(0x%x): an offset the shim doesn't know", offset);
}

/* ---- Interlocked ---- */

#define L32(a) ((int32_t *)Z_MEM(a))

uint32_t shim_InterlockedIncrement(uint32_t a) { return __atomic_add_fetch(L32(a), 1, __ATOMIC_SEQ_CST); }
uint32_t shim_InterlockedDecrement(uint32_t a) { return __atomic_sub_fetch(L32(a), 1, __ATOMIC_SEQ_CST); }
uint32_t shim_InterlockedExchange(uint32_t a, uint32_t v) {
    return __atomic_exchange_n(L32(a), (int32_t)v, __ATOMIC_SEQ_CST);
}

uint32_t shim_InterlockedCompareExchange(uint32_t a, uint32_t v, uint32_t expect) {
    int32_t old = (int32_t)expect;
    __atomic_compare_exchange_n(L32(a), &old, (int32_t)v, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return (uint32_t)old;
}

/* ---- critical sections ----
 * Kept inside the firmware's own 20-byte WinCE struct, whose first two fields keep their
 * WinCE meaning (the nesting count and the owning thread); the third (WinCE's hCrit)
 * holds a futex word: 0 free, 1 taken, 2 taken with waiters. */

struct cs { uint32_t count, owner, word, needtrap, contentions; };
#define CS(a) ((struct cs *)Z_MEM(a))

static void futex(uint32_t *w, int op, uint32_t v) { syscall(SYS_futex, w, op, v, NULL, NULL, 0); }

void shim_InitializeCriticalSection(uint32_t a) { memset(CS(a), 0, sizeof(struct cs)); }

void shim_DeleteCriticalSection(uint32_t a) {
    if (CS(a)->count)
        fprintf(stderr, "zrt: DeleteCriticalSection(0x%08x) while thread %u holds it\n", a, CS(a)->owner);
    memset(CS(a), 0, sizeof(struct cs));
}

void shim_EnterCriticalSection(uint32_t a) {
    struct cs *c = CS(a);
    uint32_t me = z_thread_id(), w = 0;
    if (__atomic_load_n(&c->owner, __ATOMIC_RELAXED) == me) {
        c->count++;
        return;
    }
    if (!__atomic_compare_exchange_n(&c->word, &w, 1, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        __atomic_add_fetch(&c->contentions, 1, __ATOMIC_RELAXED);
        if (w != 2)
            w = __atomic_exchange_n(&c->word, 2, __ATOMIC_ACQUIRE);
        while (w) {
            futex(&c->word, FUTEX_WAIT_PRIVATE, 2);
            w = __atomic_exchange_n(&c->word, 2, __ATOMIC_ACQUIRE);
        }
    }
    __atomic_store_n(&c->owner, me, __ATOMIC_RELAXED);
    c->count = 1;
}

void shim_LeaveCriticalSection(uint32_t a) {
    struct cs *c = CS(a);
    if (c->owner != z_thread_id())
        z_stop("LeaveCriticalSection(0x%08x) on thread %u: held by %u", a, z_thread_id(), c->owner);
    if (--c->count)
        return;
    __atomic_store_n(&c->owner, 0, __ATOMIC_RELAXED);
    if (__atomic_exchange_n(&c->word, 0, __ATOMIC_RELEASE) == 2)
        futex(&c->word, FUTEX_WAKE_PRIVATE, 1);
}

/* ---- thread local storage: TLS_MINIMUM_AVAILABLE slots per thread; WinCE keeps the
 * first few for the system, so handing out starts at 4 ---- */

#define TLS_SLOTS 64u
#define TLS_FIRST 4u
static _Thread_local uint32_t tls[TLS_SLOTS];
static uint64_t tls_used = (1u << TLS_FIRST) - 1;

/* TlsCall(TLS_FUNCALLOC 0, 0) hands out a slot; TlsCall(TLS_FUNCFREE 1, slot) frees it. */
uint32_t shim_TlsCall(uint32_t fn, uint32_t slot) {
    if (fn == 1) {
        if (slot < TLS_FIRST || slot >= TLS_SLOTS)
            return 0;
        __atomic_and_fetch(&tls_used, ~(1ull << slot), __ATOMIC_SEQ_CST);
        return 1;
    }
    if (fn)
        z_stop("TlsCall(%u, %u): a function the shim doesn't know", fn, slot);
    for (uint32_t i = TLS_FIRST; i < TLS_SLOTS; i++)
        if (!(__atomic_fetch_or(&tls_used, 1ull << i, __ATOMIC_SEQ_CST) & 1ull << i))
            return i;
    return 0xffffffffu;
}

uint32_t shim_TlsGetValue(uint32_t slot) {
    if (slot >= TLS_SLOTS) {
        last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    last_error = ERROR_SUCCESS;
    return tls[slot];
}

uint32_t shim_TlsSetValue(uint32_t slot, uint32_t v) {
    if (slot >= TLS_SLOTS) {
        last_error = ERROR_INVALID_PARAMETER;
        return 0;
    }
    tls[slot] = v;
    return 1;
}

/* ---- Sleep ---- */

void shim_Sleep(uint32_t ms) {
    if (!ms) {
        sched_yield();
        return;
    }
    if (ms == 0xffffffffu)
        fprintf(stderr, "zrt: Sleep(INFINITE) on thread %u\n", z_thread_id());
    while (ms == 0xffffffffu)
        pause();
    struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000};
    while (nanosleep(&t, &t) && errno == EINTR)
        ;
}
