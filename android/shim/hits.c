/* Function hit counts, for tools/hits.py: a module built with clang's entry hook calls
 * __cyg_profile_func_enter at each function's start. Per process; z_hits_dump prints the
 * busiest functions since the last dump as frame lines tools/zrun.py names. Without an
 * instrumented module nothing calls the hook and the dump prints nothing. */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shim.h"

#define SLOTS 16384

static struct { uintptr_t fn; unsigned n; } hits[SLOTS];

__attribute__((no_instrument_function)) void __cyg_profile_func_enter(void *fn, void *site) {
    uintptr_t f = (uintptr_t)fn;
    for (unsigned i = (unsigned)(f >> 2) % SLOTS, k = 0; k < SLOTS; i = (i + 1) % SLOTS, k++) {
        uintptr_t was = __atomic_load_n(&hits[i].fn, __ATOMIC_RELAXED);
        if (!was && __atomic_compare_exchange_n(&hits[i].fn, &was, f, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            was = f;
        if (was == f) {
            __atomic_fetch_add(&hits[i].n, 1, __ATOMIC_RELAXED);
            return;
        }
    }
}

__attribute__((no_instrument_function)) void __cyg_profile_func_exit(void *fn, void *site) {}

static int busier(const void *a, const void *b) {
    unsigned x = *(const unsigned *)a, y = *(const unsigned *)b;
    return x < y ? 1 : x > y ? -1 : 0;
}

void z_hits_dump(const char *label, int top) {
    static struct { unsigned n; uintptr_t fn; } list[SLOTS];
    int k = 0;
    for (int i = 0; i < SLOTS; i++)
        if (hits[i].fn && hits[i].n) {
            list[k].n = __atomic_exchange_n(&hits[i].n, 0, __ATOMIC_RELAXED);
            list[k++].fn = hits[i].fn;
        }
    if (!k)
        return;
    qsort(list, k, sizeof list[0], busier);
    fprintf(stderr, "zrun: hits %s: %d functions ran; the busiest:\n", label, k);
    for (int i = 0; i < k && i < top; i++) {
        Dl_info di;
        if (dladdr((void *)list[i].fn, &di) && di.dli_fname) {
            const char *base = strrchr(di.dli_fname, '/');
            fprintf(stderr, "zrun: hits %u:\nzrun: pc %s+0x%lx [?@00000000]\n", list[i].n, base ? base + 1 : di.dli_fname,
                    (unsigned long)(list[i].fn - (uintptr_t)di.dli_fbase));
        }
    }
}
