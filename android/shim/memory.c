/* Memory: the C runtime's allocator, operator new and delete, LocalAlloc and the Heap
 * functions, all over the region heap (zload.c). Every heap is the same heap: HeapCreate
 * hands out a made-up handle and HeapDestroy doesn't free what was left in it. */
#include <string.h>
#include "shim.h"

#define LMEM_ZEROINIT     0x40u
#define HEAP_ZERO_MEMORY  0x08u
#define HEAP_REALLOC_IN_PLACE_ONLY 0x10u
#define PROCESS_HEAP      (Z_HANDLE_LO + 0x10u)

static uint32_t next_heap = PROCESS_HEAP + 0x10u;

uint32_t shim_malloc(uint32_t n) { return z_alloc(n); }
void shim_free(uint32_t p) { z_free(p); }
uint32_t shim__msize(uint32_t p) { return z_size(p); }
uint32_t shim_operator_new(uint32_t n) { return z_alloc(n); }
uint32_t shim_operator_new__(uint32_t n) { return z_alloc(n); }
void shim_operator_delete(uint32_t p) { z_free(p); }
void shim_operator_delete__(uint32_t p) { z_free(p); }

/* The MSVC runtime's realloc: a null pointer allocates, a zero size frees. */
uint32_t shim_realloc(uint32_t p, uint32_t n) {
    if (p && !n) {
        z_free(p);
        return 0;
    }
    return z_realloc(p, n);
}

uint32_t shim_LocalAlloc(uint32_t flags, uint32_t n) {
    uint32_t p = flags & LMEM_ZEROINIT ? z_calloc(n) : z_alloc(n);
    if (!p)
        z_set_error(ERROR_NOT_ENOUGH_MEMORY);
    return p;
}

uint32_t shim_LocalFree(uint32_t p) {
    z_free(p);
    return 0;
}

uint32_t shim_GetProcessHeap(void) { return PROCESS_HEAP; }

uint32_t shim_HeapCreate(uint32_t options, uint32_t initial, uint32_t maximum) {
    return __atomic_fetch_add(&next_heap, 0x10u, __ATOMIC_RELAXED);
}

uint32_t shim_HeapDestroy(uint32_t heap) { return 1; }

uint32_t shim_HeapAlloc(uint32_t heap, uint32_t flags, uint32_t n) {
    uint32_t p = flags & HEAP_ZERO_MEMORY ? z_calloc(n) : z_alloc(n);
    if (!p)
        z_set_error(ERROR_NOT_ENOUGH_MEMORY);
    return p;
}

uint32_t shim_HeapFree(uint32_t heap, uint32_t flags, uint32_t p) {
    z_free(p);
    return 1;
}

uint32_t shim_HeapSize(uint32_t heap, uint32_t flags, uint32_t p) { return z_size(p); }

uint32_t shim_HeapReAlloc(uint32_t heap, uint32_t flags, uint32_t p, uint32_t n) {
    uint32_t old = z_size(p), q;
    if (flags & HEAP_REALLOC_IN_PLACE_ONLY) {
        if (n > old)
            return 0;
        q = z_realloc(p, n);
    } else if (!(q = z_realloc(p, n))) {
        z_set_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if ((flags & HEAP_ZERO_MEMORY) && n > old)
        memset((char *)Z_MEM(q) + old, 0, n - old);
    return q;
}
