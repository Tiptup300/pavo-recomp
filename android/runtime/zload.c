/* zload: the region the firmware sees, and loading the slice into it (zrt.h, docs/arena.md).
 *
 * Each module's image comes from DIR/image.txt ("start size offset prot" per block: the
 * PE headers and each section, w for writable sections, r for the rest) and DIR/image.bin,
 * both written by tools/zlink.py with the import slots already filled. The whole image
 * range of each module is mapped, the blocks copied in, and the read-only ones protected:
 * a stray write into code or constants faults instead of passing silently. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "zrt.h"

static void *map_fixed(uint32_t a, uint32_t n, int prot) {
    void *p = mmap(Z_MEM(a), n, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
    return p == MAP_FAILED || p != Z_MEM(a) ? NULL : p;
}

static uint32_t page_up(uint32_t a) { return (a + Z_PAGE - 1) & ~(Z_PAGE - 1); }

int z_load(const char *dir) {
    for (const struct z_mod *const *m = z_mods; *m; m++) {
        if ((*m)->lo >= Z_SHIM_LO)
            continue;
        if (!map_fixed((*m)->lo, page_up((*m)->hi) - (*m)->lo, PROT_READ | PROT_WRITE)) {
            fprintf(stderr, "zrun: %s %08x-%08x: address range taken\n", (*m)->name, (*m)->lo, (*m)->hi);
            return -1;
        }
    }
    if (!map_fixed(Z_STACKS_LO, Z_STACKS_HI - Z_STACKS_LO, PROT_READ | PROT_WRITE)) {
        fprintf(stderr, "zrun: stacks %08x-%08x: address range taken\n", Z_STACKS_LO, Z_STACKS_HI);
        return -1;
    }
    if (!map_fixed(Z_HEAP_LO, Z_HEAP_HI - Z_HEAP_LO, PROT_READ | PROT_WRITE)) {
        fprintf(stderr, "zrun: heap %08x-%08x: address range taken\n", Z_HEAP_LO, Z_HEAP_HI);
        return -1;
    }
    char path[512], line[256];
    snprintf(path, sizeof path, "%s/image.bin", dir);
    FILE *bin = fopen(path, "rb");
    snprintf(path, sizeof path, "%s/image.txt", dir);
    FILE *txt = fopen(path, "r");
    if (!bin || !txt) {
        fprintf(stderr, "zrun: no %s/image.txt or image.bin (tools/zlink.py writes them)\n", dir);
        return -1;
    }
    struct { uint32_t a, n; } ro[64];
    int nro = 0, nblocks = 0;
    while (fgets(line, sizeof line, txt)) {
        uint32_t a, n;
        uint64_t off;
        char prot;
        if (sscanf(line, "%" SCNx32 " %" SCNx32 " %" SCNx64 " %c", &a, &n, &off, &prot) != 4)
            continue;
        const struct z_mod *m = z_module(a);
        if (!m || a + n > m->hi) {
            fprintf(stderr, "zrun: block %08x+%x lies outside every module\n", a, n);
            return -1;
        }
        if (fseek(bin, (long)off, SEEK_SET) || fread(Z_MEM(a), 1, n, bin) != n) {
            fprintf(stderr, "zrun: short image.bin at %" PRIx64 "\n", off);
            return -1;
        }
        if (prot == 'r' && nro < 64)
            ro[nro].a = a, ro[nro++].n = n;
        nblocks++;
    }
    fclose(bin);
    fclose(txt);
    for (int i = 0; i < nro; i++)
        mprotect(Z_MEM(ro[i].a), page_up(ro[i].n), PROT_READ);
    fprintf(stderr, "zrun: loaded %d blocks (%d read-only)\n", nblocks, nro);
    return 0;
}

/* ---- threads: stacks in the region, so a local's address fits a 4-byte slot ---- */

static uint32_t next_stack = Z_STACKS_HI;

int z_thread(void *(*fn)(void *), void *arg, uint64_t *thread) {
    uint32_t top = __atomic_fetch_sub(&next_stack, Z_STACK, __ATOMIC_RELAXED);
    if (top - Z_STACK < Z_STACKS_LO)
        return EAGAIN;
    uint32_t base = top - Z_STACK;
    mprotect(Z_MEM(base), Z_PAGE, PROT_NONE);     /* a guard page: an overflow faults */
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstack(&at, Z_MEM(base + Z_PAGE), Z_STACK - Z_PAGE);
    pthread_t t;
    int e = pthread_create(&t, &at, fn, arg);
    pthread_attr_destroy(&at);
    if (!e)
        *thread = (uint64_t)t;
    return e;
}

int z_join(uint64_t thread) { return pthread_join((pthread_t)thread, NULL); }

/* ---- the heap: free lists by size up to 4 KB, first fit above, a bump pointer behind ----
 * Each block has a 16-byte header: its size (header included), the size asked for, and a
 * tag telling a live block from a free one, so a bad or double free stops with its
 * address. Nothing is merged yet. */

#define HDR 16u
#define LIVE 0x5a4c4956u
#define FREE 0x5a465245u
#define SMALL 4096u
struct hdr { uint32_t size, asked, tag, next; };
static pthread_mutex_t heap_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t bump = Z_HEAP_LO, small[SMALL / 16 + 1], large;

static struct hdr *H(uint32_t block) { return Z_MEM(block); }

uint32_t z_alloc(uint32_t n) {
    uint32_t size = ((n + 15) & ~15u) + HDR, block = 0;
    if (n > Z_HEAP_HI - Z_HEAP_LO)
        return 0;
    pthread_mutex_lock(&heap_lock);
    if (size <= SMALL && small[size / 16]) {
        block = small[size / 16];
        small[size / 16] = H(block)->next;
    } else if (size > SMALL) {
        for (uint32_t *link = &large; *link; link = &H(*link)->next) {
            if (H(*link)->size < size)
                continue;
            block = *link;
            *link = H(block)->next;
            break;
        }
    }
    if (!block && bump + size <= Z_HEAP_HI) {
        block = bump;
        bump += size;
        H(block)->size = size;
    }
    pthread_mutex_unlock(&heap_lock);
    if (!block)
        return 0;
    H(block)->asked = n;
    H(block)->tag = LIVE;
    return block + HDR;
}

uint32_t z_calloc(uint32_t n) {
    uint32_t p = z_alloc(n);
    if (p)
        memset(Z_MEM(p), 0, n);
    return p;
}

static uint32_t live(uint32_t p, const char *what) {
    uint32_t block = p - HDR;
    if (p < Z_HEAP_LO + HDR || p >= Z_HEAP_HI || (p & 15))
        z_stop("%s of 0x%08x: not a heap address", what, p);
    if (H(block)->tag != LIVE)
        z_stop("%s of 0x%08x: %s", what, p, H(block)->tag == FREE ? "already freed" : "not a heap block");
    return block;
}

void z_free(uint32_t p) {
    if (!p)
        return;
    uint32_t block = live(p, "free");
    pthread_mutex_lock(&heap_lock);
    H(block)->tag = FREE;
    uint32_t *list = H(block)->size <= SMALL ? &small[H(block)->size / 16] : &large;
    H(block)->next = *list;
    *list = block;
    pthread_mutex_unlock(&heap_lock);
}

uint32_t z_size(uint32_t p) { return H(live(p, "size"))->asked; }

uint32_t z_realloc(uint32_t p, uint32_t n) {
    if (!p)
        return z_alloc(n);
    uint32_t block = live(p, "realloc");
    if (H(block)->size - HDR >= n) {
        H(block)->asked = n;
        return p;
    }
    uint32_t q = z_alloc(n);
    if (q) {
        memcpy(Z_MEM(q), Z_MEM(p), H(block)->asked);
        z_free(p);
    }
    return q;
}
