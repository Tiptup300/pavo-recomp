/* zrt: the runtime the recompiled firmware links against (steps 4c and 4d, docs/arena.md).
 *
 * Function pointers in the firmware hold original ARM addresses. z_call maps one to its
 * recompiled C function through the module tables tools/zlink.py generates: one per
 * module (decomp/<module>/link/ztab.c), covering its image, and z_mod_shim, covering the
 * made-up addresses the loader puts in import slots.
 *
 * Everything the firmware can see sits in the low 4 GB at the firmware's own addresses
 * (zload.c): each module's image, the thread stacks and the heap below. */
#ifndef ZRT_H
#define ZRT_H
#include <stdint.h>

typedef uint32_t z_fn();                     /* as in tools/ghidra.h */

struct z_ent { uint32_t a; z_fn *f; };       /* sorted by a */
struct z_mod {
    const char *name;
    uint32_t lo, hi;                         /* the image: [lo, hi) */
    uint32_t entry;                          /* the PE entry point (0: none) */
    const struct z_ent *tab;
    uint32_t n;
    uint32_t dll;                            /* 1: a DLL (entry is DllMain-like) */
};

extern const struct z_mod *const z_mods[];   /* generated (decomp/link/zmods.c), 0-ended */

/* Every module's PE exports by name (generated with z_mods, ended by a 0 module). */
struct z_export { const char *module, *name; uint32_t a; };
extern const struct z_export z_exports[];

z_fn *z_call(uint32_t address);
const struct z_mod *z_module(uint32_t address);
_Noreturn void halt_baddata(void);

/* The generated stubs: log an import's name and its first four integer arguments (as
 * 32-bit values) the first time it's called. */
void z_stub(const char *name, int *seen, uint64_t a, uint64_t b, uint64_t c, uint64_t d);
_Noreturn void z_stop(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
extern void (*z_on_stop)(void);              /* zrun.c: print the frames before the abort */

/* ---- the region (zload.c) ---- */
#define Z_PAGE      0x1000u
#define Z_STACKS_LO 0x1e000000u              /* thread stacks, Z_STACK each, a guard page */
#define Z_STACKS_HI 0x20000000u              /* at the bottom of each */
#define Z_STACK     0x100000u
#define Z_HEAP_LO   0x20000000u              /* memory the shim hands the firmware */
#define Z_HEAP_HI   0x38000000u
#define Z_SHIM_LO   0xf0000000u              /* made-up import addresses: never memory */
#define Z_MEM(a)    ((void *)(uintptr_t)(uint32_t)(a))

/* Map each module's image from DIR/image.txt and DIR/image.bin (tools/zlink.py), the
 * stacks and the heap. 0, or -1 with the reason printed ("range taken" when something
 * else already sits there: under the emulator's ARM translation, the translator). */
int z_load(const char *dir);
/* Run fn(arg) on a new thread whose stack is in the region; 0 or an errno. */
int z_thread(void *(*fn)(void *), void *arg, uint64_t *thread);
int z_join(uint64_t thread);
/* The region heap: 16-byte aligned, 0 when full. z_free(0) does nothing. */
uint32_t z_alloc(uint32_t n);
uint32_t z_calloc(uint32_t n);
void z_free(uint32_t p);
uint32_t z_realloc(uint32_t p, uint32_t n);
uint32_t z_size(uint32_t p);                 /* what was asked for */
#endif
