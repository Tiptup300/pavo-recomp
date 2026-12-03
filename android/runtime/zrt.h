/* zrt: the runtime the recompiled firmware links against (step 4d, docs/arena.md).
 *
 * Function pointers in the firmware hold original ARM addresses. z_call maps one to its
 * recompiled C function through the module tables tools/zlink.py generates: one per
 * module (decomp/<module>/link/ztab.c), covering its image, and z_mod_shim, covering the
 * made-up addresses the loader puts in import slots. */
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
};

extern const struct z_mod *const z_mods[];   /* generated (decomp/link/zmods.c), 0-ended */

z_fn *z_call(uint32_t address);
const struct z_mod *z_module(uint32_t address);
_Noreturn void halt_baddata(void);

/* The generated stubs: log an import's name the first time it's called. */
void z_stub(const char *name, int *seen);
_Noreturn void z_stop(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#endif
