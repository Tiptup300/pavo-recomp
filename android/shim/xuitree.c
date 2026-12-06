/* A diagnostic: xuidll's element trees, printed when gemstone goes quiet (gwes.c), to see
 * why a change doesn't reach the screen. Read from xuidll's own data:
 *   - its handle table: the count at 0x41874054, blocks of 256 {tag, object} pairs from
 *     the pointers at 0x41873c3c (FUN_41823274, FUN_418226d4);
 *   - an object's class at +0x10 (FUN_418226d4), an XUIClass whose name is at +4
 *     (XuiGetClass copies one); its base object at +4, down to the one whose class has
 *     flag 2 at +0x38, which holds the element at +0x18 (FUN_41823274);
 *   - an element's first child at +8, next sibling at +0x10, parent at +0x18, flags at
 *     +0x1c (1 shown, 0x40000000 hidden, 0x100000 dirty) and opacity at +0x20
 *     (FUN_41836b50, FUN_41836b94, FUN_41836d08).
 * Only where xuidll is mapped: gemstone. gwes.c calls z_xui_tree_dump 1.5 s after the
 * last frame and z_xui_tree_poll at each wait, which dumps when a tap script's "tree"
 * line (touch.c) has counted z_tree_step up. */
#include <stdio.h>
#include <string.h>
#include "shim.h"

#define COUNT  0x41874054u
#define BLOCKS 0x41873c3cu

unsigned *z_tree_step;

__attribute__((constructor)) static void init_tree(void) {
    z_tree_step = z_shalloc(sizeof *z_tree_step);
}

static uint32_t elems[4096], names[4096];
static int n;

static int ok(uint32_t a) { return a >= 0x10000 && a < 0xf0000000u; }

static void name_of(uint32_t cls, char *out, int size) {
    int i = 0;
    uint32_t s = ok(cls) ? U32(cls)[1] : 0;
    for (; ok(s) && i < size - 1 && W16(s)[i]; i++)
        out[i] = (char)W16(s)[i];
    out[i] = 0;
}

static void walk(uint32_t e, int depth) {
    for (; ok(e) && depth < 40; e = U32(e)[4]) {
        char name[64] = "?";
        for (int i = 0; i < n; i++)
            if (elems[i] == e)
                name_of(names[i], name, sizeof name);
        uint32_t flags = U32(e)[7];
        float opacity;
        memcpy(&opacity, U32(e) + 8, 4);
        fprintf(stderr, "zrt: xui: %*s%s %08x flags %08x%s%s opacity %g\n", 2 * depth, "", name, e, flags,
                flags & 0x100000 ? " DIRTY" : "", (flags & 1) && !(flags & 0x40000000) ? "" : " hidden", opacity);
        walk(U32(e)[2], depth + 1);
    }
}

void z_xui_tree_dump(void) {
    if (strncmp(z_proc_name(z_proc), "gemstone", 8))
        return;
    uint32_t count = U32(COUNT)[0];
    n = 0;
    for (uint32_t h = 0; h < count && h < 0x10000 && n < 4096; h++) {
        uint32_t block = U32(BLOCKS)[h >> 8];
        uint32_t obj = block ? U32(block + (h & 0xff) * 8)[1] : 0;
        if (!ok(obj) || !ok(U32(obj)[4]))  /* a free entry holds a small number */
            continue;
        uint32_t base = obj;
        while (ok(U32(base)[1]))
            base = U32(base)[1];
        if (!ok(U32(base)[4]) || !(U32(U32(base)[4])[14] & 2) || !ok(U32(base)[6]))
            continue;
        int i = 0;
        while (i < n && elems[i] != U32(base)[6])
            i++;
        if (i == n || obj != base)       /* an element once, with its outermost class */
            elems[i] = U32(base)[6], names[i] = U32(obj)[4];
        n += i == n;
    }
    fprintf(stderr, "zrt: xui: %d elements; the trees:\n", n);
    for (int i = 0; i < n; i++)
        if (!ok(U32(elems[i])[6]))
            walk(elems[i], 0);
}

void z_xui_tree_poll(void) {
    static unsigned done;
    unsigned step = __atomic_load_n(z_tree_step, __ATOMIC_RELAXED);
    if (step != done) {
        done = step;
        z_xui_tree_dump();
    }
}
