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
#include <stdlib.h>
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
        float opacity, box[4];                /* width, height (+0x24), x, y (+0x2c): FUN_41838dc4, FUN_41838da0 */
        memcpy(&opacity, U32(e) + 8, 4);
        memcpy(box, U32(e) + 9, sizeof box);
        fprintf(stderr, "zrt: xui: %*s%s %08x flags %08x%s%s opacity %g at %g,%g size %gx%g anchor %x\n", 2 * depth, "", name, e,
                flags, flags & 0x100000 ? " DIRTY" : "", (flags & 1) && !(flags & 0x40000000) ? "" : " hidden", opacity,
                box[2], box[3], box[0], box[1], U32(e)[0x4a]);   /* XuiElementGetAnchor: +0x128 */
        walk(U32(e)[2], depth + 1);
    }
}

/* The elements in xuidll's handle table, with their outermost classes. */
static void table(void) {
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
}

void z_xui_tree_dump(void) {
    if (strncmp(z_proc_name(z_proc), "gemstone", 8))
        return;
    table();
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

/* ---- a taller screen (ZHEIGHT, egl.c's and gwes.c's; 1027) ----
 * The firmware's pages are 272 by 480 scenes whose parts sit at fixed places, none with an
 * anchor (the dump's "anchor", XuiElementGetAnchor's +0x128, is 0 on every page part), so
 * xuidll's own anchoring (FUN_41844f7c) moves nothing when a scene grows. So each page is
 * fitted once, between frames, the first time it is seen whole at the top of the screen
 * (272 or 480 wide, 480 tall, at y 0, under the elements fitted before): it takes the
 * screen's height; of its parts, a large one (200 or more tall) that ends within 60 of the
 * old bottom or past it grows with it, its own parts fitted alike, and a smaller one that
 * ends there (a bar, the next songs) or one wholly below it (waiting to slide in) moves
 * down. A list's rows are the
 * list's. Through xuidll's setters (FUN_41838dc4 the size, FUN_418427a0 the position),
 * so a list lays out the rows it now has room for. */
#define SET_SIZE     0x41838dc4u
#define SET_POSITION 0x418427a0u
#define OLD_H        480.0f
#define NEAR         60.0f       /* "at the bottom": ending this close to it */

uint32_t shim_GetTickCount(void);

static float tall;               /* the screen's height: 0 until read */
static uint32_t vec;             /* a position for SET_POSITION, in the arena */

static float f32(uint32_t e, int w) {
    float v;
    memcpy(&v, U32(e) + w, 4);
    return v;
}

static uint32_t bits(float v) {
    uint32_t u;
    memcpy(&u, &v, 4);
    return u;
}

static int is_list(uint32_t e) {
    char name[64] = "";
    for (int i = 0; i < n; i++)
        if (elems[i] == e)
            name_of(names[i], name, sizeof name);
    return !strcmp(name, "XuiList");
}

static void move_down(uint32_t e, float d) {
    float p[3] = {f32(e, 11), f32(e, 12) + d, f32(e, 13)};
    memcpy(U32(vec), p, sizeof p);
    z_call(SET_POSITION)(e, vec);
}

/* The parts of e, which grew by d, its top at `top` on the screen. */
static void fit_parts(uint32_t e, float top, float d, int depth) {
    if (depth > 40 || is_list(e))
        return;
    for (uint32_t c = U32(e)[2]; ok(c); c = U32(c)[4]) {
        float y = top + f32(c, 12), h = f32(c, 10);
        if (y >= OLD_H - 0.5f)
            move_down(c, d);
        else if (y + h >= OLD_H - NEAR) {
            if (h >= 200) {
                z_call(SET_SIZE)(c, U32(c)[9], bits(h + d));
                fit_parts(c, y, d, depth + 1);
            } else if (y + h <= OLD_H + 0.5f)
                move_down(c, d);
        }
    }
}

/* The pages not fitted yet under e, its top at `top` on the screen. */
static int fit_walk(uint32_t e, float top, int depth) {
    int fitted = 0;
    for (uint32_t c = U32(e)[2]; ok(c) && depth < 40; c = U32(c)[4]) {
        float y = top + f32(c, 12), w = f32(c, 9), h = f32(c, 10);
        if (h == OLD_H && y > -0.5f && y < 0.5f && (w == 272 || w == 480)) {
            /* one fitted before and set back to 480 (a HUD element in services.exe is, at
             * every frame): only the height again, its parts are fitted already; known by
             * the element and its first part (a new page made where an old one was has new
             * parts) */
            static uint32_t done[256][2];
            static int ndone, next;
            int again = 0;
            for (int i = 0; i < ndone && !again; i++)
                again = done[i][0] == c && done[i][1] == U32(c)[2];
            if (again) {
                z_call(SET_SIZE)(c, U32(c)[9], bits(tall));
                continue;
            }
            done[next][0] = c, done[next][1] = U32(c)[2];
            next = (next + 1) % 256;
            ndone += ndone < 256;
            if (!fitted++)
                table();                 /* the classes, for the lists */
            static int told;
            if (told++ < 40) {
                char name[64] = "?";
                for (int i = 0; i < n; i++)
                    if (elems[i] == c)
                        name_of(names[i], name, sizeof name);
                fprintf(stderr, "zrt: xui: fitting %s %08x (%gx%g, under %08x) in %s\n", name, c, w, h, e,
                        z_proc_name(z_proc));
            }
            z_call(SET_SIZE)(c, U32(c)[9], bits(tall));
            fit_parts(c, y, tall - OLD_H, depth + 1);
        } else if (h == tall)
            fitted += fit_walk(c, y, depth + 1);
    }
    return fitted;
}

/* Called at each wait of a process's (gwes.c). */
void z_xui_fit(void) {
    if (!tall) {
        const char *s = getenv("ZHEIGHT");
        int h = s ? atoi(s) : 0;
        const char *p = z_proc_name(z_proc);   /* gemstone's pages, services.exe's HUD (zhud_serv) */
        tall = h > 480 && h <= 1024 && (!strncmp(p, "gemstone", 8) || !strncmp(p, "services", 8)) ? (float)h : OLD_H;
        if (tall != OLD_H)
            vec = z_alloc(12);
    }
    if (tall == OLD_H)
        return;
    static uint32_t roots[8], last;
    static int nroots;
    uint32_t now = shim_GetTickCount();
    if (!nroots || now - last > 2000) {  /* the trees' tops, found again now and then */
        last = now;
        table();
        nroots = 0;
        for (int i = 0; i < n && nroots < 8; i++)
            if (!ok(U32(elems[i])[6]) && ok(U32(elems[i])[2]))
                roots[nroots++] = elems[i];
    }
    int fitted = 0;
    for (int i = 0; i < nroots; i++)
        fitted += fit_walk(roots[i], 0, 0);
    if (fitted)
        fprintf(stderr, "zrt: xui: %d page(s) fitted to the screen's %g\n", fitted, tall);
}
