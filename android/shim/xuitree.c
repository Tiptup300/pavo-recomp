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
 * Only where xuidll is mapped: gemstone, and for a tap script's "tree" services.exe too
 * (zhud_serv's HUD: the media controls). gwes.c calls z_xui_tree_dump 1.5 s after the
 * last frame and z_xui_tree_poll at each wait, which dumps when a tap script's "tree"
 * line (touch.c) has counted z_tree_step up. ZTLDUMP=1 adds each element's timeline;
 * ZPAGERLOG=1 logs a screen-sized pager's offset as it moves. */
#include <math.h>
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

static float f32v(uint32_t a, int w) {
    float v;
    memcpy(&v, U32(a) + w, 4);
    return v;
}

static void name_of(uint32_t cls, char *out, int size) {
    int i = 0;
    uint32_t s = ok(cls) ? U32(cls)[1] : 0;
    for (; ok(s) && i < size - 1 && W16(s)[i]; i++)
        out[i] = (char)W16(s)[i];
    out[i] = 0;
}

/* e's outermost object, from its handle (+0: the table index in the low 16 bits, a tag the
 * slot holds in the high ones, FUN_41823274), or 0. The slot's object is the element's
 * innermost (+0x18 the element), whose +8 is the outermost; from there +4 leads in, each
 * object's class at +0x10 (its name at the class's +4) and its own data at +0x18
 * (FUN_418231d0). */
static uint32_t outer_of(uint32_t e) {
    uint32_t h = U32(e)[0], i = h & 0xffff;
    if (i >= U32(COUNT)[0] || !ok(U32(BLOCKS)[i >> 8]))
        return 0;
    uint32_t slot = U32(BLOCKS)[i >> 8] + (i & 0xff) * 8, o = U32(slot)[1];
    if (U32(slot)[0] != h >> 16 || !ok(o))
        return 0;
    return ok(U32(o)[2]) ? U32(o)[2] : o;
}

static void class_of(uint32_t e, char *name, int size) {
    uint32_t o = outer_of(e);
    name[0] = 0;
    if (o)
        name_of(U32(o)[4], name, size);
}

/* The element a handle names (its slot's object, or the one it is built on, +4, down to the
 * base, holds it at +0x18: as table() finds them), or 0 */
static uint32_t element_of(uint32_t h) {
    uint32_t i = h & 0xffff;
    if (i >= U32(COUNT)[0] || !ok(U32(BLOCKS)[i >> 8]))
        return 0;
    uint32_t slot = U32(BLOCKS)[i >> 8] + (i & 0xff) * 8, base = U32(slot)[1];
    if (U32(slot)[0] != h >> 16 || !ok(base))
        return 0;
    for (int k = 0; k < 8 && ok(U32(base)[1]); k++)
        base = U32(base)[1];
    return ok(U32(base)[6]) ? U32(base)[6] : 0;
}

/* A timeline (an element's +0x124, FUN_41836d90): its subtimelines at +0x20, 0x44 bytes each,
 * +0x1c of them (XUITimeline_GotoFrame). A subtimeline (XUISubtimeline_GotoFrame): the
 * handle of the element it sets at +0x18; its keyframes at +0x20, +0x1c of them, 0x1c bytes
 * each, the frame at +0 and the values at +0x18, one per property, 0x14 bytes: a type (2 an
 * integer, 4 a float, 6 a colour, 7 a vector) and the value (FUN_4181cc30); its properties at
 * +0x38, +0x34 of them, 0xc bytes each: an object or 0, the property's definition (its
 * name at +0x10), an index. */
static uint32_t subtimeline(uint32_t e, int s, int *keys, int *props) {
    uint32_t tl = U32(e)[0x124 / 4];
    if (!ok(tl) || !ok(U32(tl)[8]) || s >= (int)U32(tl)[7] || s >= 64)
        return 0;
    uint32_t sub = U32(tl)[8] + 0x44 * s;
    *keys = (int)U32(sub)[7], *props = (int)U32(sub)[0xd];
    return *keys >= 1 && *keys <= 256 && *props >= 1 && *props <= 64 && ok(U32(sub)[8]) && ok(U32(sub)[0xe]) ? sub : 1;
}

static uint32_t value_of(uint32_t sub, int k, int p) {
    uint32_t v = U32(U32(sub)[8] + 0x1c * k)[6];
    return ok(v) ? v + 0x14 * p : 0;
}

static void prop_name(uint32_t sub, int p, char *out, int size) {
    uint32_t def = U32(U32(sub)[0xe] + 0xc * p)[1], nm = ok(def) ? U32(def)[4] : 0;
    int i = 0;
    for (; ok(nm) && i < size - 1 && W16(nm)[i]; i++)
        out[i] = (char)W16(nm)[i];
    out[i] = 0;
}

/* ZTLDUMP=1: each element's timeline with the tree */
static void timeline_dump(uint32_t e, int depth) {
    static int on = -1;
    if (on < 0)
        on = getenv("ZTLDUMP") && atoi(getenv("ZTLDUMP"));
    int keys, props;
    for (int s = 0; on && subtimeline(e, s, &keys, &props); s++) {
        uint32_t sub = subtimeline(e, s, &keys, &props);
        if (sub == 1)
            continue;
        fprintf(stderr, "zrt: xui: %*s  timeline %d sets %08x: %d keyframes at", 2 * depth, "", s, element_of(U32(sub)[6]), keys);
        for (int k = 0; k < keys && k < 24; k++)
            fprintf(stderr, " %u", U32(U32(sub)[8] + 0x1c * k)[0]);
        fprintf(stderr, "\n");
        for (int p = 0; p < props; p++) {
            char name[32];
            prop_name(sub, p, name, sizeof name);
            fprintf(stderr, "zrt: xui: %*s    %s:", 2 * depth, "", name);
            for (int k = 0; k < keys && k < 24; k++) {
                uint32_t v = value_of(sub, k, p);
                if (!v)
                    break;
                if (U32(v)[0] == 4)
                    fprintf(stderr, " %g", f32v(v, 1));
                else if (U32(v)[0] == 7)
                    fprintf(stderr, " %g,%g", f32v(v, 1), f32v(v, 2));
                else
                    fprintf(stderr, " t%u:%x", U32(v)[0], U32(v)[1]);
            }
            fprintf(stderr, "\n");
        }
    }
}

static void walk(uint32_t e, int depth) {
    for (; ok(e) && depth < 40; e = U32(e)[4]) {
        char name[64];
        class_of(e, name, sizeof name);
        uint32_t flags = U32(e)[7];
        float opacity, box[4];                /* width, height (+0x24), x, y (+0x2c): FUN_41838dc4, FUN_41838da0 */
        memcpy(&opacity, U32(e) + 8, 4);
        memcpy(box, U32(e) + 9, sizeof box);
        char turn[96] = "";                   /* the rotation (+0x44, a quaternion, flag 0x200) and its
                                               * pivot (+0x54, flag 0x800): FUN_41838fe4, FUN_418391a4 */
        if (flags & 0x200) {
            float q[4], p[3];
            memcpy(q, U32(e) + 17, sizeof q);
            memcpy(p, U32(e) + 21, sizeof p);
            snprintf(turn, sizeof turn, " turned %g %g %g %g about %g,%g", q[0], q[1], q[2], q[3], p[0], p[1]);
        } else if (flags & 0x400) {           /* the scale (+0x38, flag 0x400): FUN_41838e74 */
            float s[2], p[2];
            memcpy(s, U32(e) + 14, sizeof s);
            memcpy(p, U32(e) + 21, sizeof p);
            snprintf(turn, sizeof turn, " scaled %g %g about %g,%g", s[0], s[1], p[0], p[1]);
        }
        fprintf(stderr, "zrt: xui: %*s%s %08x flags %08x%s%s opacity %g at %g,%g size %gx%g anchor %x%s\n", 2 * depth, "",
                name[0] ? name : "?", e, flags, flags & 0x100000 ? " DIRTY" : "",
                (flags & 1) && !(flags & 0x40000000) ? "" : " hidden", opacity, box[2], box[3], box[0], box[1],
                U32(e)[0x4a], turn);   /* XuiElementGetAnchor: +0x128 */
        timeline_dump(e, depth);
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

static void tree_dump(void) {
    table();
    fprintf(stderr, "zrt: xui: %d elements in %s; the trees:\n", n, z_proc_name(z_proc));
    for (int i = 0; i < n; i++)
        if (!ok(U32(elems[i])[6]))
            walk(elems[i], 0);
}

void z_xui_tree_dump(void) {
    if (!strncmp(z_proc_name(z_proc), "gemstone", 8))
        tree_dump();
}

void z_xui_tree_poll(void) {
    static unsigned done;
    unsigned step = __atomic_load_n(z_tree_step, __ATOMIC_RELAXED);
    const char *p = z_proc_name(z_proc);
    if (step != done) {
        done = step;
        if (!strncmp(p, "gemstone", 8) || !strncmp(p, "services", 8))
            tree_dump();
    }
}

/* ---- a bigger screen (ZWIDTH and ZHEIGHT, gwes.c's; 1027, 1041) ----
 * The firmware's pages are 272 by 480 scenes whose parts sit at fixed places. A part may
 * have an anchor (XuiElementGetAnchor's +0x128): when its parent's size changes, xuidll
 * (FUN_41844f7c, FUN_41844a10) stretches it with the parent across (5: left and right) or
 * down (0xa), keeps it at the right (4) or the bottom (8), centres it (0x10, 0x20) or scales
 * it (0x100, 0x200), from the sizes it was set with (+0x148 its own, +0x150 its parent's);
 * left (1) and top (2) alone change nothing. The pages' own parts have none, so a page that
 * grows moves nothing by itself.
 *
 * So each page is fitted once, between frames, the first time it is seen whole at the top of
 * the screen (272 or 480 wide, 480 tall, at y 0, under the elements fitted before): it takes
 * the screen's size (a 480-wide one, ready to turn sideways, only its height), and its parts
 * are fitted from the top down, each part's new size set in one go before its own parts are
 * looked at (the firmware lays a part's parts out again when the part's size changes, so a
 * part fitted before its parent would be undone). Of the parts no anchor places that way:
 *  - down (1027): one wholly below the old bottom (waiting to slide in) moves down; a large
 *    one (200 or more tall) that ends within 60 of the old bottom or past it grows, its own
 *    parts fitted alike; a smaller one that ends there (a bar, the next songs) moves down,
 *    and so do its siblings lying within its height (the HUD's controls over its panel, 1058);
 *    one centred on the old screen, no taller than half of it, moves to the new middle (the
 *    HUD's media controller: play, previous and next, between volume up and down, 1058);
 *  - across (1041): one that reaches from the left to within 30 of the old right edge or
 *    past it grows with the screen when it is 200 or more wide, or has parts of its own, or
 *    is a line, its own parts fitted alike (xuidll draws some parts without parts of their
 *    own, an album's songs, scaled to their size: a narrow one would stretch; a square
 *    one, a picture, stays); a small or square one that ends there moves right with the
 *    edge, and so does a strip as tall as the screen with no parts (quickplay's way back);
 *    a small one hanging over the old right edge moves with it (the HUD's next button); a
 *    button as wide as the screen holding only a centred icon moves to the new middle (1070); a small or square one centred on the old screen moves to the new centre.
 * One xuidll keeps at the bottom (anchor 8) that was centred on the old screen moves up by
 * half instead, centred again (the open picture's play button, over the picture's middle).
 * A list's rows are the list's, a pivot's headings (XuiTwist) the pivot's, and a touch
 * scroller's parts its own: it stacks them (an artist page's title, albums and songs), and
 * moving or growing them left gaps and overlaps (1040). Only two grow with it: its frame, as
 * tall as it was, and the last part of its stack, nothing below it, when that is 200 or more
 * tall, no taller than the scroller was and ends near its bottom (a grid of albums, which
 * shows the rows its height has room for). A touch scroller grows across like any part,
 * and so does its frame (its first part as big as it: its page, when it is a pager, the open
 * picture's, a swipe moving it by its own width, FUN_00053b90) and its bar layer (its last
 * part as big as it: xuidll places the scroll bar at the scroller's width less the bar's,
 * FUN_4184985c, so at the screen's right edge, 1055); the lists in it keep their width.
 * A part its page's timeline places is judged by where it rests, not where the page's way in
 * has it when the page is first seen (find_rests).
 * Two more things follow a page's fit: parts side by side, each stretched across, are scaled
 * instead (side_by_side), and the page's timelines carry its parts' new places and sizes
 * (carry).
 * What was set is kept: the firmware lays some parts out again later as they were made
 * (when a parent's size changes), so at each wait a part found back at the size or place it
 * had is set again, at most TRIES times (one the firmware sets back at every frame, an
 * animation, is left to it rather than fought, which would keep the screen from going still).
 * Through xuidll's setters (FUN_41838dc4 the size, FUN_418427a0 the position), so a list
 * lays out the rows it now has room for and anchored parts follow. */
#define SET_SIZE     0x41838dc4u
#define SET_POSITION 0x418427a0u
#define OLD_W        272.0f
#define OLD_H        480.0f
#define NEAR         60.0f       /* "at the bottom": ending this close to it */
#define NEAR_W       30.0f       /* "at the right edge" */
#define BIG          200.0f      /* a part this wide or tall grows rather than moves */
#define SMALL        64.0f       /* a button, an icon */
#define CENTRED      4.0f        /* "centred": its middle this close to the screen's */
#define PARENT_W0    (0x150 / 4) /* a part's parent's width when the part was set, for its anchor */
#define ANCHOR       (0x128 / 4)
#define ACROSS_ANCHOR 0x114u     /* bits xuidll places a part across by: 4, 0x10, 0x100 */
#define DOWN_ANCHOR   0x228u     /* and down by: 8, 0x20, 0x200 */
#define TRIES        6

uint32_t shim_GetTickCount(void);

static float tall, wide;         /* the screen's size: 0 until read */
static uint32_t vec;             /* a position for SET_POSITION, in the arena */
/* what fit_parts fits from: the old screen's size, the new width, and whether it is a
 * sideways scene's (fit_turned: 480 by 272 to the screen turned) */
static float old_w = OLD_W, old_h = OLD_H, new_w;
static int sideways;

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

static int is_class(uint32_t e, const char *want) {
    char name[64];
    class_of(e, name, sizeof name);
    return !strcmp(name, want);
}

/* ZFITLOG=1: what the fitting does, part by part */
static int fitlog(void) {
    static int on = -1;
    if (on < 0)
        on = getenv("ZFITLOG") && atoi(getenv("ZFITLOG"));
    return on;
}

static void said(const char *what, uint32_t e, float x, float y, int depth) {
    if (fitlog()) {
        char name[64];
        class_of(e, name, sizeof name);
        fprintf(stderr, "zrt: fit: %*s%s %s %08x at %g,%g (on the screen %g,%g) size %gx%g anchor %x\n", 2 * depth, "",
                what, name, e, f32(e, 11), f32(e, 12), x, y, f32(e, 9), f32(e, 10), U32(e)[ANCHOR]);
    }
}

/* e moved by dx, dy, keeping the place it was set with (+0x13c: FUN_4183959c leaves it while
 * the parent has flag 0x10, as during xuidll's anchoring) */
static void move(uint32_t e, float dx, float dy) {
    float p[3] = {f32(e, 11) + dx, f32(e, 12) + dy, f32(e, 13)};
    memcpy(U32(vec), p, sizeof p);
    uint32_t up = U32(e)[6], was = ok(up) ? U32(up)[7] & 0x10 : 0;
    if (ok(up))
        U32(up)[7] |= 0x10;
    z_call(SET_POSITION)(e, vec);
    if (ok(up))
        U32(up)[7] = (U32(up)[7] & ~0x10u) | was;
}

/* Whether e is still an element: its handle leads back to it (the innermost object's +0x18). */
static int alive(uint32_t e) {
    uint32_t h = U32(e)[0], i = h & 0xffff;
    if (i >= U32(COUNT)[0] || !ok(U32(BLOCKS)[i >> 8]))
        return 0;
    uint32_t slot = U32(BLOCKS)[i >> 8] + (i & 0xff) * 8;
    return U32(slot)[0] == h >> 16 && ok(U32(slot)[1]) && U32(U32(slot)[1])[6] == e;
}

/* What was set, kept: a part's size and place before (w, h, x, y) and after, with its
 * handle (a part made later at the same address has a new one) and how often it was set. */
static struct kept {
    uint32_t e, h, tries;
    float from[4], to[4];
} kept[2048];
static int nkept, kept_next;

static void keep(uint32_t e, const float *from, const float *to) {
    int i = 0;
    while (i < nkept && !(kept[i].e == e && kept[i].h == U32(e)[0]))
        i++;
    if (i == nkept) {
        i = kept_next;
        kept_next = (kept_next + 1) % 2048;
        nkept += nkept < 2048;
        kept[i].tries = 0;
        memcpy(kept[i].from, from, sizeof kept[i].from);
    }
    kept[i].e = e, kept[i].h = U32(e)[0];
    memcpy(kept[i].to, to, sizeof kept[i].to);
}

/* e set to its new size and place (w, h, x, y) from the ones it has */
static void set(uint32_t e, const float *to, int depth) {
    float from[4] = {f32(e, 9), f32(e, 10), f32(e, 11), f32(e, 12)};
    if (to[0] == from[0] && to[1] == from[1] && to[2] == from[2] && to[3] == from[3])
        return;
    keep(e, from, to);
    if (to[0] != from[0] || to[1] != from[1]) {
        said("grows:", e, 0, 0, depth);
        z_call(SET_SIZE)(e, bits(to[0]), bits(to[1]));
    }
    if (to[2] != from[2] || to[3] != from[3]) {
        said("moves:", e, 0, 0, depth);
        move(e, to[2] - from[2], to[3] - from[3]);
    }
}

/* Each kept part found back at its size or place before: set again, TRIES times at most. */
static void keep_up(void) {
    for (int i = 0; i < nkept; i++) {
        struct kept *k = &kept[i];
        if (!k->e)
            continue;
        if (!alive(k->e) || U32(k->e)[0] != k->h) {
            k->e = 0;
            continue;
        }
        float now[4] = {f32(k->e, 9), f32(k->e, 10), f32(k->e, 11), f32(k->e, 12)};
        int back[4];                         /* each at its value before, or at the one set */
        for (int j = 0; j < 4; j++)
            back[j] = now[j] == k->to[j] ? 0 : now[j] == k->from[j] ? 1 : -1;
        int size = back[0] >= 0 && back[1] >= 0 && back[0] + back[1] > 0;
        int place = back[2] >= 0 && back[3] >= 0 && back[2] + back[3] > 0;
        if (!size && !place)
            continue;
        if (++k->tries > TRIES) {
            said("kept no more, the firmware's:", k->e, 0, 0, 0);
            k->e = 0;
            continue;
        }
        said("kept, set again:", k->e, 0, 0, 0);
        if (size)
            z_call(SET_SIZE)(k->e, bits(k->to[0]), bits(k->to[1]));
        if (place)
            move(k->e, k->to[2] - now[2], k->to[3] - now[3]);
    }
}

/* Whether e is turned a quarter turn (90 degrees about z: its rotation, +0x44, the
 * quaternion 0, 0, sin 45, cos 45; flag 0x200, FUN_41838fe4) */
static int quarter(uint32_t e) {
    return (U32(e)[7] & 0x200) && fabsf(f32(e, 17)) < 0.01f && fabsf(f32(e, 18)) < 0.01f &&
           fabsf(f32(e, 19) - 0.70711f) < 0.01f && fabsf(f32(e, 20) - 0.70711f) < 0.01f;
}

/* e grown across from old to old + cw: what its timeline moves across about the old width
 * is stretched with it. A slider (the video's scrub bar) places its knob and its fill by
 * playing its look's timeline to the value's frame (xuidll FUN_4183bfd4), keyframes made for
 * the old width. The timeline at +0x124 (FUN_41836d90): its subtimelines at +0x20, 0x44
 * bytes each, +0x1c of them (XUITimeline_GotoFrame); a subtimeline's keyframes at +0x20,
 * 0x1c bytes each, +0x1c of them, each with its values at +0x18, one per property (+0x34 of
 * them), 0x14 bytes: a type (4 a float, 7 a vector) and the value (XUISubtimeline_GotoFrame,
 * FUN_4181cc30). A float or a vector's x whose keyframes span the old width, give or take
 * a fifth, is stretched from its least; each keyframe array once (a look made again may
 * share them). Not a page as tall as the screen: its timeline holds states (the HUD's media
 * controller's upright and sideways layouts), which the fit's rules and carry move. */
static void stretch_timeline(uint32_t e, float old, float cw) {
    static uint32_t done[64];
    static int ndone;
    uint32_t tl = U32(e)[0x124 / 4];
    if (!ok(tl) || old < BIG || !ok(U32(tl)[8]) || f32(e, 10) >= tall - 0.5f)
        return;                              /* (a whole page: its states, not a slider's frames) */
    for (int s = 0; s < (int)U32(tl)[7] && s < 64; s++) {
        uint32_t sub = U32(tl)[8] + 0x44 * s, key0 = U32(sub)[8];
        int keys = (int)U32(sub)[7], props = (int)U32(sub)[0xd], seen = 0;
        if (keys < 2 || keys > 256 || props < 1 || props > 64 || !ok(key0))
            continue;
        for (int i = 0; i < ndone && !seen; i++)
            seen = done[i] == key0;
        if (seen || ndone == 64)
            continue;
        done[ndone++] = key0;
        for (int p = 0; p < props; p++) {
            uint32_t type = 0;
            float lo = 0, hi = 0;
            int same = 1;
            for (int k = 0; k < keys && same; k++) {
                uint32_t v = U32(key0 + 0x1c * k)[6] + 0x14 * p;
                same = ok(v) && (k == 0 || U32(v)[0] == type);
                type = ok(v) ? U32(v)[0] : 0;
                float x = ok(v) ? f32(v, 1) : 0;
                lo = k == 0 || x < lo ? x : lo, hi = k == 0 || x > hi ? x : hi;
            }
            if (!same || (type != 4 && type != 7) || fabsf(hi - lo - old) > old / 5)
                continue;
            for (int k = 0; k < keys; k++) {
                uint32_t v = U32(key0 + 0x1c * k)[6] + 0x14 * p;
                float x = lo + (f32(v, 1) - lo) * (old + cw) / old;
                memcpy(U32(v) + 1, &x, 4);
            }
            fprintf(stderr, "zrt: xui: %08x's timeline: a %s from %g to %g stretched to %g (%d keyframes)\n", e,
                    type == 4 ? "float" : "position", lo, hi, lo + (hi - lo) * (old + cw) / old, keys);
        }
    }
}

/* Whether each part of e keeps clear of e's sides (by NEAR_W) */
static int clear(uint32_t e) {
    for (uint32_t k = U32(e)[2]; ok(k); k = U32(k)[4])
        if (f32(k, 11) < NEAR_W || f32(k, 11) + f32(k, 9) > f32(e, 9) - NEAR_W)
            return 0;
    return 1;
}

static void rest_of(uint32_t e, float *x, float *y);
static float rest_w_of(uint32_t e, float w);
static void shot_of(uint32_t e, float *w, float *h);

/* Whether e's timeline slides a part of it by the old width either way (1059: Now Playing's
 * art, 20a013c0's timeline moving its control's PositionOffset 0, 272, 0, -272, 0); if so,
 * those keyframes become the new width. The firmware keeps the songs either side at the old
 * width from the middle one, at every frame, and moves the group under the control by the
 * finger and by the old width when the song changes; so fit_parts scales the control across
 * (xuidll's XuiElementSetPivot 0, XuiElementSetScale) to put them a screen away, and scales each
 * song back, its art its own size: the next song's art comes in from the screen's edge
 * (1067), and the firmware's own clip, set only while the strip slides, is the screen's width
 * (the strip grown), so nothing shows beside the art at rest or as the page comes in (1066).
 * xuidll maps a touch into the control's own space, so the art still follows the finger. */
#define SET_PIVOT_ 0x4182fb50u   /* XuiElementSetPivot(handle, vector) */
#define SET_SCALE  0x4182f968u   /* XuiElementSetScale(handle, vector) */

static void scale_x(uint32_t e, float sx) {
    float zero[3] = {0, 0, 0}, sc[3] = {sx, 1, 1};
    memcpy(U32(vec), zero, 12);
    z_call(SET_PIVOT_)(U32(e)[0], vec);
    memcpy(U32(vec), sc, 12);
    z_call(SET_SCALE)(U32(e)[0], vec);
}

static int wheel(uint32_t e) {
    int keys, props, found = 0;
    uint32_t sub;
    for (int s = 0; !found && (sub = subtimeline(e, s, &keys, &props)); s++)
        for (int p = 0; sub > 1 && p < props && !found; p++) {
            char name[32];
            prop_name(sub, p, name, sizeof name);
            if (strcmp(name, "PositionOffset"))
                continue;
            int lo = 0, hi = 0, other = 0;
            for (int k = 0; k < keys; k++) {
                uint32_t v = value_of(sub, k, p);
                float x = v && U32(v)[0] == 7 ? f32v(v, 1) : 1;
                lo |= fabsf(x + old_w) < 0.5f, hi |= fabsf(x - old_w) < 0.5f, other |= fabsf(x) > 0.5f && fabsf(fabsf(x) - old_w) > 0.5f;
            }
            found = lo && hi && !other;
        }
    for (int s = 0; found && (sub = subtimeline(e, s, &keys, &props)); s++)
        for (int p = 0; sub > 1 && p < props; p++) {
            char name[32];
            prop_name(sub, p, name, sizeof name);
            for (int k = 0; !strcmp(name, "PositionOffset") && k < keys; k++) {
                uint32_t v = value_of(sub, k, p);
                if (v && U32(v)[0] == 7 && fabsf(fabsf(f32v(v, 1)) - old_w) < 0.5f) {
                    float x = f32v(v, 1) > 0 ? wide : -wide;
                    memcpy(U32(v) + 1, &x, 4);
                }
            }
        }
    if (found)
        fprintf(stderr, "zrt: xui: %08x slides its parts by %g either way: by %g, its control scaled across\n", e, old_w, wide);
    return found;
}

/* The parts of e, which grew by dw across and dh down, its corner at left, top on the
 * screen (as it was at the old size). */
/* A button as wide as the screen that only holds an icon in its middle (the HUD's volume + and
 * -: 272 wide, an 88 by 88 picture at 92 anchored to all four sides, 1070): its parts are
 * either as wide as it is at its left, or narrower than half of it and centred in it, and
 * one is. Grown, xuidll would stretch the icon across; it moves to the new middle instead. */
static int icon_only(uint32_t c, float wc, float off, int depth, int *found) {
    for (uint32_t k = U32(c)[2]; ok(k) && depth < 4; k = U32(k)[4]) {
        float x = off + f32(k, 11), w = f32(k, 9);
        if (fabsf(x) < 0.5f && fabsf(w - wc) < 0.5f) {
            if (!icon_only(k, wc, x, depth + 1, found))
                return 0;
        } else if (w < wc / 2 && fabsf(x + w / 2 - wc / 2) < 1)
            *found = 1;
        else
            return 0;
    }
    return 1;
}
static int icon_button(uint32_t c) {
    int found = 0;
    return ok(U32(c)[2]) && icon_only(c, f32(c, 9), 0, 0, &found) && found;
}

static void fit_parts(uint32_t e, float left, float top, float dw, float dh, int depth) {
    said("the parts of", e, left, top, depth);
    if (depth > 40 || is_class(e, "XuiList") || is_class(e, "XuiTwist"))
        return;
    int touch = is_class(e, "XuiTouch"), pager = touch && dw > 0;   /* grown across: its frame too */
    float was_h = f32(e, 10) - dh;
    float band[8][2];                        /* the parts that move down whole: their old top, bottom */
    int nb = 0;
    for (uint32_t c = U32(e)[2]; dh && !touch && ok(c) && nb < 8; c = U32(c)[4]) {
        float y = top + f32(c, 12), h = f32(c, 10);
        if (!(U32(c)[ANCHOR] & DOWN_ANCHOR) && h < BIG && y > 0.5f && y + h >= old_h - NEAR && y + h <= old_h + 0.5f)
            band[nb][0] = y, band[nb][1] = y + h, nb++;
    }
    for (uint32_t c = U32(e)[2]; ok(c); c = U32(c)[4]) {
        if (quarter(c))
            continue;                        /* a sideways scene: fit_turned's */
        float w = f32(c, 9), h = f32(c, 10), x = f32(c, 11), y = f32(c, 12), rx = x, ry = y, sw = w, sh = h;
        rest_of(c, &rx, &ry);                /* judged where it rests, moved from where it is */
        float rw = rest_w_of(c, w), rh = h * rw / w;   /* its size there */
        if (left + rx >= old_w - 0.5f || top + ry >= old_h - 0.5f || left + rx + rw <= 0.5f || top + ry + rh <= 0.5f)
            rx = x, ry = y;                  /* resting off the screen (its timeline shows it): where it is */
        shot_of(c, &sw, &sh);
        float ax = left + rx, ay = top + ry, cw = 0, ch = 0;
        float to[4] = {w, h, x, y};
        uint32_t a = U32(c)[ANCHOR];
        if (touch && dh) {
            int frame = y > -0.5f && y < 0.5f && h == was_h, last = !frame;
            for (uint32_t k = U32(e)[2]; ok(k) && last; k = U32(k)[4])
                last = k == c || f32(k, 12) < y + h - 0.5f || (f32(k, 12) > -0.5f && f32(k, 12) < 0.5f && f32(k, 10) == was_h);
            if (frame || (last && h >= BIG && h <= was_h && y + h >= was_h - NEAR))
                to[1] = h + dh, ch = dh;     /* its frame, or the list that ends its stack (a grid) */
            if (frame && pager && x > -0.5f && x < 0.5f && w == f32(e, 9) - dw)
                to[0] = w + dw, cw = dw;     /* a pager's page */
        } else if (sideways && x == 0 && y == 0 && w == f32(e, 9) && h == f32(e, 10)) {
            cw = dw, ch = dh;                /* a control's look, sized with the control by xuidll: its parts */
        } else if (!touch) {
            if (dw && !(a & ACROSS_ANCHOR) && w != sw) {
                cw = w - sw;                 /* sized with its parent already (a control's look): its parts */
            } else if (dw && (a & ACROSS_ANCHOR)) {
                if ((a & 5) == 5)
                    cw = dw;                 /* stretched by xuidll: its parts */
            } else if (dw && wheel(c)) {
                to[0] = w + dw;              /* its own clip, while it slides, the screen's width */
                for (uint32_t k1 = U32(c)[2]; ok(k1); k1 = U32(k1)[4]) {
                    scale_x(k1, wide / old_w);   /* the songs either side a screen away */
                    for (uint32_t k2 = U32(k1)[2]; ok(k2); k2 = U32(k2)[4])
                        for (uint32_t k3 = U32(k2)[2]; ok(k3); k3 = U32(k3)[4])
                            scale_x(k3, old_w / wide);   /* each song's art its own size */
                }
            } else if (dw) {
                int reaches = ax < old_w - 0.5f && ax + w >= old_w - NEAR_W;
                int edge = reaches && ax + w <= old_w + NEAR_W, small = w <= SMALL;
                int square = w <= old_w + 0.5f && w - h < 0.5f && h - w < 0.5f;
                float jw = rest_w_of(c, w);  /* judged at its resting width (the album's art, 1065) */
                int centred = ax > 0.5f && ax + jw / 2 - old_w / 2 < 1 && old_w / 2 - ax - jw / 2 < 1;
                int parts = ok(U32(c)[2]);
                if (sideways && reaches && w >= BIG && parts && clear(c))
                    to[2] = x + dw / 2;      /* a group of buttons (some the firmware slides into place) */
                else if (reaches && w < BIG && ax + w > old_w + NEAR_W)
                    to[2] = x + dw;          /* hanging over the old right edge (the HUD's next button) */
                else if (reaches && ax < 0.5f && icon_button(c))
                    to[2] = x + dw / 2;      /* an icon in a button as wide as the screen (volume + and -) */
                else if (reaches && !square && (w >= BIG || (edge && !small && (parts || h <= 4)))) {
                    if (ax + w < new_w - NEAR_W || (w >= BIG && is_class(c, "XuiTouch")))
                        to[0] = w + dw, cw = dw;   /* (a scroller sliding in: the artists' from 80, to rest at 0) */
                    else if (w == 480 && h == OLD_H)
                        cw = dw;             /* ready to turn sideways: wider already, its parts not */
                } else if (centred && (small || square || w < BIG))
                    to[2] = x + dw / 2;
                else if (edge && (small || square || (!parts && h >= old_h - 0.5f)))
                    to[2] = x + dw;          /* (a strip as tall as the screen: quickplay's way back) */
            }
            if (dh && !(a & DOWN_ANCHOR) && h != sh) {
                ch = h - sh;                 /* the same down (a scroller's panel) */
            } else if (dh && (a & DOWN_ANCHOR)) {
                if ((a & 0xa) == 0xa)
                    ch = dh;
                else if ((a & DOWN_ANCHOR) == 8 && fabsf(ay - dh + h / 2 - old_h / 2) <= CENTRED)
                    to[3] = y - dh / 2;      /* kept at the bottom by xuidll, but it was centred (a picture's play button) */
            } else if (dh) {
                int over = 0;                /* within a part that moves down (the HUD's panel) */
                for (int b = 0; b < nb && !over; b++)
                    over = ay >= band[b][0] - 0.5f && ay + h <= band[b][1] + 0.5f;
                if (ay >= old_h - 0.5f || over)
                    to[3] = y + dh;
                else if (!sideways && h <= old_h / 2 && fabsf(ay + h / 2 - old_h / 2) < 1)
                    to[3] = y + dh / 2;      /* centred on the old screen: on the new one (the HUD's play) */
                else if (sideways && h >= BIG && ay > 0.5f && ay + h < old_h - 0.5f)
                    to[3] = y + dh / 2;      /* between the top's and the bottom's: kept between */
                else if (ay + h >= old_h - NEAR) {
                    if (h >= BIG)
                        to[1] = h + dh, ch = dh;
                    else if (ay + h <= old_h + (sideways ? 2.0f : 0.5f))
                        to[3] = y + dh;      /* (the video's time, 12,248 100x25 of 272) */
                }
            }
        }
        if (cw > 0 && to[0] != w)            /* a square part anchored across (a picture) keeps its width */
            for (uint32_t k = U32(c)[2]; ok(k); k = U32(k)[4])
                if ((U32(k)[ANCHOR] & 5) == 5 && f32(k, 9) == f32(k, 10)) {
                    float pw = f32(k, PARENT_W0) + cw;
                    memcpy(U32(k) + PARENT_W0, &pw, 4);
                }
        set(c, to, depth + 1);
        if (cw > 0)
            stretch_timeline(c, to[0] - cw, cw);
        if (cw > 0 || ch > 0)
            fit_parts(c, ax, ay, cw, ch, depth + 1);
    }
}

/* zhud_serv's video controls (HudMediaControllerBaseScene, made when a video plays) are a
 * 480 by 272 scene turned a quarter turn about 136,136 (its rotation and its pivot, +0x54,
 * FUN_418391a4) onto the 272 by 480 screen: a point's x on the screen is 272 less its y, its
 * y the point's x. Made under a page fitted before, so looked for on its own, a few levels
 * under each page: it becomes the screen turned (tall by wide), turned about wide / 2,
 * wide / 2, and its parts are fitted as a page's, across from 480 to tall and down from 272
 * to wide; a large part between its top and its bottom (the buttons) moves down by half, so
 * it stays between the top's parts and the bottom's (the scrub bar). */
#define SET_PIVOT 0x418391a4u

static int turned_page(uint32_t c) {
    return quarter(c) && f32(c, 9) == 480 && f32(c, 10) == OLD_W && f32(c, 11) == 0 && f32(c, 12) == 0 &&
           f32(c, 21) == OLD_W / 2 && f32(c, 22) == OLD_W / 2;
}

/* c, a sideways scene under e, fitted (1) unless it was before (0: set back, the firmware's) */
static int fit_sideways(uint32_t c, uint32_t e) {
    static uint32_t done[16][2];
    static int next;
    for (int i = 0; i < 16; i++)
        if (done[i][0] == c && done[i][1] == U32(c)[0])
            return 0;
    done[next][0] = c, done[next][1] = U32(c)[0];
    next = (next + 1) % 16;
    char name[64];
    class_of(c, name, sizeof name);
    fprintf(stderr, "zrt: xui: fitting %s %08x sideways (480x272 turned, under %08x) in %s\n", name, c, e,
            z_proc_name(z_proc));
    float to[4] = {tall, wide, 0, 0}, pivot[3] = {wide / 2, wide / 2, 0};
    set(c, to, 0);
    memcpy(U32(vec), pivot, sizeof pivot);
    z_call(SET_PIVOT)(c, vec);
    old_w = 480, old_h = OLD_W, new_w = tall, sideways = 1;
    fit_parts(c, 0, 0, tall - 480, wide - OLD_W, 1);
    old_w = OLD_W, old_h = OLD_H, new_w = wide, sideways = 0;
    return 1;
}

/* The sideways scenes a few levels under e (a page whose parts were fitted already) */
static int fit_turned(uint32_t e, int levels) {
    int fitted = 0;
    for (uint32_t c = U32(e)[2]; ok(c); c = U32(c)[4])
        if (turned_page(c))
            fitted += fit_sideways(c, e);
        else if (levels > 1)
            fitted += fit_turned(c, levels - 1);
    return fitted;
}

/* A page's elements as they were before its fit (at most 1024), for what the fit carries
 * along: side by side parts and timelines. */
static struct shot {
    uint32_t e;
    float box[4];                        /* w, h, x, y */
} shots[1024];
static int nshots;

static void shoot(uint32_t e, int depth) {
    for (; ok(e) && depth < 40 && nshots < 1024; e = U32(e)[4]) {
        shots[nshots].e = e;
        memcpy(shots[nshots++].box, U32(e) + 9, sizeof shots[0].box);
        shoot(U32(e)[2], depth + 1);
    }
}

/* The parts' resting places, as the page's timelines hold them: the Position a part's
 * keyframes give most often (the first on a tie). A page is fitted when it is first seen
 * whole, which may be while it plays its way in: the audiobook page (1046) zooms in from the
 * corner, its scroller at 200,336 a third of the way, resting at 0,116 (keyframes 0,116
 * 0,116 0,116 200,336 0,116 ...). Judged by its passing place it didn't grow across, and two
 * of its rows moved down. So fit_parts judges a part by where it rests and moves it from
 * where it is (carry then moves its keyframes by as much). Only a part seen passing: its place
 * now is one keyframe's, not the first's or the last's, and its rest more than one's (an open
 * picture's APPLY AS BACKGROUND bar sits at its first keyframe, 0,430, and its timeline holds
 * it at 30,220 for two: judged there, it stayed off the bottom); and not one resting off the
 * screen (a library page's 16 by 16 part waits below the bottom).
 * A scene the page shows zoomed out now (its Scale under 1) rests where the page shows it
 * whole, at scale 1 (1057: the main menu's page has quickplay at a third of its size down
 * the left, at -14,-300, and whole at -14,-1000 in its other state; judged at -300, its
 * Playing and Pins below the old bottom moved down and showed 363 pixels low). */
static struct rest {
    uint32_t e;
    float x, y, w;                       /* w: its Width there, when its timeline sets it (else 0) */
} rests[256];
static int nrests;

static void find_rests(void) {
    nrests = 0;
    for (int i = 0; i < nshots && nrests < 256; i++) {
        int keys, props;
        uint32_t sub;
        for (int s = 0; (sub = subtimeline(shots[i].e, s, &keys, &props)) && nrests < 256; s++) {
            uint32_t t = sub > 1 ? element_of(U32(sub)[6]) : 0;
            int seen = 0;
            for (int j = 0; j < nrests && !seen; j++)
                seen = rests[j].e == t;
            int p = -1, scale = -1, wq = -1;
            for (int q = 0; t && !seen && q < props; q++) {
                char name[32];
                prop_name(sub, q, name, sizeof name);
                p = strcmp(name, "Position") ? p : q, scale = strcmp(name, "Scale") ? scale : q;
                wq = strcmp(name, "Width") ? wq : q;
            }
            if (p >= 0 && scale >= 0 && (U32(t)[7] & 0x400) && f32(t, 14) < 0.99f) {   /* zoomed out now */
                for (int k = 0; k < keys; k++) {
                    uint32_t v = value_of(sub, k, scale), u = value_of(sub, k, p);
                    if (v && U32(v)[0] == 7 && f32v(v, 1) == 1 && u && U32(u)[0] == 7) {
                        rests[nrests++] = (struct rest){t, f32v(u, 1), f32v(u, 2), 0};
                        break;
                    }
                }
                continue;
            }
            if (p >= 0) {
                int best = -1, most = 0;
                for (int k = 0; k < keys; k++) {
                    uint32_t v = value_of(sub, k, p), same = 0;
                    for (int q = 0; v && U32(v)[0] == 7 && q < keys; q++) {
                        uint32_t u = value_of(sub, q, p);
                        same += u && U32(u)[0] == 7 && U32(u)[1] == U32(v)[1] && U32(u)[2] == U32(v)[2];
                    }
                    if ((int)same > most)
                        most = (int)same, best = k;
                }
                int now = 0, at = -1;        /* keyframes at its place now, and which */
                for (int k = 0; k < keys; k++) {
                    uint32_t u = value_of(sub, k, p);
                    if (u && U32(u)[0] == 7 && fabsf(f32v(u, 1) - f32(t, 11)) < 0.5f &&
                        fabsf(f32v(u, 2) - f32(t, 12)) < 0.5f)
                        now++, at = k;
                }
                uint32_t b = best >= 0 ? value_of(sub, best, p) : 0, k0 = value_of(sub, 0, p), kn = value_of(sub, keys - 1, p);
                int ends = b && k0 && kn && U32(k0)[0] == 7 && U32(kn)[0] == 7 && U32(k0)[1] == U32(b)[1] &&
                           U32(k0)[2] == U32(b)[2] && U32(kn)[1] == U32(b)[1] && U32(kn)[2] == U32(b)[2];
                int away = b && (fabsf(f32v(b, 1) - f32(t, 11)) > 0.5f || fabsf(f32v(b, 2) - f32(t, 12)) > 0.5f);
                if (best >= 0 && most >= 2 && ((now == 1 && at > 0 && at < keys - 1) || (ends && away && now >= 1)))
                {
                    uint32_t bw = wq >= 0 ? value_of(sub, best, wq) : 0;
                    rests[nrests++] = (struct rest){t, f32v(b, 1), f32v(b, 2), bw && U32(bw)[0] == 4 ? f32v(bw, 1) : 0};
                }                                /* passing, or in another
                                         * state (an album's art at the artist page's art, 1065) */
            }
        }
    }
}

static void rest_of(uint32_t e, float *x, float *y) {
    for (int i = 0; i < nrests; i++)
        if (rests[i].e == e) {
            *x = rests[i].x, *y = rests[i].y;
            return;
        }
}

/* e's width at its resting place, when its timeline sets it there (else w as it is) */
static float rest_w_of(uint32_t e, float w) {
    for (int i = 0; i < nrests; i++)
        if (rests[i].e == e && rests[i].w > 0)
            return rests[i].w;
    return w;
}

/* e's size before its page's fit: one the firmware sized with its parent since (a control's
 * look takes the control's size, xuidll) is fitted by as much, not by the rules again (a
 * scroller's panel grew twice, to 1120 tall, and a widened title's look kept its text at the
 * old width, "THE LIGHTHOUSE KEEPE"). */
static void shot_of(uint32_t e, float *w, float *h) {
    for (int i = 0; i < nshots; i++)
        if (shots[i].e == e) {
            *w = shots[i].box[0], *h = shots[i].box[1];
            return;
        }
}

/* Parts side by side, each stretched across with their parent (anchor 5), would overlap as it
 * grows (the pictures either side of an open one, two to a strip as wide as two screens,
 * which the firmware sizes from the pager's width, FUN_000545a0): they are scaled across
 * with it instead (0x100: xuidll's FUN_41844a10 scales the place and the width they were set
 * with by the parent's width over its width then). Before the fit, while they don't overlap. */
static void side_by_side(void) {
    for (int i = 0; i < nshots; i++) {
        uint32_t e = shots[i].e, kids[8];
        int nk = 0, all = 1;
        for (uint32_t k = U32(e)[2]; ok(k) && all; k = U32(k)[4])
            if ((all = nk < 8 && (U32(k)[ANCHOR] & 0x105) == 5))
                kids[nk++] = k;
        for (int p = 0; p < nk && all; p++)
            for (int q = p + 1; q < nk && all; q++)
                all = f32(kids[p], 11) + f32(kids[p], 9) <= f32(kids[q], 11) + 0.5f ||
                      f32(kids[q], 11) + f32(kids[q], 9) <= f32(kids[p], 11) + 0.5f;
        if (!all || nk < 2)
            continue;
        for (int p = 0; p < nk; p++)
            U32(kids[p])[ANCHOR] = (U32(kids[p])[ANCHOR] & ~5u) | 0x100;
        fprintf(stderr, "zrt: xui: %08x's %d parts side by side: scaled across with it, not stretched\n", e, nk);
    }
}

/* The page's timelines carry its parts' fit: a part the fit moved or grew (by a rule here or by
 * its anchor) has each keyframe of its Position, Width and Height moved or grown alike. A
 * scene's timeline sets its parts' places and sizes as named frames (the picture view's
 * "portrait" and "landscape": the play button at 82,184, the dim cover 276 by 484, the pager
 * 272 by 480), played when it opens and after: they set the old layout back. Each
 * subtimeline's keyframes once for the element they set (a scene made again has its own). */
static void carry(void) {
    static uint32_t done[256][2];
    static int next;
    for (int i = 0; i < nshots; i++) {
        int keys, props;
        for (int s = 0; subtimeline(shots[i].e, s, &keys, &props); s++) {
            uint32_t sub = subtimeline(shots[i].e, s, &keys, &props), t = sub > 1 ? element_of(U32(sub)[6]) : 0;
            int j = 0, seen = 0, moved = 0;
            while (t && j < nshots && shots[j].e != t)
                j++;
            if (!t || j == nshots)
                continue;
            float d[4];
            for (int q = 0; q < 4; q++)
                d[q] = f32(t, 9 + q) - shots[j].box[q];
            if (!d[0] && !d[1] && !d[2] && !d[3])
                continue;
            for (int q = 0; q < 256 && !seen; q++)
                seen = done[q][0] == U32(sub)[8] && done[q][1] == U32(sub)[6];
            if (seen)
                continue;
            done[next][0] = U32(sub)[8], done[next][1] = U32(sub)[6];
            next = (next + 1) % 256;
            int wp = -1;                     /* its Width, if its timeline sets it */
            for (int p = 0; p < props; p++) {
                char name[32];
                prop_name(sub, p, name, sizeof name);
                wp = strcmp(name, "Width") ? wp : p;
            }
            float rest_w = 0, rx = shots[j].box[2], ry = shots[j].box[3];   /* the width it rests at: */
            rest_of(t, &rx, &ry);            /* at the keyframe of its resting place */
            int pp = -1;
            for (int p = 0; p < props; p++) {
                char name[32];
                prop_name(sub, p, name, sizeof name);
                pp = strcmp(name, "Position") ? pp : p;
            }
            for (int k = 0; wp >= 0 && pp >= 0 && k < keys && !rest_w; k++) {
                uint32_t u = value_of(sub, k, pp), v = value_of(sub, k, wp);
                if (u && U32(u)[0] == 7 && fabsf(f32v(u, 1) - rx) < 0.5f && fabsf(f32v(u, 2) - ry) < 0.5f &&
                    v && U32(v)[0] == 4)
                    rest_w = f32v(v, 1);
            }
            if (!rest_w)
                wp = -1;                     /* Width tells nothing */
            uint8_t skip[256] = {0};         /* the keyframes at another part's place and size */
            for (int k = 0; wp >= 0 && k < keys && k < 256; k++) {
                uint32_t v = value_of(sub, k, wp);
                skip[k] = v && U32(v)[0] == 4 && fabsf(f32v(v, 1) - rest_w) > 0.5f;
            }
            for (int p = 0; p < props; p++) {
                char name[32];
                prop_name(sub, p, name, sizeof name);
                int width = !strcmp(name, "Width"), height = !strcmp(name, "Height"), place = !strcmp(name, "Position");
                if (!(width && d[0]) && !(height && d[1]) && !(place && (d[2] || d[3])))
                    continue;
                moved++;
                for (int k = 0; k < keys; k++) {
                    uint32_t v = value_of(sub, k, p);
                    if (v && U32(v)[0] == 4 && !place) {
                        float x = f32(v, 1) + (width ? d[0] : d[1]);
                        memcpy(U32(v) + 1, &x, 4);
                    } else if (v && U32(v)[0] == 7 && place) {
                        if (k < 256 && skip[k])
                            continue;        /* another part's place and size (the artist page's art
                                              * an album's flies from, 1065): not this page's to fit */
                        float xy[2] = {f32(v, 1) + d[2], f32(v, 2) + d[3]};
                        memcpy(U32(v) + 1, xy, sizeof xy);
                    }
                }
            }
            if (moved)
                fprintf(stderr, "zrt: xui: %08x's timeline carries %08x's fit (%+g wide, %+g tall, moved %+g,%+g)\n",
                        shots[i].e, t, d[0], d[1], d[2], d[3]);
        }
    }
}

/* A page's state that shrinks a whole-screen scene to peek in at the right (1057: quickplay's,
 * the main menu at half size at 190,-380, about 0,240, its left part showing at the old
 * screen's right edge): those keyframes move right with the edge, so it peeks in from the new
 * one, where quickplay's way back (its strip, moved there by fit_parts) takes the tap. Each
 * subtimeline's keyframes once. */
static void peek(float dw) {
    static uint32_t done[64][2];
    static int next;
    for (int i = 0; i < nshots; i++) {
        int keys, props;
        uint32_t sub;
        for (int s = 0; (sub = subtimeline(shots[i].e, s, &keys, &props)); s++) {
            uint32_t t = sub > 1 ? element_of(U32(sub)[6]) : 0;
            int p = -1, scale = -1, whole = 0, moved = 0, seen = 0;
            for (int q = 0; t && q < props; q++) {
                char name[32];
                prop_name(sub, q, name, sizeof name);
                p = strcmp(name, "Position") ? p : q, scale = strcmp(name, "Scale") ? scale : q;
            }
            if (p < 0 || scale < 0 || f32(t, 9) != wide || f32(t, 10) < tall - 0.5f)   /* (not a pivot's headings) */
                continue;
            for (int k = 0; k < keys; k++) {
                uint32_t v = value_of(sub, k, scale), u = value_of(sub, k, p);
                whole |= v && U32(v)[0] == 7 && f32v(v, 1) == 1 && u && U32(u)[0] == 7 && f32v(u, 1) == 0;
            }
            for (int q = 0; q < 64 && !seen; q++)
                seen = done[q][0] == U32(sub)[8] && done[q][1] == U32(sub)[6];
            if (!whole || seen)
                continue;
            done[next][0] = U32(sub)[8], done[next][1] = U32(sub)[6];
            next = (next + 1) % 64;
            for (int k = 0; k < keys; k++) {
                uint32_t v = value_of(sub, k, scale), u = value_of(sub, k, p);
                if (v && U32(v)[0] == 7 && f32v(v, 1) < 0.99f && u && U32(u)[0] == 7 && f32v(u, 1) > 0.5f) {
                    float x = f32v(u, 1) + dw;
                    memcpy(U32(u) + 1, &x, 4);
                    moved++;
                }
            }
            if (moved)
                fprintf(stderr, "zrt: xui: %08x's timeline: %08x peeks in from the right edge (%d keyframes, %+g)\n",
                        shots[i].e, t, moved, dw);
        }
    }
}

/* The pages not fitted yet under e, its top at `top` on the screen. */
static int fit_walk(uint32_t e, float top, int depth) {
    int fitted = 0;
    for (uint32_t c = U32(e)[2]; ok(c) && depth < 40; c = U32(c)[4]) {
        float y = top + f32(c, 12), w = f32(c, 9), h = f32(c, 10);
        float nw = w == OLD_W ? wide : w;   /* a 480-wide one keeps its width (and a wide one) */
        if (turned_page(c))
            fitted += fit_sideways(c, e);
        else if (h == OLD_H && y > -0.5f && y < 0.5f && (w == OLD_W || w == 480 || w == wide)) {
            /* one fitted before and set back (a HUD element in services.exe is, at every
             * frame): only its own size again, its parts are fitted already; known by the
             * element and its first part (a new page made where an old one was has new parts) */
            static uint32_t done[256][2];
            static int ndone, next;
            int again = 0;
            for (int i = 0; i < ndone && !again; i++)
                again = done[i][0] == c && done[i][1] == U32(c)[2];
            if (again) {
                z_call(SET_SIZE)(c, bits(nw), bits(tall));
                fitted += fit_turned(c, 3);
                continue;
            }
            done[next][0] = c, done[next][1] = U32(c)[2];
            next = (next + 1) % 256;
            ndone += ndone < 256;
            static int told;
            if (told++ < 40) {
                char name[64];
                class_of(c, name, sizeof name);
                fprintf(stderr, "zrt: xui: fitting %s %08x (%gx%g, under %08x) in %s\n", name, c, w, h, e,
                        z_proc_name(z_proc));
            }
            fitted++;
            float to[4] = {nw, tall, f32(c, 11), f32(c, 12)};
            nshots = 0;
            shots[nshots].e = c;
            memcpy(shots[nshots++].box, U32(c) + 9, sizeof shots[0].box);
            shoot(U32(c)[2], 1);
            side_by_side();
            find_rests();
            set(c, to, depth);
            fit_parts(c, 0, y, wide - OLD_W, tall - OLD_H, depth + 1);   /* a 480-wide one's parts too */
            carry();
            peek(wide - OLD_W);
            nrests = nshots = 0;             /* (a sideways scene's are its own) */
            fitted += fit_turned(c, 3);
        } else if (h == tall || (w == 60 && h == 30))
            fitted += fit_walk(c, y, depth + 1);   /* (60 by 30: xuidll's size for a part not sized yet,
                                                  * Now Playing's holder as it comes in, 1066) */
    }
    return fitted;
}

/* ZPAGERLOG=1: a screen-sized XuiTouch's offset (XuiTouchGetPositionOffset) when it changes */
static void pager_log(void) {
    static int on = -1;
    static float last[2];
    if (on < 0)
        on = getenv("ZPAGERLOG") && atoi(getenv("ZPAGERLOG"));
    for (int i = 0; on && i < n; i++) {
        uint32_t e = elems[i];
        if (!alive(e) || f32(e, 9) != wide || f32(e, 10) != tall || !is_class(e, "XuiTouch"))
            continue;
        z_call(0x4183301cu)(U32(e)[0], vec);
        float o[2];
        memcpy(o, U32(vec), sizeof o);
        if (o[0] != last[0] || o[1] != last[1])
            fprintf(stderr, "zrt: xui: pager %08x offset %g,%g at %u\n", e, o[0], o[1], shim_GetTickCount());
        memcpy(last, o, sizeof o);
    }
}

/* Called at each wait of a process's (gwes.c). */
void z_xui_fit(void) {
    if (!tall) {
        const char *p = z_proc_name(z_proc);   /* gemstone's pages, services.exe's HUD (zhud_serv) */
        int ours = !strncmp(p, "gemstone", 8) || !strncmp(p, "services", 8);
        tall = ours ? (float)z_screen_h() : OLD_H;
        wide = new_w = ours ? (float)z_screen_w() : OLD_W;
        if (tall != OLD_H || wide != OLD_W)
            vec = z_alloc(12);
    }
    if (tall == OLD_H && wide == OLD_W)
        return;
    static uint32_t roots[8], last;
    static int nroots;
    uint32_t now = shim_GetTickCount();
    static uint32_t count;
    if (!nroots || now - last > 2000 || U32(COUNT)[0] != count) {   /* the trees' tops, found again
                                         * now and then, and when xuidll's handles change (a page made) */
        last = now, count = U32(COUNT)[0];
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
        fprintf(stderr, "zrt: xui: %d page(s) fitted to the screen's %gx%g\n", fitted, wide, tall);
    keep_up();
    pager_log();
}
